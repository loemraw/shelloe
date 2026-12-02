package session

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/securitykey"
	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
)

// testServer is an SSH server in the test process.
type testServer struct {
	addr     string
	hostKey  ssh.PublicKey
	stalled  chan struct{} // closed by stopReading
	released chan struct{} // closed when the test ends, if stalled

	mu      sync.Mutex
	queried []string // the fingerprints of the keys asked about, in order
}

// startTestServer starts a server that lets in any password. It accepts any
// key when asked about it, but it can't verify a security key's signature, so
// it lets in no key.
func startTestServer(t *testing.T) *testServer {
	t.Helper()
	return startServer(t, false)
}

// startOpenServer starts a server that lets anyone in without asking for a signature.
func startOpenServer(t *testing.T) *testServer {
	t.Helper()
	return startServer(t, true)
}

func startServer(t *testing.T, noClientAuth bool) *testServer {
	t.Helper()
	_, hostPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })

	server := &testServer{
		addr:     listener.Addr().String(),
		hostKey:  hostSigner.PublicKey(),
		stalled:  make(chan struct{}),
		released: make(chan struct{}),
	}
	config := &ssh.ServerConfig{
		NoClientAuth:     noClientAuth,
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil },
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			server.mu.Lock()
			defer server.mu.Unlock()
			server.queried = append(server.queried, ssh.FingerprintSHA256(key))
			return nil, nil
		},
	}
	config.AddHostKey(hostSigner)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go server.serve(stallingConn{conn, server}, config)
		}
	}()
	return server
}

// queriedKeys returns the fingerprints of the keys that clients have asked the server about, in order.
func (server *testServer) queriedKeys() []string {
	server.mu.Lock()
	defer server.mu.Unlock()
	return slices.Clone(server.queried)
}

// stopReading makes the server stop reading its connections until the test ends.
func (server *testServer) stopReading(t *testing.T) {
	close(server.stalled)
	t.Cleanup(func() { close(server.released) })
}

// stallingConn is the server's end of a connection, which stops reading while the server is stalled.
type stallingConn struct {
	net.Conn
	server *testServer
}

func (c stallingConn) Read(p []byte) (int, error) {
	select {
	case <-c.server.stalled:
		<-c.server.released
	default:
	}
	return c.Conn.Read(p)
}

func (server *testServer) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}
		go runSession(channel, channelRequests)
	}
}

// runSession answers a session's requests. Its login shell reads input and
// ignores it. It knows two commands: "exit" prints a line and exits with
// status 0, and "flood" prints until the session ends.
func runSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	for request := range requests {
		switch request.Type {
		case "pty-req":
			request.Reply(true, nil)
		case "shell":
			request.Reply(true, nil)
			go func() {
				io.Copy(io.Discard, channel)
				channel.Close()
			}()
		case "exec":
			var exec struct{ Command string }
			ssh.Unmarshal(request.Payload, &exec)
			request.Reply(true, nil)
			go runCommand(channel, exec.Command)
		default:
			request.Reply(false, nil)
		}
	}
}

func runCommand(channel ssh.Channel, command string) {
	defer channel.Close()
	switch command {
	case "exit":
		io.WriteString(channel, "done\r\n")
		channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
	case "flood":
		output := bytes.Repeat([]byte("y\r\n"), 10000)
		for {
			if _, err := channel.Write(output); err != nil {
				return
			}
		}
	}
}

// startSession logs in to server with a password, which x/crypto's server can
// check unlike a security key's signature, and then does what Start does.
func startSession(t *testing.T, server *testServer, command string) *Session {
	t.Helper()
	fake, err := securitykeytest.New("shell.example.com", "https://shell.example.com")
	if err != nil {
		t.Fatalf("securitykeytest.New: %v", err)
	}
	key, err := securitykey.ParseKey(fake.AuthorizedKey("sk-ecdsa-sha2-nistp256@openssh.com", ""))
	if err != nil {
		t.Fatalf("ParseKey: %v", err)
	}
	conn, err := net.Dial("tcp", server.addr)
	if err != nil {
		t.Fatal(err)
	}
	// Smaller than x/crypto's 2 MB channel window, so that a Write to a stalled
	// server blocks in the connection, holding the channel's lock. Linux's
	// default for loopback holds the whole window.
	if err := conn.(*net.TCPConn).SetWriteBuffer(64 << 10); err != nil {
		t.Fatal(err)
	}
	sshConn, channels, requests, err := ssh.NewClientConn(conn, "server", &ssh.ClientConfig{
		User:            "someone",
		Auth:            []ssh.AuthMethod{ssh.Password("password")},
		HostKeyCallback: ssh.FixedHostKey(server.hostKey),
	})
	if err != nil {
		t.Fatalf("logging in: %v", err)
	}
	client := ssh.NewClient(sshConn, channels, requests)

	s, err := start(client, key, Config{Authenticator: fake.Get, Command: command, Cols: 80, Rows: 24})
	if err != nil {
		client.Close()
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// newKeys returns n fake security keys for one site, and their keys.
func newKeys(t *testing.T, n int) ([]*securitykeytest.Authenticator, []*securitykey.Key) {
	t.Helper()
	var fakes []*securitykeytest.Authenticator
	var keys []*securitykey.Key
	for range n {
		fake, err := securitykeytest.New("shell.example.com", "https://shell.example.com")
		if err != nil {
			t.Fatalf("securitykeytest.New: %v", err)
		}
		key, err := securitykey.ParseKey(fake.AuthorizedKey("sk-ecdsa-sha2-nistp256@openssh.com", ""))
		if err != nil {
			t.Fatalf("ParseKey: %v", err)
		}
		fakes = append(fakes, fake)
		keys = append(keys, key)
	}
	return fakes, keys
}

// logIn calls Start over a new connection to server, with keys and with fake
// making the signatures, and also returns how many signatures fake was asked
// for. It closes the session when the test ends.
func logIn(t *testing.T, server *testServer, keys []*securitykey.Key, fake *securitykeytest.Authenticator) (*Session, int, error) {
	t.Helper()
	conn, err := net.Dial("tcp", server.addr)
	if err != nil {
		t.Fatal(err)
	}
	var signatures atomic.Int32
	s, err := Start(conn, Config{
		User:    "someone",
		HostKey: server.hostKey,
		Keys:    keys,
		Authenticator: func(rpID string, challenge []byte) (*securitykey.Assertion, error) {
			signatures.Add(1)
			return fake.Get(rpID, challenge)
		},
		Cols: 80,
		Rows: 24,
	})
	if err == nil {
		t.Cleanup(func() { s.Close() })
	}
	return s, int(signatures.Load()), err
}

func TestLoginOffersTheFirstKeyThenTheKeyThatSigned(t *testing.T) {
	server := startTestServer(t)
	fakes, keys := newKeys(t, 2)

	// The security key holds the second key, so it signs with that whichever the login asks for.
	_, signatures, err := logIn(t, server, keys, fakes[1])
	if err == nil {
		t.Fatal("Start logged in, though the server can't verify a security key's signature")
	}
	want := []string{ssh.FingerprintSHA256(keys[0].PublicKey()), ssh.FingerprintSHA256(keys[1].PublicKey())}
	if got := server.queriedKeys(); !slices.Equal(got, want) {
		t.Errorf("the server was asked about the keys %q, want %q (the first key, then the second)", got, want)
	}
	if signatures != 2 {
		t.Errorf("the security key was asked for %d signatures, want 2 (asking for the first key, then for the second)", signatures)
	}
}

func TestLoginWithOneKeySaysTheSecurityKeySignedWithAnother(t *testing.T) {
	server := startTestServer(t)
	fakes, keys := newKeys(t, 2)

	_, signatures, err := logIn(t, server, keys[:1], fakes[1])
	if err == nil {
		t.Fatal("Start logged in, though the security key signed with another key than the configured one")
	}
	if want := "signed with a different key than the configured one"; !strings.Contains(err.Error(), want) {
		t.Errorf("Start error = %q, want it to say %q", err, want)
	}
	if notWant := "none of the configured keys"; strings.Contains(err.Error(), notWant) {
		t.Errorf("Start error = %q, which says %q though there is only one configured key", err, notWant)
	}
	if signatures != 1 {
		t.Errorf("the security key was asked for %d signatures, want 1", signatures)
	}
}

func TestLoginWithoutASignatureLogsInWithTheFirstKey(t *testing.T) {
	server := startOpenServer(t)
	fakes, keys := newKeys(t, 2)

	s, signatures, err := logIn(t, server, keys, fakes[1])
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s.Key() != keys[0] {
		t.Errorf("Key() isn't the first of the Keys, though the server let the client in without a signature")
	}
	if signatures != 0 {
		t.Errorf("the security key was asked for %d signatures, want none", signatures)
	}
}

// within fails the test unless f returns within limit.
func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s didn't return within %v", what, limit)
	}
}

func TestCloseReturnsWhileAWriteIsStuck(t *testing.T) {
	server := startTestServer(t)
	s := startSession(t, server, "")
	server.stopReading(t)

	written := make(chan error, 1)
	go func() {
		_, err := s.Write(make([]byte, 4<<20))
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("a 4 MB Write returned %v though the server had stopped reading", err)
	case <-time.After(300 * time.Millisecond):
	}

	within(t, 2*time.Second, "Close", func() { s.Close() })
	select {
	case err := <-written:
		if err == nil {
			t.Error("the stuck Write succeeded after Close, want an error")
		}
	case <-time.After(2 * time.Second):
		t.Error("the stuck Write didn't return within 2s of Close")
	}
}

func TestCloseEndsASessionWithUnreadOutput(t *testing.T) {
	server := startTestServer(t)
	s := startSession(t, server, "flood")
	within(t, 2*time.Second, "reading the first byte", func() {
		if _, err := s.Read(make([]byte, 1)); err != nil {
			t.Errorf("Read: %v", err)
		}
	})

	s.Close()
	within(t, 2*time.Second, "Wait after Close", func() { s.Wait() })
}

func TestCloseReturnsNilAfterTheEndAndWhenRepeated(t *testing.T) {
	t.Run("after the end", func(t *testing.T) {
		server := startTestServer(t)
		s := startSession(t, server, "exit")
		within(t, 2*time.Second, "reading to EOF and Wait", func() {
			io.ReadAll(s)
			if err := s.Wait(); err != nil {
				t.Errorf("Wait = %v, want nil", err)
			}
		})
		if err := s.Close(); err != nil {
			t.Errorf("Close after the session ended = %v, want nil", err)
		}
	})

	t.Run("repeated", func(t *testing.T) {
		server := startTestServer(t)
		s := startSession(t, server, "")
		if err := s.Close(); err != nil {
			t.Errorf("Close on a live session = %v, want nil", err)
		}
		if err := s.Close(); err != nil {
			t.Errorf("second Close = %v, want nil", err)
		}
	})
}
