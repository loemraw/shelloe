// Package sshdtest runs OpenSSH's sshd for tests, and configures it for the development copy.
package sshdtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Server is an sshd started by Start.
type Server struct {
	Addr    string        // 127.0.0.1:port
	HostKey ssh.PublicKey // its ed25519 host key

	log *lockedBuffer
}

// Start runs sshd on 127.0.0.1, letting in authorizedKeys, and stops it when
// the test ends. It skips the test unless SHELLOE_SSHD names an sshd binary
// that can run unprivileged.
func Start(t *testing.T, authorizedKeys []byte) *Server {
	t.Helper()
	sshd := os.Getenv("SHELLOE_SSHD")
	if sshd == "" {
		t.Skip("set SHELLOE_SSHD to an sshd that can run unprivileged to run this test")
	}
	dir := t.TempDir()

	server := &Server{Addr: FreeAddress(t), log: new(lockedBuffer)}
	configPath, hostKey, err := Configure(dir, server.Addr, authorizedKeys)
	if err != nil {
		t.Fatal(err)
	}
	server.HostKey = hostKey

	cmd := exec.Command(sshd, "-D", "-e", "-f", configPath)
	cmd.Stdout = server.log
	cmd.Stderr = server.log
	// sshd's session processes hold its stderr; don't wait for them forever.
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting sshd: %v", err)
	}
	exited := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(exited)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill() // an error means sshd has exited
		<-exited
		t.Logf("sshd log:\n%s", server.log.String())
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", server.Addr, time.Second)
		if err == nil {
			conn.Close()
			return server
		}
		if time.Now().After(deadline) {
			t.Fatalf("sshd didn't accept connections on %s within 10 seconds: %v", server.Addr, err)
		}
		select {
		case <-exited:
			t.Fatalf("sshd exited before accepting connections: %v", waitErr)
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// Configure writes into dir the files for an sshd on address that lets in
// authorizedKeys: a new host key, authorized_keys and sshd_config. It returns
// sshd_config's path and the host key.
func Configure(dir, address string, authorizedKeys []byte) (configPath string, hostKey ssh.PublicKey, err error) {
	hostPublicKey, hostPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, err
	}
	hostKey, err = ssh.NewPublicKey(hostPublicKey)
	if err != nil {
		return "", nil, err
	}
	hostKeyPEM, err := ssh.MarshalPrivateKey(hostPrivateKey, "")
	if err != nil {
		return "", nil, err
	}
	hostKeyPath := filepath.Join(dir, "ssh_host_ed25519_key")
	if err := os.WriteFile(hostKeyPath, pem.EncodeToMemory(hostKeyPEM), 0o600); err != nil {
		return "", nil, err
	}
	authorizedKeysPath := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorizedKeysPath, authorizedKeys, 0o600); err != nil {
		return "", nil, err
	}

	config := fmt.Sprintf(`ListenAddress %s
HostKey %s
AuthorizedKeysFile %s
PidFile none
StrictModes no
LogLevel DEBUG1
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAcceptedAlgorithms +webauthn-sk-ecdsa-sha2-nistp256@openssh.com
PubkeyAuthOptions verify-required
HostKeyAlgorithms ssh-ed25519
`, address, hostKeyPath, authorizedKeysPath)
	configPath = filepath.Join(dir, "sshd_config")
	return configPath, hostKey, os.WriteFile(configPath, []byte(config), 0o600)
}

// Log returns what sshd has logged so far.
func (s *Server) Log() string { return s.log.String() }

var addresses atomic.Int32 // how many FreeAddress has tried

// FreeAddress returns an address that nothing listens on and no other test in
// this process gets. Its port is below those that the system gives to outgoing
// connections, one of which could take it before the test's server does.
func FreeAddress(t *testing.T) string {
	t.Helper()
	for range 100 {
		// Starts at the process ID, so that tests in another process get other ports.
		port := 10_000 + (os.Getpid()*100+int(addresses.Add(1)))%20_000
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		// Listening would tell too, but a program that another test starts just
		// then has a copy of the socket for a moment, which keeps the port taken.
		if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			conn.Close()
			continue
		}
		return address
	}
	t.Fatal("found no free port")
	return ""
}

// lockedBuffer is a bytes.Buffer that sshd's output can go to while a test reads it.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}
