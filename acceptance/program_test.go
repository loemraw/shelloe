package acceptance_test

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/browsertest"
	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
	"github.com/loemraw/shelloe/internal/sshdtest"
)

func TestMain(m *testing.M) {
	os.Exit(browsertest.Run(m))
}

// fromEnv returns the environment variable name, which holds what. It skips
// the test if it isn't set.
func fromEnv(t *testing.T, name, what string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Skipf("set %s to %s to run this test", name, what)
	}
	return value
}

// startServer starts an sshd that lets keys in.
func startServer(t *testing.T, keys ...*securitykeytest.Authenticator) *sshdtest.Server {
	t.Helper()
	return sshdtest.Start(t, []byte(strings.Join(browsertest.AuthorizedKeys(keys...), "")))
}

// sessions returns how many shells and commands the server has started.
func sessions(server *sshdtest.Server) int {
	return strings.Count(server.Log(), "Starting session:")
}

// writeFile writes a file that holds content, and returns its path.
func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// program is the shelloe program, serving the page at url.
type program struct {
	url    string
	binary string
	listen string
	args   []string

	cmd    *exec.Cmd
	output lockedBuffer
	exited chan struct{} // closed once cmd has exited
}

// startShelloe starts shelloe for the SSH server at target, which should have
// the host key hostKey, with keys in the key file, and with moreFlags. It
// returns once shelloe serves, and stops shelloe when the test ends.
func startShelloe(t *testing.T, target string, hostKey ssh.PublicKey, keys []*securitykeytest.Authenticator, moreFlags ...string) *program {
	t.Helper()
	binary := fromEnv(t, "SHELLOE_BIN", "the built shelloe program")
	web := fromEnv(t, "SHELLOE_WEB", "the directory of the built page")
	// sshd runs as this user, so it can log nobody else in.
	osUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	listen := freeAddress(t)
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatal(err)
	}
	// The security keys are for the site localhost.
	origin := "http://localhost:" + port
	p := &program{
		url:    origin + "/",
		binary: binary,
		listen: listen,
		args: append([]string{
			"-listen", listen,
			"-web", web,
			"-target", target,
			"-origin", origin,
			"-user", osUser.Username,
			"-key", writeFile(t, "keys.pub", strings.Join(browsertest.AuthorizedKeys(keys...), "")),
			"-host-key", writeFile(t, "host.pub", string(ssh.MarshalAuthorizedKey(hostKey))),
		}, moreFlags...),
	}
	p.start(t)
	t.Cleanup(func() {
		p.stop()
		t.Logf("shelloe's output:\n%s", p.output.String())
	})
	return p
}

// start starts the program, and waits until it accepts connections.
func (p *program) start(t *testing.T) {
	t.Helper()
	cmd := exec.Command(p.binary, p.args...)
	cmd.Stdout = &p.output
	cmd.Stderr = &p.output
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting shelloe: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		cmd.Wait()
		close(exited)
	}()
	p.cmd, p.exited = cmd, exited

	hasExited := false
	accepts := browsertest.Poll(func() bool {
		select {
		case <-exited:
			hasExited = true
			return true
		default:
		}
		conn, err := net.DialTimeout("tcp", p.listen, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
	if hasExited {
		t.Fatalf("shelloe exited instead of serving the page (%v); it printed:\n%s", cmd.ProcessState, p.output.String())
	}
	if !accepts {
		p.stop()
		t.Fatalf("shelloe didn't accept connections on %s within %v; it printed:\n%s", p.listen, browsertest.Timeout, p.output.String())
	}
}

// stop kills the program, which drops every connection to it.
func (p *program) stop() {
	p.cmd.Process.Kill()
	<-p.exited
}

// freeAddress returns a 127.0.0.1 address whose port nothing listens on.
func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().String()
}

// lockedBuffer is a bytes.Buffer that a program's output can go to while a test reads it.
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
