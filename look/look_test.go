// Package look_test takes a picture of the page in each of its states, in a
// normal and a small window, to judge by DESIGN.md. Each state comes about as
// it does for a user: with the shelloe program, a real sshd, and Chrome with a
// virtual security key.
package look_test

import (
	"bytes"
	"image/png"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/browsertest"
	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
	"github.com/loemraw/shelloe/internal/sshdtest"
)

func TestMain(m *testing.M) {
	os.Exit(browsertest.Run(m))
}

// timeout is how long a wait gives the page. It's longer than usual, since many
// pages are open at once, and more when several runs of ./dev shots overlap.
const timeout = 30 * time.Second

type window struct {
	name          string
	width, height int
}

var windows = []window{{"normal", 1440, 900}, {"small", 700, 450}}

type state struct {
	name string
	// reach opens the page and returns once it's in the state.
	reach func(*testing.T, window) *browsertest.Page
	// The state calls for these errors and failed requests, each given by its end, once each, and for no others.
	errors []string
}

var states = []state{
	{name: "loading", reach: loading},
	{name: "touch-login", reach: touchLogin},
	{name: "shell", reach: shell},
	{name: "output", reach: output},
	{name: "tmux", reach: tmux},
	{name: "touch-sign", reach: touchSign},
	{name: "refused", reach: refused},
	{name: "unreachable", reach: unreachable},
	{name: "lost", reach: lost},
	{name: "ended", reach: ended},
	{name: "not-loaded", reach: notLoaded, errors: []string{"/shelloe.wasm: status 404"}},
	{name: "stopped", reach: stopped, errors: []string{"console.log: panic: runtime error: index out of range [0] with length 0"}},
}

// TestPictures writes <state>-<window>.png into $SHELLOE_PICTURES, for the
// state $SHELLOE_STATE, or for all of them if that's empty.
func TestPictures(t *testing.T) {
	dir := os.Getenv("SHELLOE_PICTURES")
	if dir == "" {
		t.Fatal("set SHELLOE_PICTURES to the directory for the pictures, as ./dev shots does")
	}
	chosen := states
	if name := os.Getenv("SHELLOE_STATE"); name != "" {
		i := slices.IndexFunc(states, func(s state) bool { return s.name == name })
		if i < 0 {
			var names []string
			for _, s := range states {
				names = append(names, s.name)
			}
			t.Fatalf("there's no state %q; the states are %s", name, strings.Join(names, ", "))
		}
		chosen = states[i : i+1]
	}
	for _, s := range chosen {
		for _, w := range windows {
			t.Run(s.name+"-"+w.name, func(t *testing.T) {
				t.Parallel()
				reached := false
				defer func() {
					if !reached {
						t.Errorf("the page didn't reach the state %s in the %s window; the reason is above", s.name, w.name)
					}
				}()
				p := s.reach(t, w)
				reached = true
				waitForNoScrollbar(t, p)
				picture := p.Picture()
				if err := os.WriteFile(filepath.Join(dir, s.name+"-"+w.name+".png"), picture, 0o644); err != nil {
					t.Fatal(err)
				}
				checkSize(t, picture, w)
				checkErrors(t, slices.Concat(p.TakeErrors(), p.FailedRequests()), s.errors)
			})
		}
	}
}

func checkSize(t *testing.T, picture []byte, w window) {
	t.Helper()
	config, err := png.DecodeConfig(bytes.NewReader(picture))
	if err != nil {
		t.Fatal(err)
	}
	if config.Width != w.width || config.Height != w.height {
		t.Errorf("the picture is %d×%d, want %d×%d", config.Width, config.Height, w.width, w.height)
	}
}

// checkErrors fails the test for each error that the state doesn't call for,
// and each that it does but didn't come. An error it calls for excuses one.
func checkErrors(t *testing.T, got, want []string) {
	t.Helper()
	got = slices.Clone(got)
	for _, end := range want {
		i := slices.IndexFunc(got, func(e string) bool { return strings.HasSuffix(e, end) })
		if i < 0 {
			t.Errorf("the page didn't have the error %q, which this state calls for", end)
			continue
		}
		got = slices.Delete(got, i, i+1)
	}
	for _, e := range got {
		t.Errorf("the page had an error that this state doesn't call for: %s", e)
	}
}

// loading is the page while its client is still on the way. The network can't
// be made to stop halfway, so this holds back the page's request for it.
func loading(t *testing.T, w window) *browsertest.Page {
	p, _ := visit(t, w, browsertest.Options{InitScript: `
		const fetchNow = window.fetch;
		window.fetch = (url, ...rest) => {
			if (url !== "shelloe.wasm") return fetchNow(url, ...rest);
			window.__held = true;
			return new Promise(() => {});
		};
	`})
	waitFor(t, p, "the page's request for its client", `window.__held === true`)
	if shown, message, _ := p.Overlay(); shown {
		t.Errorf("the page shows a message while it loads: %q", message)
	}
	return p
}

func touchLogin(t *testing.T, w window) *browsertest.Page {
	p, _ := visit(t, w, browsertest.Options{Untouched: true, InitScript: `
		const get = CredentialsContainer.prototype.get;
		CredentialsContainer.prototype.get = function (...args) {
			window.__asked = true;
			return get.apply(this, args);
		};
	`})
	waitFor(t, p, "the page's request for a touch", `window.__asked === true`)
	p.WaitForOverlay("Touch your security key to log in.")
	return p
}

func shell(t *testing.T, w window) *browsertest.Page {
	p, _ := openShell(t, w, "")
	return p
}

func output(t *testing.T, w window) *browsertest.Page {
	p, _ := openShell(t, w, "")
	fillScreen(t, p)
	return p
}

func tmux(t *testing.T, w window) *browsertest.Page {
	p, _ := openShell(t, w, "")
	// Each window has its own tmux server. The status line's clock would make every picture differ.
	p.TypeText("tmux -L " + w.name + ` new-session -n notes \; set status-right "09:30 20-Jan-26"` +
		` \; split-window -h` +
		` \; send-keys -t 0 "clear; git -C notes log --graph --oneline --all" Enter` +
		` \; send-keys -t 1 "clear; less +G server.log" Enter` + "\r")
	p.WaitForScreen("server.log (END)") // the right pane's
	p.WaitForScreen("(drafts)")
	// The log leaves a prompt below it: the shell's, or its pager's if it's longer than the window.
	if !p.Poll(func() bool {
		return slices.ContainsFunc(strings.Split(p.Screen(), "\n"), func(line string) bool {
			return strings.HasPrefix(line, "dev@") || strings.HasPrefix(line, ":")
		})
	}) {
		t.Fatalf("the log in tmux's left pane didn't end within %v; the screen shows:\n%s", timeout, p.Screen())
	}
	return p
}

func touchSign(t *testing.T, w window) *browsertest.Page {
	p, _ := openShell(t, w, "")
	p.SetPresence(false)
	p.TypeText("ssh-keygen -Y sign -n file -f <(ssh-add -L) notes/README.md\r")
	p.WaitForScreen("Signing file")
	p.WaitForOverlay("Touch your security key to sign.")
	return p
}

// refused is the page when sshd lets in another key than the user's.
func refused(t *testing.T, w window) *browsertest.Page {
	key := browsertest.NewKey(t)
	server := startServer(t, browsertest.NewKey(t))
	shelloe := startShelloe(t, key, server.Addr, server.HostKey, os.Getenv("SHELLOE_WEB"))
	p := open(t, w, shelloe, key, browsertest.Options{})
	waitForReconnect(t, p, "Couldn't log in:", "unable to authenticate")
	return p
}

// unreachable is the page when no sshd runs.
func unreachable(t *testing.T, w window) *browsertest.Page {
	key := browsertest.NewKey(t)
	shelloe := startShelloe(t, key, sshdtest.FreeAddress(t), browsertest.OtherHostKey(t), os.Getenv("SHELLOE_WEB"))
	p := open(t, w, shelloe, key, browsertest.Options{})
	waitForReconnect(t, p, "Couldn't log in:", "use of closed network connection")
	// The message is the same for any connection that shelloe drops.
	if !p.Poll(func() bool { return strings.Contains(shelloe.log(t), "connection refused") }) {
		t.Fatalf("shelloe didn't log that nothing listens; its log:\n%s", shelloe.log(t))
	}
	return p
}

// lost is the page when shelloe stops while the shell is open.
func lost(t *testing.T, w window) *browsertest.Page {
	p, shelloe := openShell(t, w, "")
	fillScreen(t, p)
	shelloe.stop()
	waitForReconnect(t, p, "The connection to the server was lost.", "")
	return p
}

func ended(t *testing.T, w window) *browsertest.Page {
	p, _ := openShell(t, w, "")
	fillScreen(t, p)
	p.TypeText("exit\r")
	waitForReconnect(t, p, "The session ended.", "")
	return p
}

// notLoaded is the page when the server doesn't have the client.
func notLoaded(t *testing.T, w window) *browsertest.Page {
	web := t.TempDir()
	if err := os.CopyFS(web, os.DirFS(os.Getenv("SHELLOE_WEB"))); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(web, "shelloe.wasm")); err != nil {
		t.Fatal(err)
	}
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, key, server.Addr, server.HostKey, web)
	p := open(t, w, shelloe, key, browsertest.Options{})
	if message, _ := p.WaitForOverlay("Couldn't load shelloe:"); !strings.Contains(message, "HTTP status code is not ok") {
		t.Fatalf("the page says %q, not that the server doesn't have the client", message)
	}
	return p
}

// stopped is the page when its client crashes. Nothing a user does is known to
// crash it, so this calls connect without its options, which panics.
func stopped(t *testing.T, w window) *browsertest.Page {
	// The timer of the client's 15-second limit on connecting outlives it, and
	// would log a second error if it came before the picture did. It never does here.
	p, _ := openShell(t, w, `{
		const set = setTimeout;
		window.setTimeout = (callback, ms, ...args) => (ms > 10_000 ? 0 : set(callback, ms, ...args));
	}`)
	fillScreen(t, p)
	p.Do("stopping the client", chromedp.Evaluate[chromedp.Void](`setTimeout(() => shelloe.connect())`))
	p.WaitForOverlay("The shelloe client stopped.")
	return p
}

// visit opens the page of a shelloe whose sshd lets the user in.
func visit(t *testing.T, w window, options browsertest.Options) (*browsertest.Page, *program) {
	t.Helper()
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, key, server.Addr, server.HostKey, os.Getenv("SHELLOE_WEB"))
	return open(t, w, shelloe, key, options), shelloe
}

func open(t *testing.T, w window, shelloe *program, key *securitykeytest.Authenticator, options browsertest.Options) *browsertest.Page {
	t.Helper()
	options.Width, options.Height = w.width, w.height
	options.Timeout = timeout
	return browsertest.Open(t, shelloe.origin+"/", key, options)
}

// openShell logs in, and waits for the shell's prompt. The page runs initScript first.
func openShell(t *testing.T, w window, initScript string) (*browsertest.Page, *program) {
	t.Helper()
	p, shelloe := visit(t, w, browsertest.Options{InitScript: initScript})
	waitForShellPrompt(t, p)
	p.WaitForOverlay("")
	return p, shelloe
}

// fillScreen fills the screen with color and wide characters, from the files in the shell's home.
func fillScreen(t *testing.T, p *browsertest.Page) {
	t.Helper()
	p.TypeText("clear; tail -n 40 server.log | grep --color -E 'WARN|ERROR|' && git -C notes --no-pager log --graph --oneline --all --color && cat wide.txt\r")
	p.WaitForScreen("┴──────┘")
	waitForShellPrompt(t, p)
}

// waitForShellPrompt waits until the screen's last line is a prompt with nothing typed after it.
func waitForShellPrompt(t *testing.T, p *browsertest.Page) {
	t.Helper()
	if !p.Poll(func() bool { return strings.HasSuffix(strings.TrimSpace(p.Screen()), "$") }) {
		t.Fatalf("the shell showed no prompt within %v; the screen shows:\n%s", timeout, p.Screen())
	}
}

// waitForReconnect waits for a message that starts with prefix and has the
// Reconnect button. The message must name cause, so that it isn't another state's.
func waitForReconnect(t *testing.T, p *browsertest.Page, prefix, cause string) {
	t.Helper()
	message, button := p.WaitForOverlay(prefix)
	if !strings.Contains(message, cause) {
		t.Fatalf("the page says %q, which doesn't name this state's cause, %q", message, cause)
	}
	if !button {
		t.Errorf("the page says %q without its Reconnect button", message)
	}
}

// waitForNoScrollbar waits until xterm.js's scrollbar has faded out. It shows
// while output scrolls, from a few frames after the text does.
func waitForNoScrollbar(t *testing.T, p *browsertest.Page) {
	t.Helper()
	browsertest.Await[chromedp.Void](p, `new Promise((resolve) =>
		requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(resolve, 50))))`)
	waitFor(t, p, "the end of the scrollbar's fade", `[...document.querySelectorAll(".xterm .scrollbar")].every((bar) => getComputedStyle(bar).opacity === "0")`)
}

// waitFor waits until a JavaScript condition is true in the page.
func waitFor(t *testing.T, p *browsertest.Page, what, condition string) {
	t.Helper()
	if !p.Poll(func() bool { return browsertest.Evaluate[bool](p, condition) }) {
		t.Fatalf("%s didn't come within %v", what, timeout)
	}
}

func startServer(t *testing.T, key *securitykeytest.Authenticator) *sshdtest.Server {
	t.Helper()
	return sshdtest.Start(t, key.AuthorizedKey(browsertest.KeyType, ""))
}

// program is the shelloe program, serving the page at origin.
type program struct {
	origin  string
	logPath string
	cmd     *exec.Cmd
	exited  chan struct{} // closed once cmd has exited
}

// startShelloe runs shelloe for key's user, with the page in web, until the
// test ends. It returns once shelloe answers.
func startShelloe(t *testing.T, key *securitykeytest.Authenticator, target string, hostKey ssh.PublicKey, web string) *program {
	t.Helper()
	shellUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile, hostKeyFile := filepath.Join(dir, "keys.pub"), filepath.Join(dir, "host.pub")
	if err := os.WriteFile(keyFile, key.AuthorizedKey(browsertest.KeyType, ""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostKeyFile, ssh.MarshalAuthorizedKey(hostKey), 0o600); err != nil {
		t.Fatal(err)
	}
	address := sshdtest.FreeAddress(t)
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	// The security keys are for the site localhost.
	p := &program{origin: "http://localhost:" + port, logPath: filepath.Join(dir, "log"), exited: make(chan struct{})}
	p.cmd = exec.Command(os.Getenv("SHELLOE_BIN"), "-listen", address, "-target", target, "-origin", p.origin,
		"-web", web, "-user", shellUser.Username, "-key", keyFile, "-host-key", hostKeyFile)
	logFile, err := os.Create(p.logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close() // the program keeps its own copy of it open
	p.cmd.Stdout, p.cmd.Stderr = logFile, logFile
	if err := p.cmd.Start(); err != nil {
		t.Fatalf("starting shelloe: %v", err)
	}
	go func() {
		_ = p.cmd.Wait() // its log says why it stopped
		close(p.exited)
	}()
	t.Cleanup(func() {
		p.stop()
		t.Logf("shelloe's log:\n%s", p.log(t))
	})
	if !browsertest.Poll(func() bool {
		conn, err := net.DialTimeout("tcp", address, time.Second)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}) {
		t.Fatalf("shelloe didn't answer on %s within %v", address, browsertest.Timeout)
	}
	return p
}

// log returns what the program has logged so far.
func (p *program) log(t *testing.T) string {
	t.Helper()
	log, err := os.ReadFile(p.logPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(log)
}

// stop kills the program, which drops every connection to it.
func (p *program) stop() {
	_ = p.cmd.Process.Kill() // an error means it has exited
	<-p.exited
}
