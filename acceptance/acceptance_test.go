// Package acceptance_test holds what shelloe promises its users. Each test
// runs the shelloe program with a real sshd, opens its page in Chrome with a
// virtual security key, and sees only what a user would: the page, the shell,
// and files on the server. Only the owner decides to change these tests.
package acceptance_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/browsertest"
	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
	"github.com/loemraw/shelloe/internal/sshdtest"
)

type keys = []*securitykeytest.Authenticator

// countTouchRequests counts in __touchRequests how often the page asks the
// browser for the security key, which is when the user is asked for a touch.
const countTouchRequests = `
window.__touchRequests = 0;
{
  const get = CredentialsContainer.prototype.get;
  CredentialsContainer.prototype.get = function (...args) {
    window.__touchRequests++;
    return get.apply(this, args);
  };
}
`

func touchRequests(p *browsertest.Page) int {
	return browsertest.Evaluate[int](p, `window.__touchRequests`)
}

// 1. Touching the key opens the login shell, and a typed command prints its output.
func TestTouchingTheKeyOpensTheLoginShell(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{})

	p.WaitForPrompt()
	p.TypeText("echo answer-$((6*7))\r")
	p.WaitForScreen("answer-42")
	// The name of a login shell starts with a dash.
	p.TypeText("echo name=$0= term=$TERM=\r")
	screen := p.WaitForScreen("term=xterm-256color=")
	if !regexp.MustCompile(`name=-\w+=`).MatchString(screen) {
		t.Errorf("the shell isn't a login shell, whose $0 starts with a dash; the screen shows:\n%s", screen)
	}

	if got := p.Signatures(); got != 1 {
		t.Errorf("logging in took %d touches of the security key, want 1", got)
	}
	if shown, message, _ := p.Overlay(); shown {
		t.Errorf("a message covers the working shell: %q", message)
	}
}

// 2. Until the key is touched, there is no session.
func TestNoSessionUntilTheKeyIsTouched(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{Untouched: true, InitScript: countTouchRequests})

	if !browsertest.Poll(func() bool { return touchRequests(p) > 0 }) {
		t.Fatalf("the page didn't ask for the security key within %v", browsertest.Timeout)
	}
	// By the time that a second visit, with a touch, has its shell, the first
	// would have had one too.
	touched := browsertest.Open(t, shelloe.url, key, browsertest.Options{})
	touched.WaitForPrompt()

	if got := sessions(server); got != 1 {
		t.Errorf("the server started %d sessions, want 1: the second visit's, as nobody touched the security key for the first; sshd's log:\n%s", got, server.Log())
	}
	if screen := strings.TrimSpace(p.Screen()); screen != "" {
		t.Errorf("the terminal shows output, though nobody touched the security key:\n%s", screen)
	}
	if shown, _, _ := p.Overlay(); !shown {
		t.Error("the page doesn't say that it waits for the security key")
	}
}

// 3. ssh-keygen -Y sign on the server gets a valid signature only after a second touch.
func TestSigningOnTheServerTakesAnotherTouch(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{})

	// sshd runs on this machine as this user, so the shell sees these files.
	publicKey := writeFile(t, "key.pub", browsertest.AuthorizedKeys(key)[0])
	content := "a message to sign\n"
	message := writeFile(t, "message", content)
	signature := message + ".sig"
	sign := fmt.Sprintf("ssh-keygen -Y sign -U -f '%s' -n test '%s' && echo signed-$((1+1))\r", publicKey, message)

	// Nobody touches the key after the login.
	p.WaitForPrompt()
	p.SetPresence(false)
	p.TypeText(sign)
	p.WaitForOverlay("Touch your security key to sign.")
	if _, err := os.Stat(signature); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ssh-keygen wrote a signature, though nobody touched the security key for it (stat: %v)", err)
	}
	if got := p.Signatures(); got != 1 {
		t.Errorf("the security key made %d signatures, want 1 (the login), as nobody touched it again", got)
	}

	// The virtual key can't touch for a request that already waits, so visit again.
	p.SetPresence(true)
	p.Do("reloading the page", chromedp.Reload())
	p.WaitForPrompt()
	afterLogin := p.Signatures()
	p.TypeText(sign)
	p.WaitForScreen("signed-2")
	if got := p.Signatures() - afterLogin; got != 1 {
		t.Errorf("signing took %d touches of the security key, want 1", got)
	}
	p.WaitForOverlay("")

	check := exec.Command(browsertest.FindSSHKeygen(t), "-Y", "check-novalidate", "-n", "test", "-s", signature)
	check.Stdin = strings.NewReader(content)
	if output, err := check.CombinedOutput(); err != nil {
		t.Errorf("ssh-keygen says the signature isn't valid: %v\n%s", err, output)
	} else if want := browsertest.Fingerprint(t, key); !strings.Contains(string(output), want) {
		t.Errorf("ssh-keygen says %q, want a signature by the security key, %s", output, want)
	}
}

// 4. With two keys listed, the second one logs in, and the next visit takes one touch.
func TestTheSecondListedKeyLogsInAndIsRemembered(t *testing.T) {
	first, second := browsertest.NewKey(t), browsertest.NewKey(t)
	server := startServer(t, first, second)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{first, second})
	// The user has only the second key at hand.
	p := browsertest.Open(t, shelloe.url, second, browsertest.Options{})

	p.WaitForPrompt()
	// The forwarded agent holds the key that logged in.
	p.TypeText("ssh-add -l; echo listed-$((1+1))\r")
	screen := p.WaitForScreen("listed-2")
	if want := browsertest.Fingerprint(t, second); !strings.Contains(screen, want) {
		t.Errorf("the forwarded agent doesn't hold the second key, %s; the screen shows:\n%s", want, screen)
	}

	before := p.Signatures()
	p.Do("reloading the page", chromedp.Reload())
	p.WaitForPrompt()
	p.TypeText("echo again-$((6*7))\r")
	p.WaitForScreen("again-42")
	if got := p.Signatures() - before; got != 1 {
		t.Errorf("the next visit took %d touches of the security key, want 1", got)
	}
}

// 5. A key the server doesn't accept gets no shell. The page says why and offers Reconnect.
func TestAKeyTheServerDoesntAcceptGetsNoShell(t *testing.T) {
	accepted, refused := browsertest.NewKey(t), browsertest.NewKey(t)
	server := startServer(t, accepted)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{refused})
	p := browsertest.Open(t, shelloe.url, refused, browsertest.Options{})

	message, button := p.WaitForOverlay("Couldn't log in:")
	if reason := strings.TrimSpace(strings.TrimPrefix(message, "Couldn't log in:")); reason == "" {
		t.Errorf("the page says %q, without a reason", message)
	}
	if !button {
		t.Error("the page doesn't offer to reconnect after the login failed")
	}
	if sessions(server) > 0 {
		t.Error("the server started a session for a key that it doesn't accept")
	}
	if screen := strings.TrimSpace(p.Screen()); screen != "" {
		t.Errorf("the terminal shows output, though the login failed:\n%s", screen)
	}
}

// 6. A server with another host key is refused before the page asks for a touch.
func TestAnotherHostKeyIsRefusedBeforeATouch(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, browsertest.OtherHostKey(t), keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{InitScript: countTouchRequests})

	// The login ends either way: refused, or in a shell, which hides the message.
	var shown, button bool
	var message string
	if !browsertest.Poll(func() bool {
		shown, message, button = p.Overlay()
		return sessions(server) > 0 || shown && strings.HasPrefix(message, "Couldn't log in:")
	}) {
		t.Fatalf("the page didn't refuse the server within %v; its message: %q", browsertest.Timeout, message)
	}
	if sessions(server) > 0 {
		t.Error("the page logged in to a server with another host key than -host-key's")
	} else if !button {
		t.Error("the page doesn't offer to reconnect after it refused the server")
	}
	if got := touchRequests(p); got != 0 {
		t.Errorf("the page asked for the security key %d times, want none for a server with another host key", got)
	}
}

// 7. A WebSocket from another origin is refused.
func TestAWebSocketFromAnotherOriginIsRefused(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	otherSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><title>another site</title>")
	}))
	t.Cleanup(otherSite.Close)

	// connect opens a WebSocket to shelloe from the page at url, and returns
	// whether it was "opened" or "refused".
	connect := func(url string) string {
		t.Helper()
		p := browsertest.Open(t, url, key, browsertest.Options{})
		browsertest.Evaluate[chromedp.Void](p, fmt.Sprintf(`
			window.__socket = "";
			const socket = new WebSocket(%q);
			socket.onopen = () => { window.__socket ||= "opened"; socket.close(); };
			socket.onerror = () => { window.__socket ||= "refused"; };
		`, strings.Replace(shelloe.url, "http://", "ws://", 1)+"ws"))
		var result string
		if !browsertest.Poll(func() bool {
			result = browsertest.Evaluate[string](p, `window.__socket`)
			return result != ""
		}) {
			t.Fatalf("the WebSocket from %s neither opened nor failed within %v", url, browsertest.Timeout)
		}
		return result
	}

	if got := connect(shelloe.url); got != "opened" {
		t.Fatalf("a WebSocket from shelloe's own page was %s, so this test can't tell whether another origin's is", got)
	}
	if got := connect(otherSite.URL); got != "refused" {
		t.Errorf("a WebSocket from another origin, %s, was %s, want it refused", otherSite.URL, got)
	}
}

// 8. When the connection drops, the page says so, and Reconnect opens a working shell.
func TestReconnectAfterTheConnectionDrops(t *testing.T) {
	for _, test := range []struct {
		name string
		drop func(t *testing.T, p *browsertest.Page, shelloe *program)
	}{
		{"on the server's side", func(t *testing.T, p *browsertest.Page, _ *program) {
			// The shell's parent is the sshd process that holds the connection.
			p.TypeText("kill -9 $PPID\r")
		}},
		{"on the browser's side", func(t *testing.T, _ *browsertest.Page, shelloe *program) {
			shelloe.stop()
			shelloe.start(t)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			key := browsertest.NewKey(t)
			server := startServer(t, key)
			shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
			p := browsertest.Open(t, shelloe.url, key, browsertest.Options{})
			p.WaitForPrompt()
			p.TypeText("echo before-$((6*7))\r")
			p.WaitForScreen("before-42")

			test.drop(t, p, shelloe)
			if _, button := p.WaitForOverlay("The connection to the server was lost."); !button {
				t.Fatal("the page doesn't offer to reconnect after the connection dropped")
			}

			p.ClickReconnect()
			p.WaitForOverlay("")
			p.TypeText("echo after-$((6*7))\r")
			p.WaitForScreen("after-42")
		})
	}
}

// 9. Text copied in tmux reaches the clipboard.
func TestTextCopiedInTmuxReachesTheClipboard(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{InitScript: browsertest.RecordCopies})

	config := writeFile(t, "tmux.conf", "set -g mouse on\nset -g mode-keys emacs\n")
	// A short path, as a socket's can't be long.
	socketDir, err := os.MkdirTemp("", "tmux-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(socketDir) })
	socket := filepath.Join(socketDir, "socket")
	t.Cleanup(func() { exec.Command("tmux", "-S", socket, "kill-server").Run() })

	p.WaitForPrompt()
	p.TypeText(fmt.Sprintf("tmux -S '%s' -f '%s' new-session -s copying\r", socket, config))
	p.WaitForScreen("[copying]") // tmux's status line
	p.TypeText("clear; printf '%s-this text\\n' copy\r")
	row := waitForRow(p, "copy-this text")

	// Dragging over text in tmux copies it, up to the character where the drag ends.
	left, y := p.CharCenter(row, 0)
	right, _ := p.CharCenter(row, len("copy-this"))
	p.MoveMouse(left, y)
	p.PressMouse(left, y, input.MouseButtonLeft, chromedp.ModifierNone)
	p.DragMouse(right, y, chromedp.ModifierNone)
	// Let go once tmux shows the selection, as a person would. With it, tmux shows
	// the scroll position in the corner. If the release arrives together with the
	// drag, tmux 3.5a copies the text but doesn't tell the terminal, whichever it is.
	p.WaitForScreen("[0/")
	p.ReleaseMouse(right, y, input.MouseButtonLeft, chromedp.ModifierNone)

	var copied []string
	if !browsertest.Poll(func() bool {
		copied = browsertest.Evaluate[[]string](p, `window.__copied`)
		return len(copied) > 0
	}) {
		t.Fatalf("nothing reached the clipboard within %v of copying in tmux; the screen shows:\n%s", browsertest.Timeout, p.Screen())
	}
	if want := []string{"copy-this"}; !slices.Equal(copied, want) {
		t.Errorf("the clipboard got %q, want %q", copied, want)
	}
}

// waitForRow waits until a row of the screen starts with want, and returns
// which one, counted from 0.
func waitForRow(p *browsertest.Page, want string) int {
	var row int
	if !browsertest.Poll(func() bool {
		row = slices.IndexFunc(strings.Split(p.Screen(), "\n"), func(line string) bool { return strings.HasPrefix(line, want) })
		return row >= 0
	}) {
		// Fails the test, and says what the screen shows.
		p.WaitForScreen("a row that starts with " + want)
	}
	return row
}

// 10. Shift-click opens a link, a localhost link opens at -localhost-url, and a plain click opens nothing.
func TestShiftClickOpensLinks(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key}, "-localhost-url", "https://dev-{port}.example.com")
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{InitScript: browsertest.RecordOpens})

	p.WaitForPrompt()
	p.TypeText("clear; printf '%s://example.com/a?b#c\\n%s://localhost:5173/d?e#f\\n' https http\r")
	link := waitForRow(p, "https://example.com/a?b#c")
	localhostLink := waitForRow(p, "http://localhost:5173/d?e#f")

	p.ClickCell(link, 5, chromedp.ModifierNone)
	p.ClickCell(localhostLink, 5, chromedp.ModifierNone)
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("a plain click on a link opened %q, want nothing", opened)
	}
	alreadyOpened := len(p.Opened())

	for i, test := range []struct {
		row  int
		want string
	}{
		{link, "https://example.com/a?b#c"},
		{localhostLink, "https://dev-5173.example.com/d?e#f"},
	} {
		p.ClickCell(test.row, 5, chromedp.ModifierShift)
		opened := p.WaitForOpened(alreadyOpened + i + 1)
		// window.open's arguments: the URL, and _blank for a new tab.
		if got := opened[len(opened)-1]; len(got) < 2 || got[0] != test.want || got[1] != "_blank" {
			t.Errorf("Shift-click opened %q, want %q in a new tab", got, test.want)
		}
	}
	if got, want := len(p.Opened()), alreadyOpened+2; got != want {
		t.Errorf("two Shift-clicks opened %d links, want 2", got-alreadyOpened)
	}
}

// 11. stty size follows the window.
func TestSttySizeFollowsTheWindow(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startServer(t, key)
	shelloe := startShelloe(t, server.Addr, server.HostKey, keys{key})
	p := browsertest.Open(t, shelloe.url, key, browsertest.Options{})
	p.WaitForPrompt()

	// sttySize runs stty size until it prints as many rows as the page shows
	// and ok accepts it.
	runs := 0
	sttySize := func(what string, ok func(rows, cols int) bool) (rows, cols int) {
		t.Helper()
		if !browsertest.Poll(func() bool {
			runs++
			p.TypeText(fmt.Sprintf("clear; echo \"size-%d:$(stty size):\"\r", runs))
			output := regexp.MustCompile(fmt.Sprintf(`size-%d:(\d+) (\d+):`, runs))
			var match []string
			if !browsertest.Poll(func() bool {
				match = output.FindStringSubmatch(p.Screen())
				return match != nil
			}) {
				t.Fatalf("stty size printed no size within %v; the screen shows:\n%s", browsertest.Timeout, p.Screen())
			}
			rows, _ = strconv.Atoi(match[1])
			cols, _ = strconv.Atoi(match[2])
			return rows == p.DomRows() && ok(rows, cols)
		}) {
			t.Fatalf("%s, stty size says %d rows and %d columns; the page shows %d rows", what, rows, cols, p.DomRows())
		}
		return rows, cols
	}

	window := browsertest.Evaluate[[]int](p, `[innerWidth, innerHeight]`)
	rows, cols := sttySize("at first", func(rows, cols int) bool { return rows > 0 && cols > 0 })
	p.ResizeViewport(window[0]/2, window[1]/2)
	sttySize(fmt.Sprintf("after the window shrank to half from %d rows and %d columns", rows, cols), func(r, c int) bool { return r < rows && c < cols })
	p.ResizeViewport(window[0], window[1])
	sttySize(fmt.Sprintf("after the window grew back to %d rows and %d columns", rows, cols), func(r, c int) bool { return r == rows && c == cols })
}

// 12. shelloe without a required flag exits with a message listing the required
// ones. With a missing file, a -web directory without index.html, a font that
// isn't one, or a key file it can't use, it exits with a message naming the file.
func TestShelloeSaysWhatItCantStartWith(t *testing.T) {
	binary := fromEnv(t, "SHELLOE_BIN", "the built shelloe program")
	web := fromEnv(t, "SHELLOE_WEB", "the directory of the built page")
	key, err := securitykeytest.New("localhost", "http://localhost")
	if err != nil {
		t.Fatal(err)
	}
	listen := sshdtest.FreeAddress(t)
	flags := map[string]string{
		"-listen":   listen,
		"-web":      web,
		"-target":   "127.0.0.1:22",
		"-origin":   "http://localhost",
		"-user":     "someone",
		"-key":      writeFile(t, "keys.pub", browsertest.AuthorizedKeys(key)[0]),
		"-host-key": writeFile(t, "host.pub", string(ssh.MarshalAuthorizedKey(browsertest.OtherHostKey(t)))),
	}
	required := []string{"-web", "-target", "-origin", "-user", "-key", "-host-key"}

	// run runs shelloe with flags, but without the flag omit and with change
	// set to value, until it exits, and returns what it printed and its exit status.
	run := func(t *testing.T, omit, change, value string) (string, int) {
		t.Helper()
		var args []string
		for name, v := range flags {
			if name != omit && name != change {
				args = append(args, name, v)
			}
		}
		if change != "" {
			args = append(args, change, value)
		}
		var output bytes.Buffer
		cmd := exec.Command(binary, args...)
		cmd.Stdout = &output
		cmd.Stderr = &output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		timer := time.AfterFunc(browsertest.Timeout, func() { cmd.Process.Kill() })
		err := cmd.Wait()
		if !timer.Stop() {
			t.Fatalf("shelloe was still running after %v; it printed:\n%s", browsertest.Timeout, output.String())
		}
		if err == nil {
			t.Errorf("shelloe exited with status 0, want an error")
		}
		return output.String(), cmd.ProcessState.ExitCode()
	}

	for _, flag := range required {
		t.Run("without "+flag, func(t *testing.T) {
			// The usage that follows the message has a line for every flag.
			output, _ := run(t, flag, "", "")
			message, _, _ := strings.Cut(output, "Usage of")
			for _, name := range required {
				if !regexp.MustCompile(`(^|[^\w-])` + name + `($|[^\w-])`).MatchString(message) {
					t.Errorf("shelloe's message doesn't list the required flag %s:\n%s", name, message)
				}
			}
		})
	}

	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	notAFont := writeFile(t, "not-a-font", "not a font")
	noIndex := filepath.Join(dir, "no-index")
	if err := os.Mkdir(noIndex, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, flag, path string }{
		{"-key names a missing file", "-key", missing},
		{"-host-key names a missing file", "-host-key", missing},
		{"-web names a missing directory", "-web", missing},
		{"-font names a missing file", "-font", missing},
		{"-web has no index.html", "-web", noIndex},
		{"-font isn't a font", "-font", notAFont},
	} {
		t.Run(test.name, func(t *testing.T) {
			if message, _ := run(t, "", test.flag, test.path); !strings.Contains(message, test.path) {
				t.Errorf("shelloe's message doesn't name %s:\n%s", test.path, message)
			}
		})
	}

	otherSitesKey, err := securitykeytest.New("example.com", "https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	line, otherSitesLine := browsertest.AuthorizedKeys(key)[0], browsertest.AuthorizedKeys(otherSitesKey)[0]
	for _, test := range []struct {
		name, flag, content string
		says                string // what else the message has to say
	}{
		{"-key has a line that isn't a key", "-key", line + "not a key\n", "key 2"},
		{"-key has no keys", "-key", "# no keys yet\n\n", ""},
		{"-key has the same key twice", "-key", line + line, ""},
		{"-key has keys for different sites", "-key", line + otherSitesLine, ""},
		{"-host-key has no host key", "-host-key", "not a host key\n", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeFile(t, "unusable", test.content)
			message, status := run(t, "", test.flag, path)
			if status != 2 {
				t.Errorf("shelloe exited with status %d, want 2", status)
			}
			if !strings.Contains(message, path) {
				t.Errorf("shelloe's message doesn't name %s:\n%s", path, message)
			}
			if !strings.Contains(message, test.says) {
				t.Errorf("shelloe's message doesn't say that %s is the one it can't use:\n%s", test.says, message)
			}
		})
	}
}
