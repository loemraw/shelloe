package e2e_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/gomonobold"
	"golang.org/x/image/font/gofont/gomonobolditalic"
	"golang.org/x/image/font/gofont/gomonoitalic"

	"github.com/loemraw/shelloe/internal/browsertest"
	"github.com/loemraw/shelloe/internal/flowcontrol"
	"github.com/loemraw/shelloe/internal/page"
	"github.com/loemraw/shelloe/internal/relay"
	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
)

func TestMain(m *testing.M) {
	os.Exit(browsertest.Run(m))
}

// builtPage returns the directory of the built page, with its client and xterm.js.
func builtPage(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("SHELLOE_WEB")
	if dir == "" {
		t.Fatal("set SHELLOE_WEB to the built page, as ./dev test does")
	}
	return dir
}

// openPage serves the page, with its relay to the SSH server at serverAddr,
// and opens it in a new tab whose virtual authenticator holds key. The test
// fails if the page logs an error.
func openPage(t *testing.T, key *securitykeytest.Authenticator, serverAddr string, hostKey ssh.PublicKey) *browsertest.Page {
	t.Helper()
	return openPageWith(t, key, serverAddr, hostKey, pageOptions{})
}

// pageOptions change what openPageWith serves and how it opens the page.
// The zero value does what openPage does.
type pageOptions struct {
	dir          string        // the directory to serve instead of the built page
	noRelay      bool          // serve no /ws
	untouched    bool          // the security key waits for a touch, until SetPresence(true)
	initScript   string        // runs in the page before its own scripts
	keys         []string      // the configured keys, authorized_keys lines; the security key's own key alone if empty
	font         page.Font     // the terminal's font
	fontsHeld    chan struct{} // the font's files arrive only once this is closed, or the test has ended
	heldFont     string        // with fontsHeld, the one font URL path to hold, like /fonts/<hex>.ttf; "" holds them all
	localhostURL string        // where links to the SSH server's localhost open, with {port} for the port
}

func openPageWith(t *testing.T, key *securitykeytest.Authenticator, serverAddr string, hostKey ssh.PublicKey, options pageOptions) *browsertest.Page {
	t.Helper()
	osUser, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The virtual credential is for the site localhost, and http://localhost is a secure context.
	origin := fmt.Sprintf("http://localhost:%d", listener.Addr().(*net.TCPAddr).Port)
	dir := options.dir
	if dir == "" {
		dir = builtPage(t)
	}
	keys := options.keys
	if len(keys) == 0 {
		keys = []string{string(key.AuthorizedKey(browsertest.KeyType, ""))}
	}
	pageHandler, err := page.Handler(dir, page.Config{
		User:         osUser.Username,
		Keys:         keys,
		HostKey:      string(ssh.MarshalAuthorizedKey(hostKey)),
		LocalhostURL: options.localhostURL,
	}, options.font)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", pageHandler)
	testEnded := make(chan struct{})
	if options.fontsHeld != nil {
		mux.Handle("/fonts/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if options.heldFont == "" || r.URL.Path == options.heldFont {
				select {
				case <-options.fontsHeld:
				case <-testEnded:
				}
			}
			pageHandler.ServeHTTP(w, r)
		}))
	}
	if !options.noRelay {
		relayHandler, err := relay.Handler(serverAddr, origin)
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle("/ws", relayHandler)
	}
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	t.Cleanup(func() { close(testEnded) })

	return browsertest.Open(t, origin+"/", key, browsertest.Options{Untouched: options.untouched, InitScript: options.initScript})
}

// writeFontFile writes a font file that holds content, and returns its path.
func writeFontFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "font")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// openPageShowingAPrompt opens the page with options, its relay to a fake
// server, and waits until the session has started and the screen shows the
// server's prompt.
func openPageShowingAPrompt(t *testing.T, options pageOptions) *browsertest.Page {
	t.Helper()
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, options)
	if _, err := server.nextSession(t).Write([]byte("prompt$ ")); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen("prompt$")
	return p
}

func TestPageLogsInAgainWithTheKeyTheSecurityKeySignedWith(t *testing.T) {
	a, b := browsertest.NewKey(t), browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	p := openPageWith(t, b, server.addr, server.hostKey, pageOptions{keys: browsertest.AuthorizedKeys(a, b)})

	// The server can't verify a security key's signature, so the login fails after it.
	p.WaitForOverlay("Couldn't log in:")
	if got, want := server.queriedKeys(), []string{browsertest.Fingerprint(t, a), browsertest.Fingerprint(t, b)}; !slices.Equal(got, want) {
		t.Errorf("the client offered the keys %q, want %q (a, then b)", got, want)
	}
	if got := p.Signatures(); got != 2 {
		t.Errorf("the security key made %d signatures, want 2 (asked for a, then for b)", got)
	}
}

func TestPageTriesTheKeyThatLastLoggedInFirst(t *testing.T) {
	a, b := browsertest.NewKey(t), browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	stored, err := json.Marshal(browsertest.Fingerprint(t, b))
	if err != nil {
		t.Fatal(err)
	}
	p := openPageWith(t, b, server.addr, server.hostKey, pageOptions{
		initScript: `localStorage.setItem("shelloe.key", ` + string(stored) + `);`,
		keys:       browsertest.AuthorizedKeys(a, b),
	})

	p.WaitForOverlay("Couldn't log in:")
	if got := server.queriedKeys(); len(got) == 0 || got[0] != browsertest.Fingerprint(t, b) {
		t.Errorf("the client offered the keys %q, want b, %s, first", got, browsertest.Fingerprint(t, b))
	}
	if got := p.Signatures(); got != 1 {
		t.Errorf("the security key made %d signatures, want 1", got)
	}
}

// recordStoredKeys records in __storedKeys each fingerprint the page stores
// as shelloe.key, and whether the overlay was shown as it did.
const recordStoredKeys = `
window.__storedKeys = [];
const setItem = Storage.prototype.setItem;
Storage.prototype.setItem = function (name, value) {
  if (name === "shelloe.key") {
    __storedKeys.push({fingerprint: value, overlayShown: !document.getElementById("overlay").hidden});
  }
  return setItem.call(this, name, value);
};
`

type storedKey struct {
	Fingerprint  string `json:"fingerprint"`
	OverlayShown bool   `json:"overlayShown"`
}

func TestPageStoresTheKeyThatLoggedInBeforeHidingTheOverlay(t *testing.T) {
	a, b := browsertest.NewKey(t), browsertest.NewKey(t)
	server := startFakeServer(t)
	stored, err := json.Marshal(browsertest.Fingerprint(t, b))
	if err != nil {
		t.Fatal(err)
	}
	// The server lets the client in without a signature, so the key that
	// logged in is the first the client tries: the stored one.
	p := openPageWith(t, b, server.addr, server.hostKey, pageOptions{
		initScript: `localStorage.setItem("shelloe.key", ` + string(stored) + `);` + recordStoredKeys,
		keys:       browsertest.AuthorizedKeys(a, b),
	})
	server.nextSession(t)
	p.WaitForOverlay("")

	want := []storedKey{{Fingerprint: browsertest.Fingerprint(t, b), OverlayShown: true}}
	if got := browsertest.Evaluate[[]storedKey](p, `window.__storedKeys`); !slices.Equal(got, want) {
		t.Errorf("the page stored %+v, want %+v: b, once, before the overlay was hidden", got, want)
	}
	if got := browsertest.Evaluate[string](p, `localStorage.getItem("shelloe.key") ?? ""`); got != browsertest.Fingerprint(t, b) {
		t.Errorf("the stored key is %q, want b, %q", got, browsertest.Fingerprint(t, b))
	}
}

func TestPageLogsInWhenItCantUseStorage(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{
		// As when the browser blocks the site's storage.
		initScript: `Object.defineProperty(window, "localStorage", {get() { throw new DOMException("storage is blocked", "SecurityError"); }});`,
	})

	server.nextSession(t)
	p.WaitForOverlay("")
}

func TestPagePassesBytesThroughUnchanged(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	s := server.nextSession(t)

	p.TypeText("é€😀\r")
	if got, want := s.waitForInput(t, []byte("é€😀\r")), []byte("é€😀\r"); !bytes.Equal(got, want) {
		t.Errorf("the server received %q, want exactly %q", got, want)
	}

	// € split across two writes.
	if _, err := s.Write([]byte{0xe2}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := s.Write([]byte{0x82, 0xac}); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen("€")
}

func TestPageCopiesToTheClipboardForTheDefaultSelectionAndAnyNamingIt(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordCopies})
	s := server.nextSession(t)
	if _, err := s.Write([]byte("prompt$ ")); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen("prompt$")

	var osc52 strings.Builder
	for _, c := range []struct{ selection, text string }{
		{"c", "for c"},
		{"", "for the default"},
		{"pc", "for a list naming c"},
		{"p", "for p only"},
		{"s", "for s only"},
		{"0", "for cut buffer 0"},
		{"c", "last"},
	} {
		osc52.WriteString("\x1b]52;" + c.selection + ";" + base64.StdEncoding.EncodeToString([]byte(c.text)) + "\x07")
	}
	if _, err := s.Write([]byte(osc52.String())); err != nil {
		t.Fatal(err)
	}

	copied := func() []string { return browsertest.Evaluate[[]string](p, `window.__copied`) }
	if !browsertest.Poll(func() bool { c := copied(); return len(c) > 0 && c[len(c)-1] == "last" }) {
		t.Fatalf("the page copied %q within %v, want it to end with %q", copied(), browsertest.Timeout, "last")
	}
	if got, want := copied(), []string{"for c", "for the default", "for a list naming c", "last"}; !slices.Equal(got, want) {
		t.Errorf("the page copied %q, want %q", got, want)
	}
}

const (
	// trackMouse has the terminal report presses and releases of the mouse's
	// buttons to the program, in SGR's encoding, as tmux with mouse on does.
	trackMouse = "\x1b[?1000h\x1b[?1006h"
	// clearScreen clears the screen and moves the cursor to its top-left.
	clearScreen = "\x1b[H\x1b[2J"
	// mouseReport starts every report of the mouse in SGR's encoding.
	mouseReport = "\x1b[<"
)

// openPageWithOutput opens the page with options and its relay to a fake
// server, has the server write output, and waits until the screen shows shown.
func openPageWithOutput(t *testing.T, options pageOptions, output, shown string) (*browsertest.Page, *fakeSession) {
	t.Helper()
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, options)
	s := server.nextSession(t)
	if _, err := s.Write([]byte(output)); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen(shown)
	return p, s
}

// writeAndWait has the server write output in the session s, and waits until
// the screen shows shown.
func writeAndWait(t *testing.T, p *browsertest.Page, s *fakeSession, output, shown string) {
	t.Helper()
	if _, err := s.Write([]byte(output)); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen(shown)
}

// typeMarker types marker, and returns what the server received before it.
func typeMarker(t *testing.T, p *browsertest.Page, s *fakeSession, marker string) []byte {
	t.Helper()
	p.TypeText(marker)
	input := s.waitForInput(t, []byte(marker))
	return input[:bytes.Index(input, []byte(marker))]
}

func TestPageOpensALinkShiftClickedWithoutTellingTheProgram(t *testing.T) {
	link := "https://example.com/a?b#c"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, trackMouse+clearScreen+link, link)

	p.ClickCell(0, 5, chromedp.ModifierShift)

	if before := typeMarker(t, p, s, "after-the-click"); bytes.Contains(before, []byte(mouseReport)) {
		t.Errorf("the server received %q for the click, want no report of the mouse", before)
	}
	want := [][]string{{link, "_blank", "noopener,noreferrer"}}
	if got := p.WaitForOpened(len(want)); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the page opened %q, want %q", got, want)
	}
}

func TestPageLeavesAPlainClickOnALinkToTheProgram(t *testing.T) {
	link := "https://example.com/a?b#c"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, trackMouse+clearScreen+link, link)

	p.ClickCell(0, 5, chromedp.ModifierNone)
	// The press and the release of the primary button on column 6 of row 1.
	s.waitForInput(t, []byte(mouseReport+"0;6;1M"))
	s.waitForInput(t, []byte(mouseReport+"0;6;1m"))
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("the page opened %q for a plain click, want nothing", opened)
	}
}

func TestPageOpensTheLinkTheScreenShowsUnderThePointer(t *testing.T) {
	// The pointer rests on row 0 off any link, so xterm.js keeps row 0's links
	// while the program redraws it.
	redrawn := func(t *testing.T, before, after, shown string) *browsertest.Page {
		t.Helper()
		p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, clearScreen+before, before)
		p.PointAt(0, 1)
		writeAndWait(t, p, s, after, shown)
		return p
	}

	t.Run("a row redrawn under a pointer resting off its link", func(t *testing.T) {
		p := redrawn(t, "xxxx https://example.com/old-one", clearScreen+"yyyy https://example.com/new-one", "new-one")
		p.ClickCell(0, 10, chromedp.ModifierShift)
		want := [][]string{{"https://example.com/new-one", "_blank", "noopener,noreferrer"}}
		if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("the page opened %q, want %q", got, want)
		}
	})

	t.Run("a longer URL now shown where a shorter one was", func(t *testing.T) {
		p := redrawn(t, "xxxx http://localhost:5173/", clearScreen+"yyyy http://localhost:5173/settings", "settings")
		p.ClickCell(0, 10, chromedp.ModifierShift)
		want := [][]string{{"http://localhost:5173/settings", "_blank", "noopener,noreferrer"}}
		if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("the page opened %q, want %q", got, want)
		}
	})

	t.Run("a wrapped link partly redrawn", func(t *testing.T) {
		key := browsertest.NewKey(t)
		server := startFakeServer(t)
		p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordOpens})
		s := server.nextSession(t)
		cols, _ := s.size()
		// It fills row 2 and goes on into row 3.
		link := "https://example.com/" + strings.Repeat("a", cols-len("https://example.com/")) + "tail123456"
		writeAndWait(t, p, s, clearScreen+"row zero\r\nrow one\r\n"+link, "tail123456")
		// xterm.js holds the link as the one under the pointer while row 3 is redrawn.
		x, y := p.HoverLink(3, 2)
		writeAndWait(t, p, s, "\x1b[4;1H\x1b[2Kplain text here", "plain text here")

		p.Click(x, y, chromedp.ModifierShift)
		typeMarker(t, p, s, "after-the-click")
		if opened := p.Opened(); len(opened) != 0 {
			t.Errorf("the page opened %q, want nothing", opened)
		}
	})

	t.Run("a full scrollback", func(t *testing.T) {
		key := browsertest.NewKey(t)
		server := startFakeServer(t)
		p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordOpens})
		s := server.nextSession(t)
		_, rows := s.size()
		// More lines than the screen and xterm.js's scrollback of 1000 hold, so
		// new output moves every line's text up a row without moving the line.
		var output strings.Builder
		lines := 1000 + rows + 50
		for i := range lines {
			fmt.Fprintf(&output, "\r\nGET https://example.com/r%05d", i)
		}
		writeAndWait(t, p, s, output.String(), fmt.Sprintf("r%05d", lines-1))
		p.PointAt(3, 1)
		output.Reset()
		for i := range 5 {
			fmt.Fprintf(&output, "\r\nGET https://example.com/s%05d", i)
		}
		writeAndWait(t, p, s, output.String(), "s00004")

		row := strings.Fields(strings.Split(p.Screen(), "\n")[3])
		if len(row) != 2 {
			t.Fatalf("row 3 shows %q, want GET and a URL", row)
		}
		p.ClickCell(3, 12, chromedp.ModifierShift)
		want := [][]string{{row[1], "_blank", "noopener,noreferrer"}}
		if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
			t.Errorf("the page opened %q, want %q, which row 3 shows", got, want)
		}
	})
}

func TestPageOpensAWrappedLinkWhoseWideCharacterWrappedEarly(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordOpens})
	s := server.nextSession(t)
	cols, _ := s.size()
	prefix := "https://example.com/wiki/"
	// The first row has room for all but its last column, and 日 takes two.
	middle := strings.Repeat("a", cols-1-len(prefix))
	writeAndWait(t, p, s, clearScreen+prefix+middle+"日本語\r\nend", "end")

	p.ClickCell(0, 5, chromedp.ModifierShift)
	// 日本語, as the URL's href writes it.
	want := [][]string{{prefix + middle + "%E6%97%A5%E6%9C%AC%E8%AA%9E", "_blank", "noopener,noreferrer"}}
	if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the page opened %q, want %q", got, want)
	}
}

func TestPageOpensAWrappedLinkPressedOnOneRowAndReleasedOnTheNext(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordOpens})
	s := server.nextSession(t)
	cols, _ := s.size()
	// It fills row 0 and goes on into row 1.
	link := "https://example.com/" + strings.Repeat("c", cols-len("https://example.com/")) + "rest12345"
	writeAndWait(t, p, s, clearScreen+link+"\r\nend", "end")

	x, y := p.PointAt(0, 5)
	p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
	x, y = p.CharCenter(1, 3)
	p.DragMouse(x, y, chromedp.ModifierShift)
	p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

	want := [][]string{{link, "_blank", "noopener,noreferrer"}}
	if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the page opened %q, want %q", got, want)
	}
}

func TestPageOpensALinkThatEndsInTheBottomRightCorner(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: browsertest.RecordOpens})
	s := server.nextSession(t)
	cols, rows := s.size()
	link := "https://example.com/" + strings.Repeat("b", cols-len("https://example.com/"))
	if _, err := fmt.Fprintf(s, "%s\x1b[%d;1H%s", clearScreen, rows, link); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen(link)

	p.ClickCell(rows-1, 5, chromedp.ModifierShift)
	want := [][]string{{link, "_blank", "noopener,noreferrer"}}
	if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the page opened %q, want %q", got, want)
	}
}

func TestPageTreatsTheSameURLOnAnotherRowAsAnotherLink(t *testing.T) {
	link := "https://example.com/same"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, clearScreen+link+"\r\n\r\n"+link, link)

	x, y := p.PointAt(0, 5)
	p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
	x, y = p.CharCenter(2, 5)
	p.DragMouse(x, y, chromedp.ModifierShift)
	p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

	typeMarker(t, p, s, "after-the-click")
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("the page opened %q for a press on one link and a release on another, want nothing", opened)
	}
}

func TestPageOpensALinkWhereverXtermJSUnderlinesIt(t *testing.T) {
	link := "https://example.com/abc"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, clearScreen+link+" tail\r\nplain", "plain")
	cols, rows := s.size()
	screen := browsertest.Evaluate[[]float64](p, `(() => {
		const rect = document.querySelector(".xterm-screen").getBoundingClientRect();
		return [rect.left, rect.top, rect.width, rect.height];
	})()`)
	left, top := screen[0], screen[1]
	cellWidth, cellHeight := screen[2]/float64(cols), screen[3]/float64(rows)

	// Whole pixels on each side of the link's right end and of its row's
	// bottom border, where the cell under the pointer is a matter of rounding.
	var points [][2]float64
	linkEnd, rowEnd := left+float64(len(link))*cellWidth, top+cellHeight
	for d := -1.0; d <= 1; d++ {
		points = append(points, [2]float64{math.Floor(linkEnd) + d, top + cellHeight/2})
		points = append(points, [2]float64{left + 5*cellWidth, math.Floor(rowEnd) + d})
	}
	for _, point := range points {
		x, y := point[0], point[1]
		p.MoveMouse(x, y)
		// xterm.js looks the pointer's link up in a task of its own.
		browsertest.Await[bool](p, `new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))`)
		hovered := p.LinkHovered()
		before := len(p.Opened())
		p.Click(x, y, chromedp.ModifierShift)
		typeMarker(t, p, s, fmt.Sprintf("after-%v-%v", x, y))
		if opened := len(p.Opened()) > before; opened != hovered {
			t.Errorf("at (%v, %v) xterm.js underlined a link: %v; a Shift-click opened one: %v", x, y, hovered, opened)
		}
	}
}

func TestPageOpensNothingWhenALinkClickIsReleasedOffTheLink(t *testing.T) {
	link := "https://example.com/a"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, trackMouse+clearScreen+link+"\r\n\r\nplain", "plain")

	x, y := p.PointAt(0, 5)
	p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
	x, y = p.CharCenter(2, 2)
	p.DragMouse(x, y, chromedp.ModifierShift)
	p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

	if before := typeMarker(t, p, s, "after-the-click"); bytes.Contains(before, []byte(mouseReport)) {
		t.Errorf("the server received %q for the click, want no report of the mouse", before)
	}
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("the page opened %q for a click released off the link, want nothing", opened)
	}
}

func TestPageLetsTheProgramHaveClicksThatArentLinkClicks(t *testing.T) {
	link := "https://example.com/a"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, trackMouse+clearScreen+link+"\r\n\r\nplain", "plain")
	apple := regexp.MustCompile(`Mac|iPhone|iPad`).MatchString(browsertest.Evaluate[string](p, `navigator.platform`))

	// The press and the release of the primary button with Alt, on column 6 of row 1.
	p.ClickCell(0, 5, chromedp.ModifierAlt)
	s.waitForInput(t, []byte(mouseReport+"8;6;1M"))
	s.waitForInput(t, []byte(mouseReport+"8;6;1m"))

	// Meta has no bit in the report, so it's the primary button's alone.
	p.ClickCell(0, 5, chromedp.ModifierMeta)
	s.waitForInput(t, []byte(mouseReport+"0;6;1M"))
	s.waitForInput(t, []byte(mouseReport+"0;6;1m"))

	// Off Apple's systems, xterm.js keeps every Shift-click for its selection and reports none.
	p.ClickCell(2, 2, chromedp.ModifierShift)
	x, y := p.PointAt(0, 5)
	p.PressMouse(x, y, input.MouseButtonMiddle, chromedp.ModifierShift)
	p.ReleaseMouse(x, y, input.MouseButtonMiddle, chromedp.ModifierShift)
	if apple {
		// The primary button with Shift on column 3 of row 3, then the middle one with Shift on column 6 of row 1.
		s.waitForInput(t, []byte(mouseReport+"4;3;3M"))
		s.waitForInput(t, []byte(mouseReport+"4;3;3m"))
		s.waitForInput(t, []byte(mouseReport+"5;6;1M"))
		s.waitForInput(t, []byte(mouseReport+"5;6;1m"))
	}

	// On macOS, Ctrl-click is the context menu's click.
	p.ClickCell(0, 5, chromedp.ModifierCtrl)

	typeMarker(t, p, s, "after-the-clicks")
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("the page opened %q, want nothing", opened)
	}
}

func TestPageOpensLinksToLocalhostAtTheLocalhostURL(t *testing.T) {
	link := "http://localhost:5173/a?b#c"
	tests := []struct {
		name         string
		localhostURL string
		want         string
	}{
		{"with a localhost URL", "https://dev-{port}.example.com", "https://dev-5173.example.com/a?b#c"},
		{"without one", "", link},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, _ := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens, localhostURL: test.localhostURL}, clearScreen+link, link)

			p.ClickCell(0, 5, chromedp.ModifierShift)
			want := [][]string{{test.want, "_blank", "noopener,noreferrer"}}
			if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, want)
			}
		})
	}
}

func TestPageResolvesWhereEachLinkOpens(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)

	const template = "https://dev-{port}.example.com"
	tests := []struct {
		uri, localhostURL string
		want              string // "" for null, nothing to open
	}{
		{"http://localhost:5173/", template, "https://dev-5173.example.com/"},
		{"http://localhost:5173", template, "https://dev-5173.example.com/"},
		{"http://127.0.0.1:8000/x?y=1#z", template, "https://dev-8000.example.com/x?y=1#z"},
		{"http://127.1.2.3:9/", template, "https://dev-9.example.com/"},
		{"http://[::1]:3000/", template, "https://dev-3000.example.com/"},
		{"http://0.0.0.0:8000/", template, "https://dev-8000.example.com/"},
		{"http://[::]:8000/", template, "https://dev-8000.example.com/"},
		{"http://app.localhost:3000/", template, "https://dev-3000.example.com/"},
		{"http://localhost/", template, "https://dev-80.example.com/"},
		{"https://localhost/", template, "https://dev-443.example.com/"},
		{"http://user:pw@localhost:3000/p", template, "https://dev-3000.example.com/p"},
		{"http://localhostx:1/", template, "http://localhostx:1/"},
		{"http://192.168.1.5:5173/", template, "http://192.168.1.5:5173/"},
		{"https://example.com/a", template, "https://example.com/a"},
		{"http://localhost:5173/", "", "http://localhost:5173/"},
		{"http://localhost:5173/", "http://example.com:{port}", "http://example.com:5173/"},
		{"ftp://localhost/", template, ""},
		{"javascript:alert(1)", template, ""},
		{"not a url", template, ""},
	}
	var calls [][2]string
	for _, test := range tests {
		calls = append(calls, [2]string{test.uri, test.localhostURL})
	}
	encoded, err := json.Marshal(calls)
	if err != nil {
		t.Fatal(err)
	}
	expression := fmt.Sprintf(`import("./links.mjs").then(({ resolveLink }) =>
		%s.map(([uri, localhostURL]) => resolveLink(uri, localhostURL)))`, encoded)
	resolved := browsertest.Await[[]*string](p, expression)
	if len(resolved) != len(tests) {
		t.Fatalf("resolveLink returned %d results, want %d", len(resolved), len(tests))
	}
	for i, test := range tests {
		t.Run(fmt.Sprintf("%s with %q", test.uri, test.localhostURL), func(t *testing.T) {
			got := resolved[i]
			switch {
			case test.want == "" && got != nil:
				t.Errorf("resolveLink returned %q, want null", *got)
			case test.want != "" && got == nil:
				t.Errorf("resolveLink returned null, want %q", test.want)
			case test.want != "" && *got != test.want:
				t.Errorf("resolveLink returned %q, want %q", *got, test.want)
			}
		})
	}
}

// reportShiftClicks has xterm.js take the system for macOS. Elsewhere, it
// reports no Shift-click to the program, whatever the page does.
const reportShiftClicks = `Object.defineProperty(navigator, "platform", { get: () => "MacIntel" });`

// hyperlink returns label as a program prints it with address behind it, as an OSC 8 hyperlink.
func hyperlink(address, label string) string {
	return "\x1b]8;;" + address + "\x1b\\" + label + "\x1b]8;;\x1b\\"
}

func TestPageOpensAHyperlinkShiftClickedWithoutTellingTheProgram(t *testing.T) {
	address := "https://example.com/a?b#c"
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens + reportShiftClicks},
		trackMouse+clearScreen+hyperlink(address, "the-label"), "the-label")

	p.ClickCell(0, 5, chromedp.ModifierShift)

	if before := typeMarker(t, p, s, "after-the-click"); bytes.Contains(before, []byte(mouseReport)) {
		t.Errorf("the server received %q for the click, want no report of the mouse", before)
	}
	want := [][]string{{address, "_blank", "noopener,noreferrer"}}
	if got := p.WaitForOpened(len(want)); !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the page opened %q, want %q", got, want)
	}
}

func TestPageLeavesAPlainClickOnAHyperlinkToTheProgramAndNeverAsks(t *testing.T) {
	p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens + browsertest.RecordConfirms},
		trackMouse+clearScreen+hyperlink("https://example.com/a", "the-label"), "the-label")

	// xterm.js activates the link under the pointer on a plain click; its own handler would ask with confirm.
	p.ClickCell(0, 5, chromedp.ModifierNone)
	// The press and the release of the primary button on column 6 of row 1.
	s.waitForInput(t, []byte(mouseReport+"0;6;1M"))
	s.waitForInput(t, []byte(mouseReport+"0;6;1m"))
	typeMarker(t, p, s, "after-the-click")
	if opened := p.Opened(); len(opened) != 0 {
		t.Errorf("the page opened %q for a plain click, want nothing", opened)
	}
	if confirmed := browsertest.Evaluate[[]string](p, `window.__confirmed`); len(confirmed) != 0 {
		t.Errorf("the page asked %q, want no question", confirmed)
	}
}

func TestPageOpensTheAddressBehindAHyperlinksLabel(t *testing.T) {
	const address = "https://example.com/address"
	tests := []struct {
		name         string
		output       string
		localhostURL string
		want         string
	}{
		{"a label that is another web address", hyperlink(address, "https://example.com/shown"), "", address},
		// tmux closes a hyperlink only once it draws a cell without one.
		{"tmux's, closed on the next row", "\x1b]8;id=tmux1;" + address + "\x1b\\the-label\r\n\x1b]8;;\x1b\\", "", address},
		{"the server's localhost", hyperlink("http://localhost:5173/a?b#c", "the-label"),
			"https://dev-{port}.example.com", "https://dev-5173.example.com/a?b#c"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens, localhostURL: test.localhostURL},
				clearScreen+test.output+"\r\nend", "end")

			p.ClickCell(0, 5, chromedp.ModifierShift)
			typeMarker(t, p, s, "after-the-click")
			want := [][]string{{test.want, "_blank", "noopener,noreferrer"}}
			if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, want)
			}
		})
	}
}

func TestPageOpensNoHyperlinkButHTTPAndHTTPS(t *testing.T) {
	const shown = "https://example.com/shown"
	tests := []struct {
		name           string
		address, label string
		want           [][]string
	}{
		{"a file", "file:///etc/hosts", "the-label", nil},
		{"a script", "javascript:alert(1)", "the-label", nil},
		{"a file whose label is a web address", "file:///etc/hosts", shown, [][]string{{shown, "_blank", "noopener,noreferrer"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, clearScreen+hyperlink(test.address, test.label), test.label)

			p.ClickCell(0, 5, chromedp.ModifierShift)
			typeMarker(t, p, s, "after-the-click")
			if got := p.WaitForOpened(len(test.want)); !slices.EqualFunc(got, test.want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, test.want)
			}
		})
	}
}

func TestPageOpensAWrappedHyperlinkFromAnyOfItsRows(t *testing.T) {
	tests := []struct {
		name              string
		pressed, released int // rows
	}{
		{"clicked on its second row", 1, 1},
		{"pressed on one row and released on the next", 0, 1},
		{"pressed on its last row and released on its first", 2, 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, "ready", "ready")
			cols, _ := s.size()
			address := "https://example.com/wrapped"
			// It fills rows 0 and 1, and goes on into row 2.
			writeAndWait(t, p, s, clearScreen+hyperlink(address, strings.Repeat("c", 2*cols)+"rest12345")+"\r\nend", "end")

			x, y := p.PointAt(test.pressed, 5)
			p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
			x, y = p.CharCenter(test.released, 3)
			p.DragMouse(x, y, chromedp.ModifierShift)
			p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

			want := [][]string{{address, "_blank", "noopener,noreferrer"}}
			if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, want)
			}
		})
	}
}

func TestPageOpensAOneCharacterHyperlinkAtTheEndOfALine(t *testing.T) {
	tests := []struct {
		name string
		col  func(cols int) int
	}{
		{"where the line's text ends", func(int) int { return 4 }},
		{"in the last column", func(cols int) int { return cols - 1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, "ready", "ready")
			cols, _ := s.size()
			col := test.col(cols)
			address := "https://example.com/one-character"
			writeAndWait(t, p, s, clearScreen+strings.Repeat("x", col)+hyperlink(address, "1")+"\r\nend", "end")

			p.ClickCell(0, col, chromedp.ModifierShift)
			want := [][]string{{address, "_blank", "noopener,noreferrer"}}
			if got := p.WaitForOpened(1); !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, want)
			}
		})
	}
}

func TestPageOpensNothingWhenAHyperlinkClickIsReleasedOffTheHyperlink(t *testing.T) {
	tests := []struct {
		name     string
		row, col int // where the click is released
	}{
		{"on the next hyperlink", 0, len("label-one")},
		{"on plain text", 2, 5},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			output := clearScreen + hyperlink("https://example.com/one", "label-one") +
				hyperlink("https://example.com/two", "label-two") + "\r\n\r\nplain text"
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, output, "plain text")

			x, y := p.PointAt(0, 5)
			p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
			x, y = p.CharCenter(test.row, test.col)
			p.DragMouse(x, y, chromedp.ModifierShift)
			p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

			typeMarker(t, p, s, "after-the-click")
			if opened := p.Opened(); len(opened) != 0 {
				t.Errorf("the page opened %q, want nothing", opened)
			}
		})
	}
}

func TestPageOpensTheHyperlinkTheScreenShowsUnderAStillPointer(t *testing.T) {
	tests := []struct {
		name    string
		redrawn string
		want    [][]string
	}{
		{"the same label with another address", hyperlink("https://example.com/new", "the-label"),
			[][]string{{"https://example.com/new", "_blank", "noopener,noreferrer"}}},
		{"the same text without an address", "the-label", nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens},
				clearScreen+hyperlink("https://example.com/old", "the-label"), "the-label")
			x, y := p.PointAt(0, 5)
			writeAndWait(t, p, s, clearScreen+test.redrawn+"\r\nredrawn", "redrawn")

			p.Click(x, y, chromedp.ModifierShift)
			typeMarker(t, p, s, "after-the-click")
			if got := p.WaitForOpened(len(test.want)); !slices.EqualFunc(got, test.want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, test.want)
			}
		})
	}
}

func TestPageOpensAHyperlinkRedrawnDuringTheClickOnlyAtTheSameAddress(t *testing.T) {
	const address = "https://example.com/pressed"
	tests := []struct {
		name    string
		redrawn string // the address
		want    [][]string
	}{
		{"the same address", address, [][]string{{address, "_blank", "noopener,noreferrer"}}},
		{"another address", "https://example.com/another", nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p, s := openPageWithOutput(t, pageOptions{initScript: browsertest.RecordOpens}, clearScreen+hyperlink(address, "the-label"), "the-label")

			x, y := p.PointAt(0, 5)
			p.PressMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)
			// Without an id=, xterm.js takes it for a new hyperlink, whatever its address.
			writeAndWait(t, p, s, clearScreen+hyperlink(test.redrawn, "the-label")+"\r\nredrawn", "redrawn")
			x, y = p.CharCenter(0, 7)
			p.DragMouse(x, y, chromedp.ModifierShift)
			p.ReleaseMouse(x, y, input.MouseButtonLeft, chromedp.ModifierShift)

			typeMarker(t, p, s, "after-the-click")
			if got := p.WaitForOpened(len(test.want)); !slices.EqualFunc(got, test.want, slices.Equal) {
				t.Errorf("the page opened %q, want %q", got, test.want)
			}
		})
	}
}

func TestPageShowsEverythingAFloodOfOutputSends(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	s := server.nextSession(t)

	var flood bytes.Buffer
	for i := 0; flood.Len() < 4<<20; i++ {
		fmt.Fprintf(&flood, "line %d\r\n", i)
	}
	flood.WriteString("end-of-flood\r\n")
	written := make(chan error, 1)
	go func() {
		_, err := s.Write(flood.Bytes())
		written <- err
	}()

	p.WaitForScreen("end-of-flood")
	if err := <-written; err != nil {
		t.Errorf("writing the flood: %v", err)
	}
}

func TestPageTellsTheServerTheTerminalsSize(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	s := server.nextSession(t)

	cols, rows := s.size()
	if domRows := p.DomRows(); rows != domRows || cols <= 0 {
		t.Errorf("pty-req asked for %d columns by %d rows; want the terminal's %d rows and some columns", cols, rows, domRows)
	}

	viewport := browsertest.Evaluate[[]int](p, `[innerWidth, innerHeight]`)
	p.ResizeViewport(viewport[0]/2, viewport[1]/2)
	newCols, newRows := s.waitForSize(t, func(c, r int) bool { return c < cols && r < rows })
	if domRows := p.DomRows(); newRows != domRows {
		t.Errorf("window-change asked for %d columns by %d rows; want the terminal's %d rows", newCols, newRows, domRows)
	}
}

func TestPageOffersToReconnectWhenTheSessionEnds(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)

	first := server.nextSession(t)
	if _, err := first.Write([]byte("from-the-first-session\r\n")); err != nil {
		t.Fatal(err)
	}
	p.WaitForScreen("from-the-first-session")
	first.Exit(3)
	if _, button := p.WaitForOverlay("The session ended with exit status 3."); !button {
		t.Error("the Reconnect button is hidden after the session ended")
	}

	p.ClickReconnect()
	second := server.nextSession(t)
	if _, err := second.Write([]byte("from-the-second-session\r\n")); err != nil {
		t.Fatal(err)
	}
	if screen := p.WaitForScreen("from-the-second-session"); strings.Contains(screen, "from-the-first-session") {
		t.Errorf("the screen still shows the first session's output:\n%s", screen)
	}
	p.WaitForOverlay("")
}

func TestPageShowsWhyItCouldntLogIn(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	p := openPage(t, key, server.addr, browsertest.OtherHostKey(t))

	message, button := p.WaitForOverlay("Couldn't log in:")
	t.Logf("the overlay says %q", message)
	if !button {
		t.Error("the Reconnect button is hidden after the login failed")
	}
	if got := p.Signatures(); got != 0 {
		t.Errorf("the security key made %d signatures, want none", got)
	}
}

func TestPageCancelsTheSecurityKeysRequestWhenTheSessionEnds(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	first := server.nextSession(t)

	p.SetPresence(false)
	signed := make(chan error, 1)
	go func() {
		_, err := first.AgentSign([]byte("data to sign"))
		signed <- err
	}()
	p.WaitForOverlay("Touch your security key to sign.")
	first.Exit(0)
	p.WaitForOverlay("The session ended.")
	select {
	case err := <-signed:
		if err == nil {
			t.Error("the agent signed, though the security key wasn't touched")
		}
	case <-time.After(browsertest.Timeout):
		t.Fatalf("the agent's signature didn't fail within %v of the session's end", browsertest.Timeout)
	}

	p.SetPresence(true)
	p.ClickReconnect()
	second := server.nextSession(t)
	go func() {
		_, err := second.AgentSign([]byte("more data to sign"))
		signed <- err
	}()
	select {
	case err := <-signed:
		if err != nil {
			t.Errorf("the agent didn't sign in the new session: %v", err)
		}
	case <-time.After(browsertest.Timeout):
		t.Fatalf("the agent didn't sign in the new session within %v", browsertest.Timeout)
	}
}

func TestPageGivesUpTheLoginWhenTheRelayHangsUp(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{untouched: true})

	// The server checks the key when the client offers it, before the
	// signature. Half a second after the check, the client has the server's
	// PK_OK and waits for the security key, which nobody touches.
	if !browsertest.Poll(func() bool { return len(server.queriedKeys()) > 0 }) {
		t.Fatalf("the client didn't offer its key within %v", browsertest.Timeout)
	}
	time.Sleep(500 * time.Millisecond)
	server.closeConnections()
	if _, button := p.WaitForOverlay("Couldn't log in:"); !button {
		t.Error("the Reconnect button is hidden after the login failed")
	}

	p.SetPresence(true)
	p.ClickReconnect()
	if !browsertest.Poll(func() bool { return p.Signatures() == 1 }) {
		t.Fatalf("the security key didn't sign the next login within %v; the abandoned request may still be pending", browsertest.Timeout)
	}
	p.WaitForOverlay("Couldn't log in:")
}

func TestPageSaysWhenTheBrowserCantUseASecurityKey(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{
		// As on a page served over plain HTTP from another host than localhost.
		initScript: `Object.defineProperty(Navigator.prototype, "credentials", {get: () => undefined});`,
	})

	message, button := p.WaitForOverlay("Couldn't log in:")
	if !strings.Contains(message, "HTTPS or from localhost") {
		t.Errorf("the overlay says %q, want it to say to serve the page over HTTPS or from localhost", message)
	}
	if !button {
		t.Error("the Reconnect button is hidden after the login failed")
	}
}

func TestPageSaysWhenTheBrowserReturnsNoCredential(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startKeyAskingServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{
		initScript: `CredentialsContainer.prototype.get = () => Promise.resolve(null);`,
	})

	message, button := p.WaitForOverlay("Couldn't log in:")
	if !strings.Contains(message, "the browser returned no credential") {
		t.Errorf("the overlay says %q, want it to say that the browser returned no credential", message)
	}
	if !button {
		t.Error("the Reconnect button is hidden after the login failed")
	}
}

func TestPageSaysWhenTheConnectionIsLost(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	server.nextSession(t)

	server.closeConnections()
	if _, button := p.WaitForOverlay("The connection to the server was lost."); !button {
		t.Error("the Reconnect button is hidden after the connection was lost")
	}
}

func TestPageSaysWhichSignalEndedTheSession(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)

	server.nextSession(t).ExitSignal("TERM")
	if _, button := p.WaitForOverlay("The session ended: signal TERM."); !button {
		t.Error("the Reconnect button is hidden after the session ended")
	}
}

func TestPageSaysWhenItCantReachTheServer(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{noRelay: true})

	message, button := p.WaitForOverlay("Couldn't reach the server:")
	t.Logf("the overlay says %q", message)
	if !button {
		t.Error("the Reconnect button is hidden though the server couldn't be reached")
	}
}

func TestPageSaysWhenItCantLoadTheClient(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(builtPage(t))); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "shelloe.wasm")); err != nil {
		t.Fatal(err)
	}
	// The browser logs the failed request itself, but not with console.error,
	// so the test's check for errors doesn't see it.
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{dir: dir})

	message, button := p.WaitForOverlay("Couldn't load shelloe:")
	t.Logf("the overlay says %q", message)
	if button {
		t.Error("the Reconnect button is shown, though reconnecting can't load the client")
	}
	if browsertest.Evaluate[bool](p, `document.querySelector(".xterm") !== null`) {
		t.Error("the page opened a terminal, though the client didn't load")
	}
}

func TestPageSaysWhenTheClientStops(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPage(t, key, server.addr, server.hostKey)
	server.nextSession(t)

	// connect without its options panics, which ends the client.
	p.Do("stopping the client", chromedp.Evaluate[chromedp.Void](`setTimeout(() => shelloe.connect())`))
	if _, button := p.WaitForOverlay("The shelloe client stopped. Reload the page."); button {
		t.Error("the Reconnect button is shown, though the client has stopped")
	}
	logged := p.TakeErrors()
	if !slices.ContainsFunc(logged, func(e string) bool { return strings.HasPrefix(e, "console.log: panic:") }) {
		t.Errorf("the page logged %q, want the client's panic among them", logged)
	}
}

// holdWrites stands in for a terminal that hasn't processed anything yet: the
// client's writes wait in __held, their done uncalled, until __release passes
// them on to the page's terminal. __earlyDone counts the dones called before
// the write that was handed them returned.
const holdWrites = `
(() => {
  window.__holding = true;
  window.__held = [];
  window.__earlyDone = 0;
  let pageWrite;
  const passOn = (bytes, done) => {
    let returned = false;
    pageWrite(bytes, () => {
      if (!returned) {
        __earlyDone++;
      }
      done();
    });
    returned = true;
  };
  window.__release = () => {
    __holding = false;
    for (const [bytes, done] of __held) {
      passOn(bytes, done);
    }
  };
  let client;
  Object.defineProperty(globalThis, "shelloe", {
    configurable: true,
    get: () => client,
    set: (real) => {
      client = {
        connect: (options) => {
          pageWrite = options.write;
          const write = (bytes, done) => {
            if (__holding) {
              __held.push([bytes, done]);
            } else {
              passOn(bytes, done);
            }
          };
          return real.connect({...options, write});
        },
      };
    },
  });
})();
`

func TestPageWaitsForTheTerminalBeforeReadingMore(t *testing.T) {
	key := browsertest.NewKey(t)
	server := startFakeServer(t)
	p := openPageWith(t, key, server.addr, server.hostKey, pageOptions{initScript: holdWrites})
	s := server.nextSession(t)

	var output bytes.Buffer
	for i := 0; output.Len() < 8<<20; i++ {
		fmt.Fprintf(&output, "line %d\r\n", i)
	}
	output.WriteString("end-of-output\r\n")
	written := make(chan error, 1)
	go func() {
		_, err := s.Write(output.Bytes())
		written <- err
	}()

	held := func() int { return browsertest.Evaluate[int](p, `window.__held.length`) }
	if !browsertest.Poll(func() bool { return held() >= flowcontrol.ChunksInFlight }) {
		t.Fatalf("the client passed %d chunks to the terminal within %v, want %d", held(), browsertest.Timeout, flowcontrol.ChunksInFlight)
	}
	// The SSH window, 2 MB, and the chunks in the terminal hold far less than the output.
	time.Sleep(500 * time.Millisecond)
	if n := held(); n != flowcontrol.ChunksInFlight {
		t.Fatalf("the client passed %d chunks to a terminal that had processed none, want %d", n, flowcontrol.ChunksInFlight)
	}
	select {
	case err := <-written:
		t.Fatalf("the server wrote all its output (error: %v) while the terminal had processed none of it", err)
	default:
	}

	p.Do("releasing the terminal", chromedp.Evaluate[chromedp.Void](`__release()`))
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("writing the output: %v", err)
		}
	case <-time.After(browsertest.Timeout):
		t.Fatalf("the server's write didn't return within %v of the terminal processing its chunks", browsertest.Timeout)
	}
	p.WaitForScreen("end-of-output")
	if early := browsertest.Evaluate[int](p, `window.__earlyDone`); early != 0 {
		t.Errorf("the terminal called done %d times before it had processed the chunk", early)
	}
}

// recordFontLoading records when the client sets globalThis.shelloe, in
// __clientAt, and when the terminal opens, in __terminalAt. __fontWarnings
// holds what the page passes to console.warn, and __facesLoaded counts the
// font faces that have loaded.
const recordFontLoading = `
(() => {
  window.__fontWarnings = [];
  window.__facesLoaded = 0;
  let client;
  Object.defineProperty(globalThis, "shelloe", {
    configurable: true,
    get: () => client,
    set: (value) => {
      if (window.__clientAt === undefined) {
        window.__clientAt = performance.now();
      }
      client = value;
    },
  });
  new MutationObserver((records, observer) => {
    if (document.querySelector("#terminal .xterm") !== null) {
      window.__terminalAt = performance.now();
      observer.disconnect();
    }
  }).observe(document, {childList: true, subtree: true});
  const consoleWarn = console.warn;
  console.warn = (...args) => {
    __fontWarnings.push(args.join(" "));
    consoleWarn.apply(console, args);
  };
  const load = FontFace.prototype.load;
  FontFace.prototype.load = function () {
    const loading = load.call(this);
    loading.then(() => __facesLoaded++, () => {});
    return loading;
  };
})();
`

func TestPageDrawsTheTerminalInTheServedFont(t *testing.T) {
	p := openPageShowingAPrompt(t, pageOptions{font: page.Font{Regular: writeFontFile(t, gomono.TTF)}})

	if family := p.TerminalFont(); !strings.HasPrefix(strings.TrimLeft(family, `"`), "shelloe") {
		t.Errorf("the terminal's font-family is %s, want it to start with shelloe", family)
	}
	if !browsertest.Evaluate[bool](p, `[...document.fonts].some((face) => face.family === "shelloe" && face.status === "loaded")`) {
		t.Error("the document has no loaded face of the family shelloe")
	}
}

func TestPageLoadsEveryStyleOfTheFont(t *testing.T) {
	p := openPageShowingAPrompt(t, pageOptions{font: page.Font{
		Regular:    writeFontFile(t, gomono.TTF),
		Bold:       writeFontFile(t, gomonobold.TTF),
		Italic:     writeFontFile(t, gomonoitalic.TTF),
		BoldItalic: writeFontFile(t, gomonobolditalic.TTF),
	}})

	faces := browsertest.Evaluate[[]string](p, `[...document.fonts]
		.filter((face) => face.family === "shelloe" && face.status === "loaded")
		.map((face) => face.weight + " " + face.style)`)
	slices.Sort(faces)
	if want := []string{"bold italic", "bold normal", "normal italic", "normal normal"}; !slices.Equal(faces, want) {
		t.Errorf("the document's loaded faces of shelloe are %q (weight and style), want %q", faces, want)
	}
}

func TestPageUsesTheSystemFontWhenTheFontIsSlow(t *testing.T) {
	p := openPageShowingAPrompt(t, pageOptions{
		font:       page.Font{Regular: writeFontFile(t, gomono.TTF)},
		fontsHeld:  make(chan struct{}),
		initScript: recordFontLoading,
	})

	if family := p.TerminalFont(); strings.Contains(family, "shelloe") {
		t.Errorf("the terminal's font-family is %s, want the system's monospace font", family)
	}
	clientAt := browsertest.Evaluate[float64](p, `window.__clientAt`)
	terminalAt := browsertest.Evaluate[float64](p, `window.__terminalAt`)
	if terminalAt < 1000 {
		t.Errorf("the terminal opened %.0f ms after the page started loading, want 1000 ms or later", terminalAt)
	}
	if waited := terminalAt - max(clientAt, 1000); waited >= 500 {
		t.Errorf("the terminal opened %.0f ms after the client had loaded (at %.0f ms) and 1000 ms had passed, want less than 500 ms", waited, clientAt)
	}
}

func TestPageUsesTheSystemFontWhenOneStyleIsSlow(t *testing.T) {
	bold := sha256.Sum256(gomonobold.TTF)
	p := openPageShowingAPrompt(t, pageOptions{
		font: page.Font{
			Regular:    writeFontFile(t, gomono.TTF),
			Bold:       writeFontFile(t, gomonobold.TTF),
			Italic:     writeFontFile(t, gomonoitalic.TTF),
			BoldItalic: writeFontFile(t, gomonobolditalic.TTF),
		},
		fontsHeld:  make(chan struct{}),
		heldFont:   "/fonts/" + hex.EncodeToString(bold[:]) + ".ttf",
		initScript: recordFontLoading,
	})

	if family := p.TerminalFont(); strings.Contains(family, "shelloe") {
		t.Errorf("the terminal's font-family is %s, want the system's monospace font", family)
	}
	if p.HasFontFace() {
		t.Error("the document has a face of the family shelloe, though the bold face hasn't arrived")
	}
	if loaded := browsertest.Evaluate[int](p, `window.__facesLoaded`); loaded < 3 {
		t.Errorf("%d faces loaded, want the 3 that weren't held", loaded)
	}
}

func TestPageKeepsTheSystemFontWhenTheFontArrivesLate(t *testing.T) {
	fontsHeld := make(chan struct{})
	p := openPageShowingAPrompt(t, pageOptions{
		font:       page.Font{Regular: writeFontFile(t, gomono.TTF)},
		fontsHeld:  fontsHeld,
		initScript: recordFontLoading,
	})

	close(fontsHeld)
	if !browsertest.Poll(func() bool { return browsertest.Evaluate[int](p, `window.__facesLoaded`) == 1 }) {
		t.Fatalf("the font didn't load within %v of arriving", browsertest.Timeout)
	}
	if family := p.TerminalFont(); strings.Contains(family, "shelloe") {
		t.Errorf("the terminal's font-family is %s, want the system's monospace font", family)
	}
	if p.HasFontFace() {
		t.Error("the document has a face of the family shelloe, which arrived after the terminal opened")
	}
}

func TestPageUsesTheSystemFontWhenTheFontIsBroken(t *testing.T) {
	// The server takes it for TrueType, and the browser can't read it.
	broken := append([]byte("\x00\x01\x00\x00"), bytes.Repeat([]byte("not a font "), 100)...)
	p := openPageShowingAPrompt(t, pageOptions{
		font:       page.Font{Regular: writeFontFile(t, broken)},
		initScript: recordFontLoading,
	})

	if family := p.TerminalFont(); strings.Contains(family, "shelloe") {
		t.Errorf("the terminal's font-family is %s, want the system's monospace font", family)
	}
	warnings := browsertest.Evaluate[[]string](p, `window.__fontWarnings`)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "Couldn't load the font") {
		t.Errorf("the page warned %q, want one warning that it couldn't load the font", warnings)
	}
}
