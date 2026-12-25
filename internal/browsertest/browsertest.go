// Package browsertest opens the web shell's page in a browser with a virtual
// security key, for tests of what the page does.
package browsertest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
)

const (
	KeyType = "sk-ecdsa-sha2-nistp256@openssh.com" // a security key's type, in an authorized_keys line
	rpID    = "localhost"

	Timeout = 10 * time.Second // how long a wait gives the page, if Options doesn't say
	// tabTimeout limits a whole test's tab, so a browser that stops answering fails the test.
	tabTimeout = 2 * time.Minute
)

// Run runs the tests, then stops the browser. Call it from TestMain.
func Run(m *testing.M) int {
	defer stopBrowser()
	return m.Run()
}

// NewKey returns a new security key for the site localhost, for the browser's
// virtual authenticator to hold. Every test with a key needs the browser, so
// NewKey skips the test unless SHELLOE_CHROME is set.
func NewKey(t *testing.T) *securitykeytest.Authenticator {
	t.Helper()
	if os.Getenv("SHELLOE_CHROME") == "" {
		t.Skip("set SHELLOE_CHROME to a Chrome binary to run this test")
	}
	key, err := securitykeytest.New(rpID, "http://localhost")
	if err != nil {
		t.Fatalf("securitykeytest.New: %v", err)
	}
	return key
}

// browser is the test binary's one browser, started by the first test that needs it.
var browser struct {
	once   sync.Once
	ctx    context.Context
	cancel context.CancelFunc
	err    error
}

func startBrowser() (context.Context, error) {
	browser.once.Do(func() {
		options := append(chromedp.DefaultExecAllocatorOptions[:],
			chromedp.ExecPath(os.Getenv("SHELLOE_CHROME")),
			chromedp.NoSandbox,
		)
		allocatorCtx, cancelAllocator := chromedp.NewExecAllocator(context.Background(), options...)
		ctx, cancelBrowser := chromedp.NewContext(allocatorCtx)
		browser.ctx = ctx
		browser.cancel = func() {
			cancelBrowser()
			cancelAllocator()
		}
		browser.err = chromedp.Do(ctx)
	})
	return browser.ctx, browser.err
}

func stopBrowser() {
	if browser.cancel != nil {
		browser.cancel()
	}
}

// recordErrors runs in the page before its own scripts. Go's wasm_exec.js
// prints a panic with console.log, and syscall/js reports a call to a
// released Func with console.error.
const recordErrors = `
window.__errors = [];
addEventListener("error", (event) => __errors.push("error: " + event.message));
addEventListener("unhandledrejection", (event) => __errors.push("unhandled rejection: " + event.reason));
addEventListener("securitypolicyviolation", (event) => __errors.push("CSP: " + event.violatedDirective + " " + event.blockedURI));
const consoleError = console.error;
console.error = (...args) => {
  __errors.push("console.error: " + args.join(" "));
  consoleError.apply(console, args);
};
const consoleLog = console.log;
console.log = (...args) => {
  const first = String(args[0]);
  if (first.startsWith("panic:") || first.startsWith("fatal error:")) {
    __errors.push("console.log: " + args.join(" "));
  }
  consoleLog.apply(console, args);
};
`

// Page is the page, open in a tab of the browser.
type Page struct {
	t             *testing.T
	ctx           context.Context
	authenticator webauthn.AuthenticatorID
	credentialID  []byte
	timeout       time.Duration

	mu       sync.Mutex
	requests map[network.RequestID]string // each request's URL
	failed   []string
}

// Options change how Open opens the page.
type Options struct {
	Untouched  bool   // requests go unanswered until SetPresence(true), which counts for later requests only
	InitScript string // runs in the page before its own scripts

	// The window's size in CSS pixels, and it has the focus, whichever other
	// tabs are open. 0 leaves both to the browser.
	Width, Height int

	Timeout time.Duration // how long a wait gives the page; 0 means the constant Timeout
}

// Open opens the page at url in a new tab whose virtual authenticator holds
// key. The test fails if the page logs an error. If the test fails and
// SHELLOE_PICTURES names a directory, Open leaves a picture of the page there.
func Open(t *testing.T, url string, key *securitykeytest.Authenticator, options Options) *Page {
	t.Helper()
	browserCtx, err := startBrowser()
	if err != nil {
		t.Fatalf("starting the browser: %v", err)
	}
	timeoutCtx, cancelTimeout := context.WithTimeout(browserCtx, tabTimeout)
	t.Cleanup(cancelTimeout)
	ctx, cancelTab := chromedp.NewContext(timeoutCtx)
	t.Cleanup(cancelTab)
	p := &Page{t: t, ctx: ctx, timeout: cmp.Or(options.Timeout, Timeout), requests: map[network.RequestID]string{}}
	if err := chromedp.Listen(ctx, p.recordRequest); err != nil {
		t.Fatalf("listening to the tab: %v", err)
	}
	if options.Width != 0 {
		p.ResizeViewport(options.Width, options.Height)
		if _, err := chromedp.Call(ctx, emulation.SetFocusEmulationEnabled, emulation.SetFocusEmulationEnabledParams{Enabled: true}); err != nil {
			t.Fatalf("Emulation.setFocusEmulationEnabled: %v", err)
		}
	}

	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{EnableUI: new(false)}); err != nil {
		t.Fatalf("WebAuthn.enable: %v", err)
	}
	added, err := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
		Options: &webauthn.VirtualAuthenticatorOptions{
			Protocol:                    webauthn.AuthenticatorProtocolCtap2,
			Transport:                   webauthn.AuthenticatorTransportUsb,
			HasResidentKey:              true,
			HasUserVerification:         true,
			IsUserVerified:              true,
			AutomaticPresenceSimulation: !options.Untouched,
		},
	})
	if err != nil {
		t.Fatalf("WebAuthn.addVirtualAuthenticator: %v", err)
	}
	p.authenticator = added.AuthenticatorID
	privateKey, err := x509.MarshalPKCS8PrivateKey(key.PrivateKey())
	if err != nil {
		t.Fatal(err)
	}
	p.credentialID = randomBytes(t, 16)
	_, err = chromedp.Call(ctx, addCredential, addCredentialParams{
		AuthenticatorID: p.authenticator,
		Credential: credential{
			CredentialID:         p.credentialID,
			IsResidentCredential: true,
			RpID:                 rpID,
			PrivateKey:           privateKey,
			UserHandle:           randomBytes(t, 16),
		},
	})
	if err != nil {
		t.Fatalf("WebAuthn.addCredential: %v", err)
	}

	for _, script := range []string{recordErrors, options.InitScript} {
		if script == "" {
			continue
		}
		if _, err := chromedp.Call(ctx, cdppage.AddScriptToEvaluateOnNewDocument, cdppage.AddScriptToEvaluateOnNewDocumentParams{Source: script}); err != nil {
			t.Fatalf("Page.addScriptToEvaluateOnNewDocument: %v", err)
		}
	}
	// Registered after the tab's cleanups, so it runs before the tab closes.
	t.Cleanup(func() {
		logged, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`window.__errors`))
		if err != nil {
			t.Errorf("reading the page's errors: %v", err)
		} else if len(logged) > 0 {
			t.Errorf("the page logged errors:\n%s", strings.Join(logged, "\n"))
		}
		if dir := os.Getenv("SHELLOE_PICTURES"); dir != "" && t.Failed() {
			p.savePicture(dir)
		}
	})
	if err := chromedp.Do(ctx, chromedp.Navigate(url)); err != nil {
		t.Fatalf("opening %s: %v", url, err)
	}
	return p
}

// recordRequest keeps the requests that fail, from the tab's events.
func (p *Page) recordRequest(event any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch event := event.(type) {
	case *network.EventRequestWillBeSent:
		p.requests[event.RequestID] = event.Request.URL
	case *network.EventResponseReceived:
		if event.Response.Status >= 400 {
			p.failed = append(p.failed, fmt.Sprintf("%s: status %d", event.Response.URL, event.Response.Status))
		}
	case *network.EventLoadingFailed:
		p.failed = append(p.failed, fmt.Sprintf("%s: %s", p.requests[event.RequestID], event.ErrorText))
	case *network.EventWebSocketCreated:
		p.requests[event.RequestID] = event.URL
	case *network.EventWebSocketFrameError:
		p.failed = append(p.failed, fmt.Sprintf("%s: %s", p.requests[event.RequestID], event.ErrorMessage))
	}
}

// FailedRequests returns the page's requests that have failed so far, each as
// its URL and why.
func (p *Page) FailedRequests() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.failed)
}

// Picture returns a PNG of the page, once it looks the same twice in a row.
func (p *Page) Picture() []byte {
	p.t.Helper()
	var picture []byte
	if !p.Poll(func() bool {
		previous := picture
		var err error
		if picture, err = chromedp.Run(p.ctx, chromedp.CaptureScreenshot()); err != nil {
			p.t.Fatalf("taking a picture of the page: %v", err)
		}
		return bytes.Equal(picture, previous)
	}) {
		p.t.Fatalf("the page kept changing for %v", p.timeout)
	}
	return picture
}

// savePicture writes a picture of the page into dir, named after the test.
// The test has failed already, so a picture that can't be taken is only logged.
func (p *Page) savePicture(dir string) {
	p.t.Helper()
	picture, err := chromedp.Run(p.ctx, chromedp.CaptureScreenshot())
	if err != nil {
		p.t.Logf("taking a picture of the page: %v", err)
		return
	}
	// A test may open several pages, so the name ends in random digits.
	file, err := os.CreateTemp(dir, strings.ReplaceAll(p.t.Name(), "/", "-")+"-*.png")
	if err != nil {
		p.t.Logf("saving a picture of the page: %v", err)
		return
	}
	defer file.Close()
	if _, err := file.Write(picture); err != nil {
		p.t.Logf("saving a picture of the page: %v", err)
		return
	}
	p.t.Logf("a picture of the page: %s", filepath.Base(file.Name()))
}

// addCredential is WebAuthn.addCredential, sending only the fields set
// here. cdproto's Credential sends every field, and Chrome refuses some
// unless the authenticator supports them, such as
// generateCmtgKeyOnNextOperation.
var addCredential = cdp.Command[addCredentialParams, cdp.Empty]{Method: webauthn.CommandAddCredential}

type addCredentialParams struct {
	AuthenticatorID webauthn.AuthenticatorID `json:"authenticatorId"`
	Credential      credential               `json:"credential"`
}

type credential struct {
	CredentialID         []byte `json:"credentialId"`
	IsResidentCredential bool   `json:"isResidentCredential"`
	RpID                 string `json:"rpId"`
	PrivateKey           []byte `json:"privateKey"` // PKCS #8
	UserHandle           []byte `json:"userHandle"`
	SignCount            int    `json:"signCount"`
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// Poll calls done every 50ms until it returns true or Timeout has passed, and reports whether it returned true.
func Poll(done func() bool) bool { return pollFor(Timeout, done) }

// Poll is like the function Poll, with the page's own timeout.
func (p *Page) Poll(done func() bool) bool { return pollFor(p.timeout, done) }

func pollFor(timeout time.Duration, done func() bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if done() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Evaluate returns the value of a JavaScript expression in the page.
func Evaluate[T any](p *Page, expression string) T {
	p.t.Helper()
	value, err := chromedp.Run(p.ctx, chromedp.Evaluate[T](expression))
	if err != nil {
		p.t.Fatalf("evaluating %s: %v", expression, err)
	}
	return value
}

// Await returns what a promise, the value of a JavaScript expression in the
// page, resolves to.
func Await[T any](p *Page, expression string) T {
	p.t.Helper()
	value, err := chromedp.Run(p.ctx, chromedp.Evaluate[T](expression, chromedp.EvalAwaitPromise))
	if err != nil {
		p.t.Fatalf("awaiting %s: %v", expression, err)
	}
	return value
}

// Do runs actions in the page's tab. The test fails with what, such as
// "reloading the page", if one fails.
func (p *Page) Do(what string, actions ...chromedp.Action[chromedp.Void]) {
	p.t.Helper()
	if err := chromedp.Do(p.ctx, actions...); err != nil {
		p.t.Fatalf("%s: %v", what, err)
	}
}

// Screen returns the text on the terminal's screen, "" until the terminal has opened.
func (p *Page) Screen() string {
	p.t.Helper()
	return Evaluate[string](p, `document.querySelector(".xterm-rows")?.innerText ?? ""`)
}

// WaitForScreen waits until the screen shows want, and returns the screen.
func (p *Page) WaitForScreen(want string) string {
	p.t.Helper()
	var screen string
	if !p.Poll(func() bool {
		screen = p.Screen()
		return strings.Contains(screen, want)
	}) {
		p.t.Fatalf("the screen didn't show %q within %v; it shows:\n%s", want, p.timeout, screen)
	}
	return screen
}

// WaitForPrompt waits until the login shell has printed something, such as its prompt.
func (p *Page) WaitForPrompt() {
	p.t.Helper()
	if !p.Poll(func() bool { return strings.TrimSpace(p.Screen()) != "" }) {
		p.t.Fatalf("the screen stayed empty for %v", p.timeout)
	}
}

// TypeText types text into the terminal. Each "\r" is a press of Enter, and
// the text between goes in as an input method, such as an emoji picker, puts it.
func (p *Page) TypeText(text string) {
	p.t.Helper()
	// SendKeys's events reach xterm.js twice for most keys, as a key and as a
	// character, and an emoji arrives as half of one.
	p.Do("focusing the terminal", chromedp.Focus(chromedp.CSS(".xterm-helper-textarea")))
	// If the last Enter ended the connection, its release may have gone to the
	// Reconnect button. xterm.js then takes the key for held, and ignores text
	// that comes without a key press, as it does here.
	p.Do("letting go of Enter", chromedp.Func(releaseEnter))
	for i, part := range strings.Split(text, "\r") {
		if i > 0 {
			p.Do("pressing Enter", chromedp.Func(pressEnter))
		}
		if part != "" {
			if _, err := chromedp.Call(p.ctx, input.InsertText, input.InsertTextParams{Text: part}); err != nil {
				p.t.Fatalf("typing %q: %v", part, err)
			}
		}
	}
}

// pressEnter presses Enter and lets it go, without typing a character as well.
func pressEnter(ctx context.Context, t *chromedp.Target) error {
	if err := dispatchEnter(ctx, t, input.DispatchKeyEventTypeRawKeyDown); err != nil {
		return err
	}
	return releaseEnter(ctx, t)
}

func releaseEnter(ctx context.Context, t *chromedp.Target) error {
	return dispatchEnter(ctx, t, input.DispatchKeyEventTypeKeyUp)
}

func dispatchEnter(ctx context.Context, t *chromedp.Target, eventType input.DispatchKeyEventType) error {
	_, err := cdp.Call(ctx, t, input.DispatchKeyEvent, input.DispatchKeyEventParams{
		Type:                  eventType,
		Key:                   "Enter",
		Code:                  "Enter",
		WindowsVirtualKeyCode: 13,
		NativeVirtualKeyCode:  13,
	})
	return err
}

type overlayState struct {
	Shown   bool   `json:"shown"`
	Message string `json:"message"`
	Button  bool   `json:"button"`
}

// Overlay returns whether the overlay is shown, its message, and whether its Reconnect button is shown.
func (p *Page) Overlay() (shown bool, message string, button bool) {
	p.t.Helper()
	state := Evaluate[overlayState](p, `({
		shown: !document.getElementById("overlay").hidden,
		message: document.getElementById("message").textContent,
		button: !document.getElementById("reconnect").hidden,
	})`)
	return state.Shown, state.Message, state.Button
}

// WaitForOverlay waits until the overlay shows a message that starts with
// prefix, or until it's hidden if prefix is "". It returns the message and
// whether the Reconnect button is shown.
func (p *Page) WaitForOverlay(prefix string) (message string, button bool) {
	p.t.Helper()
	var shown bool
	if !p.Poll(func() bool {
		shown, message, button = p.Overlay()
		if prefix == "" {
			return !shown
		}
		return shown && strings.HasPrefix(message, prefix)
	}) {
		want := "hidden"
		if prefix != "" {
			want = fmt.Sprintf("showing %q…", prefix)
		}
		p.t.Fatalf("the overlay wasn't %s within %v; shown: %v, message: %q", want, p.timeout, shown, message)
	}
	return message, button
}

// RecordOverlay starts recording each change of the overlay, as its message or "" when it's hidden.
func (p *Page) RecordOverlay() {
	p.t.Helper()
	Evaluate[chromedp.Void](p, `
		window.__overlays = [];
		new MutationObserver(() => {
			const overlay = document.getElementById("overlay");
			__overlays.push(overlay.hidden ? "" : document.getElementById("message").textContent);
		}).observe(document.getElementById("overlay"), {attributes: true, subtree: true, childList: true});
	`)
}

// Overlays returns what RecordOverlay has recorded.
func (p *Page) Overlays() []string {
	p.t.Helper()
	return Evaluate[[]string](p, `window.__overlays`)
}

// TakeErrors returns the errors the page has logged so far and forgets them,
// for a test that expects some.
func (p *Page) TakeErrors() []string {
	p.t.Helper()
	return Evaluate[[]string](p, `window.__errors.splice(0)`)
}

// Signatures returns how many signatures the virtual authenticator has made.
func (p *Page) Signatures() int {
	p.t.Helper()
	result, err := chromedp.Call(p.ctx, webauthn.GetCredentials, webauthn.GetCredentialsParams{AuthenticatorID: p.authenticator})
	if err != nil {
		p.t.Fatalf("WebAuthn.getCredentials: %v", err)
	}
	for _, credential := range result.Credentials {
		if bytes.Equal(credential.CredentialID, p.credentialID) {
			return int(credential.SignCount)
		}
	}
	p.t.Fatal("the virtual authenticator doesn't hold the credential any more")
	return 0
}

// SetPresence sets whether the virtual authenticator is touched as soon as it's asked.
func (p *Page) SetPresence(touched bool) {
	p.t.Helper()
	_, err := chromedp.Call(p.ctx, webauthn.SetAutomaticPresenceSimulation, webauthn.SetAutomaticPresenceSimulationParams{
		AuthenticatorID: p.authenticator,
		Enabled:         touched,
	})
	if err != nil {
		p.t.Fatalf("WebAuthn.setAutomaticPresenceSimulation: %v", err)
	}
}

// ClickReconnect clicks the overlay's Reconnect button.
func (p *Page) ClickReconnect() {
	p.t.Helper()
	p.Do("clicking Reconnect", chromedp.Click(chromedp.ID("reconnect")))
}

// ResizeViewport makes the viewport width by height CSS pixels.
func (p *Page) ResizeViewport(width, height int) {
	p.t.Helper()
	p.Do("resizing the viewport", chromedp.EmulateViewport(int64(width), int64(height)))
}

// DomRows returns how many rows the terminal shows.
func (p *Page) DomRows() int {
	p.t.Helper()
	return Evaluate[int](p, `document.querySelectorAll(".xterm-rows > div").length`)
}

// TerminalFont returns the font-family that the terminal's text is drawn in.
func (p *Page) TerminalFont() string {
	p.t.Helper()
	return Evaluate[string](p, `getComputedStyle(document.querySelector(".xterm-rows")).fontFamily`)
}

// HasFontFace reports whether the document has a face of the family shelloe.
func (p *Page) HasFontFace() bool {
	p.t.Helper()
	return Evaluate[bool](p, `[...document.fonts].some((face) => face.family === "shelloe")`)
}

// Opened returns the arguments of each call of window.open that RecordOpens
// recorded, once the timers already set have run: the page opens a link from a timer.
func (p *Page) Opened() [][]string {
	p.t.Helper()
	return Await[[][]string](p, `new Promise((resolve) => setTimeout(() => resolve(window.__opened)))`)
}

// WaitForOpened waits until the page has called window.open n times, and
// returns the arguments of each call.
func (p *Page) WaitForOpened(n int) [][]string {
	p.t.Helper()
	var opened [][]string
	if !p.Poll(func() bool {
		opened = p.Opened()
		return len(opened) >= n
	}) {
		p.t.Fatalf("the page called window.open %d times within %v, want %d; it opened %q", len(opened), p.timeout, n, opened)
	}
	return opened
}

// CharCenter returns where in the viewport the middle of the character at
// col on the screen's row is, both counted from 0.
func (p *Page) CharCenter(row, col int) (x, y float64) {
	p.t.Helper()
	center := Evaluate[[]float64](p, fmt.Sprintf(`(() => {
		const row = document.querySelectorAll(".xterm-rows > div")[%d];
		const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
		let offset = %d;
		for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
			if (offset < node.length) {
				const range = document.createRange();
				range.setStart(node, offset);
				range.setEnd(node, offset + 1);
				const rect = range.getBoundingClientRect();
				return [rect.left + rect.width / 2, rect.top + rect.height / 2];
			}
			offset -= node.length;
		}
		return null;
	})()`, row, col))
	if center == nil {
		p.t.Fatalf("row %d of the screen has no character at column %d", row, col)
	}
	return center[0], center[1]
}

// LinkHovered reports whether xterm.js shows that a link is under the pointer.
func (p *Page) LinkHovered() bool {
	p.t.Helper()
	return Evaluate[bool](p, `document.querySelector(".xterm-screen").classList.contains("xterm-cursor-pointer")`)
}

// DispatchMouse dispatches the mouse event that params describe.
func (p *Page) DispatchMouse(params input.DispatchMouseEventParams) {
	p.t.Helper()
	if _, err := chromedp.Call(p.ctx, input.DispatchMouseEvent, params); err != nil {
		p.t.Fatalf("dispatching %s at (%.0f, %.0f): %v", params.Type, params.X, params.Y, err)
	}
}

// MoveMouse moves the pointer to x, y in the viewport, with no button or key held.
func (p *Page) MoveMouse(x, y float64) {
	p.t.Helper()
	p.DispatchMouse(input.DispatchMouseEventParams{Type: input.DispatchMouseEventTypeMouseMoved, X: x, Y: y})
}

// buttonBits are the mouse's buttons, as bits of DispatchMouseEventParams.Buttons.
var buttonBits = map[input.MouseButton]int64{input.MouseButtonLeft: 1, input.MouseButtonMiddle: 4}

// PressMouse presses button at x, y in the viewport, with modifiers held.
func (p *Page) PressMouse(x, y float64, button input.MouseButton, modifiers chromedp.Modifier) {
	p.t.Helper()
	p.DispatchMouse(input.DispatchMouseEventParams{
		Type:       input.DispatchMouseEventTypeMousePressed,
		X:          x,
		Y:          y,
		Modifiers:  int64(modifiers),
		Button:     button,
		Buttons:    buttonBits[button],
		ClickCount: 1,
	})
}

// DragMouse moves the pointer to x, y in the viewport, with the primary
// button and modifiers held.
func (p *Page) DragMouse(x, y float64, modifiers chromedp.Modifier) {
	p.t.Helper()
	p.DispatchMouse(input.DispatchMouseEventParams{
		Type:      input.DispatchMouseEventTypeMouseMoved,
		X:         x,
		Y:         y,
		Modifiers: int64(modifiers),
		Buttons:   buttonBits[input.MouseButtonLeft],
	})
}

// ReleaseMouse lets button go at x, y in the viewport, with modifiers held.
func (p *Page) ReleaseMouse(x, y float64, button input.MouseButton, modifiers chromedp.Modifier) {
	p.t.Helper()
	p.DispatchMouse(input.DispatchMouseEventParams{
		Type:       input.DispatchMouseEventTypeMouseReleased,
		X:          x,
		Y:          y,
		Modifiers:  int64(modifiers),
		Button:     button,
		ClickCount: 1,
	})
}

// Click presses the primary button at x, y in the viewport and lets it go,
// with modifiers held.
func (p *Page) Click(x, y float64, modifiers chromedp.Modifier) {
	p.t.Helper()
	p.PressMouse(x, y, input.MouseButtonLeft, modifiers)
	p.ReleaseMouse(x, y, input.MouseButtonLeft, modifiers)
}

// HoverLink moves the pointer onto the character at col on the screen's row,
// waits until xterm.js shows a link under it, and returns where it is.
func (p *Page) HoverLink(row, col int) (x, y float64) {
	p.t.Helper()
	x, y = p.CharCenter(row, col)
	p.MoveMouse(x, y)
	if !p.Poll(p.LinkHovered) {
		p.t.Fatalf("xterm.js showed no link under the pointer at row %d, column %d within %v", row, col, p.timeout)
	}
	return x, y
}

// ClickCell moves the pointer onto the character at col on the screen's row,
// and clicks there with modifiers held.
func (p *Page) ClickCell(row, col int, modifiers chromedp.Modifier) {
	p.t.Helper()
	x, y := p.CharCenter(row, col)
	p.MoveMouse(x, y)
	p.Click(x, y, modifiers)
}

// PointAt moves the pointer onto the character at col on the screen's row,
// and returns where it is.
func (p *Page) PointAt(row, col int) (x, y float64) {
	p.t.Helper()
	x, y = p.CharCenter(row, col)
	p.MoveMouse(x, y)
	return x, y
}

// OtherHostKey returns a host key that no server has.
func OtherHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Fingerprint returns key's SHA256 fingerprint, as the page stores it.
func Fingerprint(t *testing.T, key *securitykeytest.Authenticator) string {
	t.Helper()
	publicKey, _, _, _, err := ssh.ParseAuthorizedKey(key.AuthorizedKey(KeyType, ""))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	return ssh.FingerprintSHA256(publicKey)
}

// AuthorizedKeys returns keys' authorized_keys lines.
func AuthorizedKeys(keys ...*securitykeytest.Authenticator) []string {
	lines := make([]string, len(keys))
	for i, key := range keys {
		lines[i] = string(key.AuthorizedKey(KeyType, ""))
	}
	return lines
}

// FindSSHKeygen returns $SHELLOE_SSH_KEYGEN, or else ssh-keygen from PATH.
func FindSSHKeygen(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("SHELLOE_SSH_KEYGEN"); path != "" {
		return path
	}
	path, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatalf("ssh-keygen not found; install OpenSSH or set SHELLOE_SSH_KEYGEN: %v", err)
	}
	return path
}

// RecordCopies records the text the page writes to the clipboard in __copied.
const RecordCopies = `
window.__copied = [];
Clipboard.prototype.writeText = function (text) {
  window.__copied.push(text);
  return Promise.resolve();
};
`

// RecordOpens records the arguments of each call of window.open in __opened.
const RecordOpens = `
window.__opened = [];
window.open = (...args) => {
  window.__opened.push(args);
  return null;
};
`

// RecordConfirms records the message of each call of confirm in
// __confirmed, and answers no.
const RecordConfirms = `
window.__confirmed = [];
window.confirm = (message) => {
  window.__confirmed.push(String(message));
  return false;
};
`
