// Command shelloe serves the web shell: its page and its relay to the SSH server.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/loemraw/shelloe/internal/page"
	"github.com/loemraw/shelloe/internal/relay"
)

func main() {
	listen := flag.String("listen", ":8080", "address to listen on")
	target := flag.String("target", "", "the SSH server's host:port")
	origin := flag.String("origin", "", "the web page's origin, like https://shell.example.com; WebSocket connections from any other origin are refused")
	web := flag.String("web", "", "directory of the web page's files")
	user := flag.String("user", "", "the user to log in as on the SSH server")
	keyFile := flag.String("key", "", "file holding the security keys' public keys: one authorized_keys line each, all made for the page's site; blank lines and lines starting with # are skipped; without it, the page has no key to log in with and says so")
	hostKeyFile := flag.String("host-key", "", "file holding the SSH server's public host key, like /etc/ssh/ssh_host_ed25519_key.pub")
	command := flag.String("command", "", "command to run instead of the login shell")
	fontFile := flag.String("font", "", "font file for the terminal's text: WOFF2, WOFF, TrueType or OpenType; the system's monospace font if unset")
	boldFontFile := flag.String("font-bold", "", "font file for bold text; drawn from -font if unset")
	italicFontFile := flag.String("font-italic", "", "font file for italic text; drawn from -font if unset")
	boldItalicFontFile := flag.String("font-bold-italic", "", "font file for bold italic text; drawn from -font if unset")
	localhostURL := flag.String("localhost-url", "", "URL where the browser reaches the SSH server's localhost ports, with {port} for the port, like https://dev-{port}.example.com; links to localhost open there instead")
	flag.Parse()

	if *target == "" || *origin == "" || *web == "" || *user == "" || *hostKeyFile == "" {
		fmt.Fprintln(os.Stderr, "shelloe: -target, -origin, -web, -user and -host-key are required")
		flag.Usage()
		os.Exit(2)
	}

	var keys []string
	if *keyFile != "" {
		data, err := os.ReadFile(*keyFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "shelloe: %v\n", err)
			os.Exit(2)
		}
		keys = keyLines(data)
	}
	hostKey, err := os.ReadFile(*hostKeyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "shelloe: %v\n", err)
		os.Exit(2)
	}

	relayHandler, err := relay.Handler(*target, *origin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	pageHandler, err := page.Handler(*web, page.Config{
		User:         *user,
		Keys:         keys,
		HostKey:      strings.TrimSpace(string(hostKey)),
		Command:      *command,
		LocalhostURL: *localhostURL,
	}, page.Font{
		Regular:    *fontFile,
		Bold:       *boldFontFile,
		Italic:     *italicFontFile,
		BoldItalic: *boldItalicFontFile,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	mux := http.NewServeMux()
	mux.Handle("/ws", relayHandler)
	mux.Handle("/", pageHandler)
	server := http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}

// keyLines returns the lines of a key file, trimmed, without blank lines and lines starting with #.
func keyLines(data []byte) []string {
	var keys []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	return keys
}
