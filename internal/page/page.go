// Package page serves the web shell's page: the files of one directory, the terminal's font, and the page's configuration as /config.json.
package page

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/securitykey"
)

// contentSecurityPolicy lets the page load only its own files.
//
// 'wasm-unsafe-eval' lets the page compile its WebAssembly client.
// 'unsafe-inline' for styles is there because xterm.js adds <style> elements.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self' 'wasm-unsafe-eval'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"base-uri 'none'; " +
	"form-action 'none'; " +
	"frame-ancestors 'none'"

var contentTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".mjs":  "text/javascript; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".wasm": "application/wasm",
	".json": "application/json",
}

// Config is what the page needs: how to log in, and where links to the
// server's localhost go.
type Config struct {
	User         string   `json:"user"`                   // the user to log in as
	Keys         []string `json:"keys"`                   // the security keys' public keys, each an authorized_keys line that securitykey.ParseKey accepts, all for one site
	HostKey      string   `json:"hostKey"`                // the SSH server's host key, an authorized_keys line
	Command      string   `json:"command,omitempty"`      // the command to run instead of the login shell; "" runs the login shell
	LocalhostURL string   `json:"localhostURL,omitempty"` // where the browser reaches the SSH server's localhost ports, with {port} for the port; "" opens links to localhost as they are

	// The files that Keys and HostKey come from, which Handler's errors name; "" for none. The page doesn't get them.
	KeyFile     string `json:"-"`
	HostKeyFile string `json:"-"`
}

// Font is the terminal's typeface: a font file for each style.
//
// A zero Font leaves the terminal in the system's monospace font. Bold, Italic
// and BoldItalic need Regular; the browser draws a style without a file from
// Regular.
type Font struct {
	Regular, Bold, Italic, BoldItalic string // paths of font files; "" for none
}

type fontFormat struct {
	contentType string
	extension   string
}

// fontFormats are the font formats by the first 4 bytes of their files.
var fontFormats = map[string]fontFormat{
	"wOF2":             {"font/woff2", ".woff2"},
	"wOFF":             {"font/woff", ".woff"},
	"\x00\x01\x00\x00": {"font/ttf", ".ttf"},
	"true":             {"font/ttf", ".ttf"},
	"OTTO":             {"font/otf", ".otf"},
}

// fontFace is a style of the font, as config.json lists it.
type fontFace struct {
	URL    string `json:"url"`
	Weight string `json:"weight"`
	Style  string `json:"style"`
}

// servedConfig is what /config.json holds.
type servedConfig struct {
	Config
	Font []fontFace `json:"font,omitempty"`
}

type file struct {
	content     []byte
	contentType string
	etag        string
}

type handler struct {
	files  map[string]file
	fonts  map[string]file
	config []byte
}

// Handler returns an http.Handler that serves the files under dir and font's
// files as they are when it's called, and config as /config.json.
func Handler(dir string, config Config, font Font) (http.Handler, error) {
	if config.User == "" {
		return nil, errors.New("page: the user is empty")
	}
	if err := checkKeys(config.Keys); err != nil {
		return nil, fmt.Errorf("page: %w", inFile(config.KeyFile, err))
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(config.HostKey)); err != nil {
		return nil, fmt.Errorf("page: host key: %w", inFile(config.HostKeyFile, err))
	}
	if config.LocalhostURL != "" {
		if err := checkLocalhostURL(config.LocalhostURL); err != nil {
			return nil, fmt.Errorf("page: localhost URL: %w", err)
		}
	}

	files, err := loadFiles(dir)
	if err != nil {
		return nil, err
	}
	if _, ok := files["index.html"]; !ok {
		return nil, fmt.Errorf("page: %s has no index.html", dir)
	}

	fonts, faces, err := loadFont(font)
	if err != nil {
		return nil, err
	}

	encoded, err := json.Marshal(servedConfig{Config: config, Font: faces})
	if err != nil {
		return nil, fmt.Errorf("page: %w", err)
	}
	return &handler{files: files, fonts: fonts, config: encoded}, nil
}

// inFile returns err with the file it's about in front, if there's one.
func inFile(file string, err error) error {
	if file == "" {
		return err
	}
	return fmt.Errorf("%s: %w", file, err)
}

// checkKeys returns an error that says what's wrong with keys, or nil if
// they are one or more different security keys for one site.
func checkKeys(keys []string) error {
	if len(keys) == 0 {
		return errors.New("no key can log in: give at least one")
	}
	parsed := make([]*securitykey.Key, len(keys))
	for i, line := range keys {
		key, err := securitykey.ParseKey([]byte(line))
		if err != nil {
			return fmt.Errorf("key %d: %w", i+1, err)
		}
		for j, earlier := range parsed[:i] {
			if bytes.Equal(key.PublicKey().Marshal(), earlier.PublicKey().Marshal()) {
				return fmt.Errorf("keys %d and %d are the same key", j+1, i+1)
			}
		}
		parsed[i] = key
		if key.RPID() != parsed[0].RPID() {
			return fmt.Errorf("key %d is for the site %q, and key 1 for %q; the page serves one site",
				i+1, key.RPID(), parsed[0].RPID())
		}
	}
	return nil
}

// checkLocalhostURL returns an error that says what's wrong with
// localhostURL, or nil if it's an http or https URL with {port} once and
// nothing after its host. The page appends a link's path, query and
// fragment.
func checkLocalhostURL(localhostURL string) error {
	if n := strings.Count(localhostURL, "{port}"); n != 1 {
		return fmt.Errorf("%q has {port} %d times, want once", localhostURL, n)
	}
	if strings.Contains(localhostURL, "?") {
		return fmt.Errorf("%q has a ?; the link's query follows the host", localhostURL)
	}
	if strings.Contains(localhostURL, "#") {
		return fmt.Errorf("%q has a #; the link's fragment follows the host", localhostURL)
	}
	u, err := url.Parse(strings.Replace(localhostURL, "{port}", "1", 1))
	if err != nil {
		return err
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return fmt.Errorf("%q isn't an http or https URL", localhostURL)
	case u.Opaque != "":
		return fmt.Errorf("%q has no // before its host", localhostURL)
	case u.Host == "":
		return fmt.Errorf("%q has no host", localhostURL)
	case u.User != nil:
		return fmt.Errorf("%q has a user", localhostURL)
	case u.Path != "":
		return fmt.Errorf("%q has a path, even /; the link's path follows the host", localhostURL)
	}
	return nil
}

// loadFont reads font's files, and returns them by the name each is served
// at, and the faces that config.json lists.
func loadFont(font Font) (map[string]file, []fontFace, error) {
	if font.Regular == "" && font != (Font{}) {
		return nil, nil, errors.New("page: font: a bold or italic file without a regular one")
	}
	styles := []struct {
		path          string
		weight, style string
	}{
		{font.Regular, "normal", "normal"},
		{font.Bold, "bold", "normal"},
		{font.Italic, "normal", "italic"},
		{font.BoldItalic, "bold", "italic"},
	}
	files := map[string]file{}
	var faces []fontFace
	for _, s := range styles {
		if s.path == "" {
			continue
		}
		content, err := os.ReadFile(s.path)
		if err != nil {
			return nil, nil, fmt.Errorf("page: font: %w", err)
		}
		format, ok := fontFormats[string(content[:min(4, len(content))])]
		if !ok {
			return nil, nil, fmt.Errorf("page: font: %s isn't a WOFF2, WOFF, TrueType or OpenType font", s.path)
		}
		sum := sha256.Sum256(content)
		hash := hex.EncodeToString(sum[:])
		name := "fonts/" + hash + format.extension
		files[name] = file{content: content, contentType: format.contentType, etag: `"` + hash + `"`}
		faces = append(faces, fontFace{URL: name, Weight: s.weight, Style: s.style})
	}
	return files, faces, nil
}

func loadFiles(dir string) (map[string]file, error) {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, fmt.Errorf("page: %w", err)
	}
	files := map[string]file{}
	err = filepath.WalkDir(root, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if strings.HasPrefix(entry.Name(), ".") {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		info, err := os.Stat(p)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		content, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		files[filepath.ToSlash(rel)] = file{
			content:     content,
			contentType: contentTypes[strings.ToLower(path.Ext(p))],
			etag:        `"` + hex.EncodeToString(sum[:]) + `"`,
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("page: %w", err)
	}
	return files, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Content-Security-Policy", contentSecurityPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.URL.Path == "/config.json" {
		header.Set("Content-Type", "application/json")
		header.Set("Cache-Control", "no-store")
		http.ServeContent(w, r, "config.json", time.Time{}, bytes.NewReader(h.config))
		return
	}

	name := strings.TrimPrefix(r.URL.Path, "/")
	if f, ok := h.fonts[name]; ok {
		header.Set("Content-Type", f.contentType)
		header.Set("Cache-Control", "public, max-age=31536000, immutable")
		header.Set("ETag", f.etag)
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(f.content))
		return
	}
	if name == "" {
		name = "index.html"
	}
	f, ok := h.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if f.contentType != "" {
		header.Set("Content-Type", f.contentType)
	}
	header.Set("Cache-Control", "no-cache")
	header.Set("ETag", f.etag)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(f.content))
}
