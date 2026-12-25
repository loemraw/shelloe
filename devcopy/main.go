// Command devcopy runs the development copy of shelloe, inside the container
// that ./dev up starts: an sshd, and the shelloe program. Its page is the
// built one with a fake security key, shelloe-dev-key, added to it.
//
//	devcopy serve            runs the copy, once it's told where the browser finds it
//	devcopy start <origin>   tells it, and returns once the copy answers
package main

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/loemraw/shelloe/internal/securitykey/securitykeytest"
	"github.com/loemraw/shelloe/internal/sshdtest"
)

const (
	dir           = "/tmp/devcopy"
	originFile    = dir + "/origin" // ./dev reads it too
	listenAddress = ":8080"         // the port that ./dev publishes
	pageURL       = "http://127.0.0.1:8080/"
	sshdAddress   = "127.0.0.1:2222"

	rpID    = "localhost"
	keyType = "sk-ecdsa-sha2-nistp256@openssh.com"

	startTimeout = 30 * time.Second
)

//go:embed key.js
var keyScript []byte

func main() {
	log.SetFlags(0)
	log.SetPrefix("devcopy: ")
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "serve":
		err = serve()
	case len(os.Args) == 3 && os.Args[1] == "start":
		err = start(os.Args[2])
	default:
		err = errors.New("usage: devcopy serve | devcopy start <origin>")
	}
	if err != nil {
		log.Fatal(err)
	}
}

// start gives serve the page's origin, and waits until the copy answers. If
// serve gives up first, the container stops, and start with it.
func start(origin string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// Renamed into place, so that serve never reads half of it.
	if err := os.WriteFile(originFile+".new", []byte(origin), 0o644); err != nil {
		return err
	}
	if err := os.Rename(originFile+".new", originFile); err != nil {
		return err
	}
	deadline := time.Now().Add(startTimeout)
	for {
		err := answers()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the copy didn't answer within %v: %w", startTimeout, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// answers returns nil if sshd and shelloe answer.
func answers() error {
	conn, err := net.Dial("tcp", sshdAddress)
	if err != nil {
		return err
	}
	conn.Close()
	response, err := http.Get(pageURL)
	if err != nil {
		return err
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", pageURL, response.Status)
	}
	return nil
}

// serve runs sshd and shelloe, with a new security key and host key, until one of them exits.
func serve() error {
	origin, err := waitForOrigin()
	if err != nil {
		return err
	}
	key, err := securitykeytest.New(rpID, origin)
	if err != nil {
		return err
	}
	keyLine := key.AuthorizedKey(keyType, "shelloe-dev-key")
	sshdConfig, hostKey, err := sshdtest.Configure(dir, sshdAddress, keyLine)
	if err != nil {
		return err
	}
	keyFile, hostKeyFile := filepath.Join(dir, "keys.pub"), filepath.Join(dir, "host.pub")
	if err := os.WriteFile(keyFile, keyLine, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(hostKeyFile, ssh.MarshalAuthorizedKey(hostKey), 0o644); err != nil {
		return err
	}
	web := filepath.Join(dir, "web")
	if err := writePage(web, key); err != nil {
		return fmt.Errorf("writing the page: %w", err)
	}
	shellUser, err := user.Current()
	if err != nil {
		return err
	}

	exited := make(chan error)
	run := func(program string, args ...string) {
		cmd := exec.Command(program, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		err := cmd.Run()
		if err == nil {
			err = errors.New("exit status 0")
		}
		exited <- fmt.Errorf("%s stopped: %w", program, err)
	}
	go run(os.Getenv("SHELLOE_SSHD"), "-D", "-e", "-f", sshdConfig)
	go run(os.Getenv("SHELLOE_BIN"), "-listen", listenAddress, "-target", sshdAddress, "-origin", origin,
		"-web", web, "-user", shellUser.Username, "-key", keyFile, "-host-key", hostKeyFile)
	return <-exited
}

// waitForOrigin waits until start has given the page's origin, and returns it.
func waitForOrigin() (string, error) {
	for {
		origin, err := os.ReadFile(originFile)
		if !errors.Is(err, fs.ErrNotExist) {
			return string(origin), err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// writePage writes into web the built page, with the fake security key added to it.
func writePage(web string, key *securitykeytest.Authenticator) error {
	if err := os.CopyFS(web, os.DirFS(os.Getenv("SHELLOE_WEB"))); err != nil {
		return err
	}

	indexFile := filepath.Join(web, "index.html")
	index, err := os.ReadFile(indexFile)
	if err != nil {
		return err
	}
	head := []byte("<head>\n")
	if !bytes.Contains(index, head) {
		return errors.New("index.html has no line that's <head>, to add the fake security key after")
	}
	// First in the page, so that it's there before the client asks for a signature.
	index = bytes.Replace(index, head, append(head, `<script src="shelloe-dev-key.js"></script>`+"\n"...), 1)
	if err := os.WriteFile(indexFile, index, 0o644); err != nil {
		return err
	}

	privateKey, err := x509.MarshalPKCS8PrivateKey(key.PrivateKey())
	if err != nil {
		return err
	}
	keyJSON, err := json.Marshal(map[string]any{"name": "shelloe-dev-key", "rpID": rpID, "privateKey": privateKey})
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(web, "shelloe-dev-key.json"), keyJSON, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(web, "shelloe-dev-key.js"), keyScript, 0o644)
}
