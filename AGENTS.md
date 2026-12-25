# Working on shelloe

Work here follows the `software-factory` skill. Without it, keep to these:

- The owner approves a spec before any code: what should be true, how it's tested, and what's left out.
- One agent builds it, a second writes the tests from the spec, and a third, who did neither, reviews both.
- The owner merges every change; nobody else does, however small it is.

## Commands

`./dev` runs everything in a container, so it needs only Docker. The `setup` part of the checks also needs git and curl. Go, Chrome and sshd needn't be on your machine, and may not work there.

- `./dev up` starts this checkout's development copy and prints its address: the real `shelloe` program and a real sshd, with a fake security key. Run it again after changing code; the address and the shell's home stay. Each checkout has its own copy, so several run at once.
- `./dev reset` does the same with the shell's home as it was at first. `./dev down` removes the copy.
- `./dev shots` saves a picture of the page in each of its states, such as `refused`, in a normal and a small window, in `shots/`. `./dev shots <state>` does one.
- `./dev check` runs every check but two workflows, which only GitHub runs: `nix`, which builds and checks the package, and `owner`, which checks your change. After a change to `go.mod`, the failed `nix` run prints the new `vendorHash`. `./dev check <part>` runs one: `go`, `web` (the page's files), `e2e`, `acceptance`, `shots` or `setup` (`./dev` itself, and the `owner` check). Logs, and pictures of the page, are in `check-results/`.
- `./dev test <go test arguments>` runs chosen tests, like `./dev test -run TestPageOpens ./e2e`. Unlike `./dev check`, it lets tests skip.

At the address, click "touch the fake security key" at each prompt to log in or sign, or open the page with `?touch=auto`. The home has a git repository, a long log, wide characters, a file of links, and tmux with the mouse on. In it, `ssh-keygen -Y sign -n file -f <(ssh-add -L) < notes/README.md` asks for a signature.

Without a browser, use the page from a throwaway test in `look/`. It can start shelloe and open the page as `look/look_test.go` does, click and type with `internal/browsertest`, and write `p.Picture()` to a file in `$SHELLOE_PICTURES`. `./dev test -run <its name> ./look` runs it, and leaves the pictures in `check-results/test/`. The security key there is Chrome's virtual one, which touches by itself. After `p.SetPresence(false)` it doesn't, and that request then waits for good: to go on, set it to true, reload the page and ask again.

## The look

`DESIGN.md` says what shelloe should look like. No check judges that: `shots` passes once every state is reached, even if nobody could read it. So take the pictures before a change to the page and after it, look at them, and judge them by `DESIGN.md`. `./dev shots` deletes the earlier ones, so copy those away first. The states are in `look/look_test.go`: a new one that people can meet gets its pictures there.

## Boundaries

Tools enforce these:

- Only `web/term.mjs` imports xterm.js. Its version is in `scripts/vendor-xterm.json` alone.
- Every color, size and font of the page is a variable at the top of `web/style.css`. Scripts read them from there.
- The server, `cmd/shelloe`, relays encrypted bytes and never logs in, so it can't depend on `internal/session` or `internal/keyagent`.
- Only tests and `devcopy/` use `securitykeytest` and `sshdtest`. Every file of the fake security key contains `shelloe-dev-key`, and none may be in `web/`, which ships.

## Tests

- `acceptance/` uses the running program as people do. The tests are the owner's.
- `e2e/` tests the page against a fake SSH server, for what a real one can't be made to do.
- `look/` takes the pictures for `./dev shots`.
- All three open the page with `internal/browsertest`.
- Unit tests are next to the code. `./dev check` runs none for the browser's client, `cmd/shelloe-wasm`: test it in `e2e/`, or move the logic into `internal/`.

## What only the owner decides

The `owner` check fails a PR that touches any of these:

- the acceptance tests, and what they're made of: `internal/browsertest`, `internal/sshdtest` and `securitykeytest`
- how shelloe should look, and the pictures that show it: `DESIGN.md` and `look/`
- what checks the code: the CI workflows, `./dev check` and what it runs, and the tools' configuration
- a Nix file, beyond `vendorHash`, since any other line can change which tests `nix build` runs

It also fails one that adds a way around a check, such as a skip, a lint suppression or the type `any`.

It passes once the PR has the label `owner-approved`. A push takes the label off, so get the PR finished before asking for it. **Never add that label yourself.** Agents push with the owner's account, so GitHub can't tell who added it. Ask the owner, and say in the PR why the change is needed.
