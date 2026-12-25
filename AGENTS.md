# Working on shelloe

Work here follows the `software-factory` skill. The owner merges every change; nobody else does, however small it is.

## Commands

`./dev` runs everything in a container, so it needs only Docker. The `setup` part of the checks also needs git and curl. Go, Chrome and sshd needn't be on your machine, and may not work there.

- `./dev up` starts this checkout's development copy and prints its address: the real `shelloe` program and a real sshd, with a fake security key. Run it again after changing code; the address and the shell's home stay. Each checkout has its own copy, so several run at once.
- `./dev reset` does the same with the shell's home as it was at first. `./dev down` removes the copy.
- `./dev check` runs every check, as CI does. `./dev check <part>` runs one: `go`, `web` (the JavaScript), `e2e`, `acceptance` or `setup` (`./dev` itself). Logs, and pictures of the page from failed browser tests, are in `check-results/`.
- `./dev test <go test arguments>` runs chosen tests, like `./dev test -run TestPageOpens ./e2e`. Unlike `./dev check`, it lets tests skip.

At the address, click "touch the fake security key" at each prompt to log in or sign, or open the page with `?touch=auto`. The home has a git repository, a long log, wide characters, a file of links, and tmux with the mouse on.

## Boundaries

Tools enforce these:

- Only `web/term.mjs` imports xterm.js. Its version is in `scripts/vendor-xterm.json` alone.
- The server, `cmd/shelloe`, relays encrypted bytes and never logs in, so it can't depend on `internal/session` or `internal/keyagent`.
- Only tests and `devcopy/` use `securitykeytest` and `sshdtest`. Every file of the fake security key contains `shelloe-dev-key`, and none may be in `web/`, which ships.

## Tests

- `acceptance/` uses the running program as people do. The tests are the owner's.
- `e2e/` tests the page against a fake SSH server, for what a real one can't be made to do.
- Both open the page with `internal/browsertest`.

## What only the owner decides

The `owner` check fails a PR that touches the acceptance tests, what checks the code, or adds a way around a check, such as a skip or a lint suppression. It passes once the PR has the label `owner-approved`. **Never add that label yourself.** Agents push with the owner's account, so GitHub can't tell who added it. Ask the owner, and say in the PR why the change is needed.
