// What the page's scripts use but don't define: Go's wasm_exec.js, the client
// in cmd/shelloe-wasm, the config.json that internal/page serves, and the
// internals of xterm.js that web/term.mjs reads.

declare class Go {
  importObject: WebAssembly.Imports;
  run(instance: WebAssembly.Instance): Promise<void>;
}

// Only what the page itself reads. The client reads the rest.
interface PageConfig {
  localhostURL?: string;
  font?: FontFile[];
}

interface FontFile {
  url: string;
  weight: string;
  style: string;
}

type SessionState = "signing-in" | "connected" | "signing" | "signed" | "ended";

interface Session {
  input(bytes: Uint8Array): void;
  resize(cols: number, rows: number): void;
}

declare const shelloe: {
  connect(options: {
    url: string;
    config: PageConfig;
    cols: number;
    rows: number;
    write(bytes: Uint8Array, done: () => void): void;
    status(state: SessionState, message: string): void;
    preferredKey?: string;
    loggedIn?(fingerprint: string): void;
  }): Session;
};

// The hyperlink (OSC 8) that a cell of the terminal holds. xterm.js doesn't
// publish these, so any version may change them.
interface XtermCellInternals {
  extended: { urlId: number };
}

interface XtermInternals {
  _core: {
    _oscLinkService: {
      getLinkData(urlId: number | undefined): { uri: string } | undefined;
    };
  };
}
