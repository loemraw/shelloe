import { openLink } from "./links.mjs";
import { openTerminal } from "./term.mjs";

// The page waits for the font at least until this many milliseconds after it started loading.
const fontDeadline = 1000;

// The fingerprint of the key that last logged in is stored under this name, so that the next login tries it first.
const keyStorageName = "shelloe.key";

const element = /** @type {HTMLElement} */ (document.getElementById("terminal"));
const overlay = /** @type {HTMLElement} */ (document.getElementById("overlay"));
const message = /** @type {HTMLElement} */ (document.getElementById("message"));
const reconnect = /** @type {HTMLElement} */ (document.getElementById("reconnect"));

/** @type {ReturnType<typeof openTerminal>} */
let terminal;
/** @type {PageConfig | undefined} */
let config;
/** @type {Session | undefined} */
let session;
let connectedBefore = false;

/** @param {string} text */
function show(text, withButton = false) {
  message.textContent = text;
  reconnect.hidden = !withButton;
  overlay.hidden = false;
  if (withButton) {
    reconnect.focus();
  }
}

function hide() {
  overlay.hidden = true;
}

/**
 * @param {SessionState} state
 * @param {string} text
 */
function status(state, text) {
  switch (state) {
    case "signing-in":
      show("Touch your security key to log in.");
      break;
    case "connected":
      hide();
      terminal.focus();
      break;
    case "signing":
      show("Touch your security key to sign.");
      break;
    case "signed":
      hide();
      break;
    case "ended":
      show(text, true);
      break;
  }
}

// storedKey returns the fingerprint of the key that last logged in, or
// undefined. Storage may be unavailable, and then the login tries the first key.
function storedKey() {
  try {
    return localStorage.getItem(keyStorageName) ?? undefined;
  } catch {
    return undefined;
  }
}

/**
 * storeKey stores the fingerprint of the key that logged in, unless storage is unavailable.
 * @param {string} fingerprint
 */
function storeKey(fingerprint) {
  try {
    localStorage.setItem(keyStorageName, fingerprint);
  } catch {}
}

function connect() {
  if (connectedBefore) {
    terminal.reset();
  }
  connectedBefore = true;
  session = shelloe.connect({
    url: new URL("ws", location.href).href,
    config: /** @type {PageConfig} */ (config),
    cols: terminal.cols,
    rows: terminal.rows,
    write: (bytes, done) => terminal.write(bytes, done),
    status,
    preferredKey: storedKey(),
    loggedIn: storeKey,
  });
}

reconnect.addEventListener("click", () => {
  reconnect.hidden = true;
  connect();
});

/**
 * loadFont starts loading the faces that config.json lists, and returns a
 * promise of them, which rejects if one fails to load.
 * @param {FontFile[]} faces
 */
function loadFont(faces = []) {
  return Promise.all(
    faces.map(({ url, weight, style }) => new FontFace("shelloe", `url(${url})`, { weight, style }).load()),
  );
}

/**
 * fontInTime waits for the font until fontDeadline at the latest. If every
 * face has loaded by then, it adds them to the document and returns their
 * family; otherwise it returns undefined.
 * @param {Promise<{ faces?: FontFace[], error?: unknown }>} fontLoaded
 */
async function fontInTime(fontLoaded) {
  const wait = fontDeadline - performance.now();
  const late = wait <= 0 ? Promise.resolve({}) : new Promise((resolve) => setTimeout(() => resolve({}), wait));
  const { faces, error } = await Promise.race([fontLoaded, late]);
  if (error !== undefined) {
    console.warn("Couldn't load the font:", error);
    return undefined;
  }
  if (faces === undefined || faces.length === 0) {
    return undefined;
  }
  for (const face of faces) {
    document.fonts.add(face);
  }
  return "shelloe";
}

/**
 * load starts the client, which sets globalThis.shelloe, and returns the
 * config and the font family to draw the terminal in, undefined for the
 * system's.
 * @returns {Promise<[PageConfig, string | undefined]>}
 */
async function load() {
  const go = new Go();
  /** @type {Promise<PageConfig>} */
  const configLoaded = fetch("config.json").then((response) => response.json());
  const fontLoaded = configLoaded
    .then((config) => loadFont(config.font))
    .then(
      (faces) => ({ faces }),
      (error) => ({ error }),
    );
  const [{ instance }, config] = await Promise.all([
    WebAssembly.instantiateStreaming(fetch("shelloe.wasm"), go.importObject),
    configLoaded,
  ]);
  const stopped = () => show("The shelloe client stopped. Reload the page.");
  go.run(instance).then(stopped, stopped);
  return [config, await fontInTime(fontLoaded)];
}

/** @type {string | undefined} */
let fontFamily;
try {
  [config, fontFamily] = await load();
} catch (err) {
  show(`Couldn't load shelloe: ${err}`);
}
if (config !== undefined) {
  terminal = openTerminal(element, fontFamily, (uri) => openLink(uri, config.localhostURL));
  terminal.onInput((bytes) => session?.input(bytes));
  terminal.onResize((cols, rows) => session?.resize(cols, rows));
  connect();
}
