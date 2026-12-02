const keyType = "sk-ecdsa-sha2-nistp256@openssh.com";

const make = document.getElementById("make");
const message = document.getElementById("message");
const line = document.getElementById("line");
const copy = document.getElementById("copy");

// name returns the name that tells this key from the others the security key holds for the site.
function name() {
  const now = new Date();
  const two = (n) => String(n).padStart(2, "0");
  const date = `${now.getFullYear()}-${two(now.getMonth() + 1)}-${two(now.getDate())}`;
  return `shelloe, made ${date} ${two(now.getHours())}:${two(now.getMinutes())}:${two(now.getSeconds())}`;
}

// A Refusal is an error whose message is meant to be shown as it is.
class Refusal extends Error {}

// ssh returns an SSH string: the bytes, after their length as 4 bytes, big-endian.
function ssh(bytes) {
  const string = new Uint8Array(4 + bytes.length);
  new DataView(string.buffer).setUint32(0, bytes.length);
  string.set(bytes, 4);
  return string;
}

function concat(arrays) {
  const all = new Uint8Array(arrays.reduce((length, array) => length + array.length, 0));
  let offset = 0;
  for (const array of arrays) {
    all.set(array, offset);
    offset += array.length;
  }
  return all;
}

async function authorizedKey(credential) {
  if (credential.getClientExtensionResults().credProps?.rk === false) {
    throw new Refusal("The security key didn't keep the key, so a browser couldn't find it to log in.");
  }
  if (credential.response.getPublicKeyAlgorithm() !== -7) {
    throw new Refusal("The security key made a key of another kind than ECDSA P-256.");
  }
  const spki = credential.response.getPublicKey();
  const publicKey = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const point = new Uint8Array(await crypto.subtle.exportKey("raw", publicKey));
  const encoder = new TextEncoder();
  const blob = concat([
    ssh(encoder.encode(keyType)),
    ssh(encoder.encode("nistp256")),
    ssh(point),
    ssh(encoder.encode(location.hostname)),
  ]);
  return keyType + " " + btoa(String.fromCharCode(...blob));
}

async function makeKey() {
  make.disabled = true;
  try {
    if (!navigator.credentials) {
      throw new Refusal("The browser offers no security key here: serve the page over HTTPS or from localhost.");
    }
    message.textContent = "Touch your security key.";
    const userName = name();
    let credential;
    try {
      credential = await navigator.credentials.create({
        publicKey: {
          rp: { id: location.hostname, name: location.hostname },
          // Random, so that a new key never replaces one the security key
          // holds for this site: a credential with the same site and user id would.
          user: { id: crypto.getRandomValues(new Uint8Array(16)), name: userName, displayName: userName },
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: {
            authenticatorAttachment: "cross-platform",
            residentKey: "required",
            requireResidentKey: true,
            userVerification: "required",
          },
          hints: ["security-key"],
          attestation: "none",
          extensions: { credProps: true },
        },
      });
    } catch (err) {
      throw new Refusal(`The security key made no key: ${err.name}: ${err.message}`);
    }
    line.textContent = await authorizedKey(credential);
    line.hidden = false;
    copy.hidden = false;
    message.textContent = "";
  } catch (err) {
    message.textContent = err instanceof Refusal ? err.message : `Couldn't make the key: ${err}`;
  } finally {
    make.disabled = false;
  }
}

async function copyLine() {
  try {
    await navigator.clipboard.writeText(line.textContent);
  } catch (err) {
    message.textContent = `Couldn't copy the line: ${err}`;
  }
}

make.addEventListener("click", makeKey);
copy.addEventListener("click", copyLine);
