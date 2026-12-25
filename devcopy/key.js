// shelloe-dev-key: a fake security key, for the development copy alone. It
// stands in for navigator.credentials.get, and signs as a hardware security
// key does once its "touch" control is clicked, or by itself with ?touch=auto
// in the page's address. Its private key is in shelloe-dev-key.json, next to
// this script, for anyone who can open the page.
(() => {
  const touchesItself = new URLSearchParams(location.search).get("touch") === "auto";

  /** @type {Promise<{ rpID: string, privateKey: string }>} */
  const keyLoaded = fetch("shelloe-dev-key.json").then((response) => response.json());
  let signatures = 0;

  /**
   * touch waits for a click on the control, which is there only until then.
   * @param {AbortSignal | undefined} signal
   * @returns {Promise<void>}
   */
  function touch(signal) {
    return new Promise((resolve, reject) => {
      const control = document.createElement("button");
      control.id = "shelloe-dev-key";
      control.textContent = "touch the fake security key";
      control.style.cssText =
        "position: fixed; right: 1rem; bottom: 1rem; z-index: 20; font: 15px system-ui, sans-serif";
      // A hand on a security key doesn't take the focus from the page.
      control.addEventListener("mousedown", (event) => event.preventDefault());
      control.addEventListener("click", () => {
        signal?.removeEventListener("abort", abort);
        control.remove();
        resolve();
      });
      function abort() {
        control.remove();
        reject(signal?.reason);
      }
      signal?.addEventListener("abort", abort, { once: true });
      document.body.append(control);
    });
  }

  /** @param {BufferSource} source */
  function base64url(source) {
    const bytes = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    return btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", "");
  }

  /**
   * derInteger returns a big-endian number as an ASN.1 INTEGER.
   * @param {Uint8Array} bytes
   */
  function derInteger(bytes) {
    const start = bytes.findIndex((byte) => byte !== 0);
    const digits = [...bytes.subarray(start)];
    // Without a leading zero, it would be negative.
    if ((digits[0] ?? 0) >= 0x80) {
      digits.unshift(0);
    }
    return [0x02, digits.length, ...digits];
  }

  /**
   * sign returns what a security key returns for challenge.
   * @param {string} rpID
   * @param {string} privateKey
   * @param {BufferSource} challenge
   */
  async function sign(rpID, privateKey, challenge) {
    const encoder = new TextEncoder();
    /** @param {Uint8Array<ArrayBuffer>} bytes */
    const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

    const clientDataJSON = encoder.encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: base64url(challenge),
        origin: location.origin,
        crossOrigin: false,
      }),
    );

    signatures++;
    const authenticatorData = new Uint8Array(37);
    authenticatorData.set(await sha256(encoder.encode(rpID)));
    authenticatorData[32] = 0x05; // the user is present and verified
    new DataView(authenticatorData.buffer).setUint32(33, signatures);

    const algorithm = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
    const pkcs8 = Uint8Array.from(atob(privateKey), (char) => char.charCodeAt(0));
    const key = await crypto.subtle.importKey("pkcs8", pkcs8, algorithm, false, ["sign"]);
    const signed = new Uint8Array([...authenticatorData, ...(await sha256(clientDataJSON))]);
    const signature = new Uint8Array(await crypto.subtle.sign(algorithm, key, signed));
    const integers = [...derInteger(signature.subarray(0, 32)), ...derInteger(signature.subarray(32))];
    return {
      authenticatorData: authenticatorData.buffer,
      clientDataJSON: clientDataJSON.buffer,
      signature: new Uint8Array([0x30, integers.length, ...integers]).buffer,
    };
  }

  navigator.credentials.get = async (options) => {
    const { publicKey, signal } = options ?? {};
    if (publicKey === undefined) {
      throw new DOMException("The fake security key only does WebAuthn.", "NotSupportedError");
    }
    const { rpID, privateKey } = await keyLoaded;
    if (publicKey.rpId !== rpID || location.hostname !== rpID) {
      throw new DOMException(`The fake security key is for the site ${rpID}.`, "SecurityError");
    }
    signal?.throwIfAborted();
    if (!touchesItself) {
      await touch(signal);
    }
    const response = await sign(rpID, privateKey, publicKey.challenge);
    return /** @type {PublicKeyCredential} */ (/** @type {unknown} */ ({ type: "public-key", response }));
  };
})();
