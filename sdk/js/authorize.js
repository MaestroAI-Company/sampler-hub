const DEFAULT_OPERA_URL = "https://chat.maestroai.company";

function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function requireNonEmptyString(value, field) {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${field} is required`);
  }
}

export function buildAuthorizeUrl({
  operaUrl = DEFAULT_OPERA_URL,
  name,
  kind = "client",
  appId = null,
  scopes,
  deviceId,
  origin,
  state,
  icon = null,
}) {
  requireNonEmptyString(operaUrl, "operaUrl");
  new URL(operaUrl);
  requireNonEmptyString(name, "name");
  requireNonEmptyString(deviceId, "deviceId");
  requireNonEmptyString(origin, "origin");
  requireNonEmptyString(state, "state");

  const payload = {
    name,
    kind,
    appId,
    scopes: Array.isArray(scopes) ? scopes : [],
    deviceId,
    origin,
    state,
  };
  if (icon) {
    payload.icon = icon;
  }
  const encoded = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  return `${operaUrl.replace(/\/+$/, "")}/authorize#${encoded}`;
}

export async function authorizeWithPopup({
  operaUrl = DEFAULT_OPERA_URL,
  name,
  kind = "client",
  appId = null,
  scopes,
  deviceId,
  timeoutMs = 180000,
  icon = null,
}) {
  const nonce = new Uint8Array(16);
  globalThis.crypto.getRandomValues(nonce);
  const state = bytesToBase64Url(nonce);
  const expectedOrigin = new URL(operaUrl).origin;
  const allowedOrigins = new Set([expectedOrigin]);
  if (expectedOrigin === "https://chat.maestroai.company") {
    allowedOrigins.add("https://beta.chat.maestroai.company");
  } else if (expectedOrigin === "https://beta.chat.maestroai.company") {
    allowedOrigins.add("https://chat.maestroai.company");
  }
  const origin = window.location.origin;

  const url = buildAuthorizeUrl({
    operaUrl,
    name,
    kind,
    appId,
    scopes,
    deviceId,
    origin,
    state,
    icon,
  });

  const popup = window.open(url, "sampler-authorize", "width=520,height=720");
  if (!popup) {
    throw new Error("popup blocked");
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let timeoutId = null;
    let closePollId = null;
    let graceTimerId = null;

    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      if (timeoutId !== null) {
        clearTimeout(timeoutId);
        timeoutId = null;
      }
      if (closePollId !== null) {
        clearInterval(closePollId);
        closePollId = null;
      }
      if (graceTimerId !== null) {
        clearTimeout(graceTimerId);
        graceTimerId = null;
      }
    };

    const finishResolve = (value) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };

    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const onMessage = (event) => {
      if (!allowedOrigins.has(event.origin)) return;
      if (!event.data || event.data.type !== "sampler-authorize") return;
      if (event.data.state !== state) return;

      if (event.data.ok) {
        finishResolve({
          hub: event.data.hub,
          scopes: event.data.scopes ?? [],
          profile: event.data.profile ?? null,
          mode: event.data.mode ?? "authorized",
          link: event.data.link ?? null,
        });
      } else {
        finishReject(new Error(event.data.error || "authorization refused"));
      }
    };

    window.addEventListener("message", onMessage);

    timeoutId = setTimeout(() => {
      try {
        if (!popup.closed) popup.close();
      } catch {}
      finishReject(new Error("authorization timed out"));
    }, timeoutMs);

    //allow grace window for postmessage delivery
    closePollId = setInterval(() => {
      let closed = false;
      try {
        closed = Boolean(popup.closed);
      } catch {}
      if (closed && graceTimerId === null) {
        graceTimerId = setTimeout(() => {
          finishReject(new Error("authorization cancelled"));
        }, 1500);
      }
    }, 500);
  });
}

export async function deriveAppKey(masterKeyB64, appId) {
  requireNonEmptyString(masterKeyB64, "masterKeyB64");
  requireNonEmptyString(appId, "appId");

  const masterBytes = base64ToBytes(masterKeyB64);
  if (masterBytes.length !== 32) {
    throw new Error("masterKeyB64 must decode to 32 bytes");
  }

  const subtle = globalThis.crypto.subtle;
  const baseKey = await subtle.importKey("raw", masterBytes, "HKDF", false, ["deriveBits"]);
  const info = new TextEncoder().encode(`opera-app-key-1\0${appId}`);
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(0),
      info,
    },
    baseKey,
    256,
  );
  return bytesToBase64(new Uint8Array(bits));
}
