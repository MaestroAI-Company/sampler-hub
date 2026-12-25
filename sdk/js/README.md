# @maestroai/sampler-client

Web/WASM client SDK for [Sampler Hub](https://maestroai.company/docs/developers/quickstart).

## Build

Requires Rust with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` matching `Cargo.lock`:

```bash
npm run build
```

## Usage

```ts
import init, { WebHubClient } from "@maestroai/sampler-client";

await init();

const key = crypto.getRandomValues(new Uint8Array(32));
const client = new WebHubClient(key);

const { hub, scopes } = await client.pairV2WithCode(
  "ABCD-EFGH",
  "My Web App",
  "client",
  "com.example.webapp",
  ["providers", "app"],
  null,
);

const status = await client.status(hub);
console.log("Granted scopes:", scopes);
console.log("Hub protocols:", status.protocols);
```

The trailing `icon` argument to `pairV2WithCode` is optional (`null` or an inline PNG/WebP data URI, `<= 16 KiB`).

## Browser Authorize

```ts
import { authorizeWithPopup, deriveAppKey } from "@maestroai/sampler-client/authorize";

const result = await authorizeWithPopup({
  name: "My Web App",
  appId: "com.example.webapp",
  scopes: ["providers", "app"],
  deviceId: client.deviceId(),
});

if (result.profile?.key && result.profile.keyScope === "master") {
  const appKey = await deriveAppKey(result.profile.key, "com.example.webapp");
  console.log("Derived app key:", appKey);
}
```

Pass an optional `icon` (inline PNG/WebP data URI, `<= 16 KiB`) to `authorizeWithPopup` to display your app icon in the authorization prompt.
