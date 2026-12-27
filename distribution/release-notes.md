## Beta update channel

- **Beta channel setting (`beta_channel`)**: standalone hubs can now opt into prerelease updates (`vX.Y.Z-beta.N`) from Opera's Sampler preferences, with immediate re-checking when toggled.
- **Prerelease version ordering & tagging**: release builds embed their tag version (`0.20.0-beta.2`) and compare `-beta.N` versions numerically against GitHub releases.

## Third-party developer protocol (`sampler/pair/2`)

- **Scoped pairing (`sampler/pair/2`)**: third-party apps can request only the scopes they need (`providers`, `mcp_use`, `app`, `sync`, `secrets`, `mcp`). Approving via Opera (`AdminRequest::PairApprove`) or `sampler-hub pair` automatically binds the client to the approving profile, and `admin` is blocked for `kind = "client"`.
- **Browser authorization (`AuthorizeDevice`)**: Opera's `/authorize` consent screen can now authorize clients directly over `sampler/admin/1` with no extra HTTP port exposed on the hub.
- **Isolated `app` scope**: `app:<app_id>:*` collections enforce a 1 MiB plaintext record limit (accounting for AEAD/base64 overhead), a 50 MiB total quota per `(profile, app_id)` with in-place updates and tombstone-only deletes always allowed, and an HKDF-derived `app_key` so app-only clients never receive the master profile key.
- **Validated inline app icons**: `pair/2` and `AuthorizeDevice` accept optional PNG/WebP base64 data URIs up to 16 KiB (magic-byte validated; SVG and remote URLs are stripped).
- **Subdomain passkeys**: WebAuthn `origin_matches_rp` now accepts HTTPS subdomains of the relying party ID, enabling shared passkeys across `chat.maestroai.company` and `beta.chat.maestroai.company`.
- **Public SDKs (MPL-2.0)**: `sampler-hub-proto` and `sampler-hub-client` are now licensed under MPL-2.0 with crates.io metadata, plus `@maestroai/sampler-client` (`sdk/js`) and `sampler-client` (`sdk/python`, including the `opera_cli.py` coding assistant).

## Docker & self-hosting

- Added a multi-arch `Dockerfile`, Compose stack (CPU, NVIDIA, AMD, Vulkan), Caddy and iroh-relay configs, and GHCR publishing (`ghcr.io/maestroai-company/sampler-hub:0.20.0-beta.2`).

Opera `1.2.0` beta builds can pin `v0.20.0-beta.2` directly; re-pin to `v0.20.0` once it reaches stable.
