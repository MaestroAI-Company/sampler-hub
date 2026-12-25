## Passkey sign-in

Profiles can now register WebAuthn passkeys and use them to pair and unlock a new device without typing a pairing code or password (when the authenticator supports PRF; otherwise the profile password is used as a fallback). Hub admins can enable or disable passkey sign-in per hub in settings.

Update Opera to register and sign in with passkeys across web, desktop, Android, and iOS.

## Reliability fixes

- Fixed a lock held across QUIC connection handshakes in the client that could stall concurrent requests when a peer took time to respond.
- Added CBOR attestation parsing in the client so mobile passkey authenticators that return `attestationObject` without a separate SPKI key register cleanly.
