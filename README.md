# xmip-core-authenticate-scram

Authenticate by SCRAM-SHA-256 or SCRAM-SHA-512, both sides. A technology of [xmip-core-authenticate](https://github.com/IlleNilsson/xmip-core-authenticate).

- **Outward**, `Client` proves a password Xmip holds: its first message, its proof once the server answered, and its check of the server's signature, refusing a server that asks for fewer than 4096 iterations or does not know the password.
- **Inward**, `ScramAuthenticator` runs the RFC 5802 exchange on the server side against the capability's stored verifiers, the SHA-512 one enrolled beside the SHA-256 one (`CredentialStore::insert_under`).

The four messages are read and written here (`message`), and the proof and signature over the `AuthMessage` are computed here from the keys the capability's store derives a verifier with (`authenticate::store`), so the two sides cannot disagree. The mechanism's both directions live in this one module (the owner, 2026-12-04: *Each authentication should be in its module aka repo*); a protocol keeps only what frames the messages, Kafka's `SaslAuthenticate` say. Until 2026-12-04 this crate spoke SHA-256 alone, the server side only.

Channel binding is neither offered nor asked for, and `SASLprep` is not applied.

The mechanism, `scram`, is declared here (`mechanism()`), by the module that implements it; until 2026-12-04 xmip-core declared it (ADR-0068, amendment 2026-12-04).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`IlleNilsson/.github@v1`.
