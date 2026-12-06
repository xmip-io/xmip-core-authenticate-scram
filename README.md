# xmip-core-authenticate-scram

Authenticate by SCRAM-SHA-256 or SCRAM-SHA-512 (Salted Challenge Response Authentication Mechanism, RFC 5802 and RFC 7677), both sides. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `ScramAuthenticator` runs the exchange on the server side against the capability's stored verifiers, the SHA-512 one enrolled beside the SHA-256 one (`CredentialStore::insert_under`). `ScramInward` is the side a far end steps a client through (`authenticate::admit`): the server-first-message, then the client's proof as a `scram` claim for the gates, and the server-final-message once they passed it, so the client can tell the node knew the verifier.
- **Outward**, `ScramPresenter` presents a `scram` identity, its value the user and its secret the password, in SASL as `SCRAM-SHA-512` or `SCRAM-SHA-256` (ADR-0019 clause 3), through `Client`: its first message, its proof once the server answered, and its check of the server's signature. A server that asks for fewer than 4096 iterations, or whose signature shows it does not know the password, is refused. SCRAM never says the password, so it is presented on any channel.

The four messages are read and written here (`message`), and the proof and signature over the `AuthMessage` are computed here from the keys the capability's store derives a verifier with (`authenticate::store`), so the two sides cannot disagree. A protocol keeps only what frames the messages, Kafka's `SaslAuthenticate` say (the owner, 2026-12-04: *Each authentication should be in its module aka repo*).

Not built: channel binding is neither offered nor asked for, and `SASLprep` is not applied.

The module declares its mechanism, `scram` (`mechanism()`; ADR-0068, amendment 2026-12-04). `xmip-service` links the presenter, behind `authenticate-scram`, which the Kafka and Redpanda transports bring, and not the authenticator for a Receive Location (open problem 33).

## Verification

The tests hold both sides to RFC 5802's and RFC 7677's published exchanges (`published`). The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
