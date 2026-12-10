#![forbid(unsafe_code)]
// A Party's bytes and text are read here: every offset, length and index is
// checked and refused when it does not fit, never wrapped or a panic.
#![warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

//! Authenticate by SCRAM-SHA-256 or SCRAM-SHA-512, both sides: the client
//! that proves a password it holds, and the server that checks a proof
//! against the capability's stored verifiers.
//!
//! RFC 5802 with RFC 7677's hash, and SHA-512 as Kafka offers it — what
//! Kafka, `PostgreSQL` and XMPP speak. Four messages ([`message`]), and the
//! password is in none of them. The client opens with its name and a nonce;
//! the server answers with both nonces, the salt and the iteration count;
//! the client proves it knows the password with a `ClientProof` over
//! everything said so far, and the server proves it knew the verifier with
//! a `ServerSignature`, which the client checks before it trusts the
//! connection ([`Client::verify`]).
//!
//! ```text
//! lib.rs          the mechanisms' names, the AuthMessage, and the proof
//!                 and signature both sides compute over it
//! client.rs       the client's side of one exchange
//! server.rs       the server's side, against the CredentialStore
//! message.rs      the four messages read and written, names escaped
//! present.rs      outward: the client presenting a Party's password
//!                 (authenticate::present)
//! admit.rs        inward: a far end's login, its claim for the gates
//!                 (authenticate::admit)
//! ```
//!
//! **One mechanism, both sides, one module.** A client computes a proof
//! with the keys a server checks it with — `SaltedPassword`, `ClientKey`
//! and `ServerKey`, derived where the store derives its verifiers
//! (`authenticate::store`) — so the two sides cannot disagree (the owner,
//! 2026-12-04: *Each authentication should be in its module aka repo*).
//! A protocol keeps only what frames the four messages, Kafka's
//! `SaslAuthenticate` say; until 2026-12-04 this crate spoke SHA-256 alone,
//! the server side only.
//!
//! Channel binding is neither offered nor asked for: TLS beneath carries
//! its own, and a client that requires it is refused saying so. `SASLprep`
//! is not applied; a username and a password are compared as they were
//! sent.

pub mod admit;
pub mod client;
pub mod message;
pub mod present;
pub mod server;

pub use admit::ScramInward;
pub use client::{Client, LEAST_ITERATIONS};
pub use codec::digest::Sha;
pub use message::{ClientFinal, ClientFirst, GS2_HEADER, ServerFinal, ServerFirst, escape};
pub use present::ScramPresenter;
pub use server::{MOST_OPEN, PROOF, ScramAuthenticator};

use xcore::{Assurance, IdentityClass, Layer, Mechanism};

/// The hashes this module speaks SCRAM by, as a server lists them: SHA-1,
/// RFC 5802's own, is computed for its published exchange and offered to
/// nobody.
pub const OFFERED: [Sha; 2] = [Sha::Sha256, Sha::Sha512];

/// The mechanism, declared here, by the module that implements it (ADR-0068,
/// amendment 2026-12-04): RFC 5802, Kafka's and `PostgreSQL`'s.
#[must_use]
pub fn mechanism() -> Mechanism {
    Mechanism::declare(
        env!("CARGO_PKG_NAME"),
        "scram",
        IdentityClass::SharedSecret,
        Layer::Transport,
        Assurance::Authenticates,
    )
}

/// The SASL mechanism's name for `sha`: `SCRAM-SHA-256`.
#[must_use]
pub fn mechanism_name(sha: Sha) -> String {
    format!("SCRAM-{}", sha.name())
}

/// The hash of the offered mechanism `name`, exactly as a server lists it.
#[must_use]
pub fn named(name: &str) -> Option<Sha> {
    let hash = name.strip_prefix("SCRAM-")?;
    OFFERED.into_iter().find(|sha| sha.name() == hash)
}

/// The `AuthMessage`: the client-first-message-bare, the
/// server-first-message and the client-final-message-without-proof, joined
/// by commas (RFC 5802 section 3).
#[must_use]
pub fn auth_message(client_first_bare: &str, server_first: &str, without_proof: &str) -> String {
    format!("{client_first_bare},{server_first},{without_proof}")
}

/// `ClientProof := ClientKey XOR HMAC(StoredKey, AuthMessage)`, the
/// `StoredKey` taken from `client_key`.
#[must_use]
pub fn proof(sha: Sha, client_key: &[u8], auth_message: &str) -> Vec<u8> {
    let stored_key = sha.digest(client_key);
    xor(client_key, &sha.hmac(&stored_key, auth_message.as_bytes()))
}

/// The `ClientKey` a `proof` was made with, as a server recovers it:
/// `ClientProof XOR HMAC(StoredKey, AuthMessage)`; `None` where the proof is
/// not the hash's length. Its digest is the `StoredKey` where the proof is
/// good.
#[must_use]
pub fn recovered(sha: Sha, stored_key: &[u8], auth_message: &str, proof: &[u8]) -> Option<Vec<u8>> {
    (proof.len() == sha.length())
        .then(|| xor(proof, &sha.hmac(stored_key, auth_message.as_bytes())))
}

/// `ServerSignature := HMAC(ServerKey, AuthMessage)`.
#[must_use]
pub fn signature(sha: Sha, server_key: &[u8], auth_message: &str) -> Vec<u8> {
    sha.hmac(server_key, auth_message.as_bytes())
}

/// `left` XOR `right`, byte by byte.
fn xor(left: &[u8], right: &[u8]) -> Vec<u8> {
    left.iter().zip(right).map(|(a, b)| a ^ b).collect()
}

#[cfg(test)]
pub(crate) mod published;

#[cfg(test)]
mod tests {
    use super::*;
    use authenticate::store::{client_key, salted_password_under, server_key};

    #[test]
    fn the_offered_mechanisms_are_named_as_a_server_lists_them() {
        let names: Vec<String> = OFFERED.into_iter().map(mechanism_name).collect();
        assert_eq!(names, ["SCRAM-SHA-256", "SCRAM-SHA-512"]);
        assert_eq!(named("SCRAM-SHA-512"), Some(Sha::Sha512));
        assert_eq!(named("SCRAM-SHA-1"), None, "offered to nobody");
        assert_eq!(named("SCRAM-SHA-384"), None);
    }

    #[test]
    fn a_server_checks_the_published_proofs_with_the_same_keys() {
        for exchange in published::EXCHANGES {
            let sha = exchange.sha;
            let first = ServerFirst::parse(exchange.server_first)
                .expect("the published server-first-message should read");
            let salted = salted_password_under(sha, b"pencil", &first.salt, first.iterations);
            let stored = sha.digest(&client_key(sha, &salted));
            let last = ClientFinal::parse(exchange.client_final)
                .expect("the published client-final-message should read");
            let bare = format!("n=user,r={}", exchange.nonce);
            let said = auth_message(&bare, exchange.server_first, &last.without_proof);
            let key = recovered(sha, &stored, &said, &last.proof)
                .expect("the published proof should be the hash's length");
            assert_eq!(sha.digest(&key), stored, "{}", sha.name());
            assert_eq!(proof(sha, &key, &said), last.proof, "{}", sha.name());
            let signed = signature(sha, &server_key(sha, &salted), &said);
            let expected = format!("v={}", codec::base64::encode(&signed));
            assert_eq!(expected, exchange.server_final);
            let short = last.proof.get(1..).unwrap_or_default();
            assert!(recovered(sha, &stored, &said, short).is_none());
        }
    }
}
