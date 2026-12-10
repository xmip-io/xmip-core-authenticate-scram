//! The client's side of one SCRAM exchange: its first message, its proof
//! once the server answered, and its check of the server's signature.
//!
//! A client refuses fewer iterations than [`LEAST_ITERATIONS`], as Kafka's
//! does, so a server it never verified cannot ask for a password hashed so
//! weakly that the proof gives it away.

use authenticate::AuthenticateError;
use authenticate::store::{client_key, salted_password_under, server_key};
use codec::digest::Sha;

use crate::message::{GS2_HEADER, ServerFinal, ServerFirst, escape};
use crate::{auth_message, mechanism_name, proof, signature};

/// The fewest iterations a client hashes its password with: RFC 7677
/// section 4's, and the least a Kafka broker stores.
pub const LEAST_ITERATIONS: u32 = 4096;

/// The base 64 of [`GS2_HEADER`], which a client-final-message carries as
/// its channel binding.
const BINDING: &str = "biws";

/// The client's side of one SCRAM exchange.
pub struct Client {
    sha: Sha,
    user: String,
    password: String,
    nonce: String,
    /// The `ServerSignature` a server that knew the verifier sends, once
    /// the proof is made.
    expected: Option<Vec<u8>>,
}

impl std::fmt::Debug for Client {
    /// The mechanism and the user alone: a password is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("mechanism", &mechanism_name(self.sha))
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// `user` proving `password` by `sha`, under a nonce of 24 bytes from
    /// the operating system's random source.
    #[must_use]
    pub fn new(sha: Sha, user: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            sha,
            user: user.into(),
            password: password.into(),
            nonce: codec::base64::encode(&codec::random::array::<24>()),
            expected: None,
        }
    }

    /// Under `nonce` rather than a random one: the published exchanges'.
    #[must_use]
    pub fn with_nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = nonce.into();
        self
    }

    /// The hash it proves by.
    #[must_use]
    pub const fn sha(&self) -> Sha {
        self.sha
    }

    /// The client-first-message without its GS2 header.
    fn bare(&self) -> String {
        format!("n={},r={}", escape(&self.user), self.nonce)
    }

    /// The client-first-message: `n,,n=<user>,r=<nonce>`.
    #[must_use]
    pub fn first(&self) -> String {
        format!("{GS2_HEADER}{}", self.bare())
    }

    /// The client-final-message answering `server_first`, the proof
    /// computed and the server's signature to expect kept.
    ///
    /// # Errors
    ///
    /// The server-first-message does not read, its nonce does not extend
    /// this client's, or it asks for fewer than [`LEAST_ITERATIONS`].
    pub fn last(&mut self, server_first: &str) -> Result<String, AuthenticateError> {
        let read = ServerFirst::parse(server_first)?;
        if !read.nonce.starts_with(&self.nonce) || read.nonce.len() == self.nonce.len() {
            return Err(AuthenticateError::new(
                "the SCRAM server's nonce does not extend the one the client sent",
            ));
        }
        if read.iterations < LEAST_ITERATIONS {
            return Err(AuthenticateError::new(format!(
                "the SCRAM server asks for {} iterations, fewer than the {LEAST_ITERATIONS} \
                 Xmip hashes a password with at least",
                read.iterations
            )));
        }
        let sha = self.sha;
        let salted =
            salted_password_under(sha, self.password.as_bytes(), &read.salt, read.iterations);
        let without_proof = format!("c={BINDING},r={}", read.nonce);
        let said = auth_message(&self.bare(), server_first, &without_proof);
        let proven = proof(sha, &client_key(sha, &salted), &said);
        self.expected = Some(signature(sha, &server_key(sha, &salted), &said));
        Ok(format!(
            "{without_proof},p={}",
            codec::base64::encode(&proven)
        ))
    }

    /// Whether `server_final` proves the server knew the verifier: its
    /// signature the one this client computed, compared in constant time.
    ///
    /// # Errors
    ///
    /// Before [`Client::last`], where the server sent an error, or where its
    /// signature is not the one computed: a server that never knew the
    /// password, whatever it says.
    pub fn verify(&self, server_final: &str) -> Result<(), AuthenticateError> {
        let expected = self.expected.as_deref().ok_or_else(|| {
            AuthenticateError::new("a SCRAM server-final-message before the client's proof")
        })?;
        match ServerFinal::parse(server_final)? {
            ServerFinal::Error(error) => Err(AuthenticateError::new(format!(
                "the SCRAM server refused the proof: {error}"
            ))),
            ServerFinal::Verifier(signature)
                if codec::constant_time::equal(&signature, expected) =>
            {
                Ok(())
            }
            ServerFinal::Verifier(_) => Err(AuthenticateError::new(
                "the SCRAM server's signature is not the one the password makes: it does not \
                 know the password",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::published::EXCHANGES;

    #[test]
    fn the_client_computes_the_published_exchanges_and_checks_their_signatures() {
        for exchange in EXCHANGES {
            let mechanism = mechanism_name(exchange.sha);
            let mut client = Client::new(exchange.sha, "user", "pencil").with_nonce(exchange.nonce);
            assert_eq!(client.first(), format!("n,,n=user,r={}", exchange.nonce));
            assert!(
                client.verify(exchange.server_final).is_err(),
                "{mechanism}: early"
            );
            let last = client
                .last(exchange.server_first)
                .expect("the published server-first-message should be answered");
            assert_eq!(last, exchange.client_final, "{mechanism}");
            client
                .verify(exchange.server_final)
                .expect("the published server signature should verify");
        }
    }

    #[test]
    fn a_server_that_does_not_know_the_password_or_asks_too_little_is_refused() {
        let exchange = &EXCHANGES[1];
        let mut client = Client::new(Sha::Sha256, "user", "pen").with_nonce(exchange.nonce);
        client
            .last(exchange.server_first)
            .expect("the server-first-message should be answered");
        let forged = client
            .verify(exchange.server_final)
            .expect_err("a server that does not know the password should be refused");
        assert!(
            forged.message.contains("does not know the password"),
            "{forged}"
        );
        let refused = client
            .verify("e=invalid-proof")
            .expect_err("a server's error should be refused");
        assert!(refused.message.contains("invalid-proof"), "{refused}");

        let weak = "r=rOprNGfwEbeRWgbNEkqOserver,s=QSXCR+Q6sek8bf92,i=4095";
        let mut client = Client::new(Sha::Sha256, "user", "pencil").with_nonce(exchange.nonce);
        assert!(
            client
                .last(weak)
                .expect_err("too few iterations should be refused")
                .message
                .contains("4095 iterations")
        );
        let foreign = "r=another,s=QSXCR+Q6sek8bf92,i=4096";
        assert!(
            client
                .last(foreign)
                .expect_err("a nonce that does not extend the client's should be refused")
                .message
                .contains("nonce")
        );
        let echoed = format!("r={},s=QSXCR+Q6sek8bf92,i=4096", exchange.nonce);
        assert!(client.last(&echoed).is_err(), "the client's nonce alone");
    }

    #[test]
    fn a_name_is_escaped_and_a_password_never_printed() {
        let client = Client::new(Sha::Sha512, "a,b=c", "pencil");
        assert!(client.first().starts_with("n,,n=a=2Cb=3Dc,r="));
        let printed = format!("{client:?}");
        assert!(printed.contains("SCRAM-SHA-512") && !printed.contains("pencil"));
        assert_eq!(client.sha(), Sha::Sha512);
        assert_ne!(
            Client::new(Sha::Sha256, "u", "p").first(),
            Client::new(Sha::Sha256, "u", "p").first(),
            "a nonce of its own each time"
        );
    }
}
