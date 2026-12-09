//! The outward side: a password Xmip holds proved to the far side by SCRAM
//! (ADR-0019 clause 3, amendment 2026-12-04), in this module, which checks
//! a proof inward.
//!
//! The exchange takes three steps: the client-first-message, the
//! client-final-message answering the server-first-message, and the check of
//! the server-final-message, after which nothing more goes ([`Step::Done`]).
//! A far side whose signature is not the one the password makes is refused
//! in words, so a connection is never trusted to a server that did not know
//! the verifier. The protocol frames the messages, Kafka's
//! `SaslAuthenticate` say.

use authenticate::AuthenticateError;
use authenticate::present::{Channel, Exchange, Form, Frame, Identity, Presenter, Said, Step};
use codec::digest::Sha;
use xcore::{Mechanism, SecretKind};

use crate::client::Client;

/// SCRAM-SHA-512, Kafka's stronger.
pub const SHA_512: Form = Form::new(Frame::Sasl, "SCRAM-SHA-512");

/// SCRAM-SHA-256 (RFC 7677).
pub const SHA_256: Form = Form::new(Frame::Sasl, "SCRAM-SHA-256");

/// A Party's `scram` identity, its value the user and its secret the
/// password, proved by SCRAM.
#[derive(Clone, Copy, Debug, Default)]
pub struct ScramPresenter;

impl Presenter for ScramPresenter {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn forms(&self) -> &'static [Form] {
        &[SHA_512, SHA_256]
    }

    /// On any channel: SCRAM never says the password, and the server's
    /// signature is checked whatever protects the connection.
    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        let sha = match form {
            SHA_512 => Sha::Sha512,
            SHA_256 => Sha::Sha256,
            _ => return Err(authenticate::present::unpresented(&self.mechanism(), form)),
        };
        let password = identity.held(SecretKind::Password, "scram")?;
        if identity.value.is_empty() {
            return Err(AuthenticateError::new(format!(
                "SCRAM proves a password for a user, and the secret '{}' is presented for none",
                identity.secret.name()
            )));
        }
        Ok(Box::new(Proving {
            client: Client::new(sha, identity.value, password),
            next: Next::First,
        }))
    }
}

/// Where an exchange stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The client-first-message goes.
    First,
    /// The server-first-message is answered with the proof.
    Last,
    /// The server-final-message is checked.
    Check,
    /// Nothing more goes.
    Done,
}

/// One SCRAM exchange, a step at a time.
struct Proving {
    client: Client,
    next: Next,
}

/// `challenge`, a SCRAM message, as text.
fn text(challenge: &[u8]) -> Result<&str, AuthenticateError> {
    core::str::from_utf8(challenge)
        .map_err(|_| AuthenticateError::new("the SCRAM server's message is not UTF-8"))
}

impl Exchange for Proving {
    fn step(&mut self, challenge: &[u8]) -> Result<Step, AuthenticateError> {
        match self.next {
            Next::First => {
                self.next = Next::Last;
                Ok(Step::Send(Said::from(self.client.first())))
            }
            Next::Last => {
                let last = self.client.last(text(challenge)?)?;
                self.next = Next::Check;
                Ok(Step::Send(Said::from(last)))
            }
            Next::Check => {
                self.client.verify(text(challenge)?)?;
                self.next = Next::Done;
                Ok(Step::Done)
            }
            Next::Done => Ok(Step::Done),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScramAuthenticator;
    use crate::message::ClientFinal;
    use authenticate::store::CredentialStore;
    use xcore::{Secret, SecretName};

    fn password(value: &str) -> Secret {
        let name = SecretName::new("party-x.sasl").expect("the secret's name should be valid");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the password should make a secret")
    }

    fn sent(step: Step) -> String {
        match step {
            Step::Send(said) => said
                .text()
                .expect("a SCRAM message should be text")
                .to_string(),
            Step::Done => panic!("something to send"),
        }
    }

    #[test]
    fn a_party_proves_its_password_to_a_server_that_knew_it_under_either_hash() {
        let mut store = CredentialStore::with_iterations(4096);
        store.insert("orders", "pencil");
        store.insert_under(Sha::Sha512, "orders", "pencil");
        let server = ScramAuthenticator::new(store);
        let secret = password("pencil");
        for (form, sha) in [(SHA_512, Sha::Sha512), (SHA_256, Sha::Sha256)] {
            let mut proving = ScramPresenter
                .present(Identity::new("orders", &secret), form, &Channel::clear())
                .expect("the password should be presented by SCRAM");
            let first = sent(
                proving
                    .step(&[])
                    .expect("the client-first-message should go"),
            );
            let server_first = server
                .server_first_under(sha, &first)
                .expect("the server should answer the client-first-message");
            let last = sent(
                proving
                    .step(server_first.as_bytes())
                    .expect("the server-first-message should be answered"),
            );
            let claim = identify::Presented::passed(crate::mechanism(), "orders")
                .with_proof(crate::PROOF, &last);
            authenticate::Authenticator::verify(&server, &claim)
                .expect("the server should check the proof");
            let nonce = ClientFinal::parse(&last)
                .expect("the client-final-message should read")
                .nonce;
            let signed = server
                .server_final(&nonce)
                .expect("a proven exchange should be signed");
            assert!(matches!(
                proving
                    .step(signed.as_bytes())
                    .expect("the server's signature should check"),
                Step::Done
            ));
        }
    }

    #[test]
    fn a_server_that_did_not_know_the_password_and_another_form_are_refused() {
        let secret = password("pencil");
        let tls = Channel::protected();
        let mut proving = ScramPresenter
            .present(Identity::new("orders", &secret), SHA_256, &tls)
            .expect("the password should be presented by SCRAM");
        let first = sent(
            proving
                .step(&[])
                .expect("the client-first-message should go"),
        );
        let nonce = first
            .rsplit_once("r=")
            .expect("the client-first-message should carry a nonce")
            .1;
        let server_first = format!("r={nonce}server,s=c2FsdA==,i=4096");
        sent(
            proving
                .step(server_first.as_bytes())
                .expect("the server-first-message should be answered"),
        );
        let forged = proving
            .step(b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect_err("a server that did not know the password should be refused");
        assert!(
            forged.message.contains("does not know the password"),
            "{forged}"
        );

        let plain = Form::new(Frame::Sasl, "PLAIN");
        let refused = ScramPresenter
            .present(Identity::new("orders", &secret), plain, &tls)
            .err()
            .expect("another form should be refused");
        assert!(refused.message.contains("scram"), "{refused}");
        let nobody = ScramPresenter
            .present(Identity::new("", &secret), SHA_256, &tls)
            .err()
            .expect("a password for no user should be refused");
        assert!(nobody.message.contains("party-x.sasl"), "{nobody}");
        assert!(!nobody.message.contains("pencil"), "never the secret");
    }
}
