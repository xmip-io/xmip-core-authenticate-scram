//! The inward side a far end steps a SCRAM login through
//! (`authenticate::admit`): the server-first-message, then the client's
//! proof as a claim for the gates.
//!
//! The claim is the `scram` mechanism's, its value the user and its proof
//! the client-final-message under [`PROOF`], so the inward chain checks it
//! with the [`ScramAuthenticator`] that answered the client-first-message —
//! the same one, which holds the exchange — and resolves and authorizes its
//! Party as for every arrival. Once the chain passed it, the
//! server-final-message goes back, so the client can tell the node knew the
//! verifier. Where the protocol named a user before SCRAM spoke, the
//! client-first-message must name the same.

use std::sync::Arc;

use authenticate::AuthenticateError;
use authenticate::admit::{Claim, Claiming, Inward, Opening};
use codec::digest::Sha;
use identify::Presented;

use crate::message::{ClientFinal, ClientFirst};
use crate::server::{PROOF, ScramAuthenticator};
use crate::{OFFERED, named};

/// The SASL names a far end offers SCRAM under, as [`OFFERED`] names them.
const NAMES: [&str; 2] = ["SCRAM-SHA-256", "SCRAM-SHA-512"];

/// SCRAM's inward side over `server`, which the gates check the claim with
/// too.
#[derive(Clone, Debug)]
pub struct ScramInward {
    server: Arc<ScramAuthenticator>,
}

impl ScramInward {
    /// Over `server`: the [`ScramAuthenticator`] the gates verify with.
    #[must_use]
    pub const fn new(server: Arc<ScramAuthenticator>) -> Self {
        Self { server }
    }
}

impl Inward for ScramInward {
    fn names(&self) -> &'static [&'static str] {
        &NAMES
    }

    fn open(&self, name: &str, opening: &Opening<'_>) -> Option<Box<dyn Claiming>> {
        let sha = named(name)?;
        Some(Box::new(Answering {
            server: Arc::clone(&self.server),
            sha,
            named: opening.user.map(str::to_string),
            user: None,
            nonce: None,
        }))
    }
}

/// One client's SCRAM exchange at the far end.
struct Answering {
    server: Arc<ScramAuthenticator>,
    sha: Sha,
    /// The user the protocol named before SCRAM spoke, where it named one.
    named: Option<String>,
    /// The user the client-first-message named, once it arrived.
    user: Option<String>,
    /// The combined nonce, once the client-final-message arrived.
    nonce: Option<String>,
}

fn text(response: &[u8]) -> Result<&str, AuthenticateError> {
    core::str::from_utf8(response)
        .map_err(|_| AuthenticateError::new("the SCRAM client's message is not UTF-8"))
}

impl Claiming for Answering {
    fn step(&mut self, response: &[u8]) -> Result<Claim, AuthenticateError> {
        let message = text(response)?;
        let Some(user) = &self.user else {
            let first = ClientFirst::parse(message)?;
            if let Some(named) = self
                .named
                .as_deref()
                .filter(|named| *named != first.username)
            {
                return Err(AuthenticateError::new(format!(
                    "the SCRAM client names '{}' where its protocol named '{named}'",
                    first.username
                )));
            }
            let answer = self.server.server_first_under(self.sha, message)?;
            self.user = Some(first.username);
            return Ok(Claim::Challenge(answer.into_bytes()));
        };
        if self.nonce.is_some() {
            return Err(AuthenticateError::new(
                "the SCRAM client spoke after its proof",
            ));
        }
        self.nonce = Some(ClientFinal::parse(message)?.nonce);
        Ok(Claim::Presented(
            Presented::passed(crate::mechanism(), user.as_str()).with_proof(PROOF, message),
        ))
    }

    fn last(&mut self) -> Vec<u8> {
        self.nonce
            .as_deref()
            .and_then(|nonce| self.server.server_final(nonce))
            .map_or_default(String::into_bytes)
    }
}

/// The offered hashes and the names they are offered under agree.
const _: () = assert!(OFFERED.len() == NAMES.len());

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Client;
    use authenticate::admit::{Admit, Answer, Gated, Proving};
    use authenticate::present::Channel;
    use authenticate::store::CredentialStore;

    /// SASL's opening: the channel alone.
    const SASL: Opening<'static> = Opening::on(Channel::protected());

    #[test]
    fn a_client_proves_its_password_through_the_gates_and_checks_the_nodes_signature() {
        let mut store = CredentialStore::with_iterations(4096);
        store.insert("orders", "pencil");
        store.insert_under(Sha::Sha512, "orders", "pencil");
        let server = Arc::new(ScramAuthenticator::new(store));
        let inward: Vec<Arc<dyn Inward>> = vec![Arc::new(ScramInward::new(Arc::clone(&server)))];
        let admit = Gated::new(inward, Arc::new(Proving(vec![server])));
        assert_eq!(admit.mechanisms(), NAMES);
        for (name, password, proven) in [
            ("SCRAM-SHA-512", "pencil", true),
            ("SCRAM-SHA-256", "pencil", true),
            ("SCRAM-SHA-256", "pen", false),
        ] {
            let sha = named(name).expect("the mechanism should be offered");
            let mut client = Client::new(sha, "orders", password);
            let mut exchange = admit
                .exchange(name, &SASL)
                .expect("the mechanism should be offered");
            let Answer::Challenge(server_first) = exchange.step(client.first().as_bytes()) else {
                panic!("a challenge");
            };
            let last = client
                .last(
                    core::str::from_utf8(&server_first)
                        .expect("the server-first-message should be text"),
                )
                .expect("the client should prove its password");
            match exchange.step(last.as_bytes()) {
                Answer::Admitted { user, last } if proven => {
                    assert_eq!(user, "orders");
                    let signed =
                        String::from_utf8(last).expect("the server-final-message should be text");
                    client
                        .verify(&signed)
                        .expect("the node's signature should show it knew the verifier");
                }
                Answer::Refused(why) if !proven => assert!(why.contains("Refused"), "{why}"),
                answer => panic!("{name} {password}: {answer:?}"),
            }
        }
        assert!(
            admit.exchange("SCRAM-SHA-1", &SASL).is_none(),
            "offered to nobody"
        );
        let opening = SASL.for_user("invoices");
        let mut exchange = admit
            .exchange("SCRAM-SHA-256", &opening)
            .expect("the mechanism should be offered");
        let first = Client::new(Sha::Sha256, "orders", "pencil").first();
        let Answer::Refused(why) = exchange.step(first.as_bytes()) else {
            panic!("refused");
        };
        assert!(
            why.contains("names 'orders' where its protocol named 'invoices'"),
            "{why}"
        );
    }
}
