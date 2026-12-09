//! The server's side of SCRAM, against the capability's stored verifiers.
//!
//! The client opens with its name and a nonce;
//! [`ScramAuthenticator::server_first_under`] answers with both nonces, the
//! user's salt under that hash and the iteration count, and remembers the
//! exchange under the combined nonce. The client's final message carries a
//! `ClientProof`; the carrier presents it as a `scram` claim — or a bare
//! `username` — with the message riding on `Presented::proof` under
//! `scram.client-final`. This gate recovers the `ClientKey` from the proof,
//! checks that it hashes to the `StoredKey` the `CredentialStore` keeps
//! under the exchange's hash, and on success leaves the `ServerSignature`
//! to be collected with [`ScramAuthenticator::server_final`], so the client
//! can tell that the node knew the verifier too.
//!
//! An exchange is good for one final message. A name the store does not
//! hold under the hash is answered with a salt derived from the name, the
//! same every time, and is refused at the end like a wrong password.

use authenticate::store::{CredentialStore, Verifier};
use authenticate::{AuthenticateError, Authenticator};
use codec::digest::Sha;
use codec::random;
use context::Verified;
use identify::Presented;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard};
use xcore::Mechanism;
use xcore::lock::Locked;

use crate::message::{ClientFinal, ClientFirst, ServerFirst};
use crate::{auth_message, mechanism_name, recovered, signature};

/// The proof name this verifier reads off a `Presented`: the whole
/// client-final-message.
pub const PROOF: &str = "scram.client-final";

/// How many exchanges may stand open, and how many signatures uncollected,
/// before the oldest is dropped.
pub const MOST_OPEN: usize = 1024;

type NonceSource = Box<dyn Fn() -> String + Send + Sync>;

/// What is remembered between the server-first and the client-final.
struct Exchange {
    opened: u64,
    sha: Sha,
    username: String,
    gs2_header: String,
    /// The client-first-message-bare, the head of the `AuthMessage`.
    bare: String,
    server_first: String,
    /// `None` where the store does not hold the name under the hash.
    verifier: Option<Verifier>,
}

#[derive(Default)]
struct Exchanges {
    sequence: u64,
    open: HashMap<String, Exchange>,
    proven: HashMap<String, (u64, String)>,
}

impl Exchanges {
    fn next(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }
}

/// Drop the oldest entry of `map` while it holds [`MOST_OPEN`] or more.
fn make_room<V>(map: &mut HashMap<String, V>, age: impl Fn(&V) -> u64) {
    while map.len() >= MOST_OPEN {
        let oldest = map
            .iter()
            .min_by_key(|(_, value)| age(value))
            .map(|(nonce, _)| nonce.clone());
        match oldest {
            Some(nonce) => map.remove(&nonce),
            None => return,
        };
    }
}

/// Runs the server side of SCRAM against a credential store.
pub struct ScramAuthenticator {
    store: CredentialStore,
    nonces: NonceSource,
    decoy: [u8; 16],
    exchanges: Mutex<Exchanges>,
}

/// The iterations alone: the verifiers and the decoy are secret, and the
/// exchanges are its own.
impl fmt::Debug for ScramAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramAuthenticator")
            .field("iterations", &self.store.iterations())
            .finish_non_exhaustive()
    }
}

impl ScramAuthenticator {
    #[must_use]
    pub fn new(store: CredentialStore) -> Self {
        Self {
            store,
            nonces: Box::new(|| codec::base64::encode(&random::array::<16>())),
            decoy: random::array(),
            exchanges: Mutex::new(Exchanges::default()),
        }
    }

    /// Where the server's half of the nonce comes from; the tests pin it to
    /// the RFC's.
    #[must_use]
    pub fn with_nonces(mut self, nonces: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.nonces = Box::new(nonces);
        self
    }

    /// The enrollments this verifies against.
    #[must_use]
    pub fn store(&self) -> &CredentialStore {
        &self.store
    }

    fn exchanges(&self) -> MutexGuard<'_, Exchanges> {
        self.exchanges.locked()
    }

    /// [`ScramAuthenticator::server_first_under`] SHA-256: SCRAM-SHA-256.
    ///
    /// # Errors
    ///
    /// As [`ScramAuthenticator::server_first_under`].
    pub fn server_first(&self, client_first: &str) -> Result<String, AuthenticateError> {
        self.server_first_under(Sha::Sha256, client_first)
    }

    /// Answer a client-first-message of the mechanism `sha` names with the
    /// server-first-message, and remember the exchange until its final
    /// message arrives.
    ///
    /// # Errors
    ///
    /// The client-first-message cannot be read, or asks for what this node
    /// does not offer.
    pub fn server_first_under(
        &self,
        sha: Sha,
        client_first: &str,
    ) -> Result<String, AuthenticateError> {
        let first = ClientFirst::parse(client_first)?;
        let nonce = format!("{}{}", first.nonce, (self.nonces)());
        let verifier = self.store.verifier_under(sha, &first.username).cloned();
        let decoy;
        let (salt, iterations) = if let Some(held) = &verifier {
            (held.salt(), held.iterations())
        } else {
            let mut seed = codec::digest::Sha256::new();
            seed.update(&self.decoy);
            seed.update(first.username.as_bytes());
            decoy = seed.finish();
            (&decoy[..16], self.store.iterations())
        };
        let server_first = ServerFirst::write(&nonce, salt, iterations);

        let mut exchanges = self.exchanges();
        make_room(&mut exchanges.open, |exchange| exchange.opened);
        let opened = exchanges.next();
        exchanges.open.insert(
            nonce,
            Exchange {
                opened,
                sha,
                username: first.username,
                gs2_header: first.gs2_header,
                bare: first.bare,
                server_first: server_first.clone(),
                verifier,
            },
        );
        drop(exchanges);
        Ok(server_first)
    }

    /// The server-final-message, `v=<ServerSignature>`, for an exchange that
    /// was proven under `nonce` — the combined nonce of the client's final
    /// message. Collected once.
    #[must_use]
    pub fn server_final(&self, nonce: &str) -> Option<String> {
        self.exchanges()
            .proven
            .remove(nonce)
            .map(|(_, signature)| format!("v={signature}"))
    }
}

impl Authenticator for ScramAuthenticator {
    fn mechanism(&self) -> Mechanism {
        crate::mechanism()
    }

    fn verify(&self, presented: &Presented) -> Result<Verified, AuthenticateError> {
        authenticate::account::user_claim(presented, &self.mechanism())?;
        let message = presented.proof(PROOF).ok_or_else(|| {
            AuthenticateError::new(format!(
                "no '{PROOF}' proof was presented with the username '{}'",
                presented.value
            ))
        })?;
        let last = ClientFinal::parse(message)?;
        let exchange = self.exchanges().open.remove(&last.nonce).ok_or_else(|| {
            AuthenticateError::new(
                "no SCRAM exchange is open under that nonce: never opened, or already finished",
            )
        })?;
        if exchange.username != presented.value {
            return Err(AuthenticateError::new(format!(
                "the claim names '{}' and the SCRAM exchange was opened by '{}'",
                presented.value, exchange.username
            )));
        }
        if last.binding != exchange.gs2_header.as_bytes() {
            return Err(AuthenticateError::new(
                "the SCRAM channel binding is not the GS2 header the exchange opened with",
            ));
        }
        let Some(verifier) = exchange.verifier else {
            return Ok(Verified::Refused);
        };
        let sha = exchange.sha;
        let said = auth_message(&exchange.bare, &exchange.server_first, &last.without_proof);
        let Some(key) = recovered(sha, verifier.stored_key(), &said, &last.proof) else {
            return Err(AuthenticateError::new(format!(
                "the SCRAM proof is {} bytes and {}'s is {}",
                last.proof.len(),
                mechanism_name(sha),
                sha.length()
            )));
        };
        if !verifier.proves(&key) {
            return Ok(Verified::Refused);
        }

        let signed = signature(sha, verifier.server_key(), &said);
        let mut exchanges = self.exchanges();
        make_room(&mut exchanges.proven, |(proven, _)| *proven);
        let proven = exchanges.next();
        exchanges
            .proven
            .insert(last.nonce, (proven, codec::base64::encode(&signed)));
        drop(exchanges);
        Ok(Verified::Proven)
    }
}

#[cfg(test)]
mod tests;
