use super::*;
use crate::Client;

const ITERATIONS: u32 = 4096;

// RFC 7677 section 3: user "user", password "pencil".
const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const SERVER_NONCE: &str = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
const SERVER_FIRST: &str = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                            p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
const NONCE: &str = "rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";

fn published() -> ScramAuthenticator {
    let salt = codec::base64::decode("W22ZaJ0SNY7soEsUEjb6gQ==")
        .expect("the published salt should be base64");
    let mut store = CredentialStore::with_iterations(ITERATIONS);
    store.insert_verifier("user", Verifier::derive("pencil", &salt, ITERATIONS));
    ScramAuthenticator::new(store).with_nonces(|| SERVER_NONCE.to_string())
}

fn claim(username: &str, client_final: &str) -> Presented {
    Presented::passed(crate::mechanism(), username).with_proof(PROOF, client_final)
}

#[test]
fn the_exchange_rfc_7677_publishes_is_proven_and_signed_as_published() {
    let verifier = published();
    assert_eq!(
        verifier
            .server_first(CLIENT_FIRST)
            .expect("the client-first-message should be answered"),
        SERVER_FIRST
    );
    assert_eq!(
        verifier
            .verify(&claim("user", CLIENT_FINAL))
            .expect("the proof should be checked"),
        Verified::Proven
    );
    assert_eq!(verifier.server_final(NONCE).as_deref(), Some(SERVER_FINAL));
    // Collected once.
    assert_eq!(verifier.server_final(NONCE), None);
    assert_eq!(verifier.mechanism().name(), "scram");
}

#[test]
fn an_enrolled_password_proves_a_claim_under_either_hash_and_a_wrong_one_is_refused() {
    let mut store = CredentialStore::with_iterations(ITERATIONS);
    store.insert("alice", "pencil");
    store.insert_under(Sha::Sha512, "alice", "pencil");
    let verifier = ScramAuthenticator::new(store);
    for sha in crate::OFFERED {
        for (password, outcome) in [("pencil", Verified::Proven), ("pen", Verified::Refused)] {
            let mut client = Client::new(sha, "alice", password);
            let server_first = verifier
                .server_first_under(sha, &client.first())
                .expect("the client-first-message should be answered");
            let last = client
                .last(&server_first)
                .expect("the client should answer with its proof");
            let bare = Presented::passed(authenticate::mechanism::username(), "alice")
                .with_proof(PROOF, &last);
            assert_eq!(
                verifier.verify(&bare).expect("the proof should be checked"),
                outcome
            );
            let nonce = ClientFinal::parse(&last)
                .expect("the message should read")
                .nonce;
            let signed = verifier.server_final(&nonce);
            assert_eq!(signed.is_some(), outcome == Verified::Proven, "{sha:?}");
            if let Some(signed) = signed {
                client
                    .verify(&signed)
                    .expect("the node's signature should show it knew the verifier");
            }
        }
    }
    assert!(verifier.store().contains("alice"));
}

#[test]
fn a_name_enrolled_under_one_hash_is_refused_under_another() {
    let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
    let verifier = ScramAuthenticator::new(store);
    let mut client = Client::new(Sha::Sha512, "alice", "pencil");
    let server_first = verifier
        .server_first_under(Sha::Sha512, &client.first())
        .expect("a name enrolled under another hash should be answered like any name");
    let last = client
        .last(&server_first)
        .expect("the client should answer with its proof");
    assert_eq!(
        verifier
            .verify(&claim("alice", &last))
            .expect("the proof should be checked"),
        Verified::Refused
    );
}

#[test]
fn a_finished_exchange_cannot_be_replayed() {
    let verifier = published();
    verifier
        .server_first(CLIENT_FIRST)
        .expect("the client-first-message should be answered");
    verifier
        .verify(&claim("user", CLIENT_FINAL))
        .expect("the proof should be checked");
    let replay = verifier
        .verify(&claim("user", CLIENT_FINAL))
        .expect_err("a finished exchange should not be replayed");
    assert!(
        replay.message.contains("already finished"),
        "{}",
        replay.message
    );
}

#[test]
fn an_unknown_name_is_answered_like_a_known_one_and_refused_at_the_end() {
    let store = CredentialStore::from_entries(ITERATIONS, [("alice", "pencil")]);
    let verifier = ScramAuthenticator::new(store);
    let mut client = Client::new(Sha::Sha256, "mallory", "pencil");
    let first = verifier
        .server_first(&client.first())
        .expect("the client-first-message should be answered");
    let again = verifier
        .server_first(&Client::new(Sha::Sha256, "mallory", "pencil").first())
        .expect("the client-first-message should be answered");
    let salt = |message: &str| {
        ServerFirst::parse(message)
            .expect("the message should read")
            .salt
    };
    assert_eq!(salt(&first), salt(&again));
    assert!(first.ends_with(",i=4096"));

    let last = client
        .last(&first)
        .expect("the client should answer with its proof");
    assert_eq!(
        verifier
            .verify(&claim("mallory", &last))
            .expect("the proof should be checked"),
        Verified::Refused
    );
}

#[test]
fn a_claim_for_another_name_and_another_binding_are_refused_saying_so() {
    let verifier = published();
    verifier
        .server_first(CLIENT_FIRST)
        .expect("the client-first-message should be answered");
    let failure = verifier
        .verify(&claim("admin", CLIENT_FINAL))
        .expect_err("the claim should be refused");
    assert!(
        failure.message.contains("opened by 'user'"),
        "{}",
        failure.message
    );

    verifier
        .server_first(CLIENT_FIRST)
        .expect("the client-first-message should be answered");
    // "eSws" is base64 of "y,,": not the header this exchange opened with.
    let rebound = CLIENT_FINAL.replace("c=biws", "c=eSws");
    let failure = verifier
        .verify(&claim("user", &rebound))
        .expect_err("the claim should be refused");
    assert!(
        failure.message.contains("channel binding"),
        "{}",
        failure.message
    );
}

#[test]
fn a_missing_proof_and_another_mechanism_are_refused_by_name() {
    let bare = Presented::passed(crate::mechanism(), "user");
    let failure = published()
        .verify(&bare)
        .expect_err("the claim should be refused");
    assert!(
        failure.message.contains("'scram.client-final' proof"),
        "{}",
        failure.message
    );
    let key = Presented::passed(authenticate::mechanism::api_key(), "k-1")
        .with_proof(PROOF, CLIENT_FINAL);
    let failure = published()
        .verify(&key)
        .expect_err("the claim should be refused");
    assert!(failure.message.contains("'api-key'"), "{}", failure.message);
}

#[test]
fn the_oldest_open_exchange_makes_room_for_the_newest() {
    let verifier = published();
    let mut count = 0_usize;
    while count <= MOST_OPEN {
        verifier
            .server_first(&format!("n,,n=user,r=client{count}-"))
            .expect("the client-first-message should be answered");
        count += 1;
    }
    let exchanges = verifier.exchanges();
    assert_eq!(exchanges.open.len(), MOST_OPEN);
    assert!(
        !exchanges
            .open
            .contains_key(&format!("client0-{SERVER_NONCE}"))
    );
    assert!(
        exchanges
            .open
            .contains_key(&format!("client1-{SERVER_NONCE}"))
    );
}
