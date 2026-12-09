//! The exchanges the tests hold both sides to.

use codec::digest::Sha;

/// A published or computed exchange: the client's nonce, the server's
/// first message, the client's last and the server's.
pub(crate) struct Exchange {
    pub(crate) sha: Sha,
    pub(crate) nonce: &'static str,
    pub(crate) server_first: &'static str,
    pub(crate) client_final: &'static str,
    pub(crate) server_final: &'static str,
}

/// RFC 5802 section 5's SCRAM-SHA-1 exchange and RFC 7677 section 3's
/// SCRAM-SHA-256 one, user "user" and password "pencil"; and the same
/// SCRAM-SHA-512 exchange over RFC 7677's nonces and salt, as .NET's own
/// PBKDF2 and HMAC compute it (no RFC publishes one).
pub(crate) const EXCHANGES: [Exchange; 3] = [
    Exchange {
        sha: Sha::Sha1,
        nonce: "fyko+d2lbbFgONRv9qkxdawL",
        server_first: "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,\
                       i=4096",
        client_final: "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,\
                       p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
        server_final: "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=",
    },
    Exchange {
        sha: Sha::Sha256,
        nonce: "rOprNGfwEbeRWgbNEkqO",
        server_first: "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                       s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        client_final: "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                       p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        server_final: "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    },
    Exchange {
        sha: Sha::Sha512,
        nonce: "rOprNGfwEbeRWgbNEkqO",
        server_first: "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                       s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
        client_final: "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,\
                       p=gMGXRcevScNtxZ6/8lQYpGtnsNAc3mGcmNomv+xnoOMw+3R2xNJdMNnzMlTN8PPC6w\
                       dp6dybEmDYXYTxwnYPJQ==",
        server_final: "v=ZQnYEgWQMFmmsM8aQMF0nDDCy/AgCzkwk8CmMZYcMg0vSVlKDanekLtifDSeVGT4+5Zx\
                       XnJq199RVG2rR7N7Zw==",
    },
];
