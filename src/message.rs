//! The four SCRAM messages, read and written, not yet believed.
//!
//! RFC 5802 section 7. The client-first-message is a GS2 header — the
//! channel-binding flag, an optional authorization identity — and then the
//! bare message `n=<user>,r=<nonce>`. The server-first-message is
//! `r=<both nonces>,s=<base64 salt>,i=<iterations>`. The
//! client-final-message is
//! `c=<base64 of the GS2 header>,r=<both nonces>,p=<base64 ClientProof>`,
//! and everything before `,p=` is what the proof was computed over. The
//! server-final-message is `v=<base64 ServerSignature>`, or `e=<error>`. A
//! username writes `,` as `=2C` and `=` as `=3D`.

use std::borrow::Cow;

use authenticate::AuthenticateError;

/// The GS2 header of a client that neither asks for channel binding nor
/// acts for another: `n,,`, which a client-final-message echoes as `biws`.
pub const GS2_HEADER: &str = "n,,";

/// `bytes`, a SCRAM message from the side `whose` names — `client's`,
/// `server's` — as text.
pub(crate) fn text<'a>(bytes: &'a [u8], whose: &str) -> Result<&'a str, AuthenticateError> {
    str::from_utf8(bytes).map_err(|cause| {
        AuthenticateError::new(format!("the SCRAM {whose} message is not UTF-8: {cause}"))
    })
}

/// A username as SCRAM writes it: `,` as `=2C`, `=` as `=3D`; borrowed
/// where it holds neither.
#[must_use]
pub fn escape(name: &str) -> Cow<'_, str> {
    if !name.contains([',', '=']) {
        return Cow::Borrowed(name);
    }
    let mut escaped = String::with_capacity(name.len().saturating_add(4));
    for character in name.chars() {
        match character {
            '=' => escaped.push_str("=3D"),
            ',' => escaped.push_str("=2C"),
            other => escaped.push(other),
        }
    }
    Cow::Owned(escaped)
}

/// Undo RFC 5802's escaping of a username.
fn unescape(name: &str) -> Result<String, AuthenticateError> {
    let escapes_nothing =
        || AuthenticateError::new("the SCRAM username has an '=' that escapes nothing");
    let mut out = String::with_capacity(name.len());
    let mut rest = name;
    while let Some((before, after)) = rest.split_once('=') {
        out.push_str(before);
        let (code, after) = after.split_at_checked(2).ok_or_else(escapes_nothing)?;
        out.push(match code {
            "2C" => ',',
            "3D" => '=',
            _ => return Err(escapes_nothing()),
        });
        rest = after;
    }
    out.push_str(rest);
    Ok(out)
}

/// The value of the attribute `name` at the head of `field`.
fn attribute<'a>(
    field: Option<&'a str>,
    name: char,
    of: &str,
) -> Result<&'a str, AuthenticateError> {
    field
        .and_then(|text| text.strip_prefix(name))
        .and_then(|text| text.strip_prefix('='))
        .ok_or_else(|| AuthenticateError::new(format!("the SCRAM {of} has no '{name}=' here")))
}

/// `text` decoded from base 64, `what` naming it where it is not.
fn decoded(text: &str, what: &str) -> Result<Vec<u8>, AuthenticateError> {
    codec::base64::decode(text)
        .map_err(|cause| AuthenticateError::new(format!("the SCRAM {what} is not base64: {cause}")))
}

/// The client-first-message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientFirst {
    /// The GS2 header as sent, commas included: `n,,` for most clients.
    pub gs2_header: String,
    /// The message after the header, which the proof is computed over.
    pub bare: String,
    /// The username, unescaped.
    pub username: String,
    /// The client's nonce.
    pub nonce: String,
}

impl ClientFirst {
    /// Read a client-first-message.
    ///
    /// # Errors
    ///
    /// The client requires channel binding, which Xmip does not offer; an
    /// extension is mandatory; or the username or nonce is missing.
    pub fn parse(message: &str) -> Result<Self, AuthenticateError> {
        let of = "client-first-message";
        let mut fields = message.splitn(3, ',');
        let flag = fields.next().unwrap_or_default();
        let authzid = fields.next();
        let bare = fields.next();
        match flag {
            "n" | "y" => {}
            flag if flag.starts_with("p=") => {
                return Err(AuthenticateError::new(
                    "the SCRAM client requires channel binding and Xmip offers none",
                ));
            }
            _ => {
                return Err(AuthenticateError::new(format!(
                    "the SCRAM {of} does not open with a channel-binding flag"
                )));
            }
        }
        let (Some(authzid), Some(bare)) = (authzid, bare) else {
            return Err(AuthenticateError::new(format!(
                "the SCRAM {of} has no GS2 header"
            )));
        };
        if bare.starts_with("m=") {
            return Err(AuthenticateError::new(
                "the SCRAM client makes an extension mandatory and Xmip reads none",
            ));
        }
        let mut attributes = bare.split(',');
        let username = unescape(attribute(attributes.next(), 'n', of)?)?;
        let nonce = attribute(attributes.next(), 'r', of)?;
        if username.is_empty() || nonce.is_empty() {
            return Err(AuthenticateError::new(format!(
                "the SCRAM {of} has an empty username or nonce"
            )));
        }
        Ok(Self {
            gs2_header: format!("{flag},{authzid},"),
            bare: bare.to_string(),
            username,
            nonce: nonce.to_string(),
        })
    }
}

/// The server-first-message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerFirst {
    /// The client's nonce with the server's after it.
    pub nonce: String,
    /// The salt the password is salted with.
    pub salt: Vec<u8>,
    /// How many times the password is hashed.
    pub iterations: u32,
}

impl ServerFirst {
    /// The server-first-message of `nonce`, `salt` and `iterations`.
    #[must_use]
    pub fn write(nonce: &str, salt: &[u8], iterations: u32) -> String {
        format!("r={nonce},s={},i={iterations}", codec::base64::encode(salt))
    }

    /// Read a server-first-message.
    ///
    /// # Errors
    ///
    /// The server makes an extension mandatory, or an attribute is missing,
    /// out of order, not base64 or not a count.
    pub fn parse(message: &str) -> Result<Self, AuthenticateError> {
        let of = "server-first-message";
        if message.starts_with("m=") {
            return Err(AuthenticateError::new(
                "the SCRAM server makes an extension mandatory and Xmip reads none",
            ));
        }
        let mut attributes = message.split(',');
        let nonce = attribute(attributes.next(), 'r', of)?;
        let salt = decoded(attribute(attributes.next(), 's', of)?, "salt")?;
        let iterations = attribute(attributes.next(), 'i', of)?
            .parse::<u32>()
            .map_err(|cause| {
                AuthenticateError::new(format!("the SCRAM iteration count is not a count: {cause}"))
            })?;
        Ok(Self {
            nonce: nonce.to_string(),
            salt,
            iterations,
        })
    }
}

/// The client-final-message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientFinal {
    /// The channel binding the client echoes: the GS2 header, decoded.
    pub binding: Vec<u8>,
    /// The client's nonce with the server's after it.
    pub nonce: String,
    /// The message up to and not including `,p=`.
    pub without_proof: String,
    /// The `ClientProof`, decoded.
    pub proof: Vec<u8>,
}

impl ClientFinal {
    /// Read a client-final-message.
    ///
    /// # Errors
    ///
    /// An attribute is missing or out of order, or is not base64.
    pub fn parse(message: &str) -> Result<Self, AuthenticateError> {
        let of = "client-final-message";
        let (without_proof, proof) = message.rsplit_once(",p=").ok_or_else(|| {
            AuthenticateError::new(format!("the SCRAM {of} does not end with a proof"))
        })?;
        let mut attributes = without_proof.split(',');
        let binding = attribute(attributes.next(), 'c', of)?;
        let nonce = attribute(attributes.next(), 'r', of)?;
        Ok(Self {
            binding: decoded(binding, "channel binding")?,
            nonce: nonce.to_string(),
            without_proof: without_proof.to_string(),
            proof: decoded(proof, "proof")?,
        })
    }
}

/// The server-final-message: its signature, or the error it ended with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServerFinal {
    /// `v=`: the `ServerSignature`, decoded.
    Verifier(Vec<u8>),
    /// `e=`: the server's word for why it refused.
    Error(String),
}

impl ServerFinal {
    /// Read a server-final-message.
    ///
    /// # Errors
    ///
    /// Neither `v=` nor `e=`, or a signature that is not base64.
    pub fn parse(message: &str) -> Result<Self, AuthenticateError> {
        let first = message.split(',').next();
        if let Ok(error) = attribute(first, 'e', "server-final-message") {
            return Ok(Self::Error(error.to_string()));
        }
        let signature = attribute(first, 'v', "server-final-message")?;
        Ok(Self::Verifier(decoded(signature, "server signature")?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_first_message_yields_its_header_its_bare_part_and_the_username() {
        let read = ClientFirst::parse("n,,n=user,r=rOprNGfwEbeRWgbNEkqO")
            .expect("the message should read");
        assert_eq!(read.gs2_header, GS2_HEADER);
        assert_eq!(read.bare, "n=user,r=rOprNGfwEbeRWgbNEkqO");
        assert_eq!(read.username, "user");
        assert_eq!(read.nonce, "rOprNGfwEbeRWgbNEkqO");

        let escaped = ClientFirst::parse("y,a=admin,n=a=2Cb=3Dc,r=abc,x=ext")
            .expect("the message should read");
        assert_eq!(escaped.gs2_header, "y,a=admin,");
        assert_eq!(escaped.username, "a,b=c");
        assert_eq!(escape(&escaped.username), "a=2Cb=3Dc");
        assert_eq!(escaped.nonce, "abc");
    }

    #[test]
    fn what_xmip_does_not_offer_is_refused_by_name() {
        let refused = |message: &str| {
            ClientFirst::parse(message)
                .expect_err("the message should be refused")
                .message
        };
        assert!(refused("p=tls-unique,,n=user,r=abc").contains("channel binding"));
        assert!(refused("n,,m=ext,n=user,r=abc").contains("mandatory"));
        assert!(refused("n=user,r=abc").contains("channel-binding flag"));
        assert!(refused("n,,r=abc").contains("no 'n='"));
        assert!(refused("n,,n=user").contains("no 'r='"));
        assert!(refused("n,,n=us=er,r=abc").contains("escapes nothing"));
        assert!(refused("n,,n=,r=abc").contains("empty"));
    }

    #[test]
    fn a_server_first_message_is_written_as_it_is_read() {
        let written = ServerFirst::write("abc", b"salt", 4096);
        assert_eq!(written, "r=abc,s=c2FsdA==,i=4096");
        let read = ServerFirst::parse(&written).expect("the message should read");
        assert_eq!((read.nonce.as_str(), read.iterations), ("abc", 4096));
        assert_eq!(read.salt, b"salt");
        let refused = |message: &str| {
            ServerFirst::parse(message)
                .expect_err("the message should be refused")
                .message
        };
        assert!(refused("m=ext,r=abc,s=c2FsdA==,i=1").contains("mandatory"));
        assert!(refused("r=abc,s=***,i=1").contains("not base64"));
        assert!(refused("r=abc,s=c2FsdA==,i=many").contains("not a count"));
        assert!(refused("s=c2FsdA==,i=1").contains("no 'r='"));
    }

    #[test]
    fn a_client_final_message_yields_what_the_proof_was_computed_over() {
        let read = ClientFinal::parse("c=biws,r=abcdef,p=AQID").expect("the message should read");
        assert_eq!(read.binding, GS2_HEADER.as_bytes());
        assert_eq!(read.nonce, "abcdef");
        assert_eq!(read.without_proof, "c=biws,r=abcdef");
        assert_eq!(read.proof, [1, 2, 3]);

        let refused = |message: &str| {
            ClientFinal::parse(message)
                .expect_err("the message should be refused")
                .message
        };
        assert!(refused("c=biws,r=abcdef").contains("does not end with a proof"));
        assert!(refused("r=abcdef,p=AQID").contains("no 'c='"));
        assert!(refused("c=biws,r=abcdef,p=***").contains("not base64"));
    }

    #[test]
    fn a_server_final_message_is_a_signature_or_an_error() {
        assert_eq!(
            ServerFinal::parse("v=AQID").expect("the message should read"),
            ServerFinal::Verifier(vec![1, 2, 3])
        );
        assert_eq!(
            ServerFinal::parse("e=invalid-proof").expect("the message should read"),
            ServerFinal::Error("invalid-proof".to_string())
        );
        assert!(ServerFinal::parse("x=1").is_err());
    }
}
