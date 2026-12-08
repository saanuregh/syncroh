// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Invite links (M3 decision 11): `syncroh://join?s=<secret>&r=<root>&a=<addresses>`, each
//! part RFC 4648 base32 without padding, written in lowercase and read in any case:
//!
//! - `s`: the 16-byte invite secret;
//! - `r`: the 48-byte root fingerprint, which the joiner pins;
//! - `a`: postcard of the inviter's temporary endpoint's `EndpointAddr` (its direct addresses
//!   and relay), whose id must be the one the secret derives.
//!
//! A link holds the secret, so neither it nor a part of it ever goes into an error message or
//! a log.

use data_encoding::BASE32_NOPAD_NOCASE;
use iroh::{EndpointAddr, SecretKey};
use syncroh_core::crypto::{FINGERPRINT_LEN, Fingerprint};
use syncroh_core::invite::{INVITE_SECRET_LEN, InviteSecret};

const PREFIX: &str = "syncroh://join?";
/// Longer than any link this code writes: the secret and root take 103 characters, and an
/// address with a relay URL and a dozen IP addresses well under a thousand.
pub const MAX_LINK_LEN: usize = 2048;
/// The most bytes the `a` part may decode to.
const MAX_ADDRESS_BYTES: usize = 1024;

#[derive(Debug)]
pub struct InviteLink {
    pub secret: InviteSecret,
    pub root: Fingerprint,
    /// The inviter's temporary endpoint.
    pub addr: EndpointAddr,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("this is not an invite link: it must start with {PREFIX}")]
    NotALink,
    #[error("the invite link is longer than {MAX_LINK_LEN} characters")]
    TooLong,
    #[error("the invite link lacks its {0:?} part")]
    Missing(&'static str),
    #[error("the invite link has its {0:?} part twice")]
    Repeated(&'static str),
    #[error("the invite link has a part this version does not know")]
    UnknownPart,
    #[error("the invite link's {0:?} part is damaged; copy the whole link again")]
    Damaged(&'static str),
    #[error("the invite link's address does not belong to its secret; copy the whole link again")]
    WrongAddress,
    #[error("deriving the invite address failed")]
    Derive,
}

impl InviteLink {
    pub fn to_link(&self) -> Result<String, LinkError> {
        let addr = postcard::to_allocvec(&self.addr).map_err(|_| LinkError::Damaged("a"))?;
        Ok(format!(
            "{PREFIX}s={}&r={}&a={}",
            encode(self.secret.as_bytes()),
            encode(self.root.as_bytes()),
            encode(&addr)
        ))
    }

    /// Parses a link in any case, surrounding whitespace allowed.
    pub fn parse(text: &str) -> Result<InviteLink, LinkError> {
        let text = text.trim();
        if text.len() > MAX_LINK_LEN {
            return Err(LinkError::TooLong);
        }
        let query = text
            .get(..PREFIX.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
            .map(|_| &text[PREFIX.len()..])
            .ok_or(LinkError::NotALink)?;
        let (mut secret, mut root, mut addr) = (None, None, None);
        for part in query.split('&') {
            let (key, value) = part.split_once('=').ok_or(LinkError::UnknownPart)?;
            let (name, slot) = match key.to_ascii_lowercase().as_str() {
                "s" => ("s", &mut secret),
                "r" => ("r", &mut root),
                "a" => ("a", &mut addr),
                _ => return Err(LinkError::UnknownPart),
            };
            if slot.replace(decode(value, name)?).is_some() {
                return Err(LinkError::Repeated(name));
            }
        }
        let secret: [u8; INVITE_SECRET_LEN] = secret
            .ok_or(LinkError::Missing("s"))?
            .try_into()
            .map_err(|_| LinkError::Damaged("s"))?;
        let root: [u8; FINGERPRINT_LEN] = root
            .ok_or(LinkError::Missing("r"))?
            .try_into()
            .map_err(|_| LinkError::Damaged("r"))?;
        let addr = addr.ok_or(LinkError::Missing("a"))?;
        if addr.len() > MAX_ADDRESS_BYTES {
            return Err(LinkError::Damaged("a"));
        }
        let addr: EndpointAddr = match postcard::take_from_bytes(&addr) {
            Ok((addr, [])) => addr,
            _ => return Err(LinkError::Damaged("a")),
        };
        let secret = InviteSecret::from_bytes(&secret);
        if addr.id != invite_endpoint_key(&secret)?.public() {
            return Err(LinkError::WrongAddress);
        }
        Ok(InviteLink {
            secret,
            root: Fingerprint::from_bytes(root),
            addr,
        })
    }
}

/// The temporary endpoint's key, derived from the invite secret.
pub(crate) fn invite_endpoint_key(secret: &InviteSecret) -> Result<SecretKey, LinkError> {
    let key = secret.address_key().map_err(|_| LinkError::Derive)?;
    Ok(SecretKey::from_bytes(&key))
}

fn encode(bytes: &[u8]) -> String {
    BASE32_NOPAD_NOCASE.encode(bytes).to_ascii_lowercase()
}

fn decode(text: &str, part: &'static str) -> Result<Vec<u8>, LinkError> {
    BASE32_NOPAD_NOCASE
        .decode(text.as_bytes())
        .map_err(|_| LinkError::Damaged(part))
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn link() -> InviteLink {
        let secret = InviteSecret::from_bytes(&[7; INVITE_SECRET_LEN]);
        let id = invite_endpoint_key(&secret).unwrap().public();
        let addr = EndpointAddr::new(id)
            .with_ip_addr("192.0.2.1:4100".parse::<SocketAddr>().unwrap())
            .with_ip_addr("[2001:db8::1]:4100".parse::<SocketAddr>().unwrap());
        InviteLink {
            secret,
            root: Fingerprint::from_bytes([9; FINGERPRINT_LEN]),
            addr,
        }
    }

    fn part(text: &str, key: &str) -> String {
        let start = text.find(&format!("{key}=")).unwrap() + 2;
        text[start..].split('&').next().unwrap().to_owned()
    }

    #[test]
    fn round_trip() {
        let link = link();
        let text = link.to_link().unwrap();
        assert!(text.starts_with("syncroh://join?s="), "{text}");
        assert_eq!(text, text.to_ascii_lowercase());
        assert!(!text.ends_with('='), "{text}");
        assert_eq!(part(&text, "s").len(), 26);
        assert_eq!(part(&text, "r").len(), 77);
        let parsed = InviteLink::parse(&format!("  {text}\n")).unwrap();
        assert_eq!(parsed.secret.as_bytes(), link.secret.as_bytes());
        assert_eq!(parsed.root, link.root);
        assert_eq!(parsed.addr, link.addr);
        // Upper case, as some QR readers return it, reads the same.
        let upper = text.to_ascii_uppercase();
        assert_eq!(InviteLink::parse(&upper).unwrap().addr, link.addr);
    }

    #[test]
    fn refuses_what_is_not_a_whole_link() {
        let text = link().to_link().unwrap();
        let without = |key: &str| {
            text.replace(&format!("&{key}={}", part(&text, key)), "")
                .replace(&format!("{key}={}&", part(&text, key)), "")
        };
        let cases = [
            (text.replace("syncroh://", "https://"), LinkError::NotALink),
            (text.replace("join?", "pair?"), LinkError::NotALink),
            (without("s"), LinkError::Missing("s")),
            (without("r"), LinkError::Missing("r")),
            (without("a"), LinkError::Missing("a")),
            (
                format!("{text}&s={}", part(&text, "s")),
                LinkError::Repeated("s"),
            ),
            (format!("{text}&x=aa"), LinkError::UnknownPart),
            (format!("{text}&x"), LinkError::UnknownPart),
            (
                text.replace(&part(&text, "s"), "aa"),
                LinkError::Damaged("s"),
            ),
            (
                text.replace(&part(&text, "r"), "1!"),
                LinkError::Damaged("r"),
            ),
            (format!("{text}aaaa"), LinkError::Damaged("a")),
            (
                format!("{text} {}", "a".repeat(MAX_LINK_LEN)),
                LinkError::TooLong,
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(InviteLink::parse(&text).unwrap_err(), expected, "{text}");
        }
    }

    #[test]
    fn refuses_an_address_of_another_secret() {
        let mut other = link();
        other.addr.id = SecretKey::from_bytes(&[1; 32]).public();
        let text = other.to_link().unwrap();
        assert_eq!(
            InviteLink::parse(&text).unwrap_err(),
            LinkError::WrongAddress
        );
    }

    #[test]
    fn errors_never_show_the_secret() {
        let text = link().to_link().unwrap();
        let secret = part(&text, "s");
        let damaged = text.replace(&part(&text, "r"), "zz");
        let error = InviteLink::parse(&damaged).unwrap_err();
        assert!(!error.to_string().contains(&secret));
        assert!(!format!("{error:?}").contains(&secret));
    }
}
