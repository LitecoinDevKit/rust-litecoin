// SPDX-License-Identifier: CC0-1.0

//! Standalone `mweb(...)` descriptor parse and format.
//!
//! This is not a miniscript function and it does not expand to a Script.
//! The grammar matches Litecoin Core 24 `doc/mweb/mweb-descriptors.md` and
//! `ParseScript` in `src/script/descriptor.cpp` at `8ea37272`.

use core::fmt;
use core::str::FromStr;

use crate::bip32::{Xpriv, Xpub};
use crate::crypto::key::{PrivateKey, PublicKey};
use crate::prelude::*;

/// BIP 380 descriptor checksum alphabet (same as bech32).
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const INPUT_CHARSET: &str = concat!(
    "0123456789()[],'/*abcdefgh@:$%{}",
    "IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~",
    "ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
);

/// A parsed `mweb(...)` descriptor, without its checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MwebDescriptor {
    /// Master scan key. Always secret material.
    pub scan: KeyExpr,
    /// Master spend key, or the subaddress spend key in the two-argument form.
    pub spend: KeyExpr,
    /// Which of the three forms this is.
    pub form: MwebForm,
}

/// The three `mweb(...)` shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MwebForm {
    /// `mweb(scan, spend, *)`, including a two-argument extended spend key.
    Ranged,
    /// `mweb(scan, spend, i)`.
    Indexed(u32),
    /// `mweb(scan, subaddr_spend)`.
    Subaddress,
}

/// One descriptor key expression, origin included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyExpr {
    /// Optional `[fingerprint/path]` origin.
    pub origin: Option<Origin>,
    /// Key and derivation suffix, as written (`xprv.../0'/100'/0'`, a WIF, or a pubkey).
    pub body: String,
    /// Whether `body` is spend-capable material.
    pub secret: bool,
}

/// Key origin inside brackets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// Eight hex characters.
    pub fingerprint: String,
    /// Steps after the fingerprint. Hardened steps keep their source marker.
    pub steps: Vec<OriginStep>,
}

/// One `/NUM` or `/NUM'` / `/NUMh` step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginStep {
    /// Child number.
    pub index: u32,
    /// `'` or `h` when the step is hardened. `None` when it is not.
    pub hardened: Option<char>,
}

/// Parse or checksum failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MwebDescriptorError(pub String);

impl fmt::Display for MwebDescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for MwebDescriptorError {}

impl MwebDescriptor {
    /// Parse `mweb(...)`, with or without a `#checksum`.
    pub fn parse(input: &str) -> Result<Self, MwebDescriptorError> {
        let (body, checksum) = split_checksum(input)?;
        if let Some(sum) = checksum {
            let expect = descriptor_checksum(body)?;
            if sum != expect {
                return Err(MwebDescriptorError(format!(
                    "checksum {sum} does not match {expect}"
                )));
            }
        }
        parse_body(body)
    }

    /// Canonical descriptor body. Hardened markers are written as `h`.
    pub fn to_canonical_body(&self) -> String {
        let scan = self.scan.display_h();
        let spend = self.spend.display_h();
        match self.form {
            MwebForm::Ranged => format!("mweb({scan},{spend},*)"),
            MwebForm::Indexed(index) => format!("mweb({scan},{spend},{index})"),
            MwebForm::Subaddress => format!("mweb({scan},{spend})"),
        }
    }

    /// [`Self::to_canonical_body`] plus the BIP 380 checksum.
    pub fn to_canonical_string(&self) -> Result<String, MwebDescriptorError> {
        let body = self.to_canonical_body();
        Ok(format!("{body}#{}", descriptor_checksum(&body)?))
    }
}

impl KeyExpr {
    fn display_h(&self) -> String {
        let mut out = String::new();
        if let Some(origin) = &self.origin {
            out.push('[');
            out.push_str(&origin.fingerprint);
            for step in &origin.steps {
                out.push('/');
                out.push_str(&step.index.to_string());
                if step.hardened.is_some() {
                    out.push('h');
                }
            }
            out.push(']');
        }
        out.push_str(&self.body.replace('\'', "h"));
        out
    }
}

impl FromStr for MwebDescriptor {
    type Err = MwebDescriptorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// BIP 380 / Bitcoin descriptor checksum of `descriptor` (no leading `#`).
pub fn descriptor_checksum(descriptor: &str) -> Result<String, MwebDescriptorError> {
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount = 0u32;
    for ch in descriptor.chars() {
        let pos = INPUT_CHARSET
            .find(ch)
            .ok_or_else(|| MwebDescriptorError(format!("character {ch:?} is outside the descriptor alphabet")))?;
        c = poly_mod(c, (pos as u64) & 31);
        cls = cls * 3 + ((pos as u64) >> 5);
        clscount += 1;
        if clscount == 3 {
            c = poly_mod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = poly_mod(c, cls);
    }
    for _ in 0..8 {
        c = poly_mod(c, 0);
    }
    c ^= 1;
    let mut out = String::with_capacity(8);
    for j in 0..8 {
        let idx = ((c >> (5 * (7 - j))) & 31) as usize;
        out.push(CHECKSUM_CHARSET[idx] as char);
    }
    Ok(out)
}

fn poly_mod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x7ffffffff) << 5) ^ val;
    if c0 & 1 != 0 {
        c ^= 0xf5dee51989;
    }
    if c0 & 2 != 0 {
        c ^= 0xa9fdca3312;
    }
    if c0 & 4 != 0 {
        c ^= 0x1bab10e32d;
    }
    if c0 & 8 != 0 {
        c ^= 0x3706b1677a;
    }
    if c0 & 16 != 0 {
        c ^= 0x644d626ffd;
    }
    c
}

fn split_checksum(input: &str) -> Result<(&str, Option<&str>), MwebDescriptorError> {
    match input.split_once('#') {
        None => Ok((input, None)),
        Some((body, sum)) => {
            if sum.len() != 8 || body.contains('#') {
                return Err(MwebDescriptorError(
                    "descriptor checksum must be 8 characters".into(),
                ));
            }
            Ok((body, Some(sum)))
        }
    }
}

fn parse_body(body: &str) -> Result<MwebDescriptor, MwebDescriptorError> {
    let inner = body
        .strip_prefix("mweb(")
        .and_then(|rest| rest.strip_suffix(')'))
        .ok_or_else(|| MwebDescriptorError("expected mweb(...)".into()))?;
    if inner.chars().any(char::is_whitespace) {
        return Err(MwebDescriptorError("whitespace is not allowed".into()));
    }
    let args = split_args(inner)?;
    if args.len() != 2 && args.len() != 3 {
        return Err(MwebDescriptorError(
            "mweb() takes 2 or 3 arguments".into(),
        ));
    }
    let scan = parse_key(args[0])?;
    if !scan.secret {
        return Err(MwebDescriptorError(
            "mweb(): private master_scan_key is needed.".into(),
        ));
    }
    let spend = parse_key(args[1])?;
    let form = if args.len() == 3 {
        if args[2] == "*" {
            MwebForm::Ranged
        } else if args[2].chars().all(|c| c.is_ascii_digit()) && !args[2].is_empty() {
            let index = args[2]
                .parse::<u32>()
                .map_err(|_| MwebDescriptorError("mweb index does not fit in u32".into()))?;
            MwebForm::Indexed(index)
        } else {
            return Err(MwebDescriptorError(format!(
                "mweb(): expected '*' or index, got '{}'",
                args[2]
            )));
        }
    } else if spend_is_extended(&spend) {
        MwebForm::Ranged
    } else {
        MwebForm::Subaddress
    };
    Ok(MwebDescriptor { scan, spend, form })
}

fn spend_is_extended(spend: &KeyExpr) -> bool {
    let base = spend.body.split('/').next().unwrap_or(spend.body.as_str());
    Xpriv::from_str(base).is_ok() || Xpub::from_str(base).is_ok()
}

fn split_args(inner: &str) -> Result<Vec<&str>, MwebDescriptorError> {
    let mut args = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    for (i, ch) in inner.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth -= 1,
            ',' if depth == 0 => {
                args.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        if depth < 0 {
            return Err(MwebDescriptorError("unbalanced key origin".into()));
        }
    }
    if depth != 0 {
        return Err(MwebDescriptorError("unbalanced key origin".into()));
    }
    args.push(&inner[start..]);
    Ok(args)
}

fn parse_key(expr: &str) -> Result<KeyExpr, MwebDescriptorError> {
    if expr.is_empty() {
        return Err(MwebDescriptorError("empty key".into()));
    }
    let (origin, body) = if let Some(rest) = expr.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| MwebDescriptorError("key origin is missing ']'".into()))?;
        let origin = parse_origin(&rest[..end])?;
        (Some(origin), &rest[end + 1..])
    } else {
        (None, expr)
    };
    if body.is_empty() {
        return Err(MwebDescriptorError("key origin is missing the key".into()));
    }
    let base = body.split('/').next().unwrap_or(body);
    let secret = if Xpriv::from_str(base).is_ok() || PrivateKey::from_wif(base).is_ok() {
        true
    } else if Xpub::from_str(base).is_ok() || PublicKey::from_str(base).is_ok() {
        false
    } else {
        return Err(MwebDescriptorError(format!("key '{base}' is not valid")));
    };
    Ok(KeyExpr {
        origin,
        body: body.to_string(),
        secret,
    })
}

fn parse_origin(inner: &str) -> Result<Origin, MwebDescriptorError> {
    let mut parts = inner.split('/');
    let fingerprint = parts
        .next()
        .ok_or_else(|| MwebDescriptorError("empty key origin".into()))?;
    if fingerprint.len() != 8 || !fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(MwebDescriptorError(
            "fingerprint is not 4 bytes".into(),
        ));
    }
    let mut steps = Vec::new();
    for part in parts {
        if part.is_empty() {
            return Err(MwebDescriptorError("empty origin step".into()));
        }
        let (digits, hardened) = if let Some(num) = part.strip_suffix('\'') {
            (num, Some('\''))
        } else if let Some(num) = part.strip_suffix('h').or_else(|| part.strip_suffix('H')) {
            (num, Some('h'))
        } else {
            (part, None)
        };
        let index = digits
            .parse::<u32>()
            .map_err(|_| MwebDescriptorError(format!("bad origin step '{part}'")))?;
        steps.push(OriginStep { index, hardened });
    }
    Ok(Origin {
        fingerprint: fingerprint.to_ascii_lowercase(),
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_is_stable() {
        let body = "mweb(cTxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx,02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,*)";
        // The body is not a real key; checksum only cares about the alphabet.
        let sum = descriptor_checksum(body).unwrap();
        assert_eq!(sum.len(), 8);
        let again = MwebDescriptor::parse(&format!("{body}#{sum}")).unwrap_err();
        // Invalid keys fail after the checksum check. A bad checksum fails first.
        assert!(!again.0.contains("checksum"));
        let bad = MwebDescriptor::parse(&format!("{body}#aaaaaaaa")).unwrap_err();
        assert!(bad.0.contains("checksum"));
    }

    #[test]
    fn wif_indexed_roundtrip_uses_h_and_checksum() {
        use crate::crypto::key::PrivateKey;
        use secp256k1::SecretKey;
        let scan = PrivateKey::from_slice(&[2u8; 32], crate::network::NetworkKind::Test).unwrap();
        let spend = scan.public_key(&secp256k1::Secp256k1::new());
        let body = format!(
            "mweb([abcdef01/0'/100'/0']{},[abcdef01/0'/100'/1']{},7)",
            scan, spend
        );
        let parsed = MwebDescriptor::parse(&body).unwrap();
        assert_eq!(parsed.form, MwebForm::Indexed(7));
        assert!(parsed.scan.secret);
        assert!(!parsed.spend.secret);
        let canonical = parsed.to_canonical_string().unwrap();
        assert!(canonical.contains("/0h/100h/0h"));
        assert!(canonical.ends_with(&format!("#{}", descriptor_checksum(canonical.split_once('#').unwrap().0).unwrap())));
        let again = MwebDescriptor::parse(&canonical).unwrap();
        assert_eq!(again.form, MwebForm::Indexed(7));
    }

    #[test]
    fn pubkey_scan_is_rejected() {
        use crate::crypto::key::PrivateKey;
        let scan = PrivateKey::from_slice(&[3u8; 32], crate::network::NetworkKind::Test).unwrap();
        let spend = scan.public_key(&secp256k1::Secp256k1::new());
        let body = format!("mweb({spend},{spend},*)");
        let err = MwebDescriptor::parse(&body).unwrap_err();
        assert!(err.0.contains("private master_scan_key"), "{err}");
    }
}
