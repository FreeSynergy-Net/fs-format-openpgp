//! `read_signature` and `read_public_key`: armored OpenPGP text to facts. The only file that names the foreign crate (`pgp`).
//!
//! Pattern: Adapter + Guard – the length is checked before the parser runs; exactly one armored block is accepted.

use std::fmt::Write;
use std::io::Cursor;

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::types::KeyDetails;

use crate::{Bound, KeyFacts, Limits, Notation, Refusal, SignatureFacts};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

/// The ONE item of an armored text: a second item (two keys, a key and a signature) is refused, never skipped.
fn only<T: Deserializable>(armored: &[u8]) -> Result<T, Refusal> {
    // a second armored block may sit after the first one, where the foreign reader would not look: count the headers
    let marker: &[u8] = b"-----BEGIN PGP";
    if armored
        .windows(marker.len())
        .filter(|w| *w == marker)
        .count()
        > 1
    {
        return Err(Refusal::Damaged);
    }
    let (mut items, _) = T::from_armor_many(Cursor::new(armored)).map_err(|_| Refusal::Damaged)?;
    let first = items
        .next()
        .ok_or(Refusal::NotArmored)?
        .map_err(|_| Refusal::Damaged)?;
    if items.next().is_some() {
        return Err(Refusal::Damaged);
    }
    Ok(first)
}

fn checked(text: &[u8], limits: &Limits) -> Result<(), Refusal> {
    if text.is_empty() {
        return Err(Refusal::NotArmored);
    }
    if text.len() > limits.bytes {
        return Err(Refusal::Over(Bound::Bytes));
    }
    Ok(())
}

/// Reads the facts of ONE armored detached signature. Only the HASHED area gives notations.
///
/// # Errors
/// A [`Refusal`]: empty or not armored, damaged, or a bound broken (`limits` are cut to [`Limits::CEILING`]).
pub fn read_signature(armored: &[u8], limits: &Limits) -> Result<SignatureFacts, Refusal> {
    let limits = limits.clamped();
    checked(armored, &limits)?;
    let parsed: DetachedSignature = only(armored)?;
    let sig = &parsed.signature;
    let found = sig.notations();
    if found.len() > limits.notations {
        return Err(Refusal::Over(Bound::Notations));
    }
    let mut notations = Vec::new();
    let mut left_out_notations = 0;
    for n in found {
        if n.name.len() + n.value.len() > limits.notation_bytes {
            return Err(Refusal::Over(Bound::NotationBytes));
        }
        if let Ok(name) = std::str::from_utf8(n.name.as_ref()) {
            notations.push(Notation {
                name: name.to_owned(),
                value: n.value.to_vec(),
                readable: n.readable,
            });
        } else {
            left_out_notations += 1;
        }
    }
    Ok(SignatureFacts {
        signature_type: sig.typ().map(u8::from),
        hash_algorithm: sig.hash_alg().map(u8::from),
        created: sig.created().map(|t| t.as_secs()),
        expires_after: sig
            .signature_expiration_time()
            .and_then(|d| u32::try_from(d.as_secs()).ok()),
        issuer_fingerprints: sig
            .issuer_fingerprint()
            .iter()
            .map(|f| hex(f.as_bytes()))
            .collect(),
        issuer_key_ids: sig
            .issuer_key_id()
            .iter()
            .map(|k| hex(k.as_ref()))
            .collect(),
        notations,
        left_out_notations,
    })
}

/// Reads the facts of ONE armored public key.
///
/// # Errors
/// A [`Refusal`]: empty or not armored, damaged, or a bound broken (`limits` are cut to [`Limits::CEILING`]).
pub fn read_public_key(armored: &[u8], limits: &Limits) -> Result<KeyFacts, Refusal> {
    let limits = limits.clamped();
    checked(armored, &limits)?;
    let key: SignedPublicKey = only(armored)?;
    if key.details.users.len() > limits.user_ids {
        return Err(Refusal::Over(Bound::UserIds));
    }
    if key.public_subkeys.len() > limits.subkeys {
        return Err(Refusal::Over(Bound::Subkeys));
    }
    let mut user_ids = Vec::new();
    let mut left_out = 0;
    for user in &key.details.users {
        let id = user.id.id();
        if id.len() > limits.user_id_bytes {
            return Err(Refusal::Over(Bound::UserIdBytes));
        }
        match std::str::from_utf8(id.as_ref()) {
            Ok(text) => user_ids.push(text.to_owned()),
            Err(_) => left_out += 1,
        }
    }
    Ok(KeyFacts {
        fingerprint: hex(key.fingerprint().as_bytes()),
        algorithm: u8::from(key.algorithm()),
        created: key.created_at().as_secs(),
        user_ids,
        left_out_user_ids: left_out,
        subkeys: key.public_subkeys.len(),
        revocation_signature_present: !key.details.revocation_signatures.is_empty(),
        bindings_ok: key.verify_bindings().is_ok(),
    })
}
