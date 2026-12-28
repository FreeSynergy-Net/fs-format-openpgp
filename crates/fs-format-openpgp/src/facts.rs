//! The facts of a signature and of a key.
//!
//! Pattern: Value Object – plain data made by the reader; nothing here is a trust decision.

/// One notation of the HASHED area of a signature (the unhashed area is never looked at: anyone can write there).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notation {
    /// The name (text; a name that is not UTF-8 is not reported).
    pub name: String,
    /// The value bytes.
    pub value: Vec<u8>,
    /// True when the value is flagged as human-readable text.
    pub readable: bool,
}

/// The facts of an armored detached signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureFacts {
    /// The signature type byte (0 binary, 1 text, ...).
    pub signature_type: Option<u8>,
    /// The hash algorithm byte (8 is SHA-256).
    pub hash_algorithm: Option<u8>,
    /// The creation time, seconds since 1970.
    pub created: Option<u32>,
    /// Seconds after the creation time at which the signature expires, when it says so.
    pub expires_after: Option<u32>,
    /// The issuer fingerprints it names, upper-case hex. UNAUTHENTICATED hints: they may come from the unhashed area,
    /// where anyone can write; only a verification against the key makes them true.
    pub issuer_fingerprints: Vec<String>,
    /// The issuer key ids it names, upper-case hex. UNAUTHENTICATED hints, like the fingerprints.
    pub issuer_key_ids: Vec<String>,
    /// The notations of the hashed area, in order.
    pub notations: Vec<Notation>,
    /// Notations whose name is not UTF-8 text (said, never dropped silently).
    pub left_out_notations: usize,
}

/// The facts of an armored public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFacts {
    /// The fingerprint of the primary key, upper-case hex.
    pub fingerprint: String,
    /// The public key algorithm byte of the primary key.
    pub algorithm: u8,
    /// The creation time of the primary key, seconds since 1970.
    pub created: u32,
    /// The user ids, as text (an id that is not UTF-8 is counted in `left_out_user_ids`).
    pub user_ids: Vec<String>,
    /// User ids that are not UTF-8 text (said, never dropped silently).
    pub left_out_user_ids: usize,
    /// The number of subkeys.
    pub subkeys: usize,
    /// True when the key carries a revocation signature of its own. The signature is NOT verified here: this is
    /// a hint, never the answer to "is this key revoked".
    pub revocation_signature_present: bool,
    /// True when the bindings of the key (user ids and subkeys to the primary key) verify.
    pub bindings_ok: bool,
}
