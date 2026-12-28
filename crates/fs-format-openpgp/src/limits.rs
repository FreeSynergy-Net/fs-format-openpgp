//! `Limits`: the bounds of one reading.
//!
//! Pattern: Value Object – plain numbers; a host may lower them and never raise them above [`Limits::CEILING`].

/// The bounds of one reading of armored `OpenPGP` text. They are checked before the foreign parser runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The longest armored text, in bytes (a detached signature is under 1 KiB; a public key with many user ids and signatures can
    /// be large).
    pub bytes: usize,
    /// The most notations of a signature that are reported.
    pub notations: usize,
    /// The longest notation (name and value together), in bytes.
    pub notation_bytes: usize,
    /// The most user ids of a key that are reported.
    pub user_ids: usize,
    /// The longest user id, in bytes.
    pub user_id_bytes: usize,
    /// The most subkeys of a key.
    pub subkeys: usize,
}

impl Limits {
    /// The bounds nothing may raise.
    pub const CEILING: Self = Self {
        bytes: 4 * 1024 * 1024,
        notations: 256,
        notation_bytes: 64 * 1024,
        user_ids: 256,
        user_id_bytes: 8 * 1024,
        subkeys: 256,
    };

    /// The bounds used when the host says nothing: a detached signature is small; a public key of a person is a few KiB.
    pub const DEFAULT: Self = Self {
        bytes: 64 * 1024,
        notations: 16,
        notation_bytes: 1024,
        user_ids: 16,
        user_id_bytes: 1024,
        subkeys: 16,
    };

    /// These bounds, each cut down to the ceiling.
    #[must_use]
    pub fn clamped(self) -> Self {
        let c = Self::CEILING;
        Self {
            bytes: self.bytes.min(c.bytes),
            notations: self.notations.min(c.notations),
            notation_bytes: self.notation_bytes.min(c.notation_bytes),
            user_ids: self.user_ids.min(c.user_ids),
            user_id_bytes: self.user_id_bytes.min(c.user_id_bytes),
            subkeys: self.subkeys.min(c.subkeys),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}
