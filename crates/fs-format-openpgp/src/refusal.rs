//! `Refusal`: why a text is not read.
//!
//! Pattern: Value Object – plain codes, no sentences (texts are text objects).

/// The bound a text broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Bound {
    /// The armored text is longer than [`crate::Limits::bytes`].
    Bytes,
    /// More notations than [`crate::Limits::notations`].
    Notations,
    /// A notation longer than [`crate::Limits::notation_bytes`].
    NotationBytes,
    /// More user ids than [`crate::Limits::user_ids`].
    UserIds,
    /// A user id longer than [`crate::Limits::user_id_bytes`].
    UserIdBytes,
    /// More subkeys than [`crate::Limits::subkeys`].
    Subkeys,
}

/// Why a text is not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// Nothing, or no armored block of the expected kind (a signature is expected and a key was given, or the reverse).
    NotArmored,
    /// The armored text is damaged (a bad checksum, a packet that does not parse, more than one block, trailing bytes).
    Damaged,
    /// A bound was broken.
    Over(Bound),
}

impl Refusal {
    /// The code word (the name of the variant).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NotArmored => "NotArmored",
            Self::Damaged => "Damaged",
            Self::Over(_) => "Over",
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.word())
    }
}

impl std::error::Error for Refusal {}
