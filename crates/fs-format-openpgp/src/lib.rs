//! `fs-format-openpgp`: `OpenPGP` (RFC 9580) as a format package. It reads the FACTS of an armored detached signature (type, hash
//! algorithm, creation and expiry time, issuer, the notations of the HASHED area) and of an armored public key (fingerprint,
//! algorithm, user ids, subkeys, revocation) from hostile text. The foreign crate `pgp` (rPGP) is wrapped, never changed; only
//! `read.rs` names it. No trust decision is made here: whether a key may sign something is the operator's business, never the
//! format's.
//!
//! Pattern: Adapter + Guard – text in, facts out; every size is checked BEFORE the foreign parser runs, and a text that breaks a bound
//! is refused with a typed [`Refusal`], never cut.
//!
//! Not here (later slices): the writer (armoring a given signature or key), the packet-level reader of binary (non-armored) data,
//! the `Format` trait adapter (it lives in the family contract crate).

#![deny(missing_docs)]
#![warn(clippy::pedantic)]

mod facts;
mod limits;
mod read;
mod refusal;

pub use facts::{KeyFacts, Notation, SignatureFacts};
pub use limits::Limits;
pub use read::{read_public_key, read_signature};
pub use refusal::{Bound, Refusal};
