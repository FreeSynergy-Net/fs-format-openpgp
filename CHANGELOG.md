# Changelog

Version = tag.

## 0.1.0

- Added (AI-written, Claude Sonnet 5.5): `read_signature(armored, &Limits)`: signature type, hash algorithm, creation time, expiry, issuer fingerprints and key ids, and the notations of the HASHED area only, and a count of notations whose name is not UTF-8 (the unhashed area is never reported: anyone can write there; the purpose notation of a signature is read from here by the operator).
- Added: `read_public_key(armored, &Limits)`: fingerprint, algorithm, creation time, user ids (a non-UTF-8 id is counted, not dropped silently), subkey count, whether the key carries its own revocation, whether its bindings verify.
- The armored length is checked BEFORE the foreign parser runs; notations, user ids, subkeys and their lengths are bounded; every limit is cut to `Limits::CEILING`. Exactly one armored block is accepted.
- Moved here from the old signing adapter (the OpenPGP part of the notation reader): the facts the operator needs; the trust rules stay with the operator.
- Foreign crate: `pgp` 0.21 (rPGP, MIT OR Apache-2.0), default features off; unchanged.
