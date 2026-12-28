# fs-format-openpgp

OpenPGP (RFC 9580) as a FreeSynergy format package: the FACTS of an armored detached signature (type, hash algorithm, creation and
expiry, the issuers it names, the notations of the HASHED area) and of an armored public key (fingerprint, algorithm, user ids,
subkeys, revocation, whether its bindings verify), read from hostile text with the sizes checked before the parser runs. The foreign
crate `pgp` (rPGP) is wrapped unchanged, in one file (`read.rs`).

```rust
use fs_format_openpgp::{Limits, read_public_key, read_signature};

let key = read_public_key(armored_key, &Limits::DEFAULT)?;
let sig = read_signature(armored_signature, &Limits::DEFAULT)?;
println!("{} signed by {:?}", key.fingerprint, sig.issuer_fingerprints);
```

No trust decision is made here. Whether a key may sign something, whether a signature is fresh, which purpose it is for: that is the
verifying operator's business (`fs-operator-signature-openpgp`), which reads these facts. Not here (later): the writer, binary
(non-armored) input, the `Format` trait adapter.

Written with the help of an AI assistant (Claude); reviewed by the maintainers.

Licence: MIT OR Apache-2.0.
