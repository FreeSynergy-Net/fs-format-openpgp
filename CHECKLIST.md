# Open work – fs-format-openpgp

- [ ] 28.12. First push for CI (the repo exists since 28.12.); the tests of this head were NOT run locally (`cargo check -p --tests` only): CI decides, fix what it finds (the 3000 flipped-byte rows).
- [ ] 28.12. The security review of a reader of keys and signatures (class security) before the first tag; the real fixtures are the public release key, its revoked predecessor and one real detached signature.
- [ ] 28.12. A row with a signature that carries notations (a purpose in the hashed area and one in the UNHASHED area that must not be reported): needs a generated key (`pgp` with its key-generation features as a dev-dependency, or a fixture made once and committed).
- [ ] 28.12. Bounds in the parser: the foreign parser allocates from the sizes inside the packets of a text up to the armored length; measure with a counting allocator that a 64 KiB hostile text allocates a small multiple of its length.
- [ ] 28.12. Binary (non-armored) input and several blocks in one text (a keyring): a later slice with its own bounds.
- [ ] 28.12. The writer (armor a given signature or key; signing itself is the release package, not this one).
- [ ] 28.12. The format sheet `formats.toml` (media types `application/pgp-signature`, `application/pgp-keys`, endings `asc` `sig` `gpg` `pgp`, magic `-----BEGIN PGP`, standard RFC 9580, `loses` words) and `metainfo.xml`; the `Format` trait adapter when the trait lives in `fs-format`.
- [ ] 28.12. Wasm: `cargo check --target wasm32-unknown-unknown` and the line in the wasm crate list of the release tool.
