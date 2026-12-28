//! The reader against real `OpenPGP` text (the FreeSynergy release key, its revoked predecessor and a real detached signature made by
//! it: public data) and against hostile text.

use fs_format_openpgp::{Bound, Limits, Refusal, read_public_key, read_signature};

const KEY: &[u8] = include_bytes!("data/release-key.asc");
const REVOKED: &[u8] = include_bytes!("data/revoked-key.asc");
const SIGNATURE: &[u8] = include_bytes!("data/release-sample.txt.asc");
const FINGERPRINT: &str = "16A4A3EE563AEF51FCF0C55DED7B57C4A1904342";

#[test]
fn the_release_key_gives_its_facts() {
    let k = read_public_key(KEY, &Limits::DEFAULT).expect("the release key");
    assert_eq!(k.fingerprint, FINGERPRINT);
    assert!(!k.revocation_signature_present);
    assert!(k.bindings_ok);
    assert_ne!(k.user_ids.len(), 0);
    assert_eq!(k.left_out_user_ids, 0);
}

#[test]
fn a_revoked_key_says_so() {
    let k = read_public_key(REVOKED, &Limits::DEFAULT).expect("the revoked key");
    assert!(k.revocation_signature_present);
}

#[test]
fn a_real_signature_gives_its_facts() {
    let s = read_signature(SIGNATURE, &Limits::DEFAULT).expect("the real signature");
    assert_eq!(s.signature_type, Some(0), "a binary document signature");
    assert_eq!(s.hash_algorithm, Some(10), "SHA-512");
    assert!(s.created.is_some());
    assert!(!s.issuer_fingerprints.is_empty() || !s.issuer_key_ids.is_empty());
    for f in &s.issuer_fingerprints {
        assert!(
            f.len() >= 40
                && f.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        );
    }
}

#[test]
fn the_wrong_kind_is_damage_and_nothing_is_not_armored() {
    assert_eq!(
        read_signature(KEY, &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
    assert_eq!(
        read_public_key(SIGNATURE, &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
    assert_eq!(
        read_signature(b"", &Limits::DEFAULT).unwrap_err(),
        Refusal::NotArmored
    );
    assert_eq!(
        read_public_key(b"", &Limits::DEFAULT).unwrap_err(),
        Refusal::NotArmored
    );
    assert_eq!(
        read_signature(b"not armored at all", &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
}

#[test]
fn the_length_bound_is_checked_before_the_parser_runs() {
    let small = Limits {
        bytes: 100,
        ..Limits::DEFAULT
    };
    assert_eq!(
        read_signature(SIGNATURE, &small).unwrap_err(),
        Refusal::Over(Bound::Bytes)
    );
    assert_eq!(
        read_public_key(KEY, &small).unwrap_err(),
        Refusal::Over(Bound::Bytes)
    );
    let huge = vec![b'A'; 10 * 1024 * 1024];
    assert_eq!(
        read_public_key(&huge, &Limits::DEFAULT).unwrap_err(),
        Refusal::Over(Bound::Bytes)
    );
    let all_up = Limits {
        bytes: usize::MAX,
        notations: usize::MAX,
        notation_bytes: usize::MAX,
        user_ids: usize::MAX,
        user_id_bytes: usize::MAX,
        subkeys: usize::MAX,
    };
    assert_eq!(all_up.clamped(), Limits::CEILING);
    assert_eq!(
        read_public_key(&huge, &all_up).unwrap_err(),
        Refusal::Over(Bound::Bytes),
        "above the ceiling stays refused"
    );
}

#[test]
fn the_key_bounds_hold() {
    let none = Limits {
        user_ids: 0,
        ..Limits::DEFAULT
    };
    assert_eq!(
        read_public_key(KEY, &none).unwrap_err(),
        Refusal::Over(Bound::UserIds)
    );
    let short = Limits {
        user_id_bytes: 1,
        ..Limits::DEFAULT
    };
    assert_eq!(
        read_public_key(KEY, &short).unwrap_err(),
        Refusal::Over(Bound::UserIdBytes)
    );
}

#[test]
fn no_cut_and_no_flipped_byte_panics() {
    for text in [KEY, REVOKED, SIGNATURE] {
        for cut in 0..text.len() {
            let _ = read_public_key(&text[..cut], &Limits::DEFAULT);
            let _ = read_signature(&text[..cut], &Limits::DEFAULT);
        }
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        for _ in 0..1000 {
            let mut copy = text.to_vec();
            for _ in 0..3 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let at = usize::try_from(state >> 33).unwrap() % copy.len();
                copy[at] ^= u8::try_from((state >> 8) & 0xFF).unwrap() | 1;
            }
            let _ = read_public_key(&copy, &Limits::DEFAULT);
            let _ = read_signature(&copy, &Limits::DEFAULT);
        }
    }
}

#[test]
fn a_second_item_is_refused_not_skipped() {
    let two_keys = [KEY, b"\n", REVOKED].concat();
    assert_eq!(
        read_public_key(&two_keys, &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
    let key_and_signature = [KEY, b"\n", SIGNATURE].concat();
    assert_eq!(
        read_public_key(&key_and_signature, &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
    let signature_and_key = [SIGNATURE, b"\n", KEY].concat();
    assert_eq!(
        read_signature(&signature_and_key, &Limits::DEFAULT).unwrap_err(),
        Refusal::Damaged
    );
}
