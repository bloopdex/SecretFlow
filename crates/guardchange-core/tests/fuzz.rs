//! Property-based fuzzing of everything that parses or decrypts untrusted input (Phase 8). Each property holds for
//! arbitrary bytes: no panic, and acceptance only of well-formed input.

use guardchange_core::crypto::{Keyring, MasterKey, Sealed};
use guardchange_core::model::SecretPath;
use guardchange_core::policy::{pattern_matches, validate_pattern};
use proptest::prelude::*;

fn keyring() -> Keyring {
    Keyring::new(&MasterKey::generate(), &[])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn paths_accept_only_the_documented_grammar(s in "\\PC{0,64}|[a-z0-9_./-]{0,64}") {
        if let Ok(p) = SecretPath::parse(&s) {
            prop_assert_eq!(p.as_str(), s.as_str());
            prop_assert!(s.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != ".."));
            prop_assert!(s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-/".contains(&b)));
        }
    }

    #[test]
    fn patterns_without_globstar_match_segment_for_segment(pat in "[ab*]{1,3}(/[ab*]{1,3}){0,3}",
                                                           path in "[ab]{1,3}(/[ab]{1,3}){0,4}") {
        if validate_pattern(&pat).is_ok() && !pat.contains("**") {
            let matched = pattern_matches(&pat, &path);
            let same_shape = pat.split('/').count() == path.split('/').count();
            let literal_ok = pat.split('/').zip(path.split('/')).all(|(p, s)| p == "*" || p == s);
            prop_assert_eq!(matched, same_shape && literal_ok);
        }
    }

    #[test]
    fn master_key_decoding_never_panics(s in "\\PC{0,120}") {
        let _ = MasterKey::decode(&s);
    }

    #[test]
    fn arbitrary_ciphertext_never_opens(key_id in "[0-9a-f]{0,16}", dek in prop::collection::vec(any::<u8>(), 0..120),
                                        value in prop::collection::vec(any::<u8>(), 0..200)) {
        let sealed = Sealed { key_id, dek, value };
        let opened = keyring().open("db/main", 1, &sealed);
        prop_assert!(opened.is_err());
    }

    #[test]
    fn any_bit_flip_is_detected(which in 0usize..2, byte in 0usize..200, bit in 0u8..8) {
        let k = keyring();
        let mut s = k.seal("db/main", 1, b"value-under-test").unwrap();
        let target = if which == 0 { &mut s.dek } else { &mut s.value };
        let i = byte % target.len();
        target[i] ^= 1 << bit;
        prop_assert!(k.open("db/main", 1, &s).is_err());
    }

    #[test]
    fn ciphertext_is_bound_to_path_and_version(other in "[a-z]{1,12}", v in 2i64..1000) {
        let k = keyring();
        let s = k.seal("db/main", 1, b"value-under-test").unwrap();
        let elsewhere = format!("db/{other}x");
        let moved = k.open(&elsewhere, 1, &s);
        prop_assert!(moved.is_err());
        prop_assert!(k.open("db/main", v, &s).is_err());
    }
}
