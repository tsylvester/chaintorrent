//! Coverage-guided `libfuzzer-sys` fuzz target for `sidecar_stage_port::declaration` untrusted boundary intakes (`CR-06`, `CR-11`, `EC-01`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sidecar_stage_port::declaration::{
    DecodeHeaderSidecarBundleParams, DecodeKeyedVerificationSidecarEntryParams,
    DecodeValidatedSidecarGateParams, HeaderSidecarBundle, HeaderSidecarBundleConstructorParams,
    KeyedVerificationSidecarEntry, KeyedVerificationSidecarEntryConstructorParams,
    SidecarObjectEncodingVersion, SidecarStageIdentifier, arb_header_sidecar_bundle,
    arb_header_sidecar_bundle_form, arb_keyed_verification_sidecar_entry,
    arb_malformed_header_sidecar_bundle, arb_malformed_keyed_verification_sidecar_entry,
    arb_malformed_validated_sidecar_gate, arb_sidecar_stage_plan_params,
    arb_validated_sidecar_gate, arb_validated_sidecar_gate_form,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn exercise_boundary_identifiers(data: &[u8]) {
    for &byte in data.iter().take(24) {
        if let Ok(identifier) = SidecarStageIdentifier::try_from_wire_code(byte) {
            assert_eq!(identifier.wire_code(), byte);
            assert_eq!(SidecarStageIdentifier::try_from(byte), Ok(identifier));
        }
        if let Ok(version) = SidecarObjectEncodingVersion::try_from_wire_tag(byte) {
            assert_eq!(version.wire_tag(), byte);
            assert_eq!(SidecarObjectEncodingVersion::try_from(byte), Ok(version));
        }
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(identifier) = SidecarStageIdentifier::try_from_name(text) {
            assert_eq!(identifier.name(), text);
            assert_eq!(SidecarStageIdentifier::try_from(text), Ok(identifier));
        }
        if let Ok(version) = SidecarObjectEncodingVersion::try_from_name(text) {
            assert_eq!(version.name(), text);
            assert_eq!(SidecarObjectEncodingVersion::try_from(text), Ok(version));
        }
    }
}

fn exercise_seeded_receipt_decoders(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    if let Ok(tree) = arb_sidecar_stage_plan_params().new_tree(&mut runner) {
        let plan = tree.current();
        assert_eq!(plan.validate(), Ok(plan));
    }

    if let Ok(tree) = arb_malformed_keyed_verification_sidecar_entry().new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                    accepted_form: malformed.form(),
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_keyed_verification_sidecar_entry().new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(view) = valid.decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
            accepted_form: valid.form(),
        }) {
            assert_eq!(
                KeyedVerificationSidecarEntry::try_new(
                    KeyedVerificationSidecarEntryConstructorParams {
                        form: valid.form(),
                        view,
                    },
                ),
                Ok(valid.clone())
            );
        }
        if let Ok(other_tree) = arb_keyed_verification_sidecar_entry().new_tree(&mut runner) {
            let other_form = other_tree.current().form();
            if other_form != valid.form() {
                assert!(
                    valid
                        .decode_receipt(DecodeKeyedVerificationSidecarEntryParams {
                            accepted_form: other_form,
                        })
                        .is_err()
                );
            }
        }
    }

    if let Ok(tree) = arb_malformed_header_sidecar_bundle().new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(DecodeHeaderSidecarBundleParams {
                    accepted_form: malformed.form(),
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_header_sidecar_bundle().new_tree(&mut runner) {
        let valid = tree.current();
        if let Ok(view) = valid.decode_receipt(DecodeHeaderSidecarBundleParams {
            accepted_form: valid.form(),
        }) {
            assert_eq!(
                HeaderSidecarBundle::try_new(HeaderSidecarBundleConstructorParams {
                    form: valid.form(),
                    view,
                }),
                Ok(valid.clone())
            );
        }
        if let Ok(other_tree) = arb_header_sidecar_bundle_form().new_tree(&mut runner) {
            let other_form = other_tree.current();
            if other_form != valid.form() {
                assert!(
                    valid
                        .decode_receipt(DecodeHeaderSidecarBundleParams {
                            accepted_form: other_form,
                        })
                        .is_err()
                );
            }
        }
    }

    if let Ok(tree) = arb_malformed_validated_sidecar_gate().new_tree(&mut runner) {
        let malformed = tree.current();
        assert!(
            malformed
                .decode_receipt(DecodeValidatedSidecarGateParams {
                    accepted_form: malformed.form(),
                })
                .is_err()
        );
    }

    if let Ok(tree) = arb_validated_sidecar_gate().new_tree(&mut runner) {
        let valid = tree.current();
        let decoded = valid.decode_receipt(DecodeValidatedSidecarGateParams {
            accepted_form: valid.form(),
        });
        assert!(decoded.is_ok());
        if let Ok(other_tree) = arb_validated_sidecar_gate_form().new_tree(&mut runner) {
            let other_form = other_tree.current();
            if other_form != valid.form() {
                assert!(
                    valid
                        .decode_receipt(DecodeValidatedSidecarGateParams {
                            accepted_form: other_form,
                        })
                        .is_err()
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_boundary_identifiers(data);
    exercise_seeded_receipt_decoders(&seed);
});
