//! Coverage-guided `libfuzzer-sys` fuzz target for `publisher_proof_port::declaration` untrusted boundary intakes (`PC-01`, `PC-02`, `PC-03`).
//!
//! Configuration: `-max_len=70587 -max_total_time=60` (per-input length one byte past the largest encoded ceiling and bounded run duration; run by the orchestrate role at configured cadence).

#![no_main]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use publisher_proof_port::declaration::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS, OAuthProviderScope,
    PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofEvidenceConstructorParams,
    PublisherProofEvidenceProduct, PublisherProofEvidenceReceiptParams, PublisherProofFinalityMode,
    PublisherProofIdentifier, PublisherProofInheritedField, PublisherProofInputSlot,
    PublisherProofPurpose, PublisherProofUtf8Field, PublisherProofVerdictConstructorParams,
    PublisherProofVerdictProduct, PublisherProofVerdictReceiptParams, SigstoreTransparencyPolicy,
    arb_malformed_publisher_proof_evidence_product, arb_malformed_publisher_proof_verdict_product,
    arb_publisher_proof_evidence_product, arb_publisher_proof_verdict_product,
    build_publisher_proof_evidence_product_from_secret,
    build_publisher_proof_verdict_product_from_bytes,
};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xA7_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        if let Some(cell) = seed.get_mut(slot) {
            *cell ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
        }
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

fn exercise_boundary_identifiers(data: &[u8]) {
    for &b in data.iter().take(16) {
        check_closed_wire_codes!(
            b,
            [
                PublisherProofDomain,
                PublisherProofUtf8Field,
                PublisherProofEncodingVersion,
                PublisherProofIdentifier,
                PublisherProofPurpose,
                PackageProvenanceAvailability,
                SigstoreTransparencyPolicy,
                OAuthProviderScope,
                PublisherProofInputSlot,
                PublisherProofInheritedField,
                PublisherProofFinalityMode,
                PublisherProofCrashRepetitionPolicy,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                PublisherProofDomain,
                PublisherProofUtf8Field,
                PublisherProofEncodingVersion,
                PublisherProofIdentifier,
                PublisherProofPurpose,
                PackageProvenanceAvailability,
                SigstoreTransparencyPolicy,
                OAuthProviderScope,
                PublisherProofInputSlot,
                PublisherProofInheritedField,
                PublisherProofFinalityMode,
                PublisherProofCrashRepetitionPolicy,
            ]
        );
    }
}

fn exercise_raw_decoders(data: &[u8]) {
    if !data.is_empty()
        && let Ok(secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: data.len(),
            },
            secret_bytes: data.to_vec(),
        })
    {
        for form in ALL_EVIDENCE_FORM_DESCRIPTORS {
            let prod = build_publisher_proof_evidence_product_from_secret(form, secret.clone());
            if let Ok(view) = prod.decode_receipt(PublisherProofEvidenceReceiptParams {
                accepted_form: form,
            }) {
                let reencoded = PublisherProofEvidenceProduct::try_new(
                    PublisherProofEvidenceConstructorParams {
                        form_descriptor: form,
                        view,
                    },
                );
                assert_eq!(reencoded, Ok(prod));
            }
        }
    }

    for form in ALL_VERDICT_FORM_DESCRIPTORS {
        let prod = build_publisher_proof_verdict_product_from_bytes(form, data.to_vec());
        if let Ok(view) = prod.decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: form,
        }) {
            let reencoded =
                PublisherProofVerdictProduct::try_new(PublisherProofVerdictConstructorParams {
                    form_descriptor: form,
                    view,
                });
            assert_eq!(reencoded, Ok(prod));
        }
    }
}

fn exercise_seeded_generators(data: &[u8]) {
    let seed = derive_seed_32(data);
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    );
    if let Ok(tree) = arb_publisher_proof_evidence_product().new_tree(&mut runner) {
        let prod = tree.current();
        let form = prod.form_descriptor();
        let decoded = prod.decode_receipt(PublisherProofEvidenceReceiptParams {
            accepted_form: form,
        });
        assert!(decoded.is_ok());
    }
    if let Ok(tree) = arb_publisher_proof_verdict_product().new_tree(&mut runner) {
        let prod = tree.current();
        let form = prod.form_descriptor();
        let decoded = prod.decode_receipt(PublisherProofVerdictReceiptParams {
            accepted_form: form,
        });
        assert!(decoded.is_ok());
    }
    let idx = data.first().copied().unwrap_or(0);
    let ev_idx = usize::from(idx)
        .checked_rem(ALL_EVIDENCE_FORM_DESCRIPTORS.len())
        .unwrap_or(0);
    if let Some(&ev_form) = ALL_EVIDENCE_FORM_DESCRIPTORS.get(ev_idx)
        && let Ok(tree) =
            arb_malformed_publisher_proof_evidence_product(ev_form).new_tree(&mut runner)
    {
        let bad = tree.current();
        assert!(
            bad.decode_receipt(PublisherProofEvidenceReceiptParams {
                accepted_form: ev_form,
            })
            .is_err()
        );
    }
    let vd_idx = usize::from(idx)
        .checked_rem(ALL_VERDICT_FORM_DESCRIPTORS.len())
        .unwrap_or(0);
    if let Some(&vd_form) = ALL_VERDICT_FORM_DESCRIPTORS.get(vd_idx)
        && let Ok(tree) =
            arb_malformed_publisher_proof_verdict_product(vd_form).new_tree(&mut runner)
    {
        let bad = tree.current();
        assert!(
            bad.decode_receipt(PublisherProofVerdictReceiptParams {
                accepted_form: vd_form,
            })
            .is_err()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    exercise_boundary_identifiers(data);
    exercise_raw_decoders(data);
    exercise_seeded_generators(data);
});
