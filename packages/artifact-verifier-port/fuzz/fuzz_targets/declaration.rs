//! Coverage-guided `libfuzzer-sys` fuzz target exercising the public and `test-support` surface of `artifact_verifier_port::declaration` across all three product receipt decoders (`SignedArtifactBundle`, `ArtifactProvenanceBundle`, `VerifiedArtifactAttestation`) and all 21 closed identifier and form-descriptor boundary admissions (`SI-04`, `IC-02`, `XA-08`, `S30`).

#![no_main]

use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceFormDescriptor,
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierCrashRepetition, ArtifactVerifierCrossSlotRelation, ArtifactVerifierDomain,
    ArtifactVerifierEncodingVersion, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierInputSlot,
    ArtifactVerifierRequiredSlotSet, ArtifactVerifierSideEffectDeclaration,
    DowngradeComparisonPolicy, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParams, SignerTimestampDecision,
    SigningKeyLifecycleState, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor, VerifiedArtifactAttestationReceiptParams,
    arb_malformed_artifact_provenance_bundle, arb_malformed_signed_artifact_bundle,
    arb_malformed_verified_artifact_attestation,
};
use libfuzzer_sys::fuzz_target;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0x6D_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

macro_rules! check_closed_wire_codes {
    ($byte:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_wire_code($byte) {
                assert_eq!(variant.wire_code(), $byte);
                assert_eq!($ty::try_from($byte), Ok(variant));
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($text:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(variant) = $ty::try_from_name($text) {
                assert_eq!(variant.name(), $text);
                assert_eq!($ty::try_from($text), Ok(variant));
            }
        )*
    };
}

fn exercise_closed_admissions(data: &[u8]) {
    for &byte in data.iter().take(32) {
        check_closed_wire_codes!(
            byte,
            [
                ArtifactVerifierDomain,
                ArtifactVerifierEncodingVersion,
                ArtifactVerifierIdentifier,
                ArtifactTargetOs,
                ArtifactTargetArchitecture,
                NativeArtifactRole,
                ArtifactUpdateChannel,
                SigningKeyLifecycleState,
                SignerTimestampDecision,
                DowngradeComparisonPolicy,
                RotationAnchorRequirement,
                SingleUseTicketRequirement,
                ArtifactVerifierInputSlot,
                ArtifactVerifierRequiredSlotSet,
                ArtifactVerifierCrossSlotRelation,
                ArtifactVerifierCrashRepetition,
                ArtifactVerifierSideEffectDeclaration,
                ArtifactVerifierInnerSelectionPolicy,
                SignedArtifactBundleFormDescriptor,
                ArtifactProvenanceFormDescriptor,
                VerifiedArtifactAttestationFormDescriptor,
            ]
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        check_closed_names!(
            text,
            [
                ArtifactVerifierDomain,
                ArtifactVerifierEncodingVersion,
                ArtifactVerifierIdentifier,
                ArtifactTargetOs,
                ArtifactTargetArchitecture,
                NativeArtifactRole,
                ArtifactUpdateChannel,
                SigningKeyLifecycleState,
                SignerTimestampDecision,
                DowngradeComparisonPolicy,
                RotationAnchorRequirement,
                SingleUseTicketRequirement,
                ArtifactVerifierInputSlot,
                ArtifactVerifierRequiredSlotSet,
                ArtifactVerifierCrossSlotRelation,
                ArtifactVerifierCrashRepetition,
                ArtifactVerifierSideEffectDeclaration,
                ArtifactVerifierInnerSelectionPolicy,
                SignedArtifactBundleFormDescriptor,
                ArtifactProvenanceFormDescriptor,
                VerifiedArtifactAttestationFormDescriptor,
            ]
        );
    }
}

fn exercise_seeded_malformed_decoders(seed: &[u8; 32]) {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, seed),
    );

    for form in SignedArtifactBundleFormDescriptor::ALL {
        if let Ok(tree) = arb_malformed_signed_artifact_bundle(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(SignedArtifactBundleReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    for form in ArtifactProvenanceFormDescriptor::ALL {
        if let Ok(tree) = arb_malformed_artifact_provenance_bundle(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(ArtifactProvenanceBundleReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }

    for form in VerifiedArtifactAttestationFormDescriptor::ALL {
        if let Ok(tree) = arb_malformed_verified_artifact_attestation(form).new_tree(&mut runner) {
            let malformed = tree.current();
            assert!(
                malformed
                    .decode_receipt(VerifiedArtifactAttestationReceiptParams {
                        accepted_form: form,
                    })
                    .is_err()
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let seed = derive_seed_32(data);
    exercise_closed_admissions(data);
    exercise_seeded_malformed_decoders(&seed);
});
