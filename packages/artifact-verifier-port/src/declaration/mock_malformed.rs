//! Shrinking malformed-encoding `proptest` generators (`arb_malformed_*`) wrapped under valid form descriptors for [`SignedArtifactBundle`], [`ArtifactProvenanceBundle`], and [`VerifiedArtifactAttestation`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::{BoxedStrategy, Just, Strategy};
use proptest::prop_oneof;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    ARTIFACT_PROVENANCE_HEADER_BYTES, ArtifactProvenanceBundleStrategy,
    ArtifactProvenanceFormDescriptor, ArtifactTargetOs, ArtifactVerifierIdentifier,
    MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES,
    MAX_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole, SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleStrategy, SigningKeyLifecycleState,
    VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationStrategy,
};
use super::interface_products::{
    ArtifactProvenanceBundle, SignedArtifactBundle, VerifiedArtifactAttestation,
};
use super::mock_products::{
    ArtifactProvenanceBundleConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides,
    VerifiedArtifactAttestationConstructorParamsOverrides, build_artifact_provenance_bundle,
    build_signed_artifact_bundle, build_verified_artifact_attestation,
};

fn mutate_slice(base: &[u8], offset: usize, replacement: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    out[offset..offset + replacement.len()].copy_from_slice(replacement);
    out
}

fn wire_framing_corruptions(
    seed_encoding: Vec<u8>,
    max_encoded_bytes: usize,
) -> BoxedStrategy<Vec<u8>> {
    let bad_version = prop_oneof![Just(0_u8), 2_u8..=u8::MAX].prop_map({
        let base = seed_encoding.clone();
        move |bad_ver| {
            let mut out = base.clone();
            out[0] = bad_ver;
            out
        }
    });
    let truncated = (1_usize..seed_encoding.len()).prop_map({
        let base = seed_encoding.clone();
        move |cut| base[..cut].to_vec()
    });
    let trailing = (1_usize..=16_usize).prop_map({
        let base = seed_encoding.clone();
        move |extra| {
            let mut out = base.clone();
            out.extend(std::iter::repeat_n(0xEE_u8, extra));
            out
        }
    });
    let oversized = Just(vec![1_u8; max_encoded_bytes + 1]);
    prop_oneof![
        Just(Vec::new()),
        bad_version,
        truncated,
        trailing,
        oversized
    ]
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`SignedArtifactBundle`] under `form_descriptor`.
pub fn arb_malformed_signed_artifact_bundle(
    form_descriptor: SignedArtifactBundleFormDescriptor,
) -> SignedArtifactBundleStrategy {
    let seed = build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
        form_descriptor: Some(form_descriptor),
        view: None,
    })
    .encoding;

    let bad_os_wire = mutate_slice(&seed, 1, &[0_u8]);
    let bad_arch_wire = mutate_slice(&seed, 2, &[99_u8]);
    let bad_role_wire = mutate_slice(&seed, 3, &[0_u8]);
    let bad_channel_wire = mutate_slice(&seed, 4, &[77_u8]);
    let zero_version = mutate_slice(&seed, 5, &[0_u8; 20]);
    let zero_artifact_len = mutate_slice(&seed, 25, &0_u64.to_be_bytes());
    let over_artifact_len =
        mutate_slice(&seed, 25, &(MAX_VERIFIED_ARTIFACT_BYTES + 1).to_be_bytes());
    let zero_artifact_digest = mutate_slice(&seed, 33, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let bad_scheme_wire = mutate_slice(&seed, 97, &0_u16.to_be_bytes());
    let zero_signer_commitment = mutate_slice(&seed, 99, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let zero_sig_payload = {
        let mut out = seed[..SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES].to_vec();
        out[163..167].copy_from_slice(&0_u32.to_be_bytes());
        out
    };
    let declared_oversized_payload = mutate_slice(
        &seed,
        163,
        &(u32::try_from(MAX_SIGNATURE_BUNDLE_BYTES + 1).expect("fits in u32")).to_be_bytes(),
    );
    let os_mismatch = match form_descriptor {
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle => {
            mutate_slice(&seed, 1, &[255_u8])
        }
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary => {
            mutate_slice(&seed, 1, &[ArtifactTargetOs::Linux.wire_code()])
        }
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket => {
            mutate_slice(&seed, 1, &[ArtifactTargetOs::Windows.wire_code()])
        }
    };

    prop_oneof![
        wire_framing_corruptions(seed, MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES),
        Just(bad_os_wire),
        Just(bad_arch_wire),
        Just(bad_role_wire),
        Just(bad_channel_wire),
        Just(zero_version),
        Just(zero_artifact_len),
        Just(over_artifact_len),
        Just(zero_artifact_digest),
        Just(bad_scheme_wire),
        Just(zero_signer_commitment),
        Just(zero_sig_payload),
        Just(declared_oversized_payload),
        Just(os_mismatch),
    ]
    .prop_map(move |encoding| SignedArtifactBundle {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`ArtifactProvenanceBundle`] under `form_descriptor`.
pub fn arb_malformed_artifact_provenance_bundle(
    form_descriptor: ArtifactProvenanceFormDescriptor,
) -> ArtifactProvenanceBundleStrategy {
    let seed =
        build_artifact_provenance_bundle(ArtifactProvenanceBundleConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        })
        .encoding;

    let zero_bundle_digest = mutate_slice(&seed, 1, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let zero_suite_digest = mutate_slice(&seed, 65, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let zero_signed_at = mutate_slice(&seed, 129, &0_u64.to_be_bytes());
    let zero_sequence = mutate_slice(&seed, 137, &0_u64.to_be_bytes());
    let zero_payload = {
        let mut out = seed[..ARTIFACT_PROVENANCE_HEADER_BYTES].to_vec();
        out[145..149].copy_from_slice(&0_u32.to_be_bytes());
        out
    };
    let declared_oversized = mutate_slice(
        &seed,
        145,
        &(u32::try_from(MAX_PROVENANCE_PAYLOAD_BYTES + 1).expect("fits in u32")).to_be_bytes(),
    );

    prop_oneof![
        wire_framing_corruptions(seed, MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES),
        Just(zero_bundle_digest),
        Just(zero_suite_digest),
        Just(zero_signed_at),
        Just(zero_sequence),
        Just(zero_payload),
        Just(declared_oversized),
    ]
    .prop_map(move |encoding| ArtifactProvenanceBundle {
        form_descriptor,
        encoding,
    })
    .boxed()
}

/// Shrinking malformed-encoding `proptest` generator for [`VerifiedArtifactAttestation`] under `form_descriptor`.
pub fn arb_malformed_verified_artifact_attestation(
    form_descriptor: VerifiedArtifactAttestationFormDescriptor,
) -> VerifiedArtifactAttestationStrategy {
    let seed = build_verified_artifact_attestation(
        VerifiedArtifactAttestationConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        },
    )
    .encoding;

    let bad_verifier_wire = mutate_slice(&seed, 1, &[0_u8]);
    let bad_os_wire = mutate_slice(&seed, 2, &[88_u8]);
    let incompatible_verifier_os = mutate_slice(
        &seed,
        1,
        &[
            ArtifactVerifierIdentifier::Authenticode.wire_code(),
            ArtifactTargetOs::Linux.wire_code(),
        ],
    );
    let incompatible_role = match form_descriptor {
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation => mutate_slice(
            &seed,
            4,
            &[NativeArtifactRole::AtomicUpdatePackage.wire_code()],
        ),
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover => {
            mutate_slice(&seed, 4, &[NativeArtifactRole::SystemInstaller.wire_code()])
        }
    };
    let zero_version = mutate_slice(&seed, 6, &[0_u8; 20]);
    let zero_artifact_len = mutate_slice(&seed, 26, &0_u64.to_be_bytes());
    let over_artifact_len =
        mutate_slice(&seed, 26, &(MAX_VERIFIED_ARTIFACT_BYTES + 1).to_be_bytes());
    let zero_artifact_digest = mutate_slice(&seed, 34, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let bad_scheme_wire = mutate_slice(&seed, 98, &0xFFFF_u16.to_be_bytes());
    let zero_signer_commitment = mutate_slice(&seed, 100, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let revoked_lifecycle =
        mutate_slice(&seed, 164, &[SigningKeyLifecycleState::Revoked.wire_code()]);
    let bad_lifecycle_wire = mutate_slice(&seed, 164, &[0_u8]);
    let zero_suite_digest = mutate_slice(&seed, 165, &[0_u8; BYTES64_IDENTIFIER_BYTES]);
    let zero_verified_at = mutate_slice(&seed, 229, &0_u64.to_be_bytes());

    prop_oneof![
        wire_framing_corruptions(seed, VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES),
        Just(bad_verifier_wire),
        Just(bad_os_wire),
        Just(incompatible_verifier_os),
        Just(incompatible_role),
        Just(zero_version),
        Just(zero_artifact_len),
        Just(over_artifact_len),
        Just(zero_artifact_digest),
        Just(bad_scheme_wire),
        Just(zero_signer_commitment),
        Just(revoked_lifecycle),
        Just(bad_lifecycle_wire),
        Just(zero_suite_digest),
        Just(zero_verified_at),
    ]
    .prop_map(move |encoding| VerifiedArtifactAttestation {
        form_descriptor,
        encoding,
    })
    .boxed()
}
