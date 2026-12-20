//! Multi-sample seeded `proptest` form builders (`arb_*`) covering every form descriptor, boundary extreme, and interior value across [`SignedArtifactBundle`], [`ArtifactProvenanceBundle`], and [`VerifiedArtifactAttestation`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::collection;
use proptest::prelude::{BoxedStrategy, Just, Strategy, any};
use proptest::prop_oneof;
use proptest::sample::select;
use proptest::strategy::Union;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ArtifactProvenanceBundleStrategy, ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture,
    ArtifactTargetOs, ArtifactUpdateChannel, ArtifactVerifierIdentifier,
    MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES, MAX_VERIFIED_ARTIFACT_BYTES,
    MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES, MIN_VERIFIED_ARTIFACT_BYTES,
    NativeArtifactRole, SignedArtifactBundleFormDescriptor, SignedArtifactBundleStrategy,
    SigningKeyLifecycleState, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationStrategy,
};
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams,
    SignedArtifactBundle, SignedArtifactBundleConstructorParams, SignedArtifactBundleView,
    VerifiedArtifactAttestation, VerifiedArtifactAttestationConstructorParams,
    VerifiedArtifactAttestationView,
};

fn arb_non_zero_bytes64() -> BoxedStrategy<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let mut low_extreme = [0_u8; BYTES64_IDENTIFIER_BYTES];
    low_extreme[BYTES64_IDENTIFIER_BYTES - 1] = 1_u8;
    let mut high_extreme = [0_u8; BYTES64_IDENTIFIER_BYTES];
    high_extreme[0] = 0x80_u8;
    let max_extreme = [u8::MAX; BYTES64_IDENTIFIER_BYTES];
    let interior = (
        0_usize..BYTES64_IDENTIFIER_BYTES,
        1_u8..=u8::MAX,
        collection::vec(any::<u8>(), BYTES64_IDENTIFIER_BYTES),
    )
        .prop_map(|(idx, nonzero, raw)| {
            let mut out = [0_u8; BYTES64_IDENTIFIER_BYTES];
            out.copy_from_slice(&raw);
            out[idx] = nonzero;
            out
        });
    prop_oneof![
        Just(low_extreme),
        Just(high_extreme),
        Just(max_extreme),
        interior,
    ]
    .boxed()
}

fn arb_release_version() -> BoxedStrategy<ArtifactReleaseVersion> {
    let min_build = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: 0,
        minor: 0,
        patch: 0,
        build_sequence: 1,
    })
    .expect("0.0.0+1 is valid");
    let max_ver = ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
        major: u32::MAX,
        minor: u32::MAX,
        patch: u32::MAX,
        build_sequence: u64::MAX,
    })
    .expect("max version is valid");
    let interior = (any::<u32>(), any::<u32>(), any::<u32>(), 1_u64..=u64::MAX).prop_map(
        |(major, minor, patch, build_sequence)| {
            ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
                major,
                minor,
                patch,
                build_sequence,
            })
            .expect("nonzero build_sequence produces a valid release version")
        },
    );
    prop_oneof![Just(min_build), Just(max_ver), interior].boxed()
}

fn arb_artifact_byte_length() -> BoxedStrategy<u64> {
    prop_oneof![
        Just(MIN_VERIFIED_ARTIFACT_BYTES),
        Just(MAX_VERIFIED_ARTIFACT_BYTES),
        MIN_VERIFIED_ARTIFACT_BYTES..=MAX_VERIFIED_ARTIFACT_BYTES,
    ]
    .boxed()
}

fn arb_nonzero_u64() -> BoxedStrategy<u64> {
    prop_oneof![Just(1_u64), Just(u64::MAX), 1_u64..=u64::MAX].boxed()
}

fn arb_bounded_payload(min_bytes: usize, max_bytes: usize) -> BoxedStrategy<Vec<u8>> {
    let min_payload = vec![0x5A_u8; min_bytes];
    let max_payload = vec![0xA5_u8; max_bytes];
    let interior_small = collection::vec(any::<u8>(), min_bytes..=256.min(max_bytes));
    let interior_large =
        (min_bytes..=max_bytes, any::<u8>()).prop_map(|(len, fill)| vec![fill; len]);
    prop_oneof![
        Just(min_payload),
        Just(max_payload),
        interior_small,
        interior_large,
    ]
    .boxed()
}

fn arb_target_os_for_verifier(
    verifier: ArtifactVerifierIdentifier,
) -> BoxedStrategy<ArtifactTargetOs> {
    match verifier {
        ArtifactVerifierIdentifier::Sigstore => select(ArtifactTargetOs::ALL.to_vec()).boxed(),
        ArtifactVerifierIdentifier::Authenticode => Just(ArtifactTargetOs::Windows).boxed(),
        ArtifactVerifierIdentifier::AppleNotarization => Just(ArtifactTargetOs::Macos).boxed(),
    }
}

fn arb_role_for_attestation_form(
    form_descriptor: VerifiedArtifactAttestationFormDescriptor,
) -> BoxedStrategy<NativeArtifactRole> {
    match form_descriptor {
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation => select(vec![
            NativeArtifactRole::StandaloneExecutable,
            NativeArtifactRole::SystemInstaller,
        ])
        .boxed(),
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover => {
            Just(NativeArtifactRole::AtomicUpdatePackage).boxed()
        }
    }
}

/// Multi-sample seeded `proptest` generator emitting valid [`SignedArtifactBundle`] instances for `form_descriptor`.
pub fn arb_signed_artifact_bundle_for_form(
    form_descriptor: SignedArtifactBundleFormDescriptor,
) -> SignedArtifactBundleStrategy {
    let verifier = form_descriptor.required_verifier();
    (
        arb_target_os_for_verifier(verifier),
        select(ArtifactTargetArchitecture::ALL.to_vec()),
        select(NativeArtifactRole::ALL.to_vec()),
        select(ArtifactUpdateChannel::ALL.to_vec()),
        arb_release_version(),
        arb_artifact_byte_length(),
        arb_non_zero_bytes64(),
        select(SignatureSchemeId::ALL.to_vec()),
        arb_non_zero_bytes64(),
        arb_bounded_payload(MIN_SIGNATURE_BUNDLE_BYTES, MAX_SIGNATURE_BUNDLE_BYTES),
    )
        .prop_map(
            move |(
                target_os,
                target_arch,
                artifact_role,
                update_channel,
                release_version,
                artifact_byte_length,
                artifact_sha512_digest,
                signer_scheme,
                signer_key_commitment,
                signature_bundle_bytes,
            )| {
                SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
                    form_descriptor,
                    view: SignedArtifactBundleView {
                        target_os,
                        target_arch,
                        artifact_role,
                        update_channel,
                        release_version,
                        artifact_byte_length,
                        artifact_sha512_digest,
                        signer_scheme,
                        signer_key_commitment,
                        signature_bundle_bytes,
                    },
                })
                .expect("arb_signed_artifact_bundle_for_form produces valid SignedArtifactBundle")
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` generator spanning every [`SignedArtifactBundleFormDescriptor`] variant.
pub fn arb_signed_artifact_bundle() -> SignedArtifactBundleStrategy {
    Union::new(
        SignedArtifactBundleFormDescriptor::ALL
            .into_iter()
            .map(arb_signed_artifact_bundle_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` generator emitting valid [`ArtifactProvenanceBundle`] instances for `form_descriptor`.
pub fn arb_artifact_provenance_bundle_for_form(
    form_descriptor: ArtifactProvenanceFormDescriptor,
) -> ArtifactProvenanceBundleStrategy {
    (
        arb_non_zero_bytes64(),
        arb_non_zero_bytes64(),
        arb_nonzero_u64(),
        arb_nonzero_u64(),
        arb_bounded_payload(MIN_PROVENANCE_PAYLOAD_BYTES, MAX_PROVENANCE_PAYLOAD_BYTES),
    )
        .prop_map(
            move |(
                bundle_digest,
                compatibility_suite_digest,
                signed_at_unix_millis,
                transparency_or_ticket_sequence,
                provenance_payload_bytes,
            )| {
                ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
                    form_descriptor,
                    view: ArtifactProvenanceBundleView {
                        bundle_digest,
                        compatibility_suite_digest,
                        signed_at_unix_millis,
                        transparency_or_ticket_sequence,
                        provenance_payload_bytes,
                    },
                })
                .expect(
                    "arb_artifact_provenance_bundle_for_form produces valid ArtifactProvenanceBundle",
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` generator spanning every [`ArtifactProvenanceFormDescriptor`] variant.
pub fn arb_artifact_provenance_bundle() -> ArtifactProvenanceBundleStrategy {
    Union::new(
        ArtifactProvenanceFormDescriptor::ALL
            .into_iter()
            .map(arb_artifact_provenance_bundle_for_form),
    )
    .boxed()
}

/// Multi-sample seeded `proptest` generator emitting valid [`VerifiedArtifactAttestation`] instances for `form_descriptor`.
pub fn arb_verified_artifact_attestation_for_form(
    form_descriptor: VerifiedArtifactAttestationFormDescriptor,
) -> VerifiedArtifactAttestationStrategy {
    let verifier_and_os = select(ArtifactVerifierIdentifier::ALL.to_vec())
        .prop_flat_map(|v| (Just(v), arb_target_os_for_verifier(v)));
    let admitted_lifecycle = select(vec![
        SigningKeyLifecycleState::Active,
        SigningKeyLifecycleState::RetiredHistorical,
    ]);
    (
        verifier_and_os,
        select(ArtifactTargetArchitecture::ALL.to_vec()),
        arb_role_for_attestation_form(form_descriptor),
        select(ArtifactUpdateChannel::ALL.to_vec()),
        arb_release_version(),
        arb_artifact_byte_length(),
        arb_non_zero_bytes64(),
        select(SignatureSchemeId::ALL.to_vec()),
        arb_non_zero_bytes64(),
        admitted_lifecycle,
        arb_non_zero_bytes64(),
        arb_nonzero_u64(),
    )
        .prop_map(
            move |(
                (verifier, target_os),
                target_arch,
                artifact_role,
                update_channel,
                release_version,
                artifact_byte_length,
                artifact_sha512_digest,
                verified_signer_scheme,
                verified_signer_key_commitment,
                signer_lifecycle_state,
                compatibility_suite_digest,
                verified_at_unix_millis,
            )| {
                VerifiedArtifactAttestation::try_new(
                    VerifiedArtifactAttestationConstructorParams {
                        form_descriptor,
                        view: VerifiedArtifactAttestationView {
                            verifier,
                            target_os,
                            target_arch,
                            artifact_role,
                            update_channel,
                            release_version,
                            artifact_byte_length,
                            artifact_sha512_digest,
                            verified_signer_scheme,
                            verified_signer_key_commitment,
                            signer_lifecycle_state,
                            compatibility_suite_digest,
                            verified_at_unix_millis,
                        },
                    },
                )
                .expect(
                    "arb_verified_artifact_attestation_for_form produces valid VerifiedArtifactAttestation",
                )
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` generator spanning every [`VerifiedArtifactAttestationFormDescriptor`] variant.
pub fn arb_verified_artifact_attestation() -> VerifiedArtifactAttestationStrategy {
    Union::new(
        VerifiedArtifactAttestationFormDescriptor::ALL
            .into_iter()
            .map(arb_verified_artifact_attestation_for_form),
    )
    .boxed()
}
