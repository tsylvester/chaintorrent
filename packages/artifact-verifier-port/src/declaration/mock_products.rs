//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`SignedArtifactBundle`], [`ArtifactProvenanceBundle`], [`VerifiedArtifactAttestation`], and conformance runner parameters.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierIdentifier, NativeArtifactRole,
    SignedArtifactBundleFormDescriptor, SigningKeyLifecycleState,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::{
    ArtifactVerifierConformanceCheck, ArtifactVerifierDeclarationConformanceDeps,
    ArtifactVerifierDeclarationConformanceParams, ArtifactVerifierDeclarationConformancePayload,
    ArtifactVerifierDeclarationConformanceSuccessReturn, ArtifactVerifierDeclarationRegressionCase,
    ArtifactVerifierProductSample,
};
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleReceiptParams, ArtifactProvenanceBundleView, ArtifactReleaseVersion,
    SignedArtifactBundle, SignedArtifactBundleConstructorParams, SignedArtifactBundleReceiptParams,
    SignedArtifactBundleView, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationConstructorParams, VerifiedArtifactAttestationReceiptParams,
    VerifiedArtifactAttestationView,
};
use super::mock::{
    ArtifactReleaseVersionConstructorParamsOverrides, DEFAULT_ARTIFACT_BYTE_LENGTH,
    DEFAULT_ARTIFACT_DIGEST_BYTE, DEFAULT_BUNDLE_DIGEST_BYTE, DEFAULT_PROVENANCE_SEQUENCE,
    DEFAULT_SIGNED_AT_UNIX_MILLIS, DEFAULT_SIGNER_COMMITMENT_BYTE, DEFAULT_SUITE_DIGEST_BYTE,
    DEFAULT_VERIFIED_AT_UNIX_MILLIS, build_artifact_release_version,
};

const DEFAULT_SIGNATURE_BUNDLE_FILL_BYTE: u8 = 0xAA;
const DEFAULT_SIGNATURE_BUNDLE_LEN: usize = 64;
const DEFAULT_PROVENANCE_PAYLOAD_FILL_BYTE: u8 = 0xBB;
const DEFAULT_PROVENANCE_PAYLOAD_LEN: usize = 48;
const DEFAULT_CONFORMANCE_PROPTEST_CASES: u32 = 8;
const DEFAULT_CONFORMANCE_SEED: [u8; 32] = [0x5C_u8; 32];

fn default_os_for_bundle_form(form: SignedArtifactBundleFormDescriptor) -> ArtifactTargetOs {
    match form {
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle => ArtifactTargetOs::Linux,
        SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary => ArtifactTargetOs::Windows,
        SignedArtifactBundleFormDescriptor::AppleNotarizedTicket => ArtifactTargetOs::Macos,
    }
}

fn default_role_for_attestation_form(
    form: VerifiedArtifactAttestationFormDescriptor,
) -> NativeArtifactRole {
    match form {
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation => {
            NativeArtifactRole::StandaloneExecutable
        }
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover => {
            NativeArtifactRole::AtomicUpdatePackage
        }
    }
}

/// Optional field overrides for [`build_signed_artifact_bundle_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleViewOverrides {
    /// Optional replacement target host OS.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional replacement target host CPU architecture.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional replacement native artifact role.
    pub artifact_role: Option<NativeArtifactRole>,
    /// Optional replacement update channel.
    pub update_channel: Option<ArtifactUpdateChannel>,
    /// Optional replacement release version.
    pub release_version: Option<ArtifactReleaseVersion>,
    /// Optional replacement candidate artifact byte length.
    pub artifact_byte_length: Option<u64>,
    /// Optional replacement `64`-byte artifact `SHA-512` digest.
    pub artifact_sha512_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement signer signature scheme.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement raw signature-bundle bytes.
    pub signature_bundle_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`SignedArtifactBundleView`].
#[must_use]
pub fn build_signed_artifact_bundle_view(
    overrides: SignedArtifactBundleViewOverrides,
) -> SignedArtifactBundleView {
    SignedArtifactBundleView {
        target_os: overrides.target_os.unwrap_or(ArtifactTargetOs::Linux),
        target_arch: overrides
            .target_arch
            .unwrap_or(ArtifactTargetArchitecture::X86_64),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(NativeArtifactRole::StandaloneExecutable),
        update_channel: overrides
            .update_channel
            .unwrap_or(ArtifactUpdateChannel::Stable),
        release_version: overrides.release_version.unwrap_or_else(|| {
            build_artifact_release_version(
                ArtifactReleaseVersionConstructorParamsOverrides::default(),
            )
        }),
        artifact_byte_length: overrides
            .artifact_byte_length
            .unwrap_or(DEFAULT_ARTIFACT_BYTE_LENGTH),
        artifact_sha512_digest: overrides
            .artifact_sha512_digest
            .unwrap_or([DEFAULT_ARTIFACT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signer_scheme: overrides
            .signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signature_bundle_bytes: overrides.signature_bundle_bytes.unwrap_or_else(|| {
            vec![DEFAULT_SIGNATURE_BUNDLE_FILL_BYTE; DEFAULT_SIGNATURE_BUNDLE_LEN]
        }),
    }
}

/// Optional field overrides for [`build_signed_artifact_bundle_constructor_params`] and [`build_signed_artifact_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleConstructorParamsOverrides {
    /// Optional replacement [`SignedArtifactBundleFormDescriptor`].
    pub form_descriptor: Option<SignedArtifactBundleFormDescriptor>,
    /// Optional replacement [`SignedArtifactBundleView`].
    pub view: Option<SignedArtifactBundleView>,
}

/// Builds valid [`SignedArtifactBundleConstructorParams`] keeping `view.target_os` compatible with `form_descriptor` when only one is overridden.
#[must_use]
pub fn build_signed_artifact_bundle_constructor_params(
    overrides: SignedArtifactBundleConstructorParamsOverrides,
) -> SignedArtifactBundleConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle);
    let view = overrides.view.unwrap_or_else(|| {
        build_signed_artifact_bundle_view(SignedArtifactBundleViewOverrides {
            target_os: Some(default_os_for_bundle_form(form_descriptor)),
            ..SignedArtifactBundleViewOverrides::default()
        })
    });
    SignedArtifactBundleConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`SignedArtifactBundle`] via [`SignedArtifactBundle::try_new`].
#[must_use]
pub fn build_signed_artifact_bundle(
    overrides: SignedArtifactBundleConstructorParamsOverrides,
) -> SignedArtifactBundle {
    SignedArtifactBundle::try_new(build_signed_artifact_bundle_constructor_params(overrides))
        .expect(
            "built SignedArtifactBundleConstructorParams satisfy SignedArtifactBundle invariants",
        )
}

/// Optional field overrides for [`build_signed_artifact_bundle_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedArtifactBundleReceiptParamsOverrides {
    /// Optional replacement accepted [`SignedArtifactBundleFormDescriptor`].
    pub accepted_form: Option<SignedArtifactBundleFormDescriptor>,
}

/// Builds valid [`SignedArtifactBundleReceiptParams`].
#[must_use]
pub fn build_signed_artifact_bundle_receipt_params(
    overrides: SignedArtifactBundleReceiptParamsOverrides,
) -> SignedArtifactBundleReceiptParams {
    SignedArtifactBundleReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle),
    }
}

/// Optional field overrides for [`build_artifact_provenance_bundle_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleViewOverrides {
    /// Optional replacement `64`-byte signed-bundle digest.
    pub bundle_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte compatibility-suite digest.
    pub compatibility_suite_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement signing timestamp in Unix milliseconds.
    pub signed_at_unix_millis: Option<u64>,
    /// Optional replacement transparency-log or ticket sequence number.
    pub transparency_or_ticket_sequence: Option<u64>,
    /// Optional replacement raw provenance payload bytes.
    pub provenance_payload_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`ArtifactProvenanceBundleView`].
#[must_use]
pub fn build_artifact_provenance_bundle_view(
    overrides: ArtifactProvenanceBundleViewOverrides,
) -> ArtifactProvenanceBundleView {
    ArtifactProvenanceBundleView {
        bundle_digest: overrides
            .bundle_digest
            .unwrap_or([DEFAULT_BUNDLE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        compatibility_suite_digest: overrides
            .compatibility_suite_digest
            .unwrap_or([DEFAULT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signed_at_unix_millis: overrides
            .signed_at_unix_millis
            .unwrap_or(DEFAULT_SIGNED_AT_UNIX_MILLIS),
        transparency_or_ticket_sequence: overrides
            .transparency_or_ticket_sequence
            .unwrap_or(DEFAULT_PROVENANCE_SEQUENCE),
        provenance_payload_bytes: overrides.provenance_payload_bytes.unwrap_or_else(|| {
            vec![DEFAULT_PROVENANCE_PAYLOAD_FILL_BYTE; DEFAULT_PROVENANCE_PAYLOAD_LEN]
        }),
    }
}

/// Optional field overrides for [`build_artifact_provenance_bundle_constructor_params`] and [`build_artifact_provenance_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleConstructorParamsOverrides {
    /// Optional replacement [`ArtifactProvenanceFormDescriptor`].
    pub form_descriptor: Option<ArtifactProvenanceFormDescriptor>,
    /// Optional replacement [`ArtifactProvenanceBundleView`].
    pub view: Option<ArtifactProvenanceBundleView>,
}

/// Builds valid [`ArtifactProvenanceBundleConstructorParams`].
#[must_use]
pub fn build_artifact_provenance_bundle_constructor_params(
    overrides: ArtifactProvenanceBundleConstructorParamsOverrides,
) -> ArtifactProvenanceBundleConstructorParams {
    ArtifactProvenanceBundleConstructorParams {
        form_descriptor: overrides
            .form_descriptor
            .unwrap_or(ArtifactProvenanceFormDescriptor::TransparencyLogAttestation),
        view: overrides.view.unwrap_or_else(|| {
            build_artifact_provenance_bundle_view(ArtifactProvenanceBundleViewOverrides::default())
        }),
    }
}

/// Builds a real [`ArtifactProvenanceBundle`] via [`ArtifactProvenanceBundle::try_new`].
#[must_use]
pub fn build_artifact_provenance_bundle(
    overrides: ArtifactProvenanceBundleConstructorParamsOverrides,
) -> ArtifactProvenanceBundle {
    ArtifactProvenanceBundle::try_new(build_artifact_provenance_bundle_constructor_params(
        overrides,
    ))
    .expect(
        "built ArtifactProvenanceBundleConstructorParams satisfy ArtifactProvenanceBundle invariants",
    )
}

/// Optional field overrides for [`build_artifact_provenance_bundle_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactProvenanceBundleReceiptParamsOverrides {
    /// Optional replacement accepted [`ArtifactProvenanceFormDescriptor`].
    pub accepted_form: Option<ArtifactProvenanceFormDescriptor>,
}

/// Builds valid [`ArtifactProvenanceBundleReceiptParams`].
#[must_use]
pub fn build_artifact_provenance_bundle_receipt_params(
    overrides: ArtifactProvenanceBundleReceiptParamsOverrides,
) -> ArtifactProvenanceBundleReceiptParams {
    ArtifactProvenanceBundleReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ArtifactProvenanceFormDescriptor::TransparencyLogAttestation),
    }
}

/// Optional field overrides for [`build_verified_artifact_attestation_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationViewOverrides {
    /// Optional replacement verifier member identifier.
    pub verifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement target host OS.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional replacement target host CPU architecture.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional replacement native artifact role.
    pub artifact_role: Option<NativeArtifactRole>,
    /// Optional replacement update channel.
    pub update_channel: Option<ArtifactUpdateChannel>,
    /// Optional replacement release version.
    pub release_version: Option<ArtifactReleaseVersion>,
    /// Optional replacement candidate artifact byte length.
    pub artifact_byte_length: Option<u64>,
    /// Optional replacement `64`-byte artifact `SHA-512` digest.
    pub artifact_sha512_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement verified signer signature scheme.
    pub verified_signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte verified signer key commitment.
    pub verified_signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement verified signer lifecycle state.
    pub signer_lifecycle_state: Option<SigningKeyLifecycleState>,
    /// Optional replacement `64`-byte compatibility-suite digest.
    pub compatibility_suite_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement verification timestamp in Unix milliseconds.
    pub verified_at_unix_millis: Option<u64>,
}

/// Builds a valid [`VerifiedArtifactAttestationView`].
#[must_use]
pub fn build_verified_artifact_attestation_view(
    overrides: VerifiedArtifactAttestationViewOverrides,
) -> VerifiedArtifactAttestationView {
    let verifier = overrides
        .verifier
        .unwrap_or(ArtifactVerifierIdentifier::Sigstore);
    let default_os = match verifier {
        ArtifactVerifierIdentifier::Sigstore => ArtifactTargetOs::Linux,
        ArtifactVerifierIdentifier::Authenticode => ArtifactTargetOs::Windows,
        ArtifactVerifierIdentifier::AppleNotarization => ArtifactTargetOs::Macos,
    };
    VerifiedArtifactAttestationView {
        verifier,
        target_os: overrides.target_os.unwrap_or(default_os),
        target_arch: overrides
            .target_arch
            .unwrap_or(ArtifactTargetArchitecture::X86_64),
        artifact_role: overrides
            .artifact_role
            .unwrap_or(NativeArtifactRole::StandaloneExecutable),
        update_channel: overrides
            .update_channel
            .unwrap_or(ArtifactUpdateChannel::Stable),
        release_version: overrides.release_version.unwrap_or_else(|| {
            build_artifact_release_version(
                ArtifactReleaseVersionConstructorParamsOverrides::default(),
            )
        }),
        artifact_byte_length: overrides
            .artifact_byte_length
            .unwrap_or(DEFAULT_ARTIFACT_BYTE_LENGTH),
        artifact_sha512_digest: overrides
            .artifact_sha512_digest
            .unwrap_or([DEFAULT_ARTIFACT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        verified_signer_scheme: overrides
            .verified_signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        verified_signer_key_commitment: overrides
            .verified_signer_key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        signer_lifecycle_state: overrides
            .signer_lifecycle_state
            .unwrap_or(SigningKeyLifecycleState::Active),
        compatibility_suite_digest: overrides
            .compatibility_suite_digest
            .unwrap_or([DEFAULT_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        verified_at_unix_millis: overrides
            .verified_at_unix_millis
            .unwrap_or(DEFAULT_VERIFIED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_verified_artifact_attestation_constructor_params`] and [`build_verified_artifact_attestation`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationConstructorParamsOverrides {
    /// Optional replacement [`VerifiedArtifactAttestationFormDescriptor`].
    pub form_descriptor: Option<VerifiedArtifactAttestationFormDescriptor>,
    /// Optional replacement [`VerifiedArtifactAttestationView`].
    pub view: Option<VerifiedArtifactAttestationView>,
}

/// Builds valid [`VerifiedArtifactAttestationConstructorParams`] aligning `view.artifact_role` with `form_descriptor`.
#[must_use]
pub fn build_verified_artifact_attestation_constructor_params(
    overrides: VerifiedArtifactAttestationConstructorParamsOverrides,
) -> VerifiedArtifactAttestationConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (
            VerifiedArtifactAttestationFormDescriptor::for_artifact_role(
                explicit_view.artifact_role,
            ),
            explicit_view,
        ),
        (Some(form), None) => (
            form,
            build_verified_artifact_attestation_view(VerifiedArtifactAttestationViewOverrides {
                artifact_role: Some(default_role_for_attestation_form(form)),
                ..VerifiedArtifactAttestationViewOverrides::default()
            }),
        ),
        (None, None) => (
            VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
            build_verified_artifact_attestation_view(
                VerifiedArtifactAttestationViewOverrides::default(),
            ),
        ),
    };
    VerifiedArtifactAttestationConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real [`VerifiedArtifactAttestation`] via [`VerifiedArtifactAttestation::try_new`].
#[must_use]
pub fn build_verified_artifact_attestation(
    overrides: VerifiedArtifactAttestationConstructorParamsOverrides,
) -> VerifiedArtifactAttestation {
    VerifiedArtifactAttestation::try_new(build_verified_artifact_attestation_constructor_params(
        overrides,
    ))
    .expect(
        "built VerifiedArtifactAttestationConstructorParams satisfy VerifiedArtifactAttestation invariants",
    )
}

/// Optional field overrides for [`build_verified_artifact_attestation_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedArtifactAttestationReceiptParamsOverrides {
    /// Optional replacement accepted [`VerifiedArtifactAttestationFormDescriptor`].
    pub accepted_form: Option<VerifiedArtifactAttestationFormDescriptor>,
}

/// Builds valid [`VerifiedArtifactAttestationReceiptParams`].
#[must_use]
pub fn build_verified_artifact_attestation_receipt_params(
    overrides: VerifiedArtifactAttestationReceiptParamsOverrides,
) -> VerifiedArtifactAttestationReceiptParams {
    VerifiedArtifactAttestationReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation),
    }
}

/// Unit overrides struct for [`build_artifact_verifier_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierDeclarationConformanceDepsOverrides;

/// Builds [`ArtifactVerifierDeclarationConformanceDeps`].
#[must_use]
pub fn build_artifact_verifier_declaration_conformance_deps(
    _overrides: ArtifactVerifierDeclarationConformanceDepsOverrides,
) -> ArtifactVerifierDeclarationConformanceDeps {
    ArtifactVerifierDeclarationConformanceDeps
}

/// Optional field overrides for [`build_artifact_verifier_declaration_conformance_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformanceParamsOverrides {
    /// Optional replacement `proptest` case count per strategy.
    pub proptest_cases: Option<u32>,
    /// Optional replacement deterministic ChaCha seed.
    pub seed: Option<[u8; 32]>,
    /// Optional replacement selected conformance checks.
    pub checks: Option<BTreeSet<ArtifactVerifierConformanceCheck>>,
}

/// Builds valid [`ArtifactVerifierDeclarationConformanceParams`].
#[must_use]
pub fn build_artifact_verifier_declaration_conformance_params(
    overrides: ArtifactVerifierDeclarationConformanceParamsOverrides,
) -> ArtifactVerifierDeclarationConformanceParams {
    ArtifactVerifierDeclarationConformanceParams {
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONFORMANCE_PROPTEST_CASES),
        seed: overrides.seed.unwrap_or(DEFAULT_CONFORMANCE_SEED),
        checks: overrides
            .checks
            .unwrap_or_else(|| ArtifactVerifierConformanceCheck::ALL.into_iter().collect()),
    }
}

/// Optional field overrides for [`build_artifact_verifier_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierDeclarationRegressionCaseOverrides {
    /// Optional replacement conformance check.
    pub check: Option<ArtifactVerifierConformanceCheck>,
    /// Optional replacement product sample.
    pub sample: Option<ArtifactVerifierProductSample>,
}

/// Builds a valid [`ArtifactVerifierDeclarationRegressionCase`].
#[must_use]
pub fn build_artifact_verifier_declaration_regression_case(
    overrides: ArtifactVerifierDeclarationRegressionCaseOverrides,
) -> ArtifactVerifierDeclarationRegressionCase {
    ArtifactVerifierDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(ArtifactVerifierConformanceCheck::ValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            ArtifactVerifierProductSample::SignedBundle(build_signed_artifact_bundle(
                SignedArtifactBundleConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConformancePayloadOverrides {
    /// Optional replacement persisted regression cases.
    pub regression_cases: Option<Vec<ArtifactVerifierDeclarationRegressionCase>>,
}

/// Builds valid [`ArtifactVerifierDeclarationConformancePayload`].
#[must_use]
pub fn build_artifact_verifier_declaration_conformance_payload(
    overrides: ArtifactVerifierDeclarationConformancePayloadOverrides,
) -> ArtifactVerifierDeclarationConformancePayload {
    ArtifactVerifierDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_artifact_verifier_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement verified case count.
    pub cases_verified: Option<usize>,
}

/// Builds valid [`ArtifactVerifierDeclarationConformanceSuccessReturn`].
#[must_use]
pub fn build_artifact_verifier_declaration_conformance_success_return(
    overrides: ArtifactVerifierDeclarationConformanceSuccessReturnOverrides,
) -> ArtifactVerifierDeclarationConformanceSuccessReturn {
    ArtifactVerifierDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}
