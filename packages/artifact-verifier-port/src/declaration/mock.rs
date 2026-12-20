//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for values, trust rules, execution context, and input/output envelopes in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdFormDescriptor, build_compatibility_suite_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitment, PqKeyCommitmentFormDescriptor,
    SignatureSchemeId, build_handshake_key_commitment,
};

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactVerifierInputSlot,
    SignedArtifactBundleFormDescriptor, VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_envelopes::{
    ArtifactInputFingerprintParams, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierInput,
    ArtifactVerifierInputForms, ArtifactVerifierOutput, ArtifactVerifierOutputForms,
    ValidatedArtifactExecutionContextParams, VerifiedAttestationSlotInheritance,
};
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactReleaseVersion, ArtifactReleaseVersionConstructorParams,
    SignedArtifactBundle, SignerKeyTrustRule, SignerKeyTrustRuleConstructorParams,
    SignerKeyTrustRuleSpec, TrustedSignerKeyId, TrustedSignerKeyIdConstructorParams,
    VerifiedArtifactAttestation,
};
use super::mock_products::{
    ArtifactProvenanceBundleConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides,
    VerifiedArtifactAttestationConstructorParamsOverrides, build_artifact_provenance_bundle,
    build_signed_artifact_bundle, build_verified_artifact_attestation,
};

pub(super) const DEFAULT_RELEASE_MAJOR: u32 = 1;
pub(super) const DEFAULT_RELEASE_MINOR: u32 = 2;
pub(super) const DEFAULT_RELEASE_PATCH: u32 = 3;
pub(super) const DEFAULT_RELEASE_BUILD_SEQUENCE: u64 = 100;
pub(super) const DEFAULT_ARTIFACT_DIGEST_BYTE: u8 = 0x11;
pub(super) const DEFAULT_SIGNER_COMMITMENT_BYTE: u8 = 0x22;
pub(super) const DEFAULT_BUNDLE_DIGEST_BYTE: u8 = 0x33;
pub(super) const DEFAULT_SUITE_DIGEST_BYTE: u8 = 0x44;
pub(super) const DEFAULT_VALID_FROM_UNIX_MILLIS: u64 = 1_700_000_000_000;
pub(super) const DEFAULT_SIGNED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
pub(super) const DEFAULT_VERIFIED_AT_UNIX_MILLIS: u64 = 1_700_000_020_000;
pub(super) const DEFAULT_PROVENANCE_SEQUENCE: u64 = 42;
pub(super) const DEFAULT_ARTIFACT_BYTE_LENGTH: u64 = 65_536;

/// Optional field overrides for [`build_artifact_release_version_constructor_params`] and [`build_artifact_release_version`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactReleaseVersionConstructorParamsOverrides {
    /// Optional replacement major release component.
    pub major: Option<u32>,
    /// Optional replacement minor release component.
    pub minor: Option<u32>,
    /// Optional replacement patch release component.
    pub patch: Option<u32>,
    /// Optional replacement build-sequence component.
    pub build_sequence: Option<u64>,
}

/// Builds valid [`ArtifactReleaseVersionConstructorParams`].
#[must_use]
pub fn build_artifact_release_version_constructor_params(
    overrides: ArtifactReleaseVersionConstructorParamsOverrides,
) -> ArtifactReleaseVersionConstructorParams {
    ArtifactReleaseVersionConstructorParams {
        major: overrides.major.unwrap_or(DEFAULT_RELEASE_MAJOR),
        minor: overrides.minor.unwrap_or(DEFAULT_RELEASE_MINOR),
        patch: overrides.patch.unwrap_or(DEFAULT_RELEASE_PATCH),
        build_sequence: overrides
            .build_sequence
            .unwrap_or(DEFAULT_RELEASE_BUILD_SEQUENCE),
    }
}

/// Builds a real [`ArtifactReleaseVersion`] via [`ArtifactReleaseVersion::try_new`].
#[must_use]
pub fn build_artifact_release_version(
    overrides: ArtifactReleaseVersionConstructorParamsOverrides,
) -> ArtifactReleaseVersion {
    ArtifactReleaseVersion::try_new(build_artifact_release_version_constructor_params(overrides))
        .expect("built ArtifactReleaseVersionConstructorParams satisfy non-zero version invariant")
}

/// Optional field overrides for [`build_trusted_signer_key_id_constructor_params`] and [`build_trusted_signer_key_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TrustedSignerKeyIdConstructorParamsOverrides {
    /// Optional replacement [`SignatureSchemeId`].
    pub scheme_id: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds valid [`TrustedSignerKeyIdConstructorParams`].
#[must_use]
pub fn build_trusted_signer_key_id_constructor_params(
    overrides: TrustedSignerKeyIdConstructorParamsOverrides,
) -> TrustedSignerKeyIdConstructorParams {
    TrustedSignerKeyIdConstructorParams {
        scheme_id: overrides.scheme_id.unwrap_or(SignatureSchemeId::MlDsa87),
        key_commitment: overrides
            .key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Builds a real [`TrustedSignerKeyId`] via [`TrustedSignerKeyId::try_new`].
#[must_use]
pub fn build_trusted_signer_key_id(
    overrides: TrustedSignerKeyIdConstructorParamsOverrides,
) -> TrustedSignerKeyId {
    TrustedSignerKeyId::try_new(build_trusted_signer_key_id_constructor_params(overrides))
        .expect("built TrustedSignerKeyIdConstructorParams carry non-zero key commitment")
}

/// Optional field overrides for [`build_signer_key_trust_rule_constructor_params`] and [`build_signer_key_trust_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignerKeyTrustRuleConstructorParamsOverrides {
    /// Optional replacement [`SignerKeyTrustRuleSpec`].
    pub spec: Option<SignerKeyTrustRuleSpec>,
}

/// Builds valid [`SignerKeyTrustRuleConstructorParams`].
#[must_use]
pub fn build_signer_key_trust_rule_constructor_params(
    overrides: SignerKeyTrustRuleConstructorParamsOverrides,
) -> SignerKeyTrustRuleConstructorParams {
    SignerKeyTrustRuleConstructorParams {
        spec: overrides.spec.unwrap_or(SignerKeyTrustRuleSpec::Active {
            valid_from_unix_millis: DEFAULT_VALID_FROM_UNIX_MILLIS,
        }),
    }
}

/// Builds a real [`SignerKeyTrustRule`] via [`SignerKeyTrustRule::try_new`].
#[must_use]
pub fn build_signer_key_trust_rule(
    overrides: SignerKeyTrustRuleConstructorParamsOverrides,
) -> SignerKeyTrustRule {
    SignerKeyTrustRule::try_new(build_signer_key_trust_rule_constructor_params(overrides))
        .expect("built SignerKeyTrustRuleConstructorParams satisfy validity timestamp invariants")
}

/// Optional field overrides for [`build_artifact_verifier_execution_context_constructor_params`] and [`build_artifact_verifier_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierExecutionContextConstructorParamsOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ArtifactVerifierExecutionContextConstructorParams`].
#[must_use]
pub fn build_artifact_verifier_execution_context_constructor_params(
    overrides: ArtifactVerifierExecutionContextConstructorParamsOverrides,
) -> ArtifactVerifierExecutionContextConstructorParams {
    ArtifactVerifierExecutionContextConstructorParams {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real [`ArtifactVerifierExecutionContext`] via [`ArtifactVerifierExecutionContext::try_new`].
#[must_use]
pub fn build_artifact_verifier_execution_context(
    overrides: ArtifactVerifierExecutionContextConstructorParamsOverrides,
) -> ArtifactVerifierExecutionContext {
    ArtifactVerifierExecutionContext::try_new(
        build_artifact_verifier_execution_context_constructor_params(overrides),
    )
    .expect("built ArtifactVerifierExecutionContextConstructorParams carry non-SagaRun key")
}

/// Optional field overrides for [`build_validated_artifact_execution_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedArtifactExecutionContextParamsOverrides {
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ValidatedArtifactExecutionContextParams`].
#[must_use]
pub fn build_validated_artifact_execution_context_params(
    overrides: ValidatedArtifactExecutionContextParamsOverrides,
) -> ValidatedArtifactExecutionContextParams {
    ValidatedArtifactExecutionContextParams {
        execution_key: overrides.execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_artifact_verifier_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierInputFormsOverrides {
    /// Optional replacement [`SignedArtifactBundleFormDescriptor`].
    pub bundle_form: Option<SignedArtifactBundleFormDescriptor>,
    /// Optional replacement [`ArtifactProvenanceFormDescriptor`].
    pub provenance_form: Option<ArtifactProvenanceFormDescriptor>,
    /// Optional replacement [`CompatibilitySuiteIdFormDescriptor`].
    pub compatibility_suite_form: Option<CompatibilitySuiteIdFormDescriptor>,
    /// Optional replacement [`HandshakeKeyCommitmentFormDescriptor`].
    pub signer_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement optional [`PqKeyCommitmentFormDescriptor`].
    pub rotation_anchor_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement optional [`SingleUseFormDescriptor`].
    pub single_use_ticket_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`ArtifactVerifierInputForms`].
#[must_use]
pub fn build_artifact_verifier_input_forms(
    overrides: ArtifactVerifierInputFormsOverrides,
) -> ArtifactVerifierInputForms {
    ArtifactVerifierInputForms {
        bundle_form: overrides
            .bundle_form
            .unwrap_or(SignedArtifactBundleFormDescriptor::SigstoreCosignBundle),
        provenance_form: overrides
            .provenance_form
            .unwrap_or(ArtifactProvenanceFormDescriptor::TransparencyLogAttestation),
        compatibility_suite_form: overrides
            .compatibility_suite_form
            .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64),
        signer_commitment_form: overrides
            .signer_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        rotation_anchor_form: overrides.rotation_anchor_form.unwrap_or(None),
        single_use_ticket_form: overrides.single_use_ticket_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_verified_attestation_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifiedAttestationSlotInheritanceOverrides {
    /// Optional replacement bundle geometry/digest slot.
    pub bundle_geometry_and_digest_slot: Option<ArtifactVerifierInputSlot>,
    /// Optional replacement provenance timestamp slot.
    pub provenance_timestamp_slot: Option<ArtifactVerifierInputSlot>,
    /// Optional replacement signer commitment slot.
    pub signer_commitment_slot: Option<ArtifactVerifierInputSlot>,
    /// Optional replacement compatibility suite slot.
    pub compatibility_suite_slot: Option<ArtifactVerifierInputSlot>,
}

/// Builds a [`VerifiedAttestationSlotInheritance`] defaulting to [`VerifiedAttestationSlotInheritance::canonical`].
#[must_use]
pub fn build_verified_attestation_slot_inheritance(
    overrides: VerifiedAttestationSlotInheritanceOverrides,
) -> VerifiedAttestationSlotInheritance {
    let canonical = VerifiedAttestationSlotInheritance::canonical();
    VerifiedAttestationSlotInheritance {
        bundle_geometry_and_digest_slot: overrides
            .bundle_geometry_and_digest_slot
            .unwrap_or(canonical.bundle_geometry_and_digest_slot),
        provenance_timestamp_slot: overrides
            .provenance_timestamp_slot
            .unwrap_or(canonical.provenance_timestamp_slot),
        signer_commitment_slot: overrides
            .signer_commitment_slot
            .unwrap_or(canonical.signer_commitment_slot),
        compatibility_suite_slot: overrides
            .compatibility_suite_slot
            .unwrap_or(canonical.compatibility_suite_slot),
    }
}

/// Optional field overrides for [`build_artifact_verifier_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierOutputFormsOverrides {
    /// Optional replacement [`VerifiedArtifactAttestationFormDescriptor`].
    pub attestation_form: Option<VerifiedArtifactAttestationFormDescriptor>,
    /// Optional replacement [`VerifiedAttestationSlotInheritance`].
    pub inheritance: Option<VerifiedAttestationSlotInheritance>,
}

/// Builds a valid [`ArtifactVerifierOutputForms`].
#[must_use]
pub fn build_artifact_verifier_output_forms(
    overrides: ArtifactVerifierOutputFormsOverrides,
) -> ArtifactVerifierOutputForms {
    ArtifactVerifierOutputForms {
        attestation_form: overrides
            .attestation_form
            .unwrap_or(VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation),
        inheritance: overrides
            .inheritance
            .unwrap_or_else(VerifiedAttestationSlotInheritance::canonical),
    }
}

/// Unit overrides struct for [`build_artifact_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactInputFingerprintParamsOverrides;

/// Builds [`ArtifactInputFingerprintParams`], taking handed borrows `secret`, `digest_key`, and `context` ahead of `overrides`.
#[must_use]
pub fn build_artifact_input_fingerprint_params<'a>(
    secret: &'a SecretWrapper,
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: ArtifactInputFingerprintParamsOverrides,
) -> ArtifactInputFingerprintParams<'a> {
    ArtifactInputFingerprintParams {
        secret,
        digest_key,
        context,
    }
}

/// Optional field overrides for [`build_artifact_verifier_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierInputOverrides {
    /// Optional replacement [`SignedArtifactBundle`].
    pub signed_bundle: Option<SignedArtifactBundle>,
    /// Optional replacement [`ArtifactProvenanceBundle`].
    pub provenance_bundle: Option<ArtifactProvenanceBundle>,
    /// Optional replacement [`CompatibilitySuiteId`].
    pub compatibility_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub signer_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement optional [`PqKeyCommitment`].
    pub rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement optional [`SingleUseWrapper`].
    pub single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`ArtifactVerifierInput`].
#[must_use]
pub fn build_artifact_verifier_input(
    overrides: ArtifactVerifierInputOverrides,
) -> ArtifactVerifierInput {
    ArtifactVerifierInput {
        signed_bundle: overrides.signed_bundle.unwrap_or_else(|| {
            build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides::default())
        }),
        provenance_bundle: overrides.provenance_bundle.unwrap_or_else(|| {
            build_artifact_provenance_bundle(
                ArtifactProvenanceBundleConstructorParamsOverrides::default(),
            )
        }),
        compatibility_suite: overrides.compatibility_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        signer_key_commitment: overrides.signer_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        rotation_anchor: overrides.rotation_anchor.unwrap_or(None),
        single_use_ticket: overrides.single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_artifact_verifier_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArtifactVerifierOutputOverrides {
    /// Optional replacement [`VerifiedArtifactAttestation`].
    pub verified_attestation: Option<VerifiedArtifactAttestation>,
    /// Optional replacement optional [`SingleUseCommitReceipt`].
    pub single_use_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds a valid [`ArtifactVerifierOutput`].
#[must_use]
pub fn build_artifact_verifier_output(
    overrides: ArtifactVerifierOutputOverrides,
) -> ArtifactVerifierOutput {
    ArtifactVerifierOutput {
        verified_attestation: overrides.verified_attestation.unwrap_or_else(|| {
            build_verified_artifact_attestation(
                VerifiedArtifactAttestationConstructorParamsOverrides::default(),
            )
        }),
        single_use_commit_receipt: overrides.single_use_commit_receipt.unwrap_or(None),
    }
}
