//! Reusable `test-support` `Overrides`, `build_*` builders for [`ArtifactVerifierPlanParams`] and [`ArtifactVerifierDeclaration`], and standalone conformance function mock.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierCrossSlotRelation, ArtifactVerifierIdentifier,
    ArtifactVerifierInnerSelectionPolicy, ArtifactVerifierSideEffectDeclaration,
    DowngradeComparisonPolicy, MAX_PROVENANCE_PAYLOAD_BYTES, MAX_SIGNATURE_BUNDLE_BYTES,
    MAX_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole, RotationAnchorRequirement,
    SignedArtifactBundleFormDescriptor, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_envelopes::{
    ArtifactVerifierDeclaration, ArtifactVerifierDeclarationConstructorParams,
    ArtifactVerifierPlanParams, ArtifactVerifierPlanParamsConstructorParams,
    CanonicalMemberDeclarationParams, VerifiedAttestationSlotInheritance,
};
use super::interface_error::{
    ArtifactVerifierDeclarationConformanceDeps, ArtifactVerifierDeclarationConformanceParams,
    ArtifactVerifierDeclarationConformancePayload, ArtifactVerifierDeclarationConformanceReturn,
};
use super::interface_products::{ArtifactReleaseVersion, SignerKeyTrustRule, TrustedSignerKeyId};
use super::mock::{
    ArtifactReleaseVersionConstructorParamsOverrides, SignerKeyTrustRuleConstructorParamsOverrides,
    TrustedSignerKeyIdConstructorParamsOverrides, build_artifact_release_version,
    build_signer_key_trust_rule, build_trusted_signer_key_id,
};
use super::mock_products::{
    ArtifactVerifierDeclarationConformanceSuccessReturnOverrides,
    build_artifact_verifier_declaration_conformance_success_return,
};

/// Optional field overrides for [`build_artifact_verifier_plan_params_constructor_params`] and [`build_artifact_verifier_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierPlanParamsConstructorParamsOverrides {
    /// Optional replacement target host OS.
    pub target_os: Option<ArtifactTargetOs>,
    /// Optional replacement target host CPU architecture.
    pub target_arch: Option<ArtifactTargetArchitecture>,
    /// Optional replacement expected artifact role.
    pub expected_artifact_role: Option<NativeArtifactRole>,
    /// Optional replacement required update channel.
    pub required_update_channel: Option<ArtifactUpdateChannel>,
    /// Optional replacement installed release-version floor.
    pub installed_version_floor: Option<Option<ArtifactReleaseVersion>>,
    /// Optional replacement downgrade comparison policy.
    pub downgrade_policy: Option<DowngradeComparisonPolicy>,
    /// Optional replacement rotation-anchor policy.
    pub rotation_anchor_policy: Option<RotationAnchorRequirement>,
    /// Optional replacement single-use ticket policy.
    pub single_use_ticket_policy: Option<SingleUseTicketRequirement>,
    /// Optional replacement trusted signer key map.
    pub trusted_signers: Option<BTreeMap<TrustedSignerKeyId, SignerKeyTrustRule>>,
    /// Optional replacement stage artifact ceiling.
    pub max_artifact_bytes: Option<u64>,
    /// Optional replacement stage signature-bundle ceiling.
    pub max_signature_bundle_bytes: Option<usize>,
    /// Optional replacement stage provenance-payload ceiling.
    pub max_provenance_payload_bytes: Option<usize>,
}

/// Builds valid [`ArtifactVerifierPlanParamsConstructorParams`].
#[must_use]
pub fn build_artifact_verifier_plan_params_constructor_params(
    overrides: ArtifactVerifierPlanParamsConstructorParamsOverrides,
) -> ArtifactVerifierPlanParamsConstructorParams {
    let trusted_signers = overrides.trusted_signers.unwrap_or_else(|| {
        BTreeMap::from([(
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides::default()),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides::default()),
        )])
    });
    let downgrade_policy = overrides
        .downgrade_policy
        .unwrap_or(DowngradeComparisonPolicy::AllowSameVersionReinstall);
    let installed_version_floor =
        overrides
            .installed_version_floor
            .unwrap_or_else(|| match downgrade_policy {
                DowngradeComparisonPolicy::AllowSameVersionReinstall => None,
                DowngradeComparisonPolicy::RequireStrictUpgrade => {
                    Some(build_artifact_release_version(
                        ArtifactReleaseVersionConstructorParamsOverrides::default(),
                    ))
                }
            });
    ArtifactVerifierPlanParamsConstructorParams {
        target_os: overrides.target_os.unwrap_or(ArtifactTargetOs::Linux),
        target_arch: overrides
            .target_arch
            .unwrap_or(ArtifactTargetArchitecture::X86_64),
        expected_artifact_role: overrides
            .expected_artifact_role
            .unwrap_or(NativeArtifactRole::StandaloneExecutable),
        required_update_channel: overrides
            .required_update_channel
            .unwrap_or(ArtifactUpdateChannel::Stable),
        installed_version_floor,
        downgrade_policy,
        rotation_anchor_policy: overrides
            .rotation_anchor_policy
            .unwrap_or(RotationAnchorRequirement::NotRequired),
        single_use_ticket_policy: overrides
            .single_use_ticket_policy
            .unwrap_or(SingleUseTicketRequirement::NotRequired),
        trusted_signers,
        max_artifact_bytes: overrides
            .max_artifact_bytes
            .unwrap_or(MAX_VERIFIED_ARTIFACT_BYTES),
        max_signature_bundle_bytes: overrides
            .max_signature_bundle_bytes
            .unwrap_or(MAX_SIGNATURE_BUNDLE_BYTES),
        max_provenance_payload_bytes: overrides
            .max_provenance_payload_bytes
            .unwrap_or(MAX_PROVENANCE_PAYLOAD_BYTES),
    }
}

/// Builds a real [`ArtifactVerifierPlanParams`] via [`ArtifactVerifierPlanParams::try_new`].
#[must_use]
pub fn build_artifact_verifier_plan_params(
    overrides: ArtifactVerifierPlanParamsConstructorParamsOverrides,
) -> ArtifactVerifierPlanParams {
    ArtifactVerifierPlanParams::try_new(build_artifact_verifier_plan_params_constructor_params(
        overrides,
    ))
    .expect("built ArtifactVerifierPlanParamsConstructorParams satisfy plan invariants")
}

/// Optional field overrides for [`build_canonical_member_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalMemberDeclarationParamsOverrides {
    /// Optional replacement [`ArtifactVerifierIdentifier`].
    pub identifier: Option<ArtifactVerifierIdentifier>,
}

/// Builds valid [`CanonicalMemberDeclarationParams`].
#[must_use]
pub fn build_canonical_member_declaration_params(
    overrides: CanonicalMemberDeclarationParamsOverrides,
) -> CanonicalMemberDeclarationParams {
    CanonicalMemberDeclarationParams {
        identifier: overrides
            .identifier
            .unwrap_or(ArtifactVerifierIdentifier::Sigstore),
    }
}

/// Optional field overrides for [`build_artifact_verifier_declaration_constructor_params`] and [`build_artifact_verifier_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArtifactVerifierDeclarationConstructorParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<ArtifactVerifierIdentifier>,
    /// Optional replacement accepted bundle forms.
    pub accepted_bundle_forms: Option<BTreeSet<SignedArtifactBundleFormDescriptor>>,
    /// Optional replacement accepted provenance forms.
    pub accepted_provenance_forms: Option<BTreeSet<ArtifactProvenanceFormDescriptor>>,
    /// Optional replacement accepted target OS set.
    pub accepted_target_oses: Option<BTreeSet<ArtifactTargetOs>>,
    /// Optional replacement accepted target CPU architecture set.
    pub accepted_target_architectures: Option<BTreeSet<ArtifactTargetArchitecture>>,
    /// Optional replacement accepted artifact role set.
    pub accepted_artifact_roles: Option<BTreeSet<NativeArtifactRole>>,
    /// Optional replacement accepted update channel set.
    pub accepted_update_channels: Option<BTreeSet<ArtifactUpdateChannel>>,
    /// Optional replacement accepted compatibility-suite forms.
    pub accepted_compatibility_suite_forms: Option<BTreeSet<CompatibilitySuiteIdFormDescriptor>>,
    /// Optional replacement accepted signer commitment forms.
    pub accepted_signer_commitment_forms: Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted rotation-anchor forms.
    pub accepted_rotation_anchor_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted single-use payload kinds.
    pub accepted_single_use_payload_kinds: Option<BTreeSet<SingleUsePayloadKind>>,
    /// Optional replacement emitted verified-attestation forms.
    pub emitted_attestation_forms: Option<BTreeSet<VerifiedArtifactAttestationFormDescriptor>>,
    /// Optional replacement output slot inheritance.
    pub output_inheritance: Option<VerifiedAttestationSlotInheritance>,
    /// Optional replacement required cross-slot relations.
    pub required_cross_slot_relations: Option<BTreeSet<ArtifactVerifierCrossSlotRelation>>,
    /// Optional replacement inner selection policy.
    pub inner_selection_policy: Option<ArtifactVerifierInnerSelectionPolicy>,
    /// Optional replacement side-effect declaration.
    pub side_effect_declaration: Option<ArtifactVerifierSideEffectDeclaration>,
}

/// Builds coherent [`ArtifactVerifierDeclarationConstructorParams`] matching the chosen `identifier`.
#[must_use]
pub fn build_artifact_verifier_declaration_constructor_params(
    overrides: ArtifactVerifierDeclarationConstructorParamsOverrides,
) -> ArtifactVerifierDeclarationConstructorParams {
    let identifier = overrides
        .identifier
        .unwrap_or(ArtifactVerifierIdentifier::Sigstore);
    let canonical =
        ArtifactVerifierDeclaration::from_profile(CanonicalMemberDeclarationParams { identifier });
    ArtifactVerifierDeclarationConstructorParams {
        identifier,
        accepted_bundle_forms: overrides
            .accepted_bundle_forms
            .unwrap_or_else(|| canonical.accepted_bundle_forms().clone()),
        accepted_provenance_forms: overrides
            .accepted_provenance_forms
            .unwrap_or_else(|| canonical.accepted_provenance_forms().clone()),
        accepted_target_oses: overrides
            .accepted_target_oses
            .unwrap_or_else(|| canonical.accepted_target_oses().clone()),
        accepted_target_architectures: overrides
            .accepted_target_architectures
            .unwrap_or_else(|| canonical.accepted_target_architectures().clone()),
        accepted_artifact_roles: overrides
            .accepted_artifact_roles
            .unwrap_or_else(|| canonical.accepted_artifact_roles().clone()),
        accepted_update_channels: overrides
            .accepted_update_channels
            .unwrap_or_else(|| canonical.accepted_update_channels().clone()),
        accepted_compatibility_suite_forms: overrides
            .accepted_compatibility_suite_forms
            .unwrap_or_else(|| canonical.accepted_compatibility_suite_forms().clone()),
        accepted_signer_commitment_forms: overrides
            .accepted_signer_commitment_forms
            .unwrap_or_else(|| canonical.accepted_signer_commitment_forms().clone()),
        accepted_rotation_anchor_forms: overrides
            .accepted_rotation_anchor_forms
            .unwrap_or_else(|| canonical.accepted_rotation_anchor_forms().clone()),
        accepted_single_use_payload_kinds: overrides
            .accepted_single_use_payload_kinds
            .unwrap_or_else(|| canonical.accepted_single_use_payload_kinds().clone()),
        emitted_attestation_forms: overrides
            .emitted_attestation_forms
            .unwrap_or_else(|| canonical.emitted_attestation_forms().clone()),
        output_inheritance: overrides
            .output_inheritance
            .unwrap_or_else(|| canonical.output_inheritance()),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| canonical.required_cross_slot_relations().clone()),
        inner_selection_policy: overrides
            .inner_selection_policy
            .unwrap_or_else(|| canonical.inner_selection_policy()),
        side_effect_declaration: overrides
            .side_effect_declaration
            .unwrap_or_else(|| canonical.side_effect_declaration()),
    }
}

/// Builds a real [`ArtifactVerifierDeclaration`] via [`ArtifactVerifierDeclaration::try_new`].
#[must_use]
pub fn build_artifact_verifier_declaration(
    overrides: ArtifactVerifierDeclarationConstructorParamsOverrides,
) -> ArtifactVerifierDeclaration {
    ArtifactVerifierDeclaration::try_new(build_artifact_verifier_declaration_constructor_params(
        overrides,
    ))
    .expect("built ArtifactVerifierDeclarationConstructorParams satisfy coherence invariants")
}

/// Standalone function mock matching [`super::ArtifactVerifierDeclarationConformanceFn`] returning built defaults.
pub fn mock_run_artifact_verifier_declaration_conformance(
    _deps: &ArtifactVerifierDeclarationConformanceDeps,
    _params: ArtifactVerifierDeclarationConformanceParams,
    _payload: ArtifactVerifierDeclarationConformancePayload,
) -> ArtifactVerifierDeclarationConformanceReturn {
    Ok(
        build_artifact_verifier_declaration_conformance_success_return(
            ArtifactVerifierDeclarationConformanceSuccessReturnOverrides::default(),
        ),
    )
}
