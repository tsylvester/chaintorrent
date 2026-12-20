//! Reusable `test-support` builders for [`super`] value primitives and input/output slot descriptors.

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::{InputFingerprint, build_input_fingerprint};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleOutboardForm, MerkleRootForm, MerkleVerifiedSliceForm,
};

use super::interface::{
    CasCachePolicyReportFormDescriptor, CasCiphertextIsolationForm,
    CasCommitArtifactFormsCheckParams, CasCommitProvenanceForm, CasEvictionFormDescriptor,
    CasHitAccessBoundaryForm, CasInheritedProperty, CasInputSlotForms, CasInputSlotName,
    CasNonZeroQuotaBytesParams, CasOutputSlotName, CasPinFormDescriptor,
    CasPinOutcomeFormDescriptor, CasProjectPinFromFingerprintParams, CasProjectPinId,
    CasProjectPinIdConstructorParams, CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaMode,
    CasRootFormDescriptor, CasServedArtifactFormDescriptor, CasSlotInheritanceRule,
    CasSymlinkPolicyForm, CasTarballByteLimit, CasTarballByteLimitConstructorParams,
    CasTarballLimitPreset, CasTarballLimitPresetParams,
};

const DEFAULT_PIN_ID_FILL_BYTE: u8 = 0x3C;
const DEFAULT_QUOTA_BYTES: u64 = 1_073_741_824;
const DEFAULT_TARBALL_LIMIT_BYTES: u64 = 67_108_864;

/// Optional field overrides for [`build_cas_commit_artifact_forms_check_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCommitArtifactFormsCheckParamsOverrides {
    /// Optional replacement tarball outboard form descriptor.
    pub outboard_form: Option<MerkleOutboardForm>,
    /// Optional replacement tarball verified slice form descriptor.
    pub verified_slice_form: Option<MerkleVerifiedSliceForm>,
}

/// Builds a valid [`CasCommitArtifactFormsCheckParams`] matching `FieldFrame` `PlaintextPublic` defaults.
#[must_use]
pub fn build_cas_commit_artifact_forms_check_params(
    overrides: CasCommitArtifactFormsCheckParamsOverrides,
) -> CasCommitArtifactFormsCheckParams {
    CasCommitArtifactFormsCheckParams {
        outboard_form: overrides
            .outboard_form
            .unwrap_or(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
        verified_slice_form: overrides.verified_slice_form.unwrap_or(
            MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    }
}

/// Optional field overrides for [`build_cas_project_pin_id_constructor_params`] and [`build_cas_project_pin_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProjectPinIdConstructorParamsOverrides {
    /// Optional replacement `64`-byte live-project pin buffer.
    pub bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid non-zero [`CasProjectPinIdConstructorParams`].
#[must_use]
pub fn build_cas_project_pin_id_constructor_params(
    overrides: CasProjectPinIdConstructorParamsOverrides,
) -> CasProjectPinIdConstructorParams {
    CasProjectPinIdConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_PIN_ID_FILL_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Builds a valid real [`CasProjectPinId`] via [`CasProjectPinId::try_new`].
#[must_use]
pub fn build_cas_project_pin_id(
    overrides: CasProjectPinIdConstructorParamsOverrides,
) -> CasProjectPinId {
    CasProjectPinId::try_new(build_cas_project_pin_id_constructor_params(overrides))
        .expect("default and overridden CasProjectPinIdConstructorParams are valid")
}

/// Optional field overrides for [`build_cas_project_pin_from_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProjectPinFromFingerprintParamsOverrides {
    /// Optional replacement validated [`InputFingerprint`].
    pub fingerprint: Option<InputFingerprint>,
}

/// Builds a valid [`CasProjectPinFromFingerprintParams`].
#[must_use]
pub fn build_cas_project_pin_from_fingerprint_params(
    overrides: CasProjectPinFromFingerprintParamsOverrides,
) -> CasProjectPinFromFingerprintParams {
    CasProjectPinFromFingerprintParams {
        fingerprint: overrides
            .fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_quota_bytes_constructor_params`] and [`build_cas_quota_bytes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasQuotaBytesConstructorParamsOverrides {
    /// Optional replacement bounded retention ceiling in bytes.
    pub max_retained_bytes: Option<u64>,
}

/// Builds a valid positive [`CasQuotaBytesConstructorParams`].
#[must_use]
pub fn build_cas_quota_bytes_constructor_params(
    overrides: CasQuotaBytesConstructorParamsOverrides,
) -> CasQuotaBytesConstructorParams {
    CasQuotaBytesConstructorParams {
        max_retained_bytes: overrides.max_retained_bytes.unwrap_or(DEFAULT_QUOTA_BYTES),
    }
}

/// Builds a valid real [`CasQuotaBytes`] via [`CasQuotaBytes::try_new`].
#[must_use]
pub fn build_cas_quota_bytes(overrides: CasQuotaBytesConstructorParamsOverrides) -> CasQuotaBytes {
    CasQuotaBytes::try_new(build_cas_quota_bytes_constructor_params(overrides))
        .expect("default and overridden CasQuotaBytesConstructorParams are valid")
}

/// Optional field overrides for [`build_cas_non_zero_quota_bytes_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasNonZeroQuotaBytesParamsOverrides {
    /// Optional replacement [`NonZeroU64`] bounded retention ceiling.
    pub max_retained_bytes: Option<NonZeroU64>,
}

/// Builds a valid [`CasNonZeroQuotaBytesParams`].
#[must_use]
pub fn build_cas_non_zero_quota_bytes_params(
    overrides: CasNonZeroQuotaBytesParamsOverrides,
) -> CasNonZeroQuotaBytesParams {
    CasNonZeroQuotaBytesParams {
        max_retained_bytes: overrides.max_retained_bytes.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_QUOTA_BYTES).expect("DEFAULT_QUOTA_BYTES is strictly positive")
        }),
    }
}

/// Optional field overrides for [`build_cas_tarball_byte_limit_constructor_params`] and [`build_cas_tarball_byte_limit`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasTarballByteLimitConstructorParamsOverrides {
    /// Optional replacement per-tarball byte ceiling.
    pub max_tarball_bytes: Option<u64>,
}

/// Builds a valid [`CasTarballByteLimitConstructorParams`].
#[must_use]
pub fn build_cas_tarball_byte_limit_constructor_params(
    overrides: CasTarballByteLimitConstructorParamsOverrides,
) -> CasTarballByteLimitConstructorParams {
    CasTarballByteLimitConstructorParams {
        max_tarball_bytes: overrides
            .max_tarball_bytes
            .unwrap_or(DEFAULT_TARBALL_LIMIT_BYTES),
    }
}

/// Builds a valid real [`CasTarballByteLimit`] via [`CasTarballByteLimit::try_new`].
#[must_use]
pub fn build_cas_tarball_byte_limit(
    overrides: CasTarballByteLimitConstructorParamsOverrides,
) -> CasTarballByteLimit {
    CasTarballByteLimit::try_new(build_cas_tarball_byte_limit_constructor_params(overrides))
        .expect("default and overridden CasTarballByteLimitConstructorParams are valid")
}

/// Optional field overrides for [`build_cas_tarball_limit_preset_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasTarballLimitPresetParamsOverrides {
    /// Optional replacement [`CasTarballLimitPreset`].
    pub preset: Option<CasTarballLimitPreset>,
}

/// Builds a valid [`CasTarballLimitPresetParams`].
#[must_use]
pub fn build_cas_tarball_limit_preset_params(
    overrides: CasTarballLimitPresetParamsOverrides,
) -> CasTarballLimitPresetParams {
    CasTarballLimitPresetParams {
        preset: overrides
            .preset
            .unwrap_or(CasTarballLimitPreset::StandardPackage64MiB),
    }
}

/// Optional field overrides for [`build_cas_input_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasInputSlotFormsOverrides {
    /// Optional replacement `Option<MerkleRootForm>`.
    pub target_root_form: Option<Option<MerkleRootForm>>,
    /// Optional replacement `Option<MerkleOutboardForm>`.
    pub tarball_outboard_form: Option<Option<MerkleOutboardForm>>,
    /// Optional replacement `Option<MerkleVerifiedSliceForm>`.
    pub tarball_verified_slice_form: Option<Option<MerkleVerifiedSliceForm>>,
    /// Optional replacement `Option<CasCommitProvenanceForm>`.
    pub commit_provenance_form: Option<Option<CasCommitProvenanceForm>>,
    /// Optional replacement `Option<CasPinFormDescriptor>`.
    pub project_pin_form: Option<Option<CasPinFormDescriptor>>,
    /// Optional replacement `Option<SingleUseFormDescriptor>`.
    pub single_use_ticket_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds a valid [`CasInputSlotForms`] configured for a `CommitArtifact` `PlaintextPublic` stage.
#[must_use]
pub fn build_cas_input_slot_forms(overrides: CasInputSlotFormsOverrides) -> CasInputSlotForms {
    CasInputSlotForms {
        target_root_form: overrides.target_root_form.unwrap_or(Some(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        )),
        tarball_outboard_form: overrides.tarball_outboard_form.unwrap_or(Some(
            MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        )),
        tarball_verified_slice_form: overrides.tarball_verified_slice_form.unwrap_or(Some(
            MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        )),
        commit_provenance_form: overrides
            .commit_provenance_form
            .unwrap_or(Some(CasCommitProvenanceForm::PublicUpstreamIngest)),
        project_pin_form: overrides
            .project_pin_form
            .unwrap_or(Some(CasPinFormDescriptor::Unpinned)),
        single_use_ticket_form: overrides.single_use_ticket_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_served_artifact_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasServedArtifactFormDescriptorOverrides {
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`CasHitAccessBoundaryForm`].
    pub hit_access_boundary: Option<CasHitAccessBoundaryForm>,
    /// Optional replacement [`CasSymlinkPolicyForm`].
    pub symlink_policy: Option<CasSymlinkPolicyForm>,
}

/// Builds a valid compliant [`CasServedArtifactFormDescriptor`].
#[must_use]
pub fn build_cas_served_artifact_form_descriptor(
    overrides: CasServedArtifactFormDescriptorOverrides,
) -> CasServedArtifactFormDescriptor {
    CasServedArtifactFormDescriptor {
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        hit_access_boundary: overrides
            .hit_access_boundary
            .unwrap_or(CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth),
        symlink_policy: overrides
            .symlink_policy
            .unwrap_or(CasSymlinkPolicyForm::ZeroSymlinks),
    }
}

/// Optional field overrides for [`build_cas_pin_outcome_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPinOutcomeFormDescriptorOverrides {
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`CasPinFormDescriptor`].
    pub pin_form: Option<CasPinFormDescriptor>,
}

/// Builds a valid [`CasPinOutcomeFormDescriptor`].
#[must_use]
pub fn build_cas_pin_outcome_form_descriptor(
    overrides: CasPinOutcomeFormDescriptorOverrides,
) -> CasPinOutcomeFormDescriptor {
    CasPinOutcomeFormDescriptor {
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        pin_form: overrides
            .pin_form
            .unwrap_or(CasPinFormDescriptor::LiveProjectPinned),
    }
}

/// Optional field overrides for [`build_cas_cache_policy_report_form_descriptor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCachePolicyReportFormDescriptorOverrides {
    /// Optional replacement [`CasQuotaMode`].
    pub quota_mode: Option<CasQuotaMode>,
    /// Optional replacement [`CasEvictionFormDescriptor`].
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement [`CasSymlinkPolicyForm`].
    pub symlink_policy: Option<CasSymlinkPolicyForm>,
    /// Optional replacement [`CasCiphertextIsolationForm`].
    pub ciphertext_isolation: Option<CasCiphertextIsolationForm>,
    /// Optional replacement eviction-warning flag.
    pub exposes_eviction_warnings: Option<bool>,
}

/// Builds a valid compliant [`CasCachePolicyReportFormDescriptor`].
#[must_use]
pub fn build_cas_cache_policy_report_form_descriptor(
    overrides: CasCachePolicyReportFormDescriptorOverrides,
) -> CasCachePolicyReportFormDescriptor {
    CasCachePolicyReportFormDescriptor {
        quota_mode: overrides
            .quota_mode
            .unwrap_or(CasQuotaMode::UnboundedRetention),
        eviction_form: overrides
            .eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        symlink_policy: overrides
            .symlink_policy
            .unwrap_or(CasSymlinkPolicyForm::ZeroSymlinks),
        ciphertext_isolation: overrides
            .ciphertext_isolation
            .unwrap_or(CasCiphertextIsolationForm::IndependentFromSeedHostObligations),
        exposes_eviction_warnings: overrides.exposes_eviction_warnings.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_slot_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasSlotInheritanceRuleOverrides {
    /// Optional replacement [`CasOutputSlotName`].
    pub output_slot: Option<CasOutputSlotName>,
    /// Optional replacement [`CasInputSlotName`].
    pub source_input_slot: Option<CasInputSlotName>,
    /// Optional replacement [`CasInheritedProperty`].
    pub inherited_property: Option<CasInheritedProperty>,
}

/// Builds a valid [`CasSlotInheritanceRule`].
#[must_use]
pub fn build_cas_slot_inheritance_rule(
    overrides: CasSlotInheritanceRuleOverrides,
) -> CasSlotInheritanceRule {
    CasSlotInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(CasOutputSlotName::CommittedRoot),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(CasInputSlotName::TargetRoot),
        inherited_property: overrides
            .inherited_property
            .unwrap_or(CasInheritedProperty::CommitmentSchemeAndCodec),
    }
}
