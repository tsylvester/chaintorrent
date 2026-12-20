//! Reusable `test-support` builders for [`super`] output slot forms, stage plan parameters, and fingerprinting parameters.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::merkle_commitment::MerkleCodecKind;

use super::interface::{
    CasAdmittedOutputFormsParams, CasCachePolicyReportFormDescriptor, CasCiphertextIsolationForm,
    CasCommitOutputFormsParams, CasEvictionFormDescriptor, CasFinalityMode,
    CasFinalizeOutputFormsParams, CasHitAccessBoundaryForm, CasInputSlotForms, CasOperationKind,
    CasOutputSlotForms, CasOutputSlotFormsConstructorParams, CasPinOperationKind,
    CasPinOutcomeFormDescriptor, CasPinOutputFormsParams, CasPlanFingerprintParams,
    CasPolicyOperationKind, CasPolicyOutputFormsParams, CasQuotaFormDescriptor, CasQuotaMode,
    CasRootFormDescriptor, CasServeHitOutputFormsParams, CasServedArtifactFormDescriptor,
    CasSlotInheritanceRule, CasStagePlanParams, CasSymlinkPolicyForm,
};

const DEFAULT_TARBALL_LIMIT_BYTES: u64 = 67_108_864;
const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"chaintorrent-cas-declaration-test-key-01";
const DEFAULT_FINGERPRINT_CALLER_CONTEXT: &[u8] = b"default-cas-plan-fingerprint-context";

/// Optional field overrides for [`build_cas_commit_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasCommitOutputFormsParamsOverrides {
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
    /// Optional replacement [`CasQuotaMode`].
    pub quota_mode: Option<CasQuotaMode>,
    /// Optional replacement [`CasEvictionFormDescriptor`].
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement eviction-warning flag.
    pub exposes_eviction_warnings: Option<bool>,
}

/// Builds a valid [`CasCommitOutputFormsParams`].
#[must_use]
pub fn build_cas_commit_output_forms_params(
    overrides: CasCommitOutputFormsParamsOverrides,
) -> CasCommitOutputFormsParams {
    CasCommitOutputFormsParams {
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        quota_mode: overrides
            .quota_mode
            .unwrap_or(CasQuotaMode::UnboundedRetention),
        eviction_form: overrides
            .eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        exposes_eviction_warnings: overrides.exposes_eviction_warnings.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_finalize_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasFinalizeOutputFormsParamsOverrides {
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
}

/// Builds a valid [`CasFinalizeOutputFormsParams`].
#[must_use]
pub fn build_cas_finalize_output_forms_params(
    overrides: CasFinalizeOutputFormsParamsOverrides,
) -> CasFinalizeOutputFormsParams {
    CasFinalizeOutputFormsParams {
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    }
}

/// Optional field overrides for [`build_cas_serve_hit_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasServeHitOutputFormsParamsOverrides {
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
}

/// Builds a valid [`CasServeHitOutputFormsParams`].
#[must_use]
pub fn build_cas_serve_hit_output_forms_params(
    overrides: CasServeHitOutputFormsParamsOverrides,
) -> CasServeHitOutputFormsParams {
    CasServeHitOutputFormsParams {
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    }
}

/// Optional field overrides for [`build_cas_pin_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPinOutputFormsParamsOverrides {
    /// Optional replacement [`CasPinOperationKind`].
    pub operation: Option<CasPinOperationKind>,
    /// Optional replacement [`CasRootFormDescriptor`].
    pub root_form: Option<CasRootFormDescriptor>,
}

/// Builds a valid [`CasPinOutputFormsParams`].
#[must_use]
pub fn build_cas_pin_output_forms_params(
    overrides: CasPinOutputFormsParamsOverrides,
) -> CasPinOutputFormsParams {
    CasPinOutputFormsParams {
        operation: overrides
            .operation
            .unwrap_or(CasPinOperationKind::PinProject),
        root_form: overrides.root_form.unwrap_or(
            CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    }
}

/// Optional field overrides for [`build_cas_policy_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPolicyOutputFormsParamsOverrides {
    /// Optional replacement [`CasPolicyOperationKind`].
    pub operation: Option<CasPolicyOperationKind>,
    /// Optional replacement [`CasQuotaMode`].
    pub quota_mode: Option<CasQuotaMode>,
    /// Optional replacement [`CasEvictionFormDescriptor`].
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement eviction-warning flag.
    pub exposes_eviction_warnings: Option<bool>,
}

/// Builds a valid [`CasPolicyOutputFormsParams`].
#[must_use]
pub fn build_cas_policy_output_forms_params(
    overrides: CasPolicyOutputFormsParamsOverrides,
) -> CasPolicyOutputFormsParams {
    CasPolicyOutputFormsParams {
        operation: overrides
            .operation
            .unwrap_or(CasPolicyOperationKind::EnforceQuotaEviction),
        quota_mode: overrides
            .quota_mode
            .unwrap_or(CasQuotaMode::UnboundedRetention),
        eviction_form: overrides
            .eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        exposes_eviction_warnings: overrides.exposes_eviction_warnings.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_cas_output_slot_forms_constructor_params`] and [`build_cas_output_slot_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasOutputSlotFormsConstructorParamsOverrides {
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement `Option<CasRootFormDescriptor>`.
    pub committed_root_form: Option<Option<CasRootFormDescriptor>>,
    /// Optional replacement `Option<CasServedArtifactFormDescriptor>`.
    pub served_tarball_form: Option<Option<CasServedArtifactFormDescriptor>>,
    /// Optional replacement `Option<CasPinOutcomeFormDescriptor>`.
    pub pin_state_form: Option<Option<CasPinOutcomeFormDescriptor>>,
    /// Optional replacement `Option<CasCachePolicyReportFormDescriptor>`.
    pub cache_policy_report_form: Option<Option<CasCachePolicyReportFormDescriptor>>,
    /// Optional replacement set of [`CasSlotInheritanceRule`] entries.
    pub inheritance_rules: Option<BTreeSet<CasSlotInheritanceRule>>,
}

/// Builds a valid [`CasOutputSlotFormsConstructorParams`] defaulting to `CommitArtifact`.
#[must_use]
pub fn build_cas_output_slot_forms_constructor_params(
    overrides: CasOutputSlotFormsConstructorParamsOverrides,
) -> CasOutputSlotFormsConstructorParams {
    let default_forms = CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::Commit(
        build_cas_commit_output_forms_params(Default::default()),
    ));
    CasOutputSlotFormsConstructorParams {
        operation: overrides.operation.unwrap_or(default_forms.operation()),
        committed_root_form: overrides
            .committed_root_form
            .unwrap_or(default_forms.committed_root_form()),
        served_tarball_form: overrides
            .served_tarball_form
            .unwrap_or(default_forms.served_tarball_form()),
        pin_state_form: overrides
            .pin_state_form
            .unwrap_or(default_forms.pin_state_form()),
        cache_policy_report_form: overrides
            .cache_policy_report_form
            .unwrap_or(default_forms.cache_policy_report_form()),
        inheritance_rules: overrides
            .inheritance_rules
            .unwrap_or_else(|| default_forms.inheritance_rules().clone()),
    }
}

/// Builds a valid real [`CasOutputSlotForms`] via [`CasOutputSlotForms::try_new`].
#[must_use]
pub fn build_cas_output_slot_forms(
    overrides: CasOutputSlotFormsConstructorParamsOverrides,
) -> CasOutputSlotForms {
    CasOutputSlotForms::try_new(build_cas_output_slot_forms_constructor_params(overrides))
        .expect("default and overridden CasOutputSlotFormsConstructorParams are valid")
}

/// Optional field overrides for [`build_cas_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasStagePlanParamsOverrides {
    /// Optional replacement [`CasOperationKind`].
    pub operation: Option<CasOperationKind>,
    /// Optional replacement `Option<CasFinalityMode>`.
    pub requested_finality: Option<Option<CasFinalityMode>>,
    /// Optional replacement finalizer-wired flag.
    pub finalizer_wired: Option<bool>,
    /// Optional replacement compensation-wired flag.
    pub compensation_wired: Option<bool>,
    /// Optional replacement crash-repetition flag.
    pub admit_crash_repetition: Option<bool>,
    /// Optional replacement [`CasQuotaFormDescriptor`].
    pub quota_form: Option<CasQuotaFormDescriptor>,
    /// Optional replacement [`CasEvictionFormDescriptor`].
    pub eviction_form: Option<CasEvictionFormDescriptor>,
    /// Optional replacement [`CasSymlinkPolicyForm`].
    pub symlink_policy: Option<CasSymlinkPolicyForm>,
    /// Optional replacement [`CasCiphertextIsolationForm`].
    pub ciphertext_isolation: Option<CasCiphertextIsolationForm>,
    /// Optional replacement [`CasHitAccessBoundaryForm`].
    pub hit_access_boundary: Option<CasHitAccessBoundaryForm>,
    /// Optional replacement `Option<u64>` per-tarball ceiling.
    pub declared_tarball_byte_ceiling: Option<Option<u64>>,
}

/// Builds a valid [`CasStagePlanParams`] configured for a compliant `CommitArtifact` stage.
#[must_use]
pub fn build_cas_stage_plan_params(overrides: CasStagePlanParamsOverrides) -> CasStagePlanParams {
    CasStagePlanParams {
        operation: overrides
            .operation
            .unwrap_or(CasOperationKind::CommitArtifact),
        requested_finality: overrides
            .requested_finality
            .unwrap_or(Some(CasFinalityMode::Compensable)),
        finalizer_wired: overrides.finalizer_wired.unwrap_or(true),
        compensation_wired: overrides.compensation_wired.unwrap_or(true),
        admit_crash_repetition: overrides.admit_crash_repetition.unwrap_or(false),
        quota_form: overrides
            .quota_form
            .unwrap_or(CasQuotaFormDescriptor::UnboundedRetention),
        eviction_form: overrides
            .eviction_form
            .unwrap_or(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        symlink_policy: overrides
            .symlink_policy
            .unwrap_or(CasSymlinkPolicyForm::ZeroSymlinks),
        ciphertext_isolation: overrides
            .ciphertext_isolation
            .unwrap_or(CasCiphertextIsolationForm::IndependentFromSeedHostObligations),
        hit_access_boundary: overrides
            .hit_access_boundary
            .unwrap_or(CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth),
        declared_tarball_byte_ceiling: overrides
            .declared_tarball_byte_ceiling
            .unwrap_or(Some(DEFAULT_TARBALL_LIMIT_BYTES)),
    }
}

/// Optional field overrides for [`build_cas_plan_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPlanFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` digest key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement caller context slice.
    pub caller_context: Option<&'a [u8]>,
}

/// Builds a valid [`CasPlanFingerprintParams`] taking handed `secret_key` and `input_forms` ahead of overrides.
#[must_use]
pub fn build_cas_plan_fingerprint_params<'a>(
    secret_key: &'a SecretWrapper,
    input_forms: &'a CasInputSlotForms,
    overrides: CasPlanFingerprintParamsOverrides<'a>,
) -> CasPlanFingerprintParams<'a> {
    CasPlanFingerprintParams {
        secret_key,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
        input_forms,
        caller_context: overrides
            .caller_context
            .unwrap_or(DEFAULT_FINGERPRINT_CALLER_CONTEXT),
    }
}
