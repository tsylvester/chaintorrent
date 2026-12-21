//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and standalone function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use crate::declaration::{
    RedirectBackupPolicy, RedirectBackupSnapshotForm, RedirectBackupSnapshotFormOverrides,
    RedirectConsentSlotForm, RedirectCrossSlotRelation, RedirectIdentifier, RedirectInputSlotForms,
    RedirectMemberDeclaration, RedirectOperationKind, RedirectOutputSlotFormsOverrides,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParamsOverrides, RedirectScope,
    RedirectScopeForm, RedirectScopeFormOverrides, RedirectStagePlanParams,
    RedirectStagePlanParamsOverrides, RedirectTargetBindingKind,
    build_redirect_backup_snapshot_form, build_redirect_output_slot_forms,
    build_redirect_presence_nonce_length, build_redirect_scope_form,
    build_redirect_stage_plan_params,
};

use super::interface::{
    RedirectAcceptanceDeps, RedirectAcceptanceParams, RedirectAcceptanceReturn,
    RedirectConsentOperationMismatch, RedirectPresenceNonceBoundsMismatch,
    RedirectPriorSnapshotMismatch, RedirectRootFormSlot, RedirectUnacceptedBackupPolicy,
    RedirectUnacceptedCommitmentScheme, RedirectUnacceptedMerkleCodec,
    RedirectUnacceptedPrincipalForm, RedirectUnacceptedScope, RedirectUnacceptedTargetBinding,
    RedirectUnexpectedPriorSnapshot,
};

const DEFAULT_MISMATCH_RECEIVED_NONCE_BYTES: usize = 16;
const DEFAULT_MISMATCH_MIN_NONCE_BYTES: usize = 32;
const DEFAULT_MISMATCH_MAX_NONCE_BYTES: usize = 64;

/// Optional field overrides for [`build_redirect_acceptance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectAcceptanceDepsOverrides {}

/// Builds [`RedirectAcceptanceDeps`].
#[must_use]
pub fn build_redirect_acceptance_deps(
    _overrides: RedirectAcceptanceDepsOverrides,
) -> RedirectAcceptanceDeps {
    RedirectAcceptanceDeps
}

/// Optional field overrides for [`build_redirect_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectAcceptanceParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<RedirectStagePlanParams>,
    /// Optional replacement execution idempotency scope (`Some(None)` clears explicitly).
    pub execution_scope: Option<Option<ExecutionIdempotencyScopeKind>>,
}

/// Builds valid [`RedirectAcceptanceParams`], taking borrowed `declaration` ahead of `overrides`.
#[must_use]
pub fn build_redirect_acceptance_params<'a>(
    declaration: &'a RedirectMemberDeclaration,
    overrides: RedirectAcceptanceParamsOverrides,
) -> RedirectAcceptanceParams<'a> {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides::default())
    });
    let execution_scope = overrides.execution_scope.unwrap_or_else(|| {
        let default_scope = match plan_params.operation {
            RedirectOperationKind::BackupAndApply => ExecutionIdempotencyScopeKind::StageExecution,
            RedirectOperationKind::CompensateRestore => {
                ExecutionIdempotencyScopeKind::SagaCompensation
            }
            RedirectOperationKind::FinalizeRedirect => ExecutionIdempotencyScopeKind::SagaFinalizer,
        };
        Some(default_scope)
    });
    RedirectAcceptanceParams {
        declaration,
        plan_params,
        execution_scope,
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedScopeOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement requested redirect scope.
    pub requested_scope: Option<RedirectScope>,
    /// Optional replacement admitted redirect scope set.
    pub accepted_scopes: Option<BTreeSet<RedirectScope>>,
}

/// Builds a valid [`RedirectUnacceptedScope`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_scope(
    overrides: RedirectUnacceptedScopeOverrides,
) -> RedirectUnacceptedScope {
    RedirectUnacceptedScope {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        requested_scope: overrides
            .requested_scope
            .unwrap_or(RedirectScope::CustomRegistry),
        accepted_scopes: overrides.accepted_scopes.unwrap_or_else(|| {
            [RedirectScope::User, RedirectScope::Project]
                .into_iter()
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_backup_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedBackupPolicyOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement requested backup drift policy.
    pub requested_backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement admitted backup drift policy set.
    pub accepted_backup_policies: Option<BTreeSet<RedirectBackupPolicy>>,
}

/// Builds a valid [`RedirectUnacceptedBackupPolicy`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_backup_policy(
    overrides: RedirectUnacceptedBackupPolicyOverrides,
) -> RedirectUnacceptedBackupPolicy {
    RedirectUnacceptedBackupPolicy {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        requested_backup_policy: overrides
            .requested_backup_policy
            .unwrap_or(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
        accepted_backup_policies: overrides.accepted_backup_policies.unwrap_or_else(|| {
            [RedirectBackupPolicy::FailClosedOnConfigDrift]
                .into_iter()
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_target_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedTargetBindingOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement planned redirect scope.
    pub scope: Option<RedirectScope>,
    /// Optional replacement requested target binding kind.
    pub requested_target_binding: Option<RedirectTargetBindingKind>,
    /// Optional replacement admitted target binding kind set.
    pub accepted_target_bindings: Option<BTreeSet<RedirectTargetBindingKind>>,
}

/// Builds a valid [`RedirectUnacceptedTargetBinding`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_target_binding(
    overrides: RedirectUnacceptedTargetBindingOverrides,
) -> RedirectUnacceptedTargetBinding {
    RedirectUnacceptedTargetBinding {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        scope: overrides.scope.unwrap_or(RedirectScope::Proxy),
        requested_target_binding: overrides
            .requested_target_binding
            .unwrap_or(RedirectTargetBindingKind::DirectoryRootCommitted),
        accepted_target_bindings: overrides.accepted_target_bindings.unwrap_or_else(|| {
            [RedirectTargetBindingKind::UserConfig]
                .into_iter()
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_principal_form`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedPrincipalFormOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement requested control principal form descriptor.
    pub requested_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement admitted principal form set.
    pub accepted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
}

/// Builds a valid [`RedirectUnacceptedPrincipalForm`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_principal_form(
    overrides: RedirectUnacceptedPrincipalFormOverrides,
) -> RedirectUnacceptedPrincipalForm {
    RedirectUnacceptedPrincipalForm {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        requested_principal_form: overrides
            .requested_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        accepted_principal_forms: overrides.accepted_principal_forms.unwrap_or_else(|| {
            [PrincipalIdFormDescriptor::EvmBytes20]
                .into_iter()
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_commitment_scheme`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedCommitmentSchemeOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement root descriptor slot.
    pub slot: Option<RedirectRootFormSlot>,
    /// Optional replacement requested commitment scheme.
    pub requested_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement admitted commitment scheme set.
    pub accepted_schemes: Option<BTreeSet<CommitmentSchemeId>>,
}

/// Builds a valid [`RedirectUnacceptedCommitmentScheme`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_commitment_scheme(
    overrides: RedirectUnacceptedCommitmentSchemeOverrides,
) -> RedirectUnacceptedCommitmentScheme {
    RedirectUnacceptedCommitmentScheme {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        slot: overrides
            .slot
            .unwrap_or(RedirectRootFormSlot::AppliedConfig),
        requested_scheme: overrides
            .requested_scheme
            .unwrap_or(CommitmentSchemeId::Blake3Bao1k),
        accepted_schemes: overrides
            .accepted_schemes
            .unwrap_or_else(|| [CommitmentSchemeId::CtMerkle512_4kV1].into_iter().collect()),
    }
}

/// Optional field overrides for [`build_redirect_unaccepted_merkle_codec`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnacceptedMerkleCodecOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement root descriptor slot.
    pub slot: Option<RedirectRootFormSlot>,
    /// Optional replacement requested Merkle codec.
    pub requested_codec: Option<MerkleCodecKind>,
    /// Optional replacement admitted Merkle codec set.
    pub accepted_codecs: Option<BTreeSet<MerkleCodecKind>>,
}

/// Builds a valid [`RedirectUnacceptedMerkleCodec`] refusal detail.
#[must_use]
pub fn build_redirect_unaccepted_merkle_codec(
    overrides: RedirectUnacceptedMerkleCodecOverrides,
) -> RedirectUnacceptedMerkleCodec {
    RedirectUnacceptedMerkleCodec {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        slot: overrides
            .slot
            .unwrap_or(RedirectRootFormSlot::AppliedConfig),
        requested_codec: overrides.requested_codec.unwrap_or(MerkleCodecKind::EvmAbi),
        accepted_codecs: overrides
            .accepted_codecs
            .unwrap_or_else(|| [MerkleCodecKind::FieldFrame].into_iter().collect()),
    }
}

/// Optional field overrides for [`build_redirect_consent_operation_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectConsentOperationMismatchOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement violated cross-slot relation.
    pub relation: Option<RedirectCrossSlotRelation>,
    /// Optional replacement planned redirect operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement disallowed consent slot form.
    pub consent_form: Option<RedirectConsentSlotForm>,
}

/// Builds a valid [`RedirectConsentOperationMismatch`] refusal detail.
#[must_use]
pub fn build_redirect_consent_operation_mismatch(
    overrides: RedirectConsentOperationMismatchOverrides,
) -> RedirectConsentOperationMismatch {
    RedirectConsentOperationMismatch {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        relation: overrides
            .relation
            .unwrap_or(RedirectCrossSlotRelation::ConsentSlotMatchesOperation),
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        consent_form: overrides
            .consent_form
            .unwrap_or(RedirectConsentSlotForm::SagaGoverned),
    }
}

/// Optional field overrides for [`build_redirect_presence_nonce_bounds_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPresenceNonceBoundsMismatchOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement received single-use form descriptor.
    pub received_descriptor: Option<SingleUseFormDescriptor>,
    /// Optional replacement received secret custody class (`Some(None)` clears explicitly).
    pub received_custody_class: Option<Option<SecretCustodyClass>>,
    /// Optional replacement inclusive minimum presence nonce length.
    pub declared_min_bytes: Option<RedirectPresenceNonceLength>,
    /// Optional replacement inclusive maximum presence nonce length.
    pub declared_max_bytes: Option<RedirectPresenceNonceLength>,
}

/// Builds a valid [`RedirectPresenceNonceBoundsMismatch`] refusal detail.
#[must_use]
pub fn build_redirect_presence_nonce_bounds_mismatch(
    overrides: RedirectPresenceNonceBoundsMismatchOverrides,
) -> RedirectPresenceNonceBoundsMismatch {
    let received_descriptor = overrides.received_descriptor.unwrap_or_else(|| {
        build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
            declared_byte_length: Some(DEFAULT_MISMATCH_RECEIVED_NONCE_BYTES),
        })
        .into_single_use_form_descriptor()
    });
    let received_custody_class = overrides
        .received_custody_class
        .unwrap_or_else(|| received_descriptor.custody_class());
    RedirectPresenceNonceBoundsMismatch {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        received_descriptor,
        received_custody_class,
        declared_min_bytes: overrides.declared_min_bytes.unwrap_or_else(|| {
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(DEFAULT_MISMATCH_MIN_NONCE_BYTES),
            })
        }),
        declared_max_bytes: overrides.declared_max_bytes.unwrap_or_else(|| {
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(DEFAULT_MISMATCH_MAX_NONCE_BYTES),
            })
        }),
    }
}

/// Optional field overrides for [`build_redirect_unexpected_prior_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectUnexpectedPriorSnapshotOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement violated cross-slot relation.
    pub relation: Option<RedirectCrossSlotRelation>,
    /// Optional replacement planned redirect operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement unexpected prior backup-snapshot form.
    pub prior_snapshot: Option<RedirectBackupSnapshotForm>,
}

/// Builds a valid [`RedirectUnexpectedPriorSnapshot`] refusal detail.
#[must_use]
pub fn build_redirect_unexpected_prior_snapshot(
    overrides: RedirectUnexpectedPriorSnapshotOverrides,
) -> RedirectUnexpectedPriorSnapshot {
    RedirectUnexpectedPriorSnapshot {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        relation: overrides
            .relation
            .unwrap_or(RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget),
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        prior_snapshot: overrides.prior_snapshot.unwrap_or_else(|| {
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_prior_snapshot_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPriorSnapshotMismatchOverrides {
    /// Optional replacement refusing member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement violated cross-slot relation.
    pub relation: Option<RedirectCrossSlotRelation>,
    /// Optional replacement target scope form.
    pub scope_target: Option<RedirectScopeForm>,
    /// Optional replacement mismatching prior backup-snapshot form.
    pub prior_snapshot: Option<RedirectBackupSnapshotForm>,
}

/// Builds a valid [`RedirectPriorSnapshotMismatch`] refusal detail.
#[must_use]
pub fn build_redirect_prior_snapshot_mismatch(
    overrides: RedirectPriorSnapshotMismatchOverrides,
) -> RedirectPriorSnapshotMismatch {
    let scope_target = overrides
        .scope_target
        .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default()));
    RedirectPriorSnapshotMismatch {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        relation: overrides
            .relation
            .unwrap_or(RedirectCrossSlotRelation::PriorSnapshotMatchesScopeTarget),
        scope_target,
        prior_snapshot: overrides.prior_snapshot.unwrap_or_else(|| {
            build_redirect_backup_snapshot_form(RedirectBackupSnapshotFormOverrides {
                backup_policy: Some(RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift),
                ..Default::default()
            })
        }),
    }
}

/// Standalone function mock matching [`super::RedirectAcceptanceFn`] with zero extra parameters.
pub fn mock_accept_redirect(
    _deps: &RedirectAcceptanceDeps,
    _params: RedirectAcceptanceParams<'_>,
    _payload: RedirectInputSlotForms,
) -> RedirectAcceptanceReturn {
    Ok(build_redirect_output_slot_forms(
        RedirectOutputSlotFormsOverrides::default(),
    ))
}
