//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] bounded values, forms, and member declarations.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};

use super::interface::{
    RedirectBackupPolicy, RedirectBackupSnapshotForm, RedirectConsentSlotForm,
    RedirectCrashRepetitionMode, RedirectCrossSlotRelation, RedirectFinalityMode,
    RedirectIdentifier, RedirectInnerSelectionPosture, RedirectInputSlot, RedirectInputSlotForms,
    RedirectLoopbackPort, RedirectLoopbackPortConstructorParams, RedirectMemberDeclaration,
    RedirectMemberDeclarationParams, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPresenceNonceLength,
    RedirectPresenceNonceLengthParams, RedirectPresentRootForm, RedirectScope, RedirectScopeForm,
    RedirectScopedBindingForm, RedirectScopedBindingFormParams, RedirectSnapshotInheritedField,
    RedirectSnapshotLifecycleState, RedirectStagePlanParams, RedirectTargetBindingKind,
};

pub(super) const DEFAULT_LOOPBACK_PORT: u16 = 4_873_u16;
pub(super) const DEFAULT_PASSTHROUGH_COUNT: u16 = 2_u16;
pub(super) const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;
pub(super) const DEFAULT_PRESENT_ROOT_FORM: RedirectPresentRootForm =
    RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

/// Optional field overrides for [`build_redirect_loopback_port_constructor_params`] and [`build_redirect_loopback_port`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectLoopbackPortConstructorParamsOverrides {
    /// Optional replacement loopback TCP port.
    pub port: Option<u16>,
}

/// Builds valid [`RedirectLoopbackPortConstructorParams`].
#[must_use]
pub fn build_redirect_loopback_port_constructor_params(
    overrides: RedirectLoopbackPortConstructorParamsOverrides,
) -> RedirectLoopbackPortConstructorParams {
    RedirectLoopbackPortConstructorParams {
        port: overrides.port.unwrap_or(DEFAULT_LOOPBACK_PORT),
    }
}

/// Builds a validated [`RedirectLoopbackPort`] via [`RedirectLoopbackPort::try_new`].
#[must_use]
pub fn build_redirect_loopback_port(
    overrides: RedirectLoopbackPortConstructorParamsOverrides,
) -> RedirectLoopbackPort {
    RedirectLoopbackPort::try_new(build_redirect_loopback_port_constructor_params(overrides))
        .expect("built RedirectLoopbackPortConstructorParams satisfy loopback port bounds")
}

/// Optional field overrides for [`build_redirect_passthrough_count_constructor_params`] and [`build_redirect_passthrough_count`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPassthroughCountConstructorParamsOverrides {
    /// Optional replacement preserved passthrough rule count.
    pub count: Option<u16>,
}

/// Builds valid [`RedirectPassthroughCountConstructorParams`].
#[must_use]
pub fn build_redirect_passthrough_count_constructor_params(
    overrides: RedirectPassthroughCountConstructorParamsOverrides,
) -> RedirectPassthroughCountConstructorParams {
    RedirectPassthroughCountConstructorParams {
        count: overrides.count.unwrap_or(DEFAULT_PASSTHROUGH_COUNT),
    }
}

/// Builds a validated [`RedirectPassthroughCount`] via [`RedirectPassthroughCount::try_new`].
#[must_use]
pub fn build_redirect_passthrough_count(
    overrides: RedirectPassthroughCountConstructorParamsOverrides,
) -> RedirectPassthroughCount {
    RedirectPassthroughCount::try_new(build_redirect_passthrough_count_constructor_params(
        overrides,
    ))
    .expect("built RedirectPassthroughCountConstructorParams satisfy passthrough count bounds")
}

/// Optional field overrides for [`build_redirect_presence_nonce_length_params`] and [`build_redirect_presence_nonce_length`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPresenceNonceLengthParamsOverrides {
    /// Optional replacement presence-confirmation nonce byte length.
    pub declared_byte_length: Option<usize>,
}

/// Builds valid [`RedirectPresenceNonceLengthParams`].
#[must_use]
pub fn build_redirect_presence_nonce_length_params(
    overrides: RedirectPresenceNonceLengthParamsOverrides,
) -> RedirectPresenceNonceLengthParams {
    RedirectPresenceNonceLengthParams {
        declared_byte_length: overrides
            .declared_byte_length
            .unwrap_or(DEFAULT_PRESENCE_NONCE_BYTES),
    }
}

/// Builds a validated [`RedirectPresenceNonceLength`] via [`RedirectPresenceNonceLength::try_new`].
#[must_use]
pub fn build_redirect_presence_nonce_length(
    overrides: RedirectPresenceNonceLengthParamsOverrides,
) -> RedirectPresenceNonceLength {
    RedirectPresenceNonceLength::try_new(build_redirect_presence_nonce_length_params(overrides))
        .expect("built RedirectPresenceNonceLengthParams satisfy nonce byte-length bounds")
}

/// Optional field overrides for [`build_redirect_scoped_binding_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectScopedBindingFormParamsOverrides {
    /// Optional replacement [`RedirectScope`].
    pub scope: Option<RedirectScope>,
    /// Optional replacement directory-root form (`Some(None)` explicitly clears the root form).
    pub directory_root_form: Option<Option<RedirectPresentRootForm>>,
}

/// Builds valid [`RedirectScopedBindingFormParams`], aligning `directory_root_form` to `scope` when omitted.
#[must_use]
pub fn build_redirect_scoped_binding_form_params(
    overrides: RedirectScopedBindingFormParamsOverrides,
) -> RedirectScopedBindingFormParams {
    let scope = overrides.scope.unwrap_or(RedirectScope::Project);
    let directory_root_form = overrides.directory_root_form.unwrap_or_else(|| {
        if scope.requires_directory_root() {
            Some(DEFAULT_PRESENT_ROOT_FORM)
        } else {
            None
        }
    });
    RedirectScopedBindingFormParams {
        scope,
        directory_root_form,
    }
}

/// Optional field overrides for [`build_redirect_scope_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectScopeFormOverrides {
    /// Optional replacement member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement closed scoped-binding form.
    pub scoped_binding: Option<RedirectScopedBindingForm>,
    /// Optional replacement backup drift policy.
    pub backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement authorizing principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement applied host-config Merkle root form.
    pub applied_config_root_form: Option<RedirectPresentRootForm>,
}

/// Builds a valid [`RedirectScopeForm`].
#[must_use]
pub fn build_redirect_scope_form(overrides: RedirectScopeFormOverrides) -> RedirectScopeForm {
    RedirectScopeForm {
        member: overrides.member.unwrap_or(RedirectIdentifier::Npm),
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(RedirectScopedBindingForm::Project {
                directory_root_form: DEFAULT_PRESENT_ROOT_FORM,
            }),
        backup_policy: overrides
            .backup_policy
            .unwrap_or(RedirectBackupPolicy::FailClosedOnConfigDrift),
        principal_form: overrides
            .principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        applied_config_root_form: overrides
            .applied_config_root_form
            .unwrap_or(DEFAULT_PRESENT_ROOT_FORM),
    }
}

/// Optional field overrides for [`build_redirect_backup_snapshot_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectBackupSnapshotFormOverrides {
    /// Optional replacement member identifier.
    pub member: Option<RedirectIdentifier>,
    /// Optional replacement closed scoped-binding form.
    pub scoped_binding: Option<RedirectScopedBindingForm>,
    /// Optional replacement backup drift policy.
    pub backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement authorizing principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement present host-config Merkle root form.
    pub config_root_form: Option<RedirectPresentRootForm>,
    /// Optional replacement snapshot lifecycle state.
    pub lifecycle_state: Option<RedirectSnapshotLifecycleState>,
}

/// Builds a valid [`RedirectBackupSnapshotForm`].
#[must_use]
pub fn build_redirect_backup_snapshot_form(
    overrides: RedirectBackupSnapshotFormOverrides,
) -> RedirectBackupSnapshotForm {
    let default_scope = build_redirect_scope_form(RedirectScopeFormOverrides::default());
    RedirectBackupSnapshotForm {
        member: overrides.member.unwrap_or(default_scope.member),
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(default_scope.scoped_binding),
        backup_policy: overrides
            .backup_policy
            .unwrap_or(default_scope.backup_policy),
        principal_form: overrides
            .principal_form
            .unwrap_or(default_scope.principal_form),
        config_root_form: overrides
            .config_root_form
            .unwrap_or(default_scope.applied_config_root_form),
        lifecycle_state: overrides
            .lifecycle_state
            .unwrap_or(RedirectSnapshotLifecycleState::ProvisionalApplied),
    }
}

/// Optional field overrides for [`build_redirect_input_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectInputSlotFormsOverrides {
    /// Optional replacement target scope form.
    pub scope_target: Option<RedirectScopeForm>,
    /// Optional replacement consent slot form.
    pub consent_nonce: Option<RedirectConsentSlotForm>,
    /// Optional replacement prior backup-snapshot form (`Some(None)` clears it explicitly).
    pub prior_snapshot: Option<Option<RedirectBackupSnapshotForm>>,
}

/// Builds a valid [`RedirectInputSlotForms`] defaulting to a `BackupAndApply`-compatible presence-confirmed slot tuple.
#[must_use]
pub fn build_redirect_input_slot_forms(
    overrides: RedirectInputSlotFormsOverrides,
) -> RedirectInputSlotForms {
    RedirectInputSlotForms {
        scope_target: overrides
            .scope_target
            .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default())),
        consent_nonce: overrides.consent_nonce.unwrap_or_else(|| {
            RedirectConsentSlotForm::PresenceConfirmed {
                nonce_length: build_redirect_presence_nonce_length(
                    RedirectPresenceNonceLengthParamsOverrides::default(),
                ),
            }
        }),
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_output_slot_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectOutputSlotFormsParamsOverrides {
    /// Optional replacement redirect operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement scope form.
    pub scope_form: Option<RedirectScopeForm>,
}

/// Builds valid [`RedirectOutputSlotFormsParams`].
#[must_use]
pub fn build_redirect_output_slot_forms_params(
    overrides: RedirectOutputSlotFormsParamsOverrides,
) -> RedirectOutputSlotFormsParams {
    RedirectOutputSlotFormsParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope_form: overrides
            .scope_form
            .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default())),
    }
}

/// Optional field overrides for [`build_redirect_output_slot_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectOutputSlotFormsOverrides {
    /// Optional replacement redirect operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement active scope form.
    pub active_scope_form: Option<RedirectScopeForm>,
    /// Optional replacement backup-snapshot form.
    pub backup_snapshot_form: Option<RedirectBackupSnapshotForm>,
    /// Optional replacement snapshot field-inheritance map.
    pub snapshot_inheritance: Option<BTreeMap<RedirectSnapshotInheritedField, RedirectInputSlot>>,
}

/// Builds a valid [`RedirectOutputSlotForms`], deriving consistent defaults through [`RedirectOutputSlotForms::from_validated_slots`].
#[must_use]
pub fn build_redirect_output_slot_forms(
    overrides: RedirectOutputSlotFormsOverrides,
) -> RedirectOutputSlotForms {
    let base = RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope_form: overrides
            .active_scope_form
            .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default())),
    });
    RedirectOutputSlotForms {
        operation: base.operation,
        active_scope_form: base.active_scope_form,
        backup_snapshot_form: overrides
            .backup_snapshot_form
            .unwrap_or(base.backup_snapshot_form),
        snapshot_inheritance: overrides
            .snapshot_inheritance
            .unwrap_or(base.snapshot_inheritance),
    }
}

/// Optional field overrides for [`build_redirect_stage_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectStagePlanParamsOverrides {
    /// Optional replacement operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement scope.
    pub scope: Option<RedirectScope>,
    /// Optional replacement backup drift policy.
    pub backup_policy: Option<RedirectBackupPolicy>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<RedirectFinalityMode>,
    /// Optional replacement compensation-wired flag.
    pub compensation_wired: Option<bool>,
    /// Optional replacement finalizer-wired flag.
    pub finalizer_wired: Option<bool>,
    /// Optional replacement crash-repetition flag.
    pub allow_crash_repetition: Option<bool>,
    /// Optional replacement loopback port.
    pub loopback_port: Option<RedirectLoopbackPort>,
}

/// Builds a valid [`RedirectStagePlanParams`].
#[must_use]
pub fn build_redirect_stage_plan_params(
    overrides: RedirectStagePlanParamsOverrides,
) -> RedirectStagePlanParams {
    RedirectStagePlanParams {
        operation: overrides
            .operation
            .unwrap_or(RedirectOperationKind::BackupAndApply),
        scope: overrides.scope.unwrap_or(RedirectScope::Project),
        backup_policy: overrides
            .backup_policy
            .unwrap_or(RedirectBackupPolicy::FailClosedOnConfigDrift),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(RedirectFinalityMode::Compensable),
        compensation_wired: overrides.compensation_wired.unwrap_or(true),
        finalizer_wired: overrides.finalizer_wired.unwrap_or(true),
        allow_crash_repetition: overrides.allow_crash_repetition.unwrap_or(false),
        loopback_port: overrides.loopback_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_member_declaration_params`] and [`build_redirect_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectMemberDeclarationParamsOverrides {
    /// Optional replacement member identifier.
    pub identifier: Option<RedirectIdentifier>,
    /// Optional replacement accepted scopes.
    pub accepted_scopes: Option<BTreeSet<RedirectScope>>,
    /// Optional replacement accepted target bindings.
    pub accepted_target_bindings: Option<BTreeSet<RedirectTargetBindingKind>>,
    /// Optional replacement accepted backup policies.
    pub accepted_backup_policies: Option<BTreeSet<RedirectBackupPolicy>>,
    /// Optional replacement accepted principal forms.
    pub accepted_principal_forms: Option<BTreeSet<PrincipalIdFormDescriptor>>,
    /// Optional replacement accepted commitment schemes.
    pub accepted_commitment_schemes: Option<BTreeSet<CommitmentSchemeId>>,
    /// Optional replacement accepted Merkle codecs.
    pub accepted_merkle_codecs: Option<BTreeSet<MerkleCodecKind>>,
    /// Optional replacement accepted operations.
    pub accepted_operations: Option<BTreeSet<RedirectOperationKind>>,
    /// Optional replacement required cross-slot relations.
    pub required_relations: Option<BTreeSet<RedirectCrossSlotRelation>>,
    /// Optional replacement minimum presence nonce byte length.
    pub min_presence_nonce_bytes: Option<RedirectPresenceNonceLength>,
    /// Optional replacement maximum presence nonce byte length.
    pub max_presence_nonce_bytes: Option<RedirectPresenceNonceLength>,
    /// Optional replacement inner-selection posture.
    pub inner_selection_posture: Option<RedirectInnerSelectionPosture>,
    /// Optional replacement irreversible-effect flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement finality mode.
    pub finality_mode: Option<RedirectFinalityMode>,
    /// Optional replacement crash-repetition mode.
    pub crash_repetition_mode: Option<RedirectCrashRepetitionMode>,
    /// Optional replacement post-admission refusal capability flag.
    pub can_raise_post_admission_refusal: Option<bool>,
    /// Optional replacement post-effect refusal capability flag.
    pub post_effect_refusal_possible: Option<bool>,
}

/// Builds valid [`RedirectMemberDeclarationParams`].
#[must_use]
pub fn build_redirect_member_declaration_params(
    overrides: RedirectMemberDeclarationParamsOverrides,
) -> RedirectMemberDeclarationParams {
    RedirectMemberDeclarationParams {
        identifier: overrides.identifier.unwrap_or(RedirectIdentifier::Npm),
        accepted_scopes: overrides
            .accepted_scopes
            .unwrap_or_else(|| RedirectScope::ALL.into_iter().collect()),
        accepted_target_bindings: overrides
            .accepted_target_bindings
            .unwrap_or_else(|| RedirectTargetBindingKind::ALL.into_iter().collect()),
        accepted_backup_policies: overrides
            .accepted_backup_policies
            .unwrap_or_else(|| RedirectBackupPolicy::ALL.into_iter().collect()),
        accepted_principal_forms: overrides
            .accepted_principal_forms
            .unwrap_or_else(|| PrincipalIdFormDescriptor::ALL.into_iter().collect()),
        accepted_commitment_schemes: overrides
            .accepted_commitment_schemes
            .unwrap_or_else(|| CommitmentSchemeId::ALL.into_iter().collect()),
        accepted_merkle_codecs: overrides
            .accepted_merkle_codecs
            .unwrap_or_else(|| MerkleCodecKind::ALL.into_iter().collect()),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| RedirectOperationKind::ALL.into_iter().collect()),
        required_relations: overrides
            .required_relations
            .unwrap_or_else(|| RedirectCrossSlotRelation::ALL.into_iter().collect()),
        min_presence_nonce_bytes: overrides.min_presence_nonce_bytes.unwrap_or_else(|| {
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(super::interface::MIN_PRESENCE_CONFIRMATION_NONCE_BYTES),
            })
        }),
        max_presence_nonce_bytes: overrides.max_presence_nonce_bytes.unwrap_or_else(|| {
            build_redirect_presence_nonce_length(RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(super::interface::MAX_PRESENCE_CONFIRMATION_NONCE_BYTES),
            })
        }),
        inner_selection_posture: overrides
            .inner_selection_posture
            .unwrap_or(RedirectInnerSelectionPosture::None),
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(true),
        finality_mode: overrides
            .finality_mode
            .unwrap_or(RedirectFinalityMode::Compensable),
        crash_repetition_mode: overrides
            .crash_repetition_mode
            .unwrap_or(RedirectCrashRepetitionMode::IdempotentByRecordedIdentity),
        can_raise_post_admission_refusal: overrides
            .can_raise_post_admission_refusal
            .unwrap_or(true),
        post_effect_refusal_possible: overrides.post_effect_refusal_possible.unwrap_or(true),
    }
}

/// Builds a validated [`RedirectMemberDeclaration`] via [`RedirectMemberDeclaration::try_new`].
#[must_use]
pub fn build_redirect_member_declaration(
    overrides: RedirectMemberDeclarationParamsOverrides,
) -> RedirectMemberDeclaration {
    RedirectMemberDeclaration::try_new(build_redirect_member_declaration_params(overrides))
        .expect("built RedirectMemberDeclarationParams satisfy compensable declaration invariants")
}
