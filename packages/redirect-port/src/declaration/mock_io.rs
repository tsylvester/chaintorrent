//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] inputs, payloads, outputs, and validated views.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParamsOverrides, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRoot};

use super::interface::{
    RedirectBackupSnapshot, RedirectBackupSnapshotForm, RedirectBackupSnapshotReceiptView,
    RedirectConsentInput, RedirectConsentSlotForm, RedirectExecutionPayload, RedirectInput,
    RedirectInputFingerprintParams, RedirectInputReceiptParams, RedirectInputSlotForms,
    RedirectInvocationEnvelope, RedirectLoopbackPort, RedirectOperationKind, RedirectOutput,
    RedirectScopeForm, RedirectScopedBinding, RedirectValidatedInputView,
    RedirectValidatedOutputView,
};
use super::mock::{
    DEFAULT_PRESENCE_NONCE_BYTES, RedirectBackupSnapshotFormOverrides,
    RedirectInputSlotFormsOverrides, RedirectLoopbackPortConstructorParamsOverrides,
    RedirectPresenceNonceLengthParamsOverrides, RedirectScopeFormOverrides,
    build_redirect_backup_snapshot_form, build_redirect_input_slot_forms,
    build_redirect_loopback_port, build_redirect_presence_nonce_length, build_redirect_scope_form,
};
use super::mock_runtime::{
    DEFAULT_DIRECTORY_ROOT_FILL_BYTE, DEFAULT_PRESENCE_NONCE_FILL_BYTE,
    RedirectBackupSnapshotConstructorParamsOverrides, RedirectBackupSnapshotReceiptViewOverrides,
    build_redirect_backup_snapshot, build_redirect_backup_snapshot_receipt_view,
    canonical_merkle_root, default_presence_consent_input, scoped_binding_for_form,
};

/// Optional field overrides for [`build_redirect_input`].
#[derive(Debug, Default)]
pub struct RedirectInputOverrides {
    /// Optional replacement scope form.
    pub scope_form: Option<RedirectScopeForm>,
    /// Optional replacement authorizing control principal.
    pub authorizing_principal: Option<PrincipalId>,
    /// Optional replacement runtime scoped binding.
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement loopback port.
    pub loopback_port: Option<RedirectLoopbackPort>,
    /// Optional replacement move-only consent carrier.
    pub consent: Option<RedirectConsentInput>,
    /// Optional replacement prior backup snapshot (`Some(None)` clears explicitly).
    pub prior_snapshot: Option<Option<RedirectBackupSnapshot>>,
}

/// Builds a valid move-only [`RedirectInput`] aligned to `scope_form` defaults.
#[must_use]
pub fn build_redirect_input(overrides: RedirectInputOverrides) -> RedirectInput {
    let scope_form = overrides
        .scope_form
        .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default()));
    let authorizing_principal = overrides.authorizing_principal.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(scope_form.principal_form),
            view: None,
        })
    });
    let scoped_binding = overrides.scoped_binding.unwrap_or_else(|| {
        scoped_binding_for_form(scope_form.scoped_binding, DEFAULT_DIRECTORY_ROOT_FILL_BYTE)
    });
    RedirectInput {
        scope_form,
        authorizing_principal,
        scoped_binding,
        loopback_port: overrides.loopback_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default())
        }),
        consent: overrides.consent.unwrap_or_else(|| {
            default_presence_consent_input(
                DEFAULT_PRESENCE_NONCE_BYTES,
                DEFAULT_PRESENCE_NONCE_FILL_BYTE,
            )
        }),
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_input_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectInputReceiptParamsOverrides {
    /// Optional replacement redirect operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement expected input slot forms.
    pub expected_slot_forms: Option<RedirectInputSlotForms>,
    /// Optional replacement expected loopback port.
    pub expected_loopback_port: Option<RedirectLoopbackPort>,
}

/// Builds valid [`RedirectInputReceiptParams`], aligning default consent and prior-snapshot slot forms to `operation`.
#[must_use]
pub fn build_redirect_input_receipt_params(
    overrides: RedirectInputReceiptParamsOverrides,
) -> RedirectInputReceiptParams {
    let operation = overrides
        .operation
        .unwrap_or(RedirectOperationKind::BackupAndApply);
    let expected_slot_forms = overrides.expected_slot_forms.unwrap_or_else(|| {
        let default_prior = match operation {
            RedirectOperationKind::BackupAndApply => None,
            RedirectOperationKind::CompensateRestore | RedirectOperationKind::FinalizeRedirect => {
                Some(build_redirect_backup_snapshot_form(
                    RedirectBackupSnapshotFormOverrides::default(),
                ))
            }
        };
        let default_consent = match operation {
            RedirectOperationKind::BackupAndApply | RedirectOperationKind::CompensateRestore => {
                RedirectConsentSlotForm::PresenceConfirmed {
                    nonce_length: build_redirect_presence_nonce_length(
                        RedirectPresenceNonceLengthParamsOverrides::default(),
                    ),
                }
            }
            RedirectOperationKind::FinalizeRedirect => RedirectConsentSlotForm::SagaGoverned,
        };
        build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            scope_target: None,
            consent_nonce: Some(default_consent),
            prior_snapshot: Some(default_prior),
        })
    });
    RedirectInputReceiptParams {
        operation,
        expected_slot_forms,
        expected_loopback_port: overrides.expected_loopback_port.unwrap_or_else(|| {
            build_redirect_loopback_port(RedirectLoopbackPortConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_validated_input_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectValidatedInputViewOverrides {
    /// Optional replacement authorizing control principal view.
    pub authorizing_principal: Option<PrincipalIdView>,
    /// Optional replacement directory-root commitment (`Some(None)` clears explicitly).
    pub directory_root: Option<Option<MerkleRoot>>,
    /// Optional replacement validated prior snapshot view (`Some(None)` clears explicitly).
    pub prior_snapshot: Option<Option<RedirectBackupSnapshotReceiptView>>,
}

/// Builds a valid [`RedirectValidatedInputView`], taking borrowed `presence_nonce_bytes` ahead of `overrides`.
#[must_use]
pub fn build_redirect_validated_input_view<'a>(
    presence_nonce_bytes: Option<&'a [u8]>,
    overrides: RedirectValidatedInputViewOverrides,
) -> RedirectValidatedInputView<'a> {
    RedirectValidatedInputView {
        authorizing_principal: overrides.authorizing_principal.unwrap_or_else(|| {
            PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(Default::default()))
        }),
        directory_root: overrides.directory_root.unwrap_or_else(|| {
            Some(canonical_merkle_root(
                CommitmentSchemeId::CtMerkle512_4kV1,
                DEFAULT_DIRECTORY_ROOT_FILL_BYTE,
            ))
        }),
        presence_nonce_bytes,
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RedirectInputFingerprintParamsOverrides {}

/// Builds [`RedirectInputFingerprintParams`], taking borrowed `digest_key` and `context` slices ahead of `overrides`.
#[must_use]
pub fn build_redirect_input_fingerprint_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: RedirectInputFingerprintParamsOverrides,
) -> RedirectInputFingerprintParams<'a> {
    RedirectInputFingerprintParams {
        digest_key,
        context,
    }
}

/// Optional field overrides for [`build_redirect_execution_payload`].
#[derive(Debug, Default)]
pub struct RedirectExecutionPayloadOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement move-only invocation envelope.
    pub envelope: Option<RedirectInvocationEnvelope>,
}

/// Builds a valid move-only [`RedirectExecutionPayload`].
#[must_use]
pub fn build_redirect_execution_payload(
    overrides: RedirectExecutionPayloadOverrides,
) -> RedirectExecutionPayload {
    RedirectExecutionPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            RedirectInvocationEnvelope::Fresh(Box::new(build_redirect_input(Default::default())))
        }),
    }
}

/// Optional field overrides for [`build_redirect_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectOutputOverrides {
    /// Optional replacement executed operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement active scope form.
    pub active_scope_form: Option<RedirectScopeForm>,
    /// Optional replacement backup snapshot.
    pub backup_snapshot: Option<RedirectBackupSnapshot>,
}

/// Builds a valid [`RedirectOutput`], aligning `backup_snapshot` to `(operation, active_scope_form)` when omitted.
#[must_use]
pub fn build_redirect_output(overrides: RedirectOutputOverrides) -> RedirectOutput {
    let operation = overrides
        .operation
        .unwrap_or(RedirectOperationKind::BackupAndApply);
    let active_scope_form = overrides
        .active_scope_form
        .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default()));
    let backup_snapshot = overrides.backup_snapshot.unwrap_or_else(|| {
        let snapshot_form = RedirectBackupSnapshotForm {
            member: active_scope_form.member,
            scoped_binding: active_scope_form.scoped_binding,
            backup_policy: active_scope_form.backup_policy,
            principal_form: active_scope_form.principal_form,
            config_root_form: active_scope_form.applied_config_root_form,
            lifecycle_state: operation.emitted_lifecycle_state(),
        };
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(snapshot_form),
            ..Default::default()
        })
    });
    RedirectOutput {
        operation,
        active_scope_form,
        backup_snapshot,
    }
}

/// Optional field overrides for [`build_redirect_validated_output_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectValidatedOutputViewOverrides {
    /// Optional replacement executed operation.
    pub operation: Option<RedirectOperationKind>,
    /// Optional replacement active scope form.
    pub active_scope_form: Option<RedirectScopeForm>,
    /// Optional replacement backup-snapshot receipt view.
    pub backup_snapshot: Option<RedirectBackupSnapshotReceiptView>,
}

/// Builds a valid [`RedirectValidatedOutputView`].
#[must_use]
pub fn build_redirect_validated_output_view(
    overrides: RedirectValidatedOutputViewOverrides,
) -> RedirectValidatedOutputView {
    let operation = overrides
        .operation
        .unwrap_or(RedirectOperationKind::BackupAndApply);
    let active_scope_form = overrides
        .active_scope_form
        .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default()));
    let backup_snapshot = overrides.backup_snapshot.unwrap_or_else(|| {
        let form = RedirectBackupSnapshotForm {
            member: active_scope_form.member,
            scoped_binding: active_scope_form.scoped_binding,
            backup_policy: active_scope_form.backup_policy,
            principal_form: active_scope_form.principal_form,
            config_root_form: active_scope_form.applied_config_root_form,
            lifecycle_state: operation.emitted_lifecycle_state(),
        };
        build_redirect_backup_snapshot_receipt_view(RedirectBackupSnapshotReceiptViewOverrides {
            form: Some(form),
            ..Default::default()
        })
    });
    RedirectValidatedOutputView {
        operation,
        active_scope_form,
        backup_snapshot,
    }
}
