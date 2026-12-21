//! Reusable `test-support` `<Type>Overrides`, `build_*` builders, and stateless [`mock_reconcile_redirect`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, ObservedSettlementOutcome,
    ObservedSettlementOutcomeConstructorParamsOverrides, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_input_fingerprint, build_observed_settlement_outcome,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespace, IdempotencyNamespaceConstructorParamsOverrides,
    IdempotencyStoreIdentifier, IdempotencyStoreOperationKind, IdempotencyStorePlanParams,
    IdempotencyStorePlanParamsOverrides, ServiceDeduplicationIdentity, build_idempotency_namespace,
    build_idempotency_store_plan_params,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdView};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    RedirectBackupSnapshot, RedirectBackupSnapshotForm, RedirectBackupSnapshotFormOverrides,
    RedirectBackupSnapshotReceiptViewOverrides, RedirectIdentifier, RedirectInputOverrides,
    RedirectInputSlotForms, RedirectInputSlotFormsOverrides, RedirectMemberDeclaration,
    RedirectMemberDeclarationParamsOverrides, RedirectOutput, RedirectOutputOverrides,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectScopedBinding,
    RedirectStagePlanParams, RedirectStagePlanParamsOverrides, build_redirect_backup_snapshot_form,
    build_redirect_backup_snapshot_receipt_view, build_redirect_input,
    build_redirect_input_slot_forms, build_redirect_member_declaration, build_redirect_output,
    build_redirect_stage_plan_params,
};
use crate::error::{
    RedirectDisposition, RedirectError, RedirectErrorConstructorParamsOverrides,
    build_redirect_error,
};

use super::interface::{
    RedirectPriorSnapshotFormMismatch, RedirectReconcileDeps, RedirectReconcileError,
    RedirectReconcileErrorSingleUseSplit, RedirectReconcileFuture, RedirectReconcileMember,
    RedirectReconcileMemberMap, RedirectReconcileOutcome, RedirectReconcileParams,
    RedirectReconcilePayload, RedirectReconciledOutput, RedirectRefusalSettlementError,
    RedirectRefusalSettlementFailure, RedirectSettledObservedState,
    RedirectSettledOutcomeRecordParams, RedirectSettledOutput, RedirectSettledOutputCandidate,
    RedirectSettledOutputConstructorParams, SharedRedirectPort, ValidatedRedirectBaselineParts,
    ValidatedRedirectBindingParts, ValidatedRedirectSettledOutputParams,
};
use super::settled_codec::validated_settled_params_from_view;

const DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_015_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_075_000_000;
const DEFAULT_PRESENCE_NONCE_BYTES: usize = 32;

fn build_default_presence_nonce() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTES,
        }),
        material: None,
    })
}

fn derive_parts_from_output(
    output: &RedirectOutput,
) -> (
    PrincipalIdView,
    ValidatedRedirectBindingParts,
    ValidatedRedirectBaselineParts,
    MerkleRoot,
) {
    let view = output
        .backup_snapshot
        .verify_receipt(output.backup_snapshot.form())
        .unwrap_or_else(|_| {
            build_redirect_backup_snapshot_receipt_view(
                RedirectBackupSnapshotReceiptViewOverrides::default(),
            )
        });
    match validated_settled_params_from_view(output.clone(), &view) {
        Ok(params) => (
            params.principal_view,
            params.binding_parts,
            params.baseline_parts,
            params.applied_config_root,
        ),
        Err(_) => (
            view.authorizing_principal,
            ValidatedRedirectBindingParts::User,
            ValidatedRedirectBaselineParts::PriorAbsent,
            view.applied_config_root,
        ),
    }
}

/// Optional field overrides for [`build_validated_redirect_settled_output_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedRedirectSettledOutputParamsOverrides {
    /// Optional replacement receipt-validated [`RedirectOutput`].
    pub output: Option<RedirectOutput>,
    /// Optional replacement decoded [`PrincipalIdView`].
    pub principal_view: Option<PrincipalIdView>,
    /// Optional replacement [`ValidatedRedirectBindingParts`].
    pub binding_parts: Option<ValidatedRedirectBindingParts>,
    /// Optional replacement [`ValidatedRedirectBaselineParts`].
    pub baseline_parts: Option<ValidatedRedirectBaselineParts>,
    /// Optional replacement applied host-configuration [`MerkleRoot`].
    pub applied_config_root: Option<MerkleRoot>,
}

/// Builds valid [`ValidatedRedirectSettledOutputParams`] aligned with `output` when constituent views are omitted.
#[must_use]
pub fn build_validated_redirect_settled_output_params(
    overrides: ValidatedRedirectSettledOutputParamsOverrides,
) -> ValidatedRedirectSettledOutputParams {
    let output = overrides
        .output
        .unwrap_or_else(|| build_redirect_output(RedirectOutputOverrides::default()));
    let (default_principal, default_binding, default_baseline, default_applied_root) =
        derive_parts_from_output(&output);
    ValidatedRedirectSettledOutputParams {
        output,
        principal_view: overrides.principal_view.unwrap_or(default_principal),
        binding_parts: overrides.binding_parts.unwrap_or(default_binding),
        baseline_parts: overrides.baseline_parts.unwrap_or(default_baseline),
        applied_config_root: overrides
            .applied_config_root
            .unwrap_or(default_applied_root),
    }
}

/// Optional field overrides for [`build_redirect_settled_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectSettledOutputOverrides {
    /// Optional replacement receipt-validated [`RedirectOutput`].
    pub output: Option<RedirectOutput>,
    /// Optional replacement decoded [`PrincipalIdView`].
    pub principal_view: Option<PrincipalIdView>,
    /// Optional replacement [`ValidatedRedirectBindingParts`].
    pub binding_parts: Option<ValidatedRedirectBindingParts>,
    /// Optional replacement [`ValidatedRedirectBaselineParts`].
    pub baseline_parts: Option<ValidatedRedirectBaselineParts>,
    /// Optional replacement applied host-configuration [`MerkleRoot`].
    pub applied_config_root: Option<MerkleRoot>,
}

/// Builds a canonical [`RedirectSettledOutput`] via [`RedirectSettledOutput::from_validated_output`].
#[must_use]
pub fn build_redirect_settled_output(
    overrides: RedirectSettledOutputOverrides,
) -> RedirectSettledOutput {
    RedirectSettledOutput::from_validated_output(build_validated_redirect_settled_output_params(
        ValidatedRedirectSettledOutputParamsOverrides {
            output: overrides.output,
            principal_view: overrides.principal_view,
            binding_parts: overrides.binding_parts,
            baseline_parts: overrides.baseline_parts,
            applied_config_root: overrides.applied_config_root,
        },
    ))
}

/// Optional field overrides for [`build_redirect_settled_output_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectSettledOutputConstructorParamsOverrides {
    /// Optional replacement expected [`RedirectOutputSlotForms`].
    pub expected_forms: Option<RedirectOutputSlotForms>,
    /// Optional replacement [`RedirectSettledOutputCandidate`].
    pub candidate: Option<RedirectSettledOutputCandidate>,
}

/// Builds valid [`RedirectSettledOutputConstructorParams`] aligned with a canonical `V1` [`RedirectSettledOutput`].
#[must_use]
pub fn build_redirect_settled_output_constructor_params(
    overrides: RedirectSettledOutputConstructorParamsOverrides,
) -> RedirectSettledOutputConstructorParams {
    let default_settled = build_redirect_settled_output(RedirectSettledOutputOverrides::default());
    let expected_forms = overrides.expected_forms.unwrap_or_else(|| {
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: default_settled.output().operation,
            scope_form: default_settled.output().active_scope_form,
        })
    });
    let candidate = overrides.candidate.unwrap_or_else(|| {
        RedirectSettledOutputCandidate::SlotBytes(default_settled.slot_bytes().to_vec())
    });
    RedirectSettledOutputConstructorParams {
        expected_forms,
        candidate,
    }
}

/// Optional field overrides for [`build_redirect_settled_outcome_record_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectSettledOutcomeRecordParamsOverrides {
    /// Optional replacement [`IdempotencyNamespace`].
    pub namespace: Option<IdempotencyNamespace>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`InputFingerprint`].
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `Option<ServiceDeduplicationIdentity>`.
    pub deduplication_identity: Option<Option<ServiceDeduplicationIdentity>>,
    /// Optional replacement [`FencingToken`].
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: Option<u64>,
}

/// Builds valid [`RedirectSettledOutcomeRecordParams`] with causal settlement timestamp defaults.
#[must_use]
pub fn build_redirect_settled_outcome_record_params(
    overrides: RedirectSettledOutcomeRecordParamsOverrides,
) -> RedirectSettledOutcomeRecordParams {
    let stage_key = overrides.stage_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
        .into_stage_idempotency_key()
    });
    let settled_at_unix_millis = overrides
        .settled_at_unix_millis
        .unwrap_or_else(|| DEFAULT_SETTLED_AT_UNIX_MILLIS.max(stage_key.issued_at_unix_millis()));
    RedirectSettledOutcomeRecordParams {
        namespace: overrides.namespace.unwrap_or_else(|| {
            build_idempotency_namespace(IdempotencyNamespaceConstructorParamsOverrides::default())
        }),
        stage_key,
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        deduplication_identity: overrides.deduplication_identity.unwrap_or(None),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        settled_at_unix_millis,
    }
}

/// Optional field overrides for [`build_redirect_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectReconcileMemberOverrides {
    /// Optional replacement [`RedirectMemberDeclaration`].
    pub declaration: Option<RedirectMemberDeclaration>,
}

/// Builds a valid [`RedirectReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_redirect_reconcile_member(
    port: SharedRedirectPort,
    overrides: RedirectReconcileMemberOverrides,
) -> RedirectReconcileMember {
    RedirectReconcileMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_redirect_member_declaration(RedirectMemberDeclarationParamsOverrides::default())
        }),
        port,
    }
}

/// Optional field overrides for [`build_redirect_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct RedirectReconcileDepsOverrides {
    /// Optional replacement [`RedirectReconcileMemberMap`].
    pub redirect_members: Option<RedirectReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds valid [`RedirectReconcileDeps`] defaulting to empty member maps.
#[must_use]
pub fn build_redirect_reconcile_deps(
    overrides: RedirectReconcileDepsOverrides,
) -> RedirectReconcileDeps {
    RedirectReconcileDeps {
        redirect_members: overrides.redirect_members.unwrap_or_default(),
        idempotency_store: overrides.idempotency_store.unwrap_or_else(|| {
            build_idempotency_store_call_deps(IdempotencyStoreCallDepsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectReconcileParamsOverrides {
    /// Optional replacement [`RedirectIdentifier`].
    pub redirect_member: Option<RedirectIdentifier>,
    /// Optional replacement [`RedirectStagePlanParams`].
    pub redirect_plan_params: Option<RedirectStagePlanParams>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_member: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds valid [`RedirectReconcileParams`] aligned with [`build_redirect_reconcile_payload`] defaults.
#[must_use]
pub fn build_redirect_reconcile_params(
    overrides: RedirectReconcileParamsOverrides,
) -> RedirectReconcileParams {
    RedirectReconcileParams {
        redirect_member: overrides.redirect_member.unwrap_or(RedirectIdentifier::Npm),
        redirect_plan_params: overrides.redirect_plan_params.unwrap_or_else(|| {
            build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides::default())
        }),
        store_member: overrides
            .store_member
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides.store_plan_params.unwrap_or_else(|| {
            build_idempotency_store_plan_params(IdempotencyStorePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_reconcile_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectReconcilePayloadOverrides {
    /// Optional replacement enclosing run [`StageIdempotencyKey`].
    pub run_key: Option<StageIdempotencyKey>,
    /// Optional replacement caller clock start timestamp in Unix milliseconds.
    pub reconcile_started_at_unix_millis: Option<u64>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement `Option<InputFingerprint>`.
    pub expected_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`RedirectInputSlotForms`].
    pub input_slot_forms: Option<RedirectInputSlotForms>,
    /// Optional replacement authorizing control [`PrincipalId`].
    pub authorizing_principal: Option<PrincipalId>,
    /// Optional replacement runtime [`RedirectScopedBinding`].
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement boxed prior [`RedirectBackupSnapshot`].
    pub prior_snapshot: Option<Option<Box<RedirectBackupSnapshot>>>,
}

/// Builds a valid [`RedirectReconcilePayload`] aligned with [`build_redirect_reconcile_params`] defaults.
#[must_use]
pub fn build_redirect_reconcile_payload(
    overrides: RedirectReconcilePayloadOverrides,
) -> RedirectReconcilePayload {
    let default_input = build_redirect_input(RedirectInputOverrides::default());
    let run_key = overrides.run_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::SagaRun),
            ..Default::default()
        })
    });
    let idempotency_key = overrides.idempotency_key.unwrap_or_else(|| {
        build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        )
    });
    let reconcile_started_at_unix_millis = overrides
        .reconcile_started_at_unix_millis
        .unwrap_or_else(|| {
            DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS
                .max(run_key.issued_at_unix_millis())
                .max(idempotency_key.issued_at_unix_millis())
        });
    let input_slot_forms = overrides.input_slot_forms.unwrap_or_else(|| {
        build_redirect_input_slot_forms(RedirectInputSlotFormsOverrides {
            scope_target: Some(default_input.scope_form),
            ..Default::default()
        })
    });
    RedirectReconcilePayload {
        run_key,
        reconcile_started_at_unix_millis,
        idempotency_key,
        expected_input_fingerprint: overrides.expected_input_fingerprint.unwrap_or(None),
        input_slot_forms,
        authorizing_principal: overrides
            .authorizing_principal
            .unwrap_or(default_input.authorizing_principal),
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(default_input.scoped_binding),
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_reconciled_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectReconciledOutputOverrides {
    /// Optional replacement receipt-verified [`RedirectOutput`].
    pub output: Option<RedirectOutput>,
    /// Optional replacement authoritative [`FencingToken`].
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement `Option<FencingToken>` for the prior lapsed lease.
    pub previous_lapsed_token: Option<Option<FencingToken>>,
    /// Optional replacement settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`RedirectReconciledOutput`] fixture.
#[must_use]
pub fn build_redirect_reconciled_output(
    overrides: RedirectReconciledOutputOverrides,
) -> RedirectReconciledOutput {
    RedirectReconciledOutput {
        output: overrides
            .output
            .unwrap_or_else(|| build_redirect_output(RedirectOutputOverrides::default())),
        active_fencing_token: overrides.active_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
        }),
        previous_lapsed_token: overrides.previous_lapsed_token.unwrap_or(None),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_redirect_settled_observed_state`].
#[derive(Debug, Default)]
pub struct RedirectSettledObservedStateOverrides {
    /// Optional replacement data-only [`ObservedSettlementOutcome`].
    pub settled_outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement reclaimed authoritative [`FencingToken`].
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement prior lapsed [`FencingToken`].
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub released_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`RedirectSettledObservedState`] fixture.
#[must_use]
pub fn build_redirect_settled_observed_state(
    overrides: RedirectSettledObservedStateOverrides,
) -> RedirectSettledObservedState {
    RedirectSettledObservedState {
        settled_outcome: overrides.settled_outcome.unwrap_or_else(|| {
            build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            )
        }),
        reclaimed_fencing_token: overrides.reclaimed_fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
        }),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        released_single_use: overrides
            .released_single_use
            .unwrap_or_else(|| Some(build_default_presence_nonce())),
    }
}

/// Optional field overrides for [`build_redirect_prior_snapshot_form_mismatch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RedirectPriorSnapshotFormMismatchOverrides {
    /// Optional replacement `Option<RedirectBackupSnapshotForm>` for `declared_slot_form`.
    pub declared_slot_form: Option<Option<RedirectBackupSnapshotForm>>,
    /// Optional replacement `Option<RedirectBackupSnapshotForm>` for `payload_snapshot_form`.
    pub payload_snapshot_form: Option<Option<RedirectBackupSnapshotForm>>,
}

/// Builds a valid [`RedirectPriorSnapshotFormMismatch`] fixture.
#[must_use]
pub fn build_redirect_prior_snapshot_form_mismatch(
    overrides: RedirectPriorSnapshotFormMismatchOverrides,
) -> RedirectPriorSnapshotFormMismatch {
    RedirectPriorSnapshotFormMismatch {
        declared_slot_form: overrides.declared_slot_form.unwrap_or(None),
        payload_snapshot_form: overrides.payload_snapshot_form.unwrap_or_else(|| {
            Some(build_redirect_backup_snapshot_form(
                RedirectBackupSnapshotFormOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_redirect_refusal_settlement_failure`].
#[derive(Debug, Default)]
pub struct RedirectRefusalSettlementFailureOverrides {
    /// Optional replacement `ValueRefusal` [`RedirectError`].
    pub redirect_error: Option<RedirectError>,
    /// Optional replacement secondary [`RedirectRefusalSettlementError`].
    pub settlement_error: Option<RedirectRefusalSettlementError>,
}

/// Builds a valid move-only [`RedirectRefusalSettlementFailure`] fixture.
#[must_use]
pub fn build_redirect_refusal_settlement_failure(
    overrides: RedirectRefusalSettlementFailureOverrides,
) -> RedirectRefusalSettlementFailure {
    RedirectRefusalSettlementFailure {
        redirect_error: overrides.redirect_error.unwrap_or_else(|| {
            build_redirect_error(RedirectErrorConstructorParamsOverrides {
                disposition: Some(RedirectDisposition::ValueRefusal),
                cause: None,
                unconsumed_single_use: Some(None),
            })
        }),
        settlement_error: overrides.settlement_error.unwrap_or(
            RedirectRefusalSettlementError::UnexpectedStoreOutput {
                actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
            },
        ),
    }
}

/// Optional field overrides for [`build_redirect_reconcile_error_single_use_split`].
#[derive(Debug, Default)]
pub struct RedirectReconcileErrorSingleUseSplitOverrides {
    /// Optional replacement outer [`RedirectReconcileError`].
    pub error: Option<RedirectReconcileError>,
    /// Optional replacement extracted `Option<SingleUseWrapper>`.
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`RedirectReconcileErrorSingleUseSplit`] fixture.
#[must_use]
pub fn build_redirect_reconcile_error_single_use_split(
    overrides: RedirectReconcileErrorSingleUseSplitOverrides,
) -> RedirectReconcileErrorSingleUseSplit {
    RedirectReconcileErrorSingleUseSplit {
        error: overrides.error.unwrap_or_else(|| {
            RedirectReconcileError::RedirectPort(Box::new(build_redirect_error(
                RedirectErrorConstructorParamsOverrides {
                    disposition: Some(RedirectDisposition::ValueRefusal),
                    cause: None,
                    unconsumed_single_use: Some(None),
                },
            )))
        }),
        unconsumed_single_use: overrides
            .unconsumed_single_use
            .unwrap_or_else(|| Some(build_default_presence_nonce())),
    }
}

/// Stateless mock matching [`super::ReconcileRedirectFn`] with zero extra parameters and zero call-recording state.
#[must_use]
pub fn mock_reconcile_redirect<'a>(
    _deps: &'a RedirectReconcileDeps,
    params: RedirectReconcileParams,
    payload: RedirectReconcilePayload,
) -> RedirectReconcileFuture<'a> {
    let output = build_redirect_output(RedirectOutputOverrides {
        operation: Some(params.redirect_plan_params.operation),
        active_scope_form: Some(payload.input_slot_forms.scope_target),
        backup_snapshot: None,
    });
    let reconciled = build_redirect_reconciled_output(RedirectReconciledOutputOverrides {
        output: Some(output),
        settled_at_unix_millis: Some(
            payload
                .reconcile_started_at_unix_millis
                .max(payload.idempotency_key.issued_at_unix_millis()),
        ),
        ..Default::default()
    });
    Box::pin(std::future::ready(Ok(
        RedirectReconcileOutcome::ReplayedOutput(Box::new(reconciled)),
    )))
}
