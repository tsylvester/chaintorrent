//! Unit tests covering `Fresh` clock failure, stage lease acquisition refusals (`KeyPayloadMismatch`, `LiveLeaseConflict`), and `SettleStageOutcome` error confinement using [`IdempotencyStorePortSubstitute`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockOperationKind,
    ClockRequestForm, build_clock_declaration,
};
use clock_port::error::ClockDisposition;
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, ClockSubstituteError, ClockSubstituteFault,
    ClockSubstituteServiceState, build_clock_port_substitute,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreDisposition;
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteMemberError, IdempotencyStoreSubstituteState,
};
use identity_stage_port::declaration::{
    BindIdentityFreshInput, IdentityStageFreshInput, IdentityStageInvocationEnvelope,
    IdentityStageOperationKind, IdentityStagePayload, IdentityStageUnconsumedInputs,
};
use identity_stage_port::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParams, IdentityStageRecoveryAction,
};
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentConstructorParamsOverrides, build_did_document_anchor,
    build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::error::IdentityLifecycleError;

use super::test_env::{block_on_ready, build_real_stage_deps};
use super::test_resume_and_dispatch::{
    bind_port_params, build_store_substitute, pre_acquire_unsettled_lease,
};
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    build_account_lifecycle_stage,
};

fn bind_fresh_payload(tag: u8) -> IdentityStagePayload {
    IdentityStagePayload {
        idempotency_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                stage_identity_digest: Some([tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
            },
        ),
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
                signed_intent: build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ),
                handshake_key_commitment: build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                ),
                pq_key_commitment: build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ),
                did_document_anchor: build_did_document_anchor(
                    DidDocumentAnchorConstructorParamsOverrides::default(),
                ),
            }),
        )),
    }
}

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-INVOKE-FRESH-SETTLE-STAGE-OUTCOME-ERROR`
/// Contract: when `SettleStageOutcome` fails after fresh execution, `AccountLifecycleStage::invoke` confines `IdempotencyStoreError` unchanged inside `IdentityLifecycleError::IdempotencyStore` with empty unconsumed single-use inputs.
/// Arrange: an `AccountLifecycleStage` wired with `IdempotencyStorePortSubstitute` in `PostSettlementNotificationLost` state (granting `AcquireStageLease` and failing `SettleStageOutcome` with `PostCommitResponseDropped`).
/// Act: invoke `Fresh(BindIdentity)`.
/// Assert: returns `SettledPostEffectFailure` and `InspectSettledOutcomeAndReplan`, downcasts to `IdentityLifecycleError::IdempotencyStore(store_err)` with `IdempotencyStoreDisposition::SettledPostEffectFailure`, `IdempotencyStoreOperationKind::SettleStageOutcome`, and opaque `IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped`, and emits empty unconsumed inputs.
#[test]
fn invoke_fresh_confines_settle_stage_outcome_error_without_leaking_inputs() {
    // Arrange
    let (_store_sub, store_deps) =
        build_store_substitute(IdempotencyStoreSubstituteState::PostSettlementNotificationLost);
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            idempotency_store: Some(store_deps),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });

    // Act
    let err =
        block_on_ready(stage.invoke(bind_port_params(), bind_fresh_payload(0x61_u8))).unwrap_err();

    // Assert
    assert_eq!(
        err.disposition(),
        IdentityStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err.recovery_action(),
        IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan
    );
    let inner = err
        .downcast_member_source_ref::<IdentityLifecycleError>()
        .expect("opaque IdentityLifecycleError source");
    let IdentityLifecycleError::IdempotencyStore(store_err) = inner else {
        panic!("expected IdentityLifecycleError::IdempotencyStore, got {inner:?}");
    };
    assert_eq!(
        store_err.disposition(),
        IdempotencyStoreDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        store_err.operation_kind(),
        IdempotencyStoreOperationKind::SettleStageOutcome
    );
    assert_eq!(
        store_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::PostCommitResponseDropped {
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
            }
        )
    );
    assert!(err.into_unconsumed_inputs().is_empty());
} // invoke_fresh_confines_settle_stage_outcome_error_without_leaking_inputs

/// Covers: `XA-03@v4`, `XA-04`, `BRANCH-INVOKE-FRESH-CLOCK-OR-LEASE-ACQUIRE-REFUSED-OR-REPLAYED`
/// Contract: `Fresh` lease acquisition refuses clock failures (confining `ClockError`), `KeyPayloadMismatch`, and `LiveLeaseConflict`, recovering moved `SignedIntent` intact on every pre-effect refusal.
/// Arrange: a faulted `ClockPortSubstitute` (`SourceUnavailable`), an `IdempotencyStorePortSubstitute` pre-leased under `RevokeDevice` for `KeyPayloadMismatch`, and an `IdempotencyStorePortSubstitute` pre-leased under `BindIdentity` for `LiveLeaseConflict`.
/// Act: invoke `Fresh(BindIdentity)` on all three stages.
/// Assert: clock failure returns `PreEffectFailure` / `RetryAfterResolvingDependency`, downcasts to `IdentityLifecycleError::Clock(clock_err)` with `ClockDisposition::PreEffectFailure` and opaque `ClockSubstituteError::InjectedFaultTriggered { fault: SourceUnavailable, operation: WallClockSample }`, and returns the `SignedIntent` intact; `KeyPayloadMismatch` and `LiveLeaseConflict` match their exact whole `IdentityStageError` values including recovered `SignedIntent`.
#[test]
fn invoke_fresh_clock_and_acquire_refusals_recover_signed_intent() {
    // Arrange
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        initial_service_state: Some(ClockSubstituteServiceState::FaultLatch(
            ClockSubstituteFault::SourceUnavailable,
        )),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let mut clock_members = BTreeMap::new();
    let _ = clock_members.insert(
        ClockIdentifier::OsClock,
        WiredClockMember {
            declaration: build_clock_declaration(ClockDeclarationOverrides {
                granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadOnly),
                accepted_request_forms: Some(BTreeSet::from([
                    ClockRequestForm::WallClockSample,
                    ClockRequestForm::MonotonicSample,
                ])),
                ..ClockDeclarationOverrides::default()
            }),
            port: Box::new(clock_sub),
        },
    );
    let stage_clock = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
            clock: Some(CallClockDeps {
                members: clock_members,
            }),
            ..AccountLifecycleDepsOverrides::default()
        })),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });

    let (_, mismatch_store) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage_mismatch =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
                idempotency_store: Some(mismatch_store),
                ..AccountLifecycleDepsOverrides::default()
            })),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    let mismatch_payload = bind_fresh_payload(0x63_u8);
    pre_acquire_unsettled_lease(
        &stage_mismatch,
        mismatch_payload
            .idempotency_key
            .into_stage_idempotency_key(),
        IdentityStageOperationKind::RevokeDevice,
    );

    let (_, conflict_store) = build_store_substitute(IdempotencyStoreSubstituteState::Healthy);
    let stage_conflict =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
            deps: Some(build_real_stage_deps(AccountLifecycleDepsOverrides {
                idempotency_store: Some(conflict_store),
                ..AccountLifecycleDepsOverrides::default()
            })),
            ..AccountLifecycleConstructorParamsOverrides::default()
        });
    let conflict_payload = bind_fresh_payload(0x64_u8);
    pre_acquire_unsettled_lease(
        &stage_conflict,
        conflict_payload
            .idempotency_key
            .into_stage_idempotency_key(),
        IdentityStageOperationKind::BindIdentity,
    );

    // Act
    let err_clock =
        block_on_ready(stage_clock.invoke(bind_port_params(), bind_fresh_payload(0x62_u8)))
            .unwrap_err();
    let err_mismatch =
        block_on_ready(stage_mismatch.invoke(bind_port_params(), mismatch_payload)).unwrap_err();
    let err_conflict =
        block_on_ready(stage_conflict.invoke(bind_port_params(), conflict_payload)).unwrap_err();

    // Assert
    assert_eq!(
        err_clock.disposition(),
        IdentityStageDisposition::PreEffectFailure
    );
    assert_eq!(
        err_clock.recovery_action(),
        IdentityStageRecoveryAction::RetryAfterResolvingDependency
    );
    let clock_src = err_clock
        .downcast_member_source_ref::<IdentityLifecycleError>()
        .expect("opaque Clock source");
    let IdentityLifecycleError::Clock(clock_err) = clock_src else {
        panic!("expected IdentityLifecycleError::Clock, got {clock_src:?}");
    };
    assert_eq!(clock_err.disposition(), ClockDisposition::PreEffectFailure);
    assert_eq!(
        clock_err.downcast_member_source::<ClockSubstituteError>(),
        Some(&ClockSubstituteError::InjectedFaultTriggered {
            fault: ClockSubstituteFault::SourceUnavailable,
            operation: ClockOperationKind::WallClockSample,
        })
    );
    match err_clock.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(
                recovered.form_descriptor(),
                SignedIntentFormDescriptor::EvmEip712
            );
            let _receipt = recovered
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .unwrap_or_else(|_| unreachable!());
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected recovered SignedIntent on clock failure");
        }
    }

    let expected_mismatch =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        });
    assert_eq!(err_mismatch, expected_mismatch);

    let expected_conflict =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        });
    assert_eq!(err_conflict, expected_conflict);
} // invoke_fresh_clock_and_acquire_refusals_recover_signed_intent
