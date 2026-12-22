//! Production pre-dispatch parity checks, single-use recovery extraction, and [`call_delivery_stage`] entrypoint (`CD-01` to `CD-06`, `CD-08`).

use std::time::Instant;

use boundary_wrappers::idempotency_primitives::{ExecutionIdempotencyScopeKind, FencingToken};
use protocol_products::delivery_statements::VerifierForm;

use crate::declaration::{
    ClaimLineageMode, DeliveryStageFinalityDeclaration, DeliveryStageFormDescriptor,
    DeliveryStageInputSlot,
};
use crate::error::{
    DeliveryStageError, DeliveryStageRecoveredInputs, DeliveryStageRecoveredInputsParams,
    ReceiptFormRefusalErrorParams, UnselectedIdentifierErrorParams,
};
use crate::port::{
    ClaimLineageInput, DeliveryStageFreshInput, DeliveryStageInvocationEnvelope,
    DeliveryStagePortPayload,
};

use super::call_telemetry::{
    CallFutureInner, InstrumentedDeliveryStageCallFuture, encode_hex_lower, envelope_kind_name,
};
use super::interface::{DeliveryStageCallDeps, DeliveryStageCallFuture, DeliveryStageCallParams};

const fn expected_slot_for_form(form: DeliveryStageFormDescriptor) -> DeliveryStageInputSlot {
    match form {
        DeliveryStageFormDescriptor::Mint(_)
        | DeliveryStageFormDescriptor::ResaleTransfer(_)
        | DeliveryStageFormDescriptor::AssetScopeGrant(_) => {
            DeliveryStageInputSlot::DeliveryStatement
        }
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_) => {
            DeliveryStageInputSlot::ParameterSet
        }
        DeliveryStageFormDescriptor::ClaimLineage(claim_form) => match claim_form.lineage_mode() {
            ClaimLineageMode::VoluntaryReplacement => DeliveryStageInputSlot::DeliveryStatement,
            ClaimLineageMode::SidecarAddition
            | ClaimLineageMode::IssuanceSecretHandover
            | ClaimLineageMode::ParameterSetRetirement => DeliveryStageInputSlot::ClaimVoucher,
        },
    }
}

pub(super) fn recover_unconsumed_inputs(
    envelope: DeliveryStageInvocationEnvelope,
) -> Option<DeliveryStageRecoveredInputs> {
    match envelope {
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => None,
        DeliveryStageInvocationEnvelope::Fresh(fresh) => match fresh {
            DeliveryStageFreshInput::ArchiveEnvelopePickup(_) => None,
            DeliveryStageFreshInput::Mint(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: Some(input.issuance_secret),
                    holder_credential: None,
                    reissue_witness: Some(input.reissue_witness),
                    wrap_coins: Some(input.wrap_coins),
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: None,
                }),
            ),
            DeliveryStageFreshInput::ResaleTransfer(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: None,
                    holder_credential: Some(input.holder_credential),
                    reissue_witness: Some(input.reissue_witness),
                    wrap_coins: Some(input.wrap_coins),
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: None,
                }),
            ),
            DeliveryStageFreshInput::AssetScopeGrant(input) => Some(
                DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                    issuance_secret: None,
                    holder_credential: Some(input.holder_credential),
                    reissue_witness: Some(input.reissue_witness),
                    wrap_coins: Some(input.wrap_coins),
                    signed_intent: Some(input.signed_intent),
                    claim_voucher: None,
                }),
            ),
            DeliveryStageFreshInput::ClaimLineage(claim) => match *claim {
                ClaimLineageInput::SidecarAddition(input) => Some(
                    DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                        issuance_secret: None,
                        holder_credential: None,
                        reissue_witness: None,
                        wrap_coins: None,
                        signed_intent: Some(input.signed_intent),
                        claim_voucher: Some(input.claim_voucher),
                    }),
                ),
                ClaimLineageInput::IssuanceSecretHandover(input) => Some(
                    DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                        issuance_secret: Some(input.issuance_secret),
                        holder_credential: None,
                        reissue_witness: None,
                        wrap_coins: Some(input.wrap_coins),
                        signed_intent: Some(input.signed_intent),
                        claim_voucher: Some(input.claim_voucher),
                    }),
                ),
                ClaimLineageInput::VoluntaryReplacement(input) => Some(
                    DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                        issuance_secret: Some(input.issuance_secret),
                        holder_credential: None,
                        reissue_witness: Some(input.reissue_witness),
                        wrap_coins: Some(input.wrap_coins),
                        signed_intent: Some(input.signed_intent),
                        claim_voucher: Some(input.claim_voucher),
                    }),
                ),
                ClaimLineageInput::ParameterSetRetirement(input) => Some(
                    DeliveryStageRecoveredInputs::from_params(DeliveryStageRecoveredInputsParams {
                        issuance_secret: None,
                        holder_credential: None,
                        reissue_witness: None,
                        wrap_coins: None,
                        signed_intent: Some(input.signed_intent),
                        claim_voucher: Some(input.claim_voucher),
                    }),
                ),
            },
        },
    }
}

const fn claim_input_mode(claim: &ClaimLineageInput) -> ClaimLineageMode {
    match claim {
        ClaimLineageInput::SidecarAddition(_) => ClaimLineageMode::SidecarAddition,
        ClaimLineageInput::IssuanceSecretHandover(_) => ClaimLineageMode::IssuanceSecretHandover,
        ClaimLineageInput::VoluntaryReplacement(_) => ClaimLineageMode::VoluntaryReplacement,
        ClaimLineageInput::ParameterSetRetirement(_) => ClaimLineageMode::ParameterSetRetirement,
    }
}

fn envelope_matches_selected_form(
    envelope: &DeliveryStageInvocationEnvelope,
    selected_form: DeliveryStageFormDescriptor,
) -> bool {
    match envelope {
        DeliveryStageInvocationEnvelope::Fresh(fresh) => match (fresh, selected_form) {
            (DeliveryStageFreshInput::Mint(_), DeliveryStageFormDescriptor::Mint(_))
            | (
                DeliveryStageFreshInput::ResaleTransfer(_),
                DeliveryStageFormDescriptor::ResaleTransfer(_),
            )
            | (
                DeliveryStageFreshInput::AssetScopeGrant(_),
                DeliveryStageFormDescriptor::AssetScopeGrant(_),
            )
            | (
                DeliveryStageFreshInput::ArchiveEnvelopePickup(_),
                DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_),
            ) => true,
            (
                DeliveryStageFreshInput::ClaimLineage(claim_input),
                DeliveryStageFormDescriptor::ClaimLineage(claim_form),
            ) => claim_input_mode(claim_input) == claim_form.lineage_mode(),
            (
                DeliveryStageFreshInput::Mint(_),
                DeliveryStageFormDescriptor::ResaleTransfer(_)
                | DeliveryStageFormDescriptor::AssetScopeGrant(_)
                | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
                | DeliveryStageFormDescriptor::ClaimLineage(_),
            )
            | (
                DeliveryStageFreshInput::ResaleTransfer(_),
                DeliveryStageFormDescriptor::Mint(_)
                | DeliveryStageFormDescriptor::AssetScopeGrant(_)
                | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
                | DeliveryStageFormDescriptor::ClaimLineage(_),
            )
            | (
                DeliveryStageFreshInput::AssetScopeGrant(_),
                DeliveryStageFormDescriptor::Mint(_)
                | DeliveryStageFormDescriptor::ResaleTransfer(_)
                | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_)
                | DeliveryStageFormDescriptor::ClaimLineage(_),
            )
            | (
                DeliveryStageFreshInput::ArchiveEnvelopePickup(_),
                DeliveryStageFormDescriptor::Mint(_)
                | DeliveryStageFormDescriptor::ResaleTransfer(_)
                | DeliveryStageFormDescriptor::AssetScopeGrant(_)
                | DeliveryStageFormDescriptor::ClaimLineage(_),
            )
            | (
                DeliveryStageFreshInput::ClaimLineage(_),
                DeliveryStageFormDescriptor::Mint(_)
                | DeliveryStageFormDescriptor::ResaleTransfer(_)
                | DeliveryStageFormDescriptor::AssetScopeGrant(_)
                | DeliveryStageFormDescriptor::ArchiveEnvelopePickup(_),
            ) => false,
        },
        DeliveryStageInvocationEnvelope::ResumeByKey(resume_req) => {
            resume_req.operation_kind == selected_form.operation_kind()
        }
    }
}

pub(super) fn is_execution_scope_allowed_for_resume(
    scope: ExecutionIdempotencyScopeKind,
    finality: DeliveryStageFinalityDeclaration,
) -> bool {
    if scope == finality.execution_scope_kind() {
        return true;
    }
    if !finality
        .finality_mode()
        .requires_finalizer_and_compensation()
    {
        return false;
    }
    match scope {
        ExecutionIdempotencyScopeKind::SagaFinalizer
        | ExecutionIdempotencyScopeKind::SagaCompensation => true,
        ExecutionIdempotencyScopeKind::StageExecution
        | ExecutionIdempotencyScopeKind::InnerFamilyCall => false,
    }
}

fn is_execution_scope_allowed(
    envelope: &DeliveryStageInvocationEnvelope,
    scope: ExecutionIdempotencyScopeKind,
    finality: DeliveryStageFinalityDeclaration,
) -> bool {
    match envelope {
        DeliveryStageInvocationEnvelope::Fresh(_) => scope == finality.execution_scope_kind(),
        DeliveryStageInvocationEnvelope::ResumeByKey(_) => {
            is_execution_scope_allowed_for_resume(scope, finality)
        }
    }
}

/// Sole production family call entrypoint into `delivery-stage-port` supporting `Fresh` and `ResumeByKey` envelopes with cancel-safe `tracing` instrumentation and move-only single-use input recovery (`CD-01` to `CD-06`, `CD-08`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-03, BRANCH-CALL-UNSELECTED-IDENTIFIER
/// // Contract: call_delivery_stage refuses an unregistered DeliveryStageIdentifier ahead of member invocation with PreEffectFailure and UnselectedIdentifier.
/// // Arrange: empty DeliveryStageCallDeps, Terminal Mint DeliveryStageCallParams, and a key-only Mint ResumeByKey payload.
/// // Act: invoke call_delivery_stage and poll the returned Send future to completion.
/// // Assert: returns the exact UnselectedIdentifier DeliveryStageError (PreEffectFailure, StageDispatch, SelectDeclaredStageMember, SettlementDelivery) with no member source or unconsumed inputs.
/// use std::collections::BTreeMap;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
///     ExecutionStageIdempotencyKeyConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     SettlementOutcomeRecordVersion,
/// };
/// use delivery_stage_port::call::{
///     DeliveryStageCallDeps, DeliveryStageCallParams, call_delivery_stage,
/// };
/// use delivery_stage_port::declaration::{
///     DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityDeclaration,
///     DeliveryStageFinalityDeclarationConstructorParams, DeliveryStageFinalityMode,
///     DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageOperationKind,
///     DeliveryStageRefusalCapability, MintDeliveryForm, MintDeliveryFormConstructorParams,
/// };
/// use delivery_stage_port::error::{
///     DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageError,
///     DeliveryStageRecoveryAction, DeliveryStageRefusalKind, UnselectedIdentifierErrorParams,
/// };
/// use delivery_stage_port::port::{
///     DeliveryStageInvocationEnvelope, DeliveryStagePortParams, DeliveryStagePortPayload,
///     DeliveryStageResumeByKeyRequest,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
///     ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
/// };
/// use protocol_products::delivery_statements::{DeliveryStatementFormDescriptor, VerifierForm};
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
///
/// // Arrange
/// let deps = DeliveryStageCallDeps {
///     members: BTreeMap::new(),
/// };
/// let mint_form = MintDeliveryForm::try_new(MintDeliveryFormConstructorParams {
///     statement_form: DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
///     signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
///     hash_card_form: DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
///     minimum_settlement_tier: SettlementTierIdentifier::Hard,
///     is_priced: true,
/// })?;
/// let finality = DeliveryStageFinalityDeclaration::try_new(
///     DeliveryStageFinalityDeclarationConstructorParams {
///         finality_mode: DeliveryStageFinalityMode::Terminal,
///         crash_repetition: DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
///         refusal_capability: DeliveryStageRefusalCapability::PreEffectOnly,
///         declares_idempotent_finalizer: false,
///         declares_idempotent_compensation: false,
///         execution_scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         outcome_record_version: SettlementOutcomeRecordVersion::V1,
///     },
/// )?;
/// let params = DeliveryStageCallParams {
///     identifier: DeliveryStageIdentifier::SettlementDelivery,
///     port_params: DeliveryStagePortParams {
///         selected_form: DeliveryStageFormDescriptor::Mint(mint_form),
///         release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
///         compatibility_statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
///         expected_verifier_form: Some(VerifierForm::Lnp22VeCat5RegimeB),
///         finality,
///         enforces_delivery_only_ownership_guard: true,
///     },
/// };
/// let idempotency_key = ExecutionStageIdempotencyKey::try_new(
///     ExecutionStageIdempotencyKeyConstructorParams {
///         scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     },
/// )?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })?;
/// let payload = DeliveryStagePortPayload {
///     idempotency_key,
///     fencing_token: None,
///     input_fingerprint: None,
///     envelope: DeliveryStageInvocationEnvelope::ResumeByKey(DeliveryStageResumeByKeyRequest {
///         operation_kind: DeliveryStageOperationKind::Mint,
///         deployment_id,
///         entitlement_id: None,
///         target_interval: None,
///     }),
/// };
///
/// // Act
/// let mut fut = call_delivery_stage(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("unexpected pending future".into()),
/// };
/// let err = outcome.err().ok_or("expected UnselectedIdentifier error")?;
///
/// // Assert
/// let expected_err =
///     DeliveryStageError::from_unselected_identifier(UnselectedIdentifierErrorParams {
///         operation_kind: DeliveryStageOperationKind::Mint,
///         identifier: DeliveryStageIdentifier::SettlementDelivery,
///         unconsumed_inputs: None,
///     });
/// assert_eq!(err, expected_err);
/// assert_eq!(err.disposition(), DeliveryStageDisposition::PreEffectFailure);
/// assert_eq!(
///     err.failed_capability(),
///     DeliveryStageCapabilityIdentifier::StageDispatch
/// );
/// assert_eq!(
///     err.recovery_action(),
///     DeliveryStageRecoveryAction::SelectDeclaredStageMember
/// );
/// assert_eq!(
///     err.refusal_kind(),
///     Some(DeliveryStageRefusalKind::UnselectedIdentifier)
/// );
/// assert!(err.member_source().is_none());
/// assert!(err.into_unconsumed_inputs().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn call_delivery_stage<'a>(
    deps: &'a DeliveryStageCallDeps,
    params: DeliveryStageCallParams,
    payload: DeliveryStagePortPayload,
) -> DeliveryStageCallFuture<'a> {
    let started_at = Instant::now();
    let operation_kind = params.port_params.selected_form.operation_kind();
    let operation_kind_name = operation_kind.name();
    let envelope_kind = envelope_kind_name(&payload.envelope);
    let member_id = params.identifier.name();
    let correlation_hex = encode_hex_lower(payload.idempotency_key.correlation_id());
    let stage_digest_hex = encode_hex_lower(payload.idempotency_key.stage_identity_digest());

    let span = tracing::info_span!(
        "delivery_stage_call",
        execution_scope_kind = payload.idempotency_key.execution_scope_kind().name(),
        correlation_id = %correlation_hex,
        issued_at_unix_millis = payload.idempotency_key.issued_at_unix_millis(),
        has_fencing_token = payload.fencing_token.is_some(),
        fencing_token_sequence = payload.fencing_token.map(FencingToken::sequence),
        stage_identity_digest = %stage_digest_hex,
        operation_kind = operation_kind_name,
        envelope_kind = envelope_kind,
        finality_mode = params.port_params.finality.finality_mode().name(),
        chain_forms = params.port_params.selected_form.chain_forms().name(),
        verifier_form = params.port_params.expected_verifier_form.map(VerifierForm::name),
        member_id = member_id,
    );

    let Some(member) = deps.members.get(&params.identifier) else {
        let unconsumed_inputs = recover_unconsumed_inputs(payload.envelope);
        let error =
            DeliveryStageError::from_unselected_identifier(UnselectedIdentifierErrorParams {
                operation_kind,
                identifier: params.identifier,
                unconsumed_inputs,
            });
        return Box::pin(InstrumentedDeliveryStageCallFuture {
            span,
            started_at,
            member_id,
            operation_kind: operation_kind_name,
            envelope_kind,
            inner: CallFutureInner::ImmediateErr(Some(error)),
        });
    };

    if !envelope_matches_selected_form(&payload.envelope, params.port_params.selected_form) {
        let unconsumed_inputs = recover_unconsumed_inputs(payload.envelope);
        let error = DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind,
            expected_slot: expected_slot_for_form(params.port_params.selected_form),
            rejected_form: None,
            unconsumed_inputs,
        });
        return Box::pin(InstrumentedDeliveryStageCallFuture {
            span,
            started_at,
            member_id,
            operation_kind: operation_kind_name,
            envelope_kind,
            inner: CallFutureInner::ImmediateErr(Some(error)),
        });
    }

    if !is_execution_scope_allowed(
        &payload.envelope,
        payload.idempotency_key.execution_scope_kind(),
        params.port_params.finality,
    ) {
        let unconsumed_inputs = recover_unconsumed_inputs(payload.envelope);
        let error = DeliveryStageError::from_receipt_form_refusal(ReceiptFormRefusalErrorParams {
            operation_kind,
            expected_slot: expected_slot_for_form(params.port_params.selected_form),
            rejected_form: None,
            unconsumed_inputs,
        });
        return Box::pin(InstrumentedDeliveryStageCallFuture {
            span,
            started_at,
            member_id,
            operation_kind: operation_kind_name,
            envelope_kind,
            inner: CallFutureInner::ImmediateErr(Some(error)),
        });
    }

    let member_future = {
        let _entered = span.enter();
        member.invoke(params.port_params, payload)
    };

    Box::pin(InstrumentedDeliveryStageCallFuture {
        span,
        started_at,
        member_id,
        operation_kind: operation_kind_name,
        envelope_kind,
        inner: CallFutureInner::MemberFuture(member_future),
    })
}
