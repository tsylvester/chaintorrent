//! `ResumeByKey` fault synthesis, in-flight promotion, and settled replay handler for [`super::invoke_dispatch`].

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexView,
    PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    CustodyOperationEffectProfile, CustodyOperationKind, CustodyRecoveryMode,
    CustodyStagePlanParams,
};
use crate::error::{
    PreCustodyDisposition, PreCustodyRefusalDetail, ReplayOrClaimRefusalDetail,
    UpgradeIdentityComparison,
};

use super::crypto_and_codec::compute_input_fingerprint;
use super::crypto_derivation::derive_principal_id;
use super::interface::{
    CustodyPortSubstitute, CustodySubstituteMemberError, CustodySubstituteState,
};
use super::interface_contract::InternalInvokeReturn;
use super::interface_substitute::{SettledKeyEntry, SettledKeyOutcome, SubstituteStateInner};
use super::invoke_recovery_purge::apply_prepared_mutation;
use super::invoke_validation::{
    ambiguous_member_error, build_reverted_observed_outcome, empty_unconsumed,
    post_custody_refusal, pre_custody_refusal, replay_refusal,
};

fn synthetic_resume_fault_detail(
    sub: &CustodyPortSubstitute,
    state: &SubstituteStateInner,
    plan_params: CustodyStagePlanParams,
) -> Option<PreCustodyRefusalDetail> {
    let op = plan_params.operation_kind();
    let role = plan_params.device_role();
    let default_principal = state
        .roles
        .get(&role)
        .and_then(|b| b.principal_id.clone())
        .or_else(|| {
            derive_principal_id(
                &sub.wrapping_key,
                PrincipalIdFormDescriptor::EvmBytes20,
                b"resume-fault-expected",
            )
            .ok()
        })?;
    let mismatch_principal = derive_principal_id(
        &sub.wrapping_key,
        default_principal.form_descriptor(),
        b"resume-fault-derived",
    )
    .unwrap_or_else(|_| default_principal.clone());
    match (op, state.active_state) {
        (
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            CustodySubstituteState::UpgradeIdentityMismatch,
        ) => Some(PreCustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: plan_params.expected_blob_version(),
            target_blob_version: plan_params.expected_blob_version(),
            mismatch: UpgradeIdentityComparison::Principal {
                expected_principal: default_principal,
                derived_principal: mismatch_principal,
            },
        }),
        (
            CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
            CustodySubstituteState::HeldEnvelopeDecryptionFailed,
        ) => {
            let (ent_id, interval_index, credential_form, envelope_form) = state
                .roles
                .get(&role)
                .and_then(|b| b.entitlement_envelopes.values().next())
                .map_or_else(
                    || {
                        let ent = EntitlementId::try_new(EntitlementIdConstructorParams {
                            form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
                            view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView {
                                bytes: [0x11_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
                            }),
                        })
                        .ok();
                        let int = IntervalIndex::try_new(IntervalIndexConstructorParams {
                            form_descriptor: IntervalIndexFormDescriptor::UnconstrainedU64,
                            view: IntervalIndexView { interval: 1_u64 },
                        })
                        .ok();
                        (
                            ent,
                            int,
                            CredentialForm::C12MpCat5Asset,
                            EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                        )
                    },
                    |rec| {
                        (
                            Some(rec.entitlement_id.clone()),
                            Some(rec.interval_index.clone()),
                            rec.credential_form,
                            rec.envelope.form_descriptor(),
                        )
                    },
                );
            Some(
                PreCustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
                    source_blob_version: plan_params.expected_blob_version(),
                    target_blob_version: plan_params.expected_blob_version(),
                    entitlement_id: ent_id?,
                    interval_index: interval_index?,
                    credential_form,
                    envelope_form,
                    transient_credential_form:
                        CredentialProductFormDescriptor::from_credential_form(credential_form),
                },
            )
        }
        (
            CustodyOperationKind::RecoverRootFromHolderSeed,
            CustodySubstituteState::RecoveryPrincipalConflict,
        ) => Some(PreCustodyRefusalDetail::RootRecoveryBindingMismatch {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            expected_principal: default_principal,
            recovered_principal: mismatch_principal,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }),
        _ => None,
    }
}

pub(super) fn handle_resume_by_key(
    sub: &CustodyPortSubstitute,
    state: &mut SubstituteStateInner,
    plan_params: CustodyStagePlanParams,
    key: StageIdempotencyKey,
) -> InternalInvokeReturn {
    let id = sub.declaration.identifier();
    let op = plan_params.operation_kind();
    if op.effect_profile() == CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect {
        return Err(pre_custody_refusal(
            id,
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
            empty_unconsumed(),
        ));
    }
    if state.active_state == CustodySubstituteState::InterruptedInFlight {
        return Err(ambiguous_member_error(
            id,
            op,
            CustodySubstituteMemberError::InFlightMutationInterrupted { operation_kind: op },
        ));
    }

    if let Some(settled) = state.settled_keys.get(&key) {
        if settled.operation_kind != op {
            return Err(pre_custody_refusal(
                id,
                op,
                PreCustodyDisposition::ValueRefusal,
                PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
                empty_unconsumed(),
            ));
        }
        return match &settled.outcome {
            SettledKeyOutcome::Committed(output) => Ok(output.clone().into_family_output()),
            SettledKeyOutcome::ObservedFailure(outcome) => Err(replay_refusal(
                id,
                op,
                ReplayOrClaimRefusalDetail::ReplayedFailure {
                    key,
                    outcome: outcome.clone(),
                },
            )),
        };
    }

    if let Some(in_flight) = state.in_flight_keys.get(&key)
        && (in_flight.operation_kind != op
            || in_flight.plan_params.device_role() != plan_params.device_role())
    {
        return Err(pre_custody_refusal(
            id,
            op,
            PreCustodyDisposition::ValueRefusal,
            PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
            empty_unconsumed(),
        ));
    }

    if let Some(detail) = synthetic_resume_fault_detail(sub, state, plan_params) {
        let fp = state
            .in_flight_keys
            .remove(&key)
            .map(|entry| entry.fingerprint)
            .or_else(|| {
                compute_input_fingerprint(
                    &sub.wrapping_key,
                    b"resume-reverted",
                    key.correlation_id(),
                )
                .ok()
            });
        let record_version = sub
            .declaration
            .outcome_record_versions()
            .first()
            .copied()
            .unwrap_or(SettlementOutcomeRecordVersion::V1);
        if let (Some(fingerprint), Some(observed)) = (
            fp,
            build_reverted_observed_outcome(
                plan_params,
                record_version,
                state.last_fencing_token,
                state.initial_unix_millis,
            ),
        ) {
            state.settled_keys.insert(
                key,
                SettledKeyEntry {
                    operation_kind: op,
                    fingerprint,
                    outcome: SettledKeyOutcome::ObservedFailure(observed),
                },
            );
        }
        return Err(post_custody_refusal(id, op, detail));
    }

    if let Some(in_flight) = state.in_flight_keys.remove(&key) {
        let settled_output = apply_prepared_mutation(state, in_flight.mutation);
        let family_output = settled_output.clone().into_family_output();
        state.settled_keys.insert(
            key,
            SettledKeyEntry {
                operation_kind: in_flight.operation_kind,
                fingerprint: in_flight.fingerprint,
                outcome: SettledKeyOutcome::Committed(settled_output),
            },
        );
        return Ok(family_output);
    }

    Err(pre_custody_refusal(
        id,
        op,
        PreCustodyDisposition::ValueRefusal,
        PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
        empty_unconsumed(),
    ))
}
