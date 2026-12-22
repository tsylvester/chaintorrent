//! [`IPaymentPort`] implementation (`invoke` and `inspect_lock_status`) for [`super::PaymentPortSubstitute`].

use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::declaration::{
    MIN_CALL_DEADLINE_MILLIS, PaymentCallEnvelope, PaymentCallPayload, PaymentDeclarationError,
    PaymentLockLifecycleState, PaymentLockStatusQuery, PaymentLockStatusSnapshot,
    PaymentMemberDeclaration, PaymentOperationKind, PaymentPlanParams,
};
use crate::error::{PaymentDisposition, PaymentReceiptSlot, PaymentRefusalDetail};
use crate::port::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortInvokeReturn, PaymentPortLockStatusFuture,
    PaymentPortLockStatusReturn, PaymentPortParams,
};

use super::interface::{
    PaymentPortSubstitute, PaymentSubstituteMemberError, PaymentSubstituteServiceState,
};
use super::interface_substitute::PaymentSubstituteState;
use super::setup_and_control::snapshot_from_lock;
use super::substitute_fresh::execute_fresh_locked;
use super::substitute_helpers::{
    emit_call_deadline_setting_event, extract_admitted_asset_key, make_member_error,
    make_refusal_error,
};
use super::substitute_resume::handle_resume_by_key;

fn validate_plan_against_declaration(
    declaration: &PaymentMemberDeclaration,
    plan: &PaymentPlanParams,
) -> Result<(), PaymentDeclarationError> {
    plan.validate()?;
    if plan.member_id != declaration.member_id {
        return Err(PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: declaration.member_id,
            actual_member: plan.member_id,
        });
    }
    let chain_namespace = plan.chain_id.namespace();
    if !declaration
        .supported_chain_namespaces
        .contains(&chain_namespace)
    {
        return Err(PaymentDeclarationError::UnsupportedChainNamespace { chain_namespace });
    }
    if plan.max_lock_expiry_window_seconds > declaration.max_lock_expiry_window_seconds {
        return Err(PaymentDeclarationError::ExpiryWindowExceedsMaximum {
            duration_seconds: plan.max_lock_expiry_window_seconds,
            max_seconds: declaration.max_lock_expiry_window_seconds,
        });
    }
    if plan.call_deadline_millis > declaration.max_call_deadline_millis {
        return Err(PaymentDeclarationError::CallDeadlineOutOfBounds {
            deadline_millis: plan.call_deadline_millis,
            min_millis: MIN_CALL_DEADLINE_MILLIS,
            max_millis: declaration.max_call_deadline_millis,
        });
    }
    if !declaration
        .supported_outcome_record_versions
        .contains(&plan.outcome_record_version)
    {
        return Err(PaymentDeclarationError::UnsupportedOutcomeRecordVersion {
            version: plan.outcome_record_version,
        });
    }
    Ok(())
}

impl PaymentPortSubstitute {
    fn execute_invoke_locked(
        &self,
        guard: &mut PaymentSubstituteState,
        params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeReturn {
        let plan = &params.plan_params;
        let member_id = self.declaration.member_id;
        let envelope_op = payload.envelope.operation_kind();
        let lock_id = payload.envelope.lock_id();

        if let Err(decl_err) = validate_plan_against_declaration(&self.declaration, plan) {
            return Err(make_refusal_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(envelope_op),
                Some(lock_id),
                PaymentRefusalDetail::Declaration(decl_err),
                payload.envelope.try_into_unconsumed_inputs(),
            ));
        }

        let Some(asset_key) = extract_admitted_asset_key(&self.declaration, &plan.payment_asset_id)
        else {
            return Err(make_member_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(envelope_op),
                Some(lock_id),
                Box::new(PaymentSubstituteMemberError::UnboundPaymentAsset { member_id }),
                payload.envelope.try_into_unconsumed_inputs(),
            ));
        };

        if envelope_op != plan.operation_kind {
            let expected_slot = match &payload.envelope {
                PaymentCallEnvelope::Fresh(_) => PaymentReceiptSlot::InputForm,
                PaymentCallEnvelope::ResumeByKey(_) => PaymentReceiptSlot::OutputForm,
            };
            return Err(make_refusal_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(envelope_op),
                Some(lock_id),
                PaymentRefusalDetail::ReceiptFormRefusal { expected_slot },
                payload.envelope.try_into_unconsumed_inputs(),
            ));
        }

        let op = plan.operation_kind;
        match guard.active_state {
            PaymentSubstituteServiceState::Healthy
            | PaymentSubstituteServiceState::NotificationDropped => {}
            PaymentSubstituteServiceState::BackendOffline => {
                emit_call_deadline_setting_event(plan.call_deadline_millis, "backend_offline");
                return Err(make_member_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::SettlementBackendUnavailable {
                        operation_kind: op,
                    }),
                    payload.envelope.try_into_unconsumed_inputs(),
                ));
            }
            PaymentSubstituteServiceState::PolicyRefused => {
                return Err(make_member_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::AdapterPolicyRefused {
                        operation_kind: op,
                    }),
                    payload.envelope.try_into_unconsumed_inputs(),
                ));
            }
            PaymentSubstituteServiceState::InFlightTimedOut => {
                emit_call_deadline_setting_event(plan.call_deadline_millis, "in_flight_timed_out");
                return Err(make_member_error(
                    PaymentDisposition::AmbiguousInFlightFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::InFlightSettlementTimeout {
                        operation_kind: op,
                    }),
                    None,
                ));
            }
            PaymentSubstituteServiceState::FreezeCutoverActive => {
                if plan.chain_id.namespace() == Caip2ChainNamespace::Eip155
                    && matches!(
                        op,
                        PaymentOperationKind::CreateLock | PaymentOperationKind::ReleaseOnDelivery
                    )
                {
                    return Err(make_member_error(
                        PaymentDisposition::ValueRefusal,
                        Some(member_id),
                        Some(op),
                        Some(lock_id),
                        Box::new(PaymentSubstituteMemberError::FreezeCutoverBlocksOperation {
                            operation_kind: op,
                        }),
                        payload.envelope.try_into_unconsumed_inputs(),
                    ));
                }
            }
        }

        if let Some(existing) = guard.executions.get(&payload.context.idempotency_key) {
            if existing.input_fingerprint != payload.context.input_fingerprint {
                return Err(make_refusal_error(
                    PaymentDisposition::ValueRefusal,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    PaymentRefusalDetail::KeyPayloadMismatch,
                    payload.envelope.try_into_unconsumed_inputs(),
                ));
            }
            if payload
                .context
                .fencing_token
                .is_superseded_by(existing.last_fencing_token)
            {
                let current_grant = existing.last_fencing_token;
                return Err(make_member_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(lock_id),
                    Box::new(PaymentSubstituteMemberError::SupersededFencingToken {
                        presented: payload.context.fencing_token,
                        current_grant,
                    }),
                    payload.envelope.try_into_unconsumed_inputs(),
                ));
            }
        }

        match payload.envelope {
            PaymentCallEnvelope::Fresh(fresh) => {
                execute_fresh_locked(self, guard, plan, payload.context, *fresh, asset_key)
            }
            PaymentCallEnvelope::ResumeByKey(resume) => {
                handle_resume_by_key(self, guard, plan, payload.context, resume)
            }
        }
    }

    fn execute_inspect_locked(
        &self,
        guard: &PaymentSubstituteState,
        params: PaymentPortParams,
        payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusReturn {
        let plan = &params.plan_params;
        let member_id = self.declaration.member_id;
        let op = plan.operation_kind;

        if let Err(decl_err) = validate_plan_against_declaration(&self.declaration, plan) {
            return Err(make_refusal_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(payload.lock_id),
                PaymentRefusalDetail::Declaration(decl_err),
                None,
            ));
        }
        if extract_admitted_asset_key(&self.declaration, &plan.payment_asset_id).is_none() {
            return Err(make_member_error(
                PaymentDisposition::ValueRefusal,
                Some(member_id),
                Some(op),
                Some(payload.lock_id),
                Box::new(PaymentSubstituteMemberError::UnboundPaymentAsset { member_id }),
                None,
            ));
        }
        if payload.observed_at_unix_seconds == 0 {
            return Err(make_refusal_error(
                PaymentDisposition::PreEffectFailure,
                Some(member_id),
                Some(op),
                Some(payload.lock_id),
                PaymentRefusalDetail::Declaration(PaymentDeclarationError::ZeroExpiryTimestamp),
                None,
            ));
        }
        match guard.active_state {
            PaymentSubstituteServiceState::BackendOffline => {
                emit_call_deadline_setting_event(
                    plan.call_deadline_millis,
                    "inspect_backend_offline",
                );
                return Err(make_member_error(
                    PaymentDisposition::PreEffectFailure,
                    Some(member_id),
                    Some(op),
                    Some(payload.lock_id),
                    Box::new(PaymentSubstituteMemberError::SettlementBackendUnavailable {
                        operation_kind: op,
                    }),
                    None,
                ));
            }
            PaymentSubstituteServiceState::InFlightTimedOut => {
                emit_call_deadline_setting_event(
                    plan.call_deadline_millis,
                    "inspect_in_flight_timed_out",
                );
                return Err(make_member_error(
                    PaymentDisposition::AmbiguousInFlightFailure,
                    Some(member_id),
                    Some(op),
                    Some(payload.lock_id),
                    Box::new(PaymentSubstituteMemberError::InFlightSettlementTimeout {
                        operation_kind: op,
                    }),
                    None,
                ));
            }
            PaymentSubstituteServiceState::Healthy
            | PaymentSubstituteServiceState::PolicyRefused
            | PaymentSubstituteServiceState::NotificationDropped
            | PaymentSubstituteServiceState::FreezeCutoverActive => {}
        }

        let observed_at = guard
            .current_unix_seconds
            .max(payload.observed_at_unix_seconds);
        match guard.locks.get(&payload.lock_id) {
            Some(lock) => Ok(snapshot_from_lock(lock, observed_at)),
            None => Ok(PaymentLockStatusSnapshot {
                lock_id: payload.lock_id,
                lifecycle_state: PaymentLockLifecycleState::Absent,
                payment_asset_id: None,
                amount: None,
                expiry_window: None,
                settled_tier: None,
                observed_at_unix_seconds: observed_at,
            }),
        }
    }
}

impl IPaymentPort for PaymentPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        let result = {
            let mut guard = self.lock_state();
            let span = tracing::info_span!(
                "payment_port_substitute_invoke",
                member_id = self.declaration.member_id.name(),
                operation_kind = params.plan_params.operation_kind.name(),
                service_state = guard.active_state.name(),
                call_deadline_millis = params.plan_params.call_deadline_millis,
                execution_scope = payload
                    .context
                    .idempotency_key
                    .execution_scope_kind()
                    .name(),
                fencing_token = payload.context.fencing_token.sequence(),
            );
            let _entered = span.enter();
            let outcome = self.execute_invoke_locked(&mut guard, params, payload);
            match &outcome {
                Ok(out) => {
                    tracing::info!(
                        outcome = "settled",
                        lifecycle_state = out.lifecycle_state().name(),
                        "payment_port_substitute_invoke_outcome"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        outcome = "refused",
                        disposition = err.disposition().name(),
                        has_member_source = err.has_member_source(),
                        "payment_port_substitute_invoke_outcome"
                    );
                }
            }
            outcome
        };
        Box::pin(std::future::ready(result))
    }

    fn inspect_lock_status<'a>(
        &'a self,
        params: PaymentPortParams,
        payload: PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a> {
        let result = {
            let guard = self.lock_state();
            let span = tracing::info_span!(
                "payment_port_substitute_inspect_lock_status",
                member_id = self.declaration.member_id.name(),
                operation_kind = params.plan_params.operation_kind.name(),
                service_state = guard.active_state.name(),
                call_deadline_millis = params.plan_params.call_deadline_millis,
                execution_scope = "lock_status_query",
                fencing_token = 0_u64,
            );
            let _entered = span.enter();
            let outcome = self.execute_inspect_locked(&guard, params, payload);
            match &outcome {
                Ok(snap) => {
                    tracing::info!(
                        outcome = "observed",
                        lifecycle_state = snap.lifecycle_state.name(),
                        "payment_port_substitute_inspect_outcome"
                    );
                }
                Err(err) => {
                    tracing::warn!(
                        outcome = "error",
                        disposition = err.disposition().name(),
                        "payment_port_substitute_inspect_outcome"
                    );
                }
            }
            outcome
        };
        Box::pin(std::future::ready(result))
    }
}
