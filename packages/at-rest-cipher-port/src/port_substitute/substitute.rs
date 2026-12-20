//! Isolated stateful in-memory [`InMemoryAtRestCipherPort`] adapter submodule with zero standalone exported functions beside the struct (`CR-07`).

use std::collections::BTreeMap;
use std::fmt::{Debug, Formatter};
use std::future::ready;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use tracing::{info_span, warn};

use crate::acceptance::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
    accept_at_rest_cipher_forms,
};
use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclaration, AtRestCipherOperation,
    AtRestComputedOutputForms, AtRestInputSlotForms,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestLiveRefusalDetail, AtRestPostEffectDisposition, AtRestPreEffectDisposition,
    AtRestReceiptSlot,
};
use crate::port::{
    AtRestCipherCallFuture, AtRestCipherCallReturn, AtRestCipherInput,
    AtRestCipherInvocationEnvelope, AtRestCipherPayload, AtRestCipherPortParams, IAtRestCipherPort,
};

use super::interface::{
    AtRestSubstituteConstructionError, AtRestSubstituteLedgerQueryParams,
    AtRestSubstituteLedgerQueryPayload, AtRestSubstituteLedgerSnapshot,
    AtRestSubstituteLedgerSnapshotReturn, AtRestSubstituteMemberError,
    AtRestSubstituteServiceState, AtRestSubstituteStateTransition,
    AtRestSubstituteStateUpdateParams, AtRestSubstituteStateUpdatePayload,
    AtRestSubstituteStateUpdateReturn, InMemoryAtRestCipherPortConstructorParams,
    InMemoryAtRestCipherPortTryNewReturn, MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
};
use super::substitute_crypto::{
    emit_substitute_error_event, emit_substitute_success_event, format_hex_bytes,
};
use super::substitute_ops::{execute_erase, execute_open};
use super::substitute_seal::execute_seal;
use super::substitute_slots::{
    OperationContext, SubstituteLedgerState, check_fresh_envelope_slots,
    map_acceptance_refusal_to_slot,
};

/// Deterministic stateful in-memory `test-support` substitute implementing [`IAtRestCipherPort`] with `KMAC256` authenticated encryption and zero OS clock, entropy, or filesystem reads (`CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-SUBSTITUTE-TRY-NEW-AND-DECLARATION-VALID, BRANCH-SUBSTITUTE-STATE-UPDATE-AND-LEDGER-SNAPSHOT
/// // Contract: InMemoryAtRestCipherPort::try_new constructs a stateful substitute from valid non-zero seed and capacity, transitions service state via set_service_state, and reports a secret-free snapshot via inspect_custody_ledger.
/// // Arrange: valid constructor params for canonical Aes256Gcm in Operational state.
/// // Act: construct InMemoryAtRestCipherPort via try_new, transition to EntropyUnavailable, and inspect the custody ledger.
/// // Assert: transition records Operational -> EntropyUnavailable and snapshot shows zero tracked ciphertexts with EntropyUnavailable state.
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
///     AtRestCipherIdentifier,
/// };
/// use at_rest_cipher_port::port_substitute::{
///     AtRestSubstituteConstructionError, AtRestSubstituteLedgerQueryParams,
///     AtRestSubstituteLedgerQueryPayload, AtRestSubstituteServiceState,
///     AtRestSubstituteStateUpdateParams, AtRestSubstituteStateUpdatePayload,
///     DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS, InMemoryAtRestCipherPort,
///     InMemoryAtRestCipherPortConstructorParams,
/// };
///
/// // Arrange
/// let declaration = AtRestCipherDeclaration::canonical_for_member(
///     AtRestCanonicalDeclarationParams {
///         identifier: AtRestCipherIdentifier::Aes256Gcm,
///     },
/// );
/// let port = InMemoryAtRestCipherPort::try_new(InMemoryAtRestCipherPortConstructorParams {
///     declaration: declaration.clone(),
///     initial_state: AtRestSubstituteServiceState::Operational,
///     deterministic_seed: [0x5A_u8; AT_REST_AES_256_KEY_BYTES],
///     max_tracked_ciphertexts: DEFAULT_SUBSTITUTE_TRACKED_CIPHERTEXTS,
/// })?;
///
/// // Act
/// let transition = port
///     .set_service_state(
///         AtRestSubstituteStateUpdateParams,
///         AtRestSubstituteStateUpdatePayload {
///             next_state: AtRestSubstituteServiceState::EntropyUnavailable,
///         },
///     )
///     .expect("state transition succeeds");
/// let snapshot = port
///     .inspect_custody_ledger(
///         AtRestSubstituteLedgerQueryParams,
///         AtRestSubstituteLedgerQueryPayload,
///     )
///     .expect("snapshot succeeds");
///
/// // Assert
/// assert_eq!(port.declaration(), &declaration);
/// assert_eq!(
///     transition.previous_state,
///     AtRestSubstituteServiceState::Operational
/// );
/// assert_eq!(
///     transition.current_state,
///     AtRestSubstituteServiceState::EntropyUnavailable
/// );
/// assert_eq!(
///     snapshot.service_state,
///     AtRestSubstituteServiceState::EntropyUnavailable
/// );
/// assert_eq!(snapshot.sealed_nonce_counter, 0);
/// assert!(snapshot.ciphertexts.is_empty());
/// Ok::<(), AtRestSubstituteConstructionError>(())
/// ```
pub struct InMemoryAtRestCipherPort {
    declaration: AtRestCipherDeclaration,
    seed_key: SecretWrapper,
    max_tracked_ciphertexts: usize,
    state: Mutex<SubstituteLedgerState>,
}

impl InMemoryAtRestCipherPort {
    /// Validates non-zero deterministic seed and bounded capacity and constructs a stateful [`InMemoryAtRestCipherPort`] (`CR-07`).
    pub fn try_new(
        params: InMemoryAtRestCipherPortConstructorParams,
    ) -> InMemoryAtRestCipherPortTryNewReturn {
        if params.deterministic_seed == [0_u8; AT_REST_AES_256_KEY_BYTES] {
            return Err(AtRestSubstituteConstructionError::ZeroDeterministicSeed);
        }
        if params.max_tracked_ciphertexts == 0 {
            return Err(AtRestSubstituteConstructionError::EmptyCiphertextCapacity);
        }
        if params.max_tracked_ciphertexts > MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS {
            return Err(AtRestSubstituteConstructionError::CapacityExceedsCeiling {
                requested: params.max_tracked_ciphertexts,
                ceiling: MAX_SUBSTITUTE_TRACKED_CIPHERTEXTS,
            });
        }
        let seed_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::WrappingKey {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            },
            secret_bytes: params.deterministic_seed.to_vec(),
        })
        .map_err(AtRestSubstituteConstructionError::SecretWrapper)?;

        Ok(Self {
            declaration: params.declaration,
            seed_key,
            max_tracked_ciphertexts: params.max_tracked_ciphertexts,
            state: Mutex::new(SubstituteLedgerState {
                service_state: params.initial_state,
                sealed_nonce_counter: 0,
                ciphertexts: BTreeMap::new(),
                key_slots: BTreeMap::new(),
            }),
        })
    }

    /// Borrows the validated [`AtRestCipherDeclaration`] enforced by this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &AtRestCipherDeclaration {
        &self.declaration
    }

    /// Transitions the simulated outer-edge [`AtRestSubstituteServiceState`] and returns `(previous_state, current_state)`.
    pub fn set_service_state(
        &self,
        _params: AtRestSubstituteStateUpdateParams,
        payload: AtRestSubstituteStateUpdatePayload,
    ) -> AtRestSubstituteStateUpdateReturn {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| AtRestSubstituteMemberError::StateLockPoisoned)?;
        let previous_state = guard.service_state;
        guard.service_state = payload.next_state;
        Ok(AtRestSubstituteStateTransition {
            previous_state,
            current_state: payload.next_state,
        })
    }

    /// Projects a secret-free [`AtRestSubstituteLedgerSnapshot`] omitting all key material and encrypted payload bytes (`CR-07`).
    pub fn inspect_custody_ledger(
        &self,
        _params: AtRestSubstituteLedgerQueryParams,
        _payload: AtRestSubstituteLedgerQueryPayload,
    ) -> AtRestSubstituteLedgerSnapshotReturn {
        let guard = self
            .state
            .lock()
            .map_err(|_| AtRestSubstituteMemberError::StateLockPoisoned)?;
        let ciphertexts = guard
            .ciphertexts
            .iter()
            .map(|(id, record)| (*id, record.lifecycle))
            .collect();
        let key_slots = guard
            .key_slots
            .iter()
            .map(|(id, record)| (*id, record.state))
            .collect();
        Ok(AtRestSubstituteLedgerSnapshot {
            service_state: guard.service_state,
            max_tracked_ciphertexts: self.max_tracked_ciphertexts,
            sealed_nonce_counter: guard.sealed_nonce_counter,
            ciphertexts,
            key_slots,
        })
    }

    fn invoke_sync(
        &self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallReturn {
        let correlation_id = format_hex_bytes(payload.idempotency_key.correlation_id());
        let stage_identity_digest =
            format_hex_bytes(payload.idempotency_key.stage_identity_digest());
        let scope_kind = payload.idempotency_key.scope_kind().name();
        let operation = params.plan_params.operation;
        let member_id = self.declaration.member_identifier();
        let span = info_span!(
            "at_rest_cipher_substitute_invoke",
            correlation_id = %correlation_id,
            stage_identity_digest = %stage_identity_digest,
            scope_kind,
            operation = operation.name(),
            member = member_id.name(),
        );
        let _entered = span.enter();

        let call_started_at_unix_millis = payload.call_started_at_unix_millis;
        if call_started_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: AtRestReceiptSlot::ClockTimestamp,
                    },
                    recoverable_input: payload.into_recoverable_input(),
                },
            });
            emit_substitute_error_event(&err, 0_u64);
            return Err(err);
        }

        let mut guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(_) => {
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectMember {
                        disposition: AtRestPreEffectDisposition::PreEffectFailure,
                        member_identifier: member_id,
                        source: Box::new(AtRestSubstituteMemberError::StateLockPoisoned),
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
        };

        let active_state = guard.service_state;
        match active_state {
            AtRestSubstituteServiceState::KeySlotBackendOffline => {
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectMember {
                        disposition: AtRestPreEffectDisposition::PreEffectFailure,
                        member_identifier: member_id,
                        source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                            state: active_state,
                        }),
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
            AtRestSubstituteServiceState::PreEffectDeadlineElapsed => {
                warn!(
                    governed_setting = "call_deadline",
                    "at-rest cipher substitute pre-effect call deadline elapsed"
                );
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectMember {
                        disposition: AtRestPreEffectDisposition::PreEffectFailure,
                        member_identifier: member_id,
                        source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                            state: active_state,
                        }),
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
            AtRestSubstituteServiceState::EntropyUnavailable => match operation {
                AtRestCipherOperation::Seal => {
                    let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                        operation,
                        failure: AtRestCipherTypedFailure::PreEffectMember {
                            disposition: AtRestPreEffectDisposition::PreEffectFailure,
                            member_identifier: member_id,
                            source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                                state: active_state,
                            }),
                            recoverable_input: payload.into_recoverable_input(),
                        },
                    });
                    emit_substitute_error_event(&err, 0_u64);
                    return Err(err);
                }
                AtRestCipherOperation::Open | AtRestCipherOperation::Erase => {}
            },
            AtRestSubstituteServiceState::AmbiguousInFlightInterruption => {
                drop(payload);
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PostEffectMember {
                        disposition: AtRestPostEffectDisposition::AmbiguousInFlight,
                        member_identifier: member_id,
                        source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                            state: active_state,
                        }),
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
            AtRestSubstituteServiceState::Operational
            | AtRestSubstituteServiceState::SettledPostEffectFault => {}
        }

        let computed = match accept_at_rest_cipher_forms(
            &AtRestCipherAcceptanceDeps,
            AtRestCipherAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_params: params.plan_params,
            },
            AtRestCipherAcceptancePayload {
                input_slot_forms: params.expected_input_slots,
            },
        ) {
            Ok(computed) => computed,
            Err(refusal) => {
                let expected_slot = map_acceptance_refusal_to_slot(operation, &refusal);
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                        recoverable_input: payload.into_recoverable_input(),
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
        };

        if let Some(expected_slot) =
            check_fresh_envelope_slots(params.expected_input_slots, &payload.envelope)
        {
            let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                operation,
                failure: AtRestCipherTypedFailure::PreEffectRefusal {
                    disposition: AtRestPreEffectDisposition::ValueRefusal,
                    detail: AtRestLiveRefusalDetail::ReceiptFormRefusal { expected_slot },
                    recoverable_input: payload.into_recoverable_input(),
                },
            });
            emit_substitute_error_event(&err, 0_u64);
            return Err(err);
        }

        let input = match payload.envelope {
            AtRestCipherInvocationEnvelope::Fresh(input) => input,
            AtRestCipherInvocationEnvelope::ResumeByKey => {
                let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectMember {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        member_identifier: member_id,
                        source: Box::new(AtRestSubstituteMemberError::UnsupportedResumeEnvelope {
                            operation,
                        }),
                        recoverable_input: None,
                    },
                });
                emit_substitute_error_event(&err, 0_u64);
                return Err(err);
            }
        };

        let op_ctx = OperationContext {
            declaration: &self.declaration,
            seed_key: &self.seed_key,
            max_tracked_ciphertexts: self.max_tracked_ciphertexts,
            plan_params: params.plan_params,
            call_started_at_unix_millis,
        };

        let op_result = match input {
            AtRestCipherInput::Seal(seal_input) => match (computed, params.expected_input_slots) {
                (
                    AtRestComputedOutputForms::SealedCiphertext { ciphertext_form },
                    AtRestInputSlotForms::Seal(_),
                ) => execute_seal(&op_ctx, &mut guard, ciphertext_form, seal_input),
                (
                    AtRestComputedOutputForms::SealedCiphertext { .. },
                    AtRestInputSlotForms::Open(_) | AtRestInputSlotForms::Erase(_),
                )
                | (
                    AtRestComputedOutputForms::OpenedPlaintext { .. }
                    | AtRestComputedOutputForms::ErasureConfirmed { .. },
                    AtRestInputSlotForms::Seal(_)
                    | AtRestInputSlotForms::Open(_)
                    | AtRestInputSlotForms::Erase(_),
                ) => Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: AtRestReceiptSlot::PlaintextSubject,
                        },
                        recoverable_input: Some(seal_input.into_recoverable_input()),
                    },
                })),
            },
            AtRestCipherInput::Open(open_input) => match (computed, params.expected_input_slots) {
                (
                    AtRestComputedOutputForms::OpenedPlaintext { plaintext_form },
                    AtRestInputSlotForms::Open(open_slots),
                ) => execute_open(
                    &op_ctx,
                    &mut guard,
                    plaintext_form,
                    open_slots.ciphertext_form,
                    open_input,
                ),
                (
                    AtRestComputedOutputForms::OpenedPlaintext { .. },
                    AtRestInputSlotForms::Seal(_) | AtRestInputSlotForms::Erase(_),
                )
                | (
                    AtRestComputedOutputForms::SealedCiphertext { .. }
                    | AtRestComputedOutputForms::ErasureConfirmed { .. },
                    AtRestInputSlotForms::Seal(_)
                    | AtRestInputSlotForms::Open(_)
                    | AtRestInputSlotForms::Erase(_),
                ) => Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                    operation,
                    failure: AtRestCipherTypedFailure::PreEffectRefusal {
                        disposition: AtRestPreEffectDisposition::ValueRefusal,
                        detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: AtRestReceiptSlot::Ciphertext,
                        },
                        recoverable_input: open_input.into_recoverable_input(),
                    },
                })),
            },
            AtRestCipherInput::Erase(erase_input) => {
                match (computed, params.expected_input_slots) {
                    (
                        AtRestComputedOutputForms::ErasureConfirmed {
                            erasure_receipt_form,
                        },
                        AtRestInputSlotForms::Erase(erase_slots),
                    ) => execute_erase(
                        &op_ctx,
                        &mut guard,
                        erasure_receipt_form,
                        erase_slots.ciphertext_form,
                        erase_input,
                    ),
                    (
                        AtRestComputedOutputForms::ErasureConfirmed { .. },
                        AtRestInputSlotForms::Seal(_) | AtRestInputSlotForms::Open(_),
                    )
                    | (
                        AtRestComputedOutputForms::SealedCiphertext { .. }
                        | AtRestComputedOutputForms::OpenedPlaintext { .. },
                        AtRestInputSlotForms::Seal(_)
                        | AtRestInputSlotForms::Open(_)
                        | AtRestInputSlotForms::Erase(_),
                    ) => Err(AtRestCipherError::new(AtRestCipherErrorNewParams {
                        operation,
                        failure: AtRestCipherTypedFailure::PreEffectRefusal {
                            disposition: AtRestPreEffectDisposition::ValueRefusal,
                            detail: AtRestLiveRefusalDetail::ReceiptFormRefusal {
                                expected_slot: AtRestReceiptSlot::ErasureReason,
                            },
                            recoverable_input: None,
                        },
                    })),
                }
            }
        };

        match op_result {
            Ok(output) => {
                let duration_millis = output
                    .completed_at_unix_millis()
                    .saturating_sub(call_started_at_unix_millis);
                if active_state == AtRestSubstituteServiceState::SettledPostEffectFault {
                    drop(output);
                    let err = AtRestCipherError::new(AtRestCipherErrorNewParams {
                        operation,
                        failure: AtRestCipherTypedFailure::PostEffectMember {
                            disposition: AtRestPostEffectDisposition::SettledPostEffect,
                            member_identifier: member_id,
                            source: Box::new(AtRestSubstituteMemberError::OuterEdgeState {
                                state: AtRestSubstituteServiceState::SettledPostEffectFault,
                            }),
                        },
                    });
                    emit_substitute_error_event(&err, duration_millis);
                    Err(err)
                } else {
                    emit_substitute_success_event(operation, &output, duration_millis);
                    Ok(output)
                }
            }
            Err(err) => {
                emit_substitute_error_event(&err, 0_u64);
                Err(err)
            }
        }
    }
}

#[cfg(test)]
impl InMemoryAtRestCipherPort {
    pub(super) fn set_sealed_nonce_counter_for_test(&self, counter: u64) {
        if let Ok(mut guard) = self.state.lock() {
            guard.sealed_nonce_counter = counter;
        }
    }

    pub(super) fn poison_state_lock_for_test(&self) {
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| {
                let _guard = self.state.lock();
                panic!("intentional test poison");
            });
            let _ = handle.join();
        });
    }
}

impl Debug for InMemoryAtRestCipherPort {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut builder = f.debug_struct("InMemoryAtRestCipherPort");
        let _ = builder
            .field("member_identifier", &self.declaration.member_identifier())
            .field("max_tracked_ciphertexts", &self.max_tracked_ciphertexts);
        match self.state.lock() {
            Ok(guard) => builder
                .field("service_state", &guard.service_state)
                .field("sealed_nonce_counter", &guard.sealed_nonce_counter)
                .field("tracked_ciphertexts", &guard.ciphertexts.len())
                .field("tracked_key_slots", &guard.key_slots.len())
                .finish(),
            Err(_) => builder.field("state", &"poisoned").finish(),
        }
    }
}

impl IAtRestCipherPort for InMemoryAtRestCipherPort {
    fn invoke<'a>(
        &'a self,
        params: AtRestCipherPortParams,
        payload: AtRestCipherPayload,
    ) -> AtRestCipherCallFuture<'a> {
        let outcome = self.invoke_sync(params, payload);
        Box::pin(ready(outcome))
    }
}
