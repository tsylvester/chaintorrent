//! Synchronous single-lock `<EntropyPortSubstitute as IEntropyPort>::invoke` evaluation and deterministic `64`-byte `KMAC256` draw derivation for [`EntropyPortSubstitute`].

use std::future::ready;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};

use crate::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use crate::declaration::{
    EncodeEntropyDrawParams, EntropyDrawFormDescriptor, EntropyDrawProduct, EntropyDrawView,
    EntropyOutput,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParams, EntropyRefusalDetail,
    EntropyRefusalParams, EntropySlot,
};
use crate::port::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    EntropyPortReturn, IEntropyPort,
};

use super::interface::{
    DerivedStreamProductReturn, ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION,
    ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX, EntropyPortSubstitute, EntropySubstituteActiveMode,
    EntropySubstituteCallRecord, EntropySubstituteMemberError, EntropySubstituteRecordedOutcome,
    EntropySubstituteStreamConfig, MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS,
};
use super::substitute::{normalize_healthy_draw_budget, normalize_transient_fault_count};

impl EntropyPortSubstitute {
    pub(super) fn invoke_with_stream_config<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
        stream_config: EntropySubstituteStreamConfig<'_>,
    ) -> EntropyCallFuture<'a> {
        let outcome = self.evaluate_synchronous(params, payload, stream_config);
        Box::pin(ready(outcome))
    }

    fn evaluate_synchronous(
        &self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
        stream_config: EntropySubstituteStreamConfig<'_>,
    ) -> EntropyPortReturn {
        let mut guard = self.state.lock().map_err(|_| {
            EntropyError::from_member_source(EntropyMemberSourceParams {
                disposition: EntropyDisposition::PreEffectFailure,
                source: EntropySubstituteMemberError::StateLockPoisoned,
            })
        })?;

        if guard.recorded_calls.len() >= MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS {
            drop(guard);
            return Err(EntropyError::from_member_source(
                EntropyMemberSourceParams {
                    disposition: EntropyDisposition::PreEffectFailure,
                    source: EntropySubstituteMemberError::CallHistoryCapacityReached {
                        max_recorded_calls: MAX_ENTROPY_SUBSTITUTE_RECORDED_CALLS,
                    },
                },
            ));
        }

        let call_index = guard.total_call_count;
        let Some(next_total_call_count) = guard.total_call_count.checked_add(1) else {
            drop(guard);
            return Err(EntropyError::from_member_source(
                EntropyMemberSourceParams {
                    disposition: EntropyDisposition::PreEffectFailure,
                    source: EntropySubstituteMemberError::SequenceCounterOverflow,
                },
            ));
        };

        let EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(input),
        } = payload;
        let input_forms = input.input_forms();

        let Ok(computed_output_forms) = accept_entropy(
            &EntropyAcceptanceDeps,
            EntropyAcceptanceParams {
                declaration: self.effective_declaration,
                plan_params: params.plan_params,
            },
            EntropyAcceptancePayload { input_forms },
        ) else {
            guard.total_call_count = next_total_call_count;
            guard.recorded_calls.push(EntropySubstituteCallRecord {
                call_index,
                idempotency_key,
                plan_params: params.plan_params,
                request_form: input_forms.request,
                outcome: EntropySubstituteRecordedOutcome::ReceiptFormRejected {
                    expected_slot: EntropySlot::Request,
                },
            });
            drop(guard);
            return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
                disposition: EntropyDisposition::ValueRefusal,
                detail: EntropyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: EntropySlot::Request,
                },
            }));
        };

        let request_view = match input.request.decode_receipt(input_forms.request) {
            Ok(view) => view,
            Err(declaration_error) => {
                guard.total_call_count = next_total_call_count;
                guard.recorded_calls.push(EntropySubstituteCallRecord {
                    call_index,
                    idempotency_key,
                    plan_params: params.plan_params,
                    request_form: input_forms.request,
                    outcome: EntropySubstituteRecordedOutcome::MalformedRequestRejected {
                        error: declaration_error,
                    },
                });
                drop(guard);
                return Err(EntropyError::from_member_source(
                    EntropyMemberSourceParams {
                        disposition: EntropyDisposition::ValueRefusal,
                        source: EntropySubstituteMemberError::MalformedRequestReceipt(
                            declaration_error,
                        ),
                    },
                ));
            }
        };

        let post_draw_mode = match guard.active_mode {
            EntropySubstituteActiveMode::PersistentFault { fault } => {
                guard.total_call_count = next_total_call_count;
                guard.recorded_calls.push(EntropySubstituteCallRecord {
                    call_index,
                    idempotency_key,
                    plan_params: params.plan_params,
                    request_form: input_forms.request,
                    outcome: EntropySubstituteRecordedOutcome::FaultInjected { fault },
                });
                drop(guard);
                return Err(EntropyError::from_member_source(
                    EntropyMemberSourceParams {
                        disposition: EntropyDisposition::PreEffectFailure,
                        source: EntropySubstituteMemberError::InjectedFault { fault, call_index },
                    },
                ));
            }
            EntropySubstituteActiveMode::TransientFaultCountdown {
                remaining_fault_count,
                fault,
            } if remaining_fault_count >= 1 => {
                let Some(decremented) = remaining_fault_count.checked_sub(1) else {
                    drop(guard);
                    return Err(EntropyError::from_member_source(
                        EntropyMemberSourceParams {
                            disposition: EntropyDisposition::PreEffectFailure,
                            source: EntropySubstituteMemberError::SequenceCounterOverflow,
                        },
                    ));
                };
                guard.active_mode = normalize_transient_fault_count(decremented, fault);
                guard.total_call_count = next_total_call_count;
                guard.recorded_calls.push(EntropySubstituteCallRecord {
                    call_index,
                    idempotency_key,
                    plan_params: params.plan_params,
                    request_form: input_forms.request,
                    outcome: EntropySubstituteRecordedOutcome::FaultInjected { fault },
                });
                drop(guard);
                return Err(EntropyError::from_member_source(
                    EntropyMemberSourceParams {
                        disposition: EntropyDisposition::PreEffectFailure,
                        source: EntropySubstituteMemberError::InjectedFault { fault, call_index },
                    },
                ));
            }
            EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
                remaining_healthy_draws: 0,
                fault,
            } => {
                guard.active_mode = EntropySubstituteActiveMode::PersistentFault { fault };
                guard.total_call_count = next_total_call_count;
                guard.recorded_calls.push(EntropySubstituteCallRecord {
                    call_index,
                    idempotency_key,
                    plan_params: params.plan_params,
                    request_form: input_forms.request,
                    outcome: EntropySubstituteRecordedOutcome::FaultInjected { fault },
                });
                drop(guard);
                return Err(EntropyError::from_member_source(
                    EntropyMemberSourceParams {
                        disposition: EntropyDisposition::PreEffectFailure,
                        source: EntropySubstituteMemberError::InjectedFault { fault, call_index },
                    },
                ));
            }
            EntropySubstituteActiveMode::Healthy
            | EntropySubstituteActiveMode::TransientFaultCountdown {
                remaining_fault_count: _,
                fault: _,
            } => EntropySubstituteActiveMode::Healthy,
            EntropySubstituteActiveMode::HealthyDrawBudgetCountdown {
                remaining_healthy_draws,
                fault,
            } => {
                let Some(decremented_budget) = remaining_healthy_draws.checked_sub(1) else {
                    drop(guard);
                    return Err(EntropyError::from_member_source(
                        EntropyMemberSourceParams {
                            disposition: EntropyDisposition::PreEffectFailure,
                            source: EntropySubstituteMemberError::SequenceCounterOverflow,
                        },
                    ));
                };
                normalize_healthy_draw_budget(decremented_budget, fault)
            }
        };

        let draw_sequence = guard.next_draw_sequence;
        let (Some(next_emitted_draw_count), Some(next_draw_sequence)) = (
            guard.emitted_draw_count.checked_add(1),
            guard.next_draw_sequence.checked_add(1),
        ) else {
            drop(guard);
            return Err(EntropyError::from_member_source(
                EntropyMemberSourceParams {
                    disposition: EntropyDisposition::PreEffectFailure,
                    source: EntropySubstituteMemberError::SequenceCounterOverflow,
                },
            ));
        };

        let random_bytes = match derive_seeded_draw_product(
            guard.seed,
            draw_sequence,
            request_view.draw_byte_length,
            computed_output_forms.random_bytes,
            stream_config,
        ) {
            Ok(product) => product,
            Err(member_error) => {
                drop(guard);
                return Err(EntropyError::from_member_source(
                    EntropyMemberSourceParams {
                        disposition: EntropyDisposition::PreEffectFailure,
                        source: member_error,
                    },
                ));
            }
        };

        guard.active_mode = post_draw_mode;
        guard.total_call_count = next_total_call_count;
        guard.emitted_draw_count = next_emitted_draw_count;
        guard.next_draw_sequence = next_draw_sequence;
        guard.recorded_calls.push(EntropySubstituteCallRecord {
            call_index,
            idempotency_key,
            plan_params: params.plan_params,
            request_form: input_forms.request,
            outcome: EntropySubstituteRecordedOutcome::EmittedDraw {
                draw_sequence,
                output_form: computed_output_forms.random_bytes,
            },
        });
        drop(guard);

        Ok(EntropyOutput { random_bytes })
    }
}

fn derive_seeded_draw_product(
    seed: u64,
    draw_sequence: u64,
    draw_byte_length: usize,
    default_output_form: EntropyDrawFormDescriptor,
    stream_config: EntropySubstituteStreamConfig<'_>,
) -> DerivedStreamProductReturn {
    let draw_width_u32 = u32::try_from(draw_byte_length)
        .map_err(|_| EntropySubstituteMemberError::SequenceCounterOverflow)?;

    let mut digest_key = [0_u8; 32];
    if let Some(prefix_dst) = digest_key.get_mut(..24) {
        prefix_dst.copy_from_slice(ENTROPY_SUBSTITUTE_STREAM_KEY_PREFIX);
    }
    if let Some(seed_dst) = digest_key.get_mut(24..32) {
        seed_dst.copy_from_slice(&seed.to_le_bytes());
    }

    let seed_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 8,
        },
        secret_bytes: seed.to_le_bytes().to_vec(),
    })
    .map_err(EntropySubstituteMemberError::StreamDerivation)?;

    let mut derived_bytes = Vec::with_capacity(draw_byte_length);
    let mut block_index: u64 = 0;

    while derived_bytes.len() < draw_byte_length {
        let Some(remaining) = draw_byte_length.checked_sub(derived_bytes.len()) else {
            derived_bytes.fill(0_u8);
            return Err(EntropySubstituteMemberError::SequenceCounterOverflow);
        };

        let mut context = [0_u8; 20];
        if let Some(seq_dst) = context.get_mut(..8) {
            seq_dst.copy_from_slice(&draw_sequence.to_le_bytes());
        }
        if let Some(blk_dst) = context.get_mut(8..16) {
            blk_dst.copy_from_slice(&block_index.to_le_bytes());
        }
        if let Some(wid_dst) = context.get_mut(16..20) {
            wid_dst.copy_from_slice(&draw_width_u32.to_le_bytes());
        }

        let block_digest = match seed_wrapper.keyed_digest(KeyedDigestParams {
            digest_key: &digest_key,
            customization: stream_config.customization,
            context: &context,
        }) {
            Ok(digest) => digest,
            Err(error) => {
                derived_bytes.fill(0_u8);
                return Err(EntropySubstituteMemberError::StreamDerivation(error));
            }
        };

        let take_len = remaining.min(KEYED_DIGEST_BYTE_LENGTH);
        if let Some(chunk) = block_digest.bytes.get(..take_len) {
            derived_bytes.extend_from_slice(chunk);
        }

        if derived_bytes.len() < draw_byte_length {
            let Some(next_block_index) = block_index.checked_add(1) else {
                derived_bytes.fill(0_u8);
                return Err(EntropySubstituteMemberError::SequenceCounterOverflow);
            };
            block_index = next_block_index;
        }
    }

    let draw_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: draw_byte_length,
        },
        secret_bytes: derived_bytes,
    })
    .map_err(EntropySubstituteMemberError::StreamDerivation)?;

    let output_form = stream_config
        .output_form_override
        .unwrap_or(default_output_form);
    EntropyDrawProduct::encode(EncodeEntropyDrawParams {
        form_descriptor: output_form,
        view: EntropyDrawView {
            random_bytes: draw_secret,
        },
    })
    .map_err(EntropySubstituteMemberError::DrawEncoding)
}

impl IEntropyPort for EntropyPortSubstitute {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        self.invoke_with_stream_config(
            params,
            payload,
            EntropySubstituteStreamConfig {
                customization: ENTROPY_SUBSTITUTE_STREAM_CUSTOMIZATION,
                output_form_override: None,
            },
        )
    }
}
