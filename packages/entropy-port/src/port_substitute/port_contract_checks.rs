//! Optional narrowed [`EntropyHandleScope`] least-authority checks and outer-edge `PreEffectFailure` opaque member-source checks for [`super::run_entropy_port_contract`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::call::{EntropyCallParams, call_entropy};
use crate::declaration::{
    EntropyDeclaration, EntropyDrawFormDescriptor, EntropyHandleScope, EntropyInput,
    EntropyPlanParams,
};
use crate::error::{EntropyCauseKind, EntropyDisposition, EntropyRefusalDetail, EntropySlot};
use crate::port::{EntropyInvocationEnvelope, EntropyPortPayload, IEntropyPort};

use super::interface::EntropyPortContractErrorReturn;
use super::interface_contract::{
    FaultVerificationReturn, PortContractExecutionConfig, ScopeVerificationReturn,
};
use super::port_contract::{
    add_checked_count, build_single_member_call_deps, encode_probe_request,
};

pub(super) async fn verify_narrowed_handle_scope(
    narrowed_member: &Arc<dyn IEntropyPort>,
    declaration: EntropyDeclaration,
    narrowed_scope: EntropyHandleScope,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> ScopeVerificationReturn {
    let identifier = declaration.identifier();
    let narrowed_call_deps = build_single_member_call_deps(identifier, narrowed_member);
    let narrowed_bounds = narrowed_scope.allowed_draw_bounds();
    let parent_bounds = declaration.draw_bounds();

    let mut in_bounds_widths = Vec::with_capacity(2);
    in_bounds_widths.push(narrowed_bounds.min_draw_byte_length());
    if narrowed_bounds.max_draw_byte_length() > narrowed_bounds.min_draw_byte_length() {
        in_bounds_widths.push(narrowed_bounds.max_draw_byte_length());
    }

    let mut verified_checks = config.initial_counter_offset;
    for draw_byte_length in in_bounds_widths {
        let request = encode_probe_request(draw_byte_length, config.probe_encode_width_override)?;
        let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };

        let output = call_entropy(
            &narrowed_call_deps,
            EntropyCallParams {
                identifier,
                plan_params: EntropyPlanParams { draw_byte_length },
            },
            EntropyPortPayload {
                idempotency_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
            },
        )
        .await
        .map_err(
            |error| EntropyPortContractErrorReturn::NarrowedScopeInBoundsCall {
                draw_byte_length,
                error,
            },
        )?;

        match output.random_bytes.decode_receipt(expected_form) {
            Ok(view) => {
                drop(view);
                drop(output);
            }
            Err(error) => {
                drop(output);
                return Err(
                    EntropyPortContractErrorReturn::NarrowedScopeInBoundsReceiptDecode {
                        expected_form,
                        error,
                    },
                );
            }
        }
        verified_checks = add_checked_count(verified_checks, 1)?;
    }

    let mut excluded_widths = Vec::with_capacity(2);
    let parent_min = parent_bounds.min_draw_byte_length();
    let parent_max = parent_bounds.max_draw_byte_length();
    if !narrowed_bounds.admits_draw_byte_length(parent_min) {
        excluded_widths.push(parent_min);
    }
    if parent_max != parent_min && !narrowed_bounds.admits_draw_byte_length(parent_max) {
        excluded_widths.push(parent_max);
    }

    for excluded_draw_byte_length in excluded_widths {
        let request = encode_probe_request(
            excluded_draw_byte_length,
            config.probe_encode_width_override,
        )?;
        let outcome = call_entropy(
            &narrowed_call_deps,
            EntropyCallParams {
                identifier,
                plan_params: EntropyPlanParams {
                    draw_byte_length: excluded_draw_byte_length,
                },
            },
            EntropyPortPayload {
                idempotency_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
            },
        )
        .await;

        match outcome {
            Ok(output) => {
                let output_forms = output.output_forms();
                drop(output);
                return Err(
                    EntropyPortContractErrorReturn::NarrowedScopeOutOfScopeAccepted {
                        excluded_draw_byte_length,
                        allowed_bounds: narrowed_bounds,
                        output_forms,
                    },
                );
            }
            Err(error) => {
                if error.disposition() != EntropyDisposition::ValueRefusal
                    || error.refusal_detail()
                        != Some(&EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: EntropySlot::Request,
                        })
                {
                    return Err(
                        EntropyPortContractErrorReturn::UnexpectedNarrowedScopeRefusal {
                            excluded_draw_byte_length,
                            allowed_bounds: narrowed_bounds,
                            error,
                        },
                    );
                }
            }
        }
        verified_checks = add_checked_count(verified_checks, 1)?;
    }

    Ok(verified_checks)
}

pub(super) async fn verify_pre_effect_fault_member(
    fault_member: &Arc<dyn IEntropyPort>,
    declaration: EntropyDeclaration,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> FaultVerificationReturn {
    let identifier = declaration.identifier();
    let fault_call_deps = build_single_member_call_deps(identifier, fault_member);
    let min_width = declaration.draw_bounds().min_draw_byte_length();
    let mut verified_checks = config.initial_counter_offset;

    let boundary_request = encode_probe_request(min_width, config.probe_encode_width_override)?;
    let boundary_request_form = boundary_request.form_descriptor();
    let boundary_outcome = call_entropy(
        &fault_call_deps,
        EntropyCallParams {
            identifier,
            plan_params: EntropyPlanParams {
                draw_byte_length: 0,
            },
        },
        EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                request: boundary_request,
            }),
        },
    )
    .await;

    match boundary_outcome {
        Ok(output) => {
            let output_forms = output.output_forms();
            drop(output);
            return Err(
                EntropyPortContractErrorReturn::FaultMemberBoundaryAccepted {
                    request_form: boundary_request_form,
                    output_forms,
                },
            );
        }
        Err(error) => {
            if error.disposition() != EntropyDisposition::ValueRefusal
                || error.refusal_detail()
                    != Some(&EntropyRefusalDetail::ReceiptFormRefusal {
                        expected_slot: EntropySlot::Request,
                    })
            {
                return Err(
                    EntropyPortContractErrorReturn::UnexpectedFaultMemberBoundaryError {
                        request_form: boundary_request_form,
                        error,
                    },
                );
            }
        }
    }
    verified_checks = add_checked_count(verified_checks, 1)?;

    let accepted_request = encode_probe_request(min_width, config.probe_encode_width_override)?;
    let accepted_request_form = accepted_request.form_descriptor();
    let fault_outcome = call_entropy(
        &fault_call_deps,
        EntropyCallParams {
            identifier,
            plan_params: EntropyPlanParams {
                draw_byte_length: min_width,
            },
        },
        EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                request: accepted_request,
            }),
        },
    )
    .await;

    match fault_outcome {
        Ok(output) => {
            let output_forms = output.output_forms();
            drop(output);
            return Err(
                EntropyPortContractErrorReturn::PreEffectFaultUnexpectedlySucceeded {
                    request_form: accepted_request_form,
                    output_forms,
                },
            );
        }
        Err(error) => {
            if error.disposition() != EntropyDisposition::PreEffectFailure
                || !error.disposition().is_pre_effect()
                || error.cause_kind() != EntropyCauseKind::MemberSource
                || !error.has_member_source()
                || error.refusal_detail().is_some()
                || error.member_source().is_none()
                || std::error::Error::source(&error).is_none()
            {
                return Err(
                    EntropyPortContractErrorReturn::UnexpectedPreEffectFaultError {
                        request_form: accepted_request_form,
                        error,
                    },
                );
            }
        }
    }
    verified_checks = add_checked_count(verified_checks, 1)?;

    Ok(verified_checks)
}
