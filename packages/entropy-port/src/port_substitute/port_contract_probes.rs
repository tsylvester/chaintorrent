//! Lockstep seeded replay-parity, child-key `MemoryOnly` custody and `KMAC256` fingerprinting, and `128+`-bit consecutive non-repetition window probes for [`super::run_entropy_port_contract`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, InputFingerprint,
    SecretInputFingerprintParams, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretMaterialKind, SecretWrapperError,
};
use subtle::ConstantTimeEq;

use crate::call::{EntropyCallDeps, EntropyCallParams, call_entropy};
use crate::declaration::{
    EntropyDeclaration, EntropyDrawFormDescriptor, EntropyInput, EntropyPlanParams,
};
use crate::port::{EntropyInvocationEnvelope, EntropyPortPayload, IEntropyPort};

use super::interface::{
    DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH, ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION,
    EntropyPortContractErrorReturn,
};
use super::interface_contract::{
    ChildKeyProbeCheckReturn, PortContractExecutionConfig, ReplayVerificationReturn,
    WindowVerificationReturn,
};
use super::port_contract::{
    add_checked_count, build_single_member_call_deps, encode_probe_request,
};

pub(super) async fn verify_replay_parity(
    active_call_deps: &EntropyCallDeps,
    peer_handle: &Arc<dyn IEntropyPort>,
    declaration: EntropyDeclaration,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> ReplayVerificationReturn {
    let identifier = declaration.identifier();
    let peer_call_deps = build_single_member_call_deps(identifier, peer_handle);
    let min_width = declaration.draw_bounds().min_draw_byte_length();
    let max_width = declaration.draw_bounds().max_draw_byte_length();
    let replay_widths = [min_width, max_width];

    let mut verified_draws = config.initial_counter_offset;
    for (draw_index, draw_byte_length) in replay_widths.into_iter().enumerate() {
        let active_request =
            encode_probe_request(draw_byte_length, config.probe_encode_width_override)?;
        let peer_request =
            encode_probe_request(draw_byte_length, config.probe_encode_width_override)?;
        let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };

        let active_output = call_entropy(
            active_call_deps,
            EntropyCallParams {
                identifier,
                plan_params: EntropyPlanParams { draw_byte_length },
            },
            EntropyPortPayload {
                idempotency_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                    request: active_request,
                }),
            },
        )
        .await
        .map_err(
            |error| EntropyPortContractErrorReturn::ActiveMemberProbeCall {
                draw_byte_length,
                error,
            },
        )?;

        let decoded_view = match active_output.random_bytes.decode_receipt(expected_form) {
            Ok(view) => view,
            Err(error) => {
                drop(active_output);
                return Err(EntropyPortContractErrorReturn::ActiveMemberReceiptDecode {
                    expected_form,
                    error,
                });
            }
        };
        drop(decoded_view);

        let peer_output = match call_entropy(
            &peer_call_deps,
            EntropyCallParams {
                identifier,
                plan_params: EntropyPlanParams { draw_byte_length },
            },
            EntropyPortPayload {
                idempotency_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
                    request: peer_request,
                }),
            },
        )
        .await
        {
            Ok(output) => output,
            Err(error) => {
                drop(active_output);
                return Err(EntropyPortContractErrorReturn::ReplayPeerCall {
                    draw_byte_length,
                    error,
                });
            }
        };

        if active_output != peer_output {
            let active_form = active_output.random_bytes.form_descriptor();
            let actual_form = peer_output.random_bytes.form_descriptor();
            drop(active_output);
            drop(peer_output);
            return Err(EntropyPortContractErrorReturn::ReplayPeerOutputMismatch {
                draw_index,
                expected_form: active_form,
                actual_form,
            });
        }
        drop(active_output);
        drop(peer_output);
        verified_draws = add_checked_count(verified_draws, 1)?;
    }

    Ok(verified_draws)
}

pub(super) async fn verify_child_key_custody_and_fingerprints(
    active_call_deps: &EntropyCallDeps,
    declaration: EntropyDeclaration,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> ChildKeyProbeCheckReturn {
    let child_key = idempotency_key
        .derive_child(ChildIdempotencyKeyParams {
            child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
            child_identity_label: config.child_identity_label,
            issued_at_unix_millis: idempotency_key.issued_at_unix_millis(),
        })
        .map_err(EntropyPortContractErrorReturn::ChildKeyDerivation)?;

    let bounds = declaration.draw_bounds();
    let probe_width = bounds
        .max_draw_byte_length()
        .min(DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH)
        .max(bounds.min_draw_byte_length());
    let request = encode_probe_request(probe_width, config.probe_encode_width_override)?;
    let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: probe_width,
    };

    let output = call_entropy(
        active_call_deps,
        EntropyCallParams {
            identifier: declaration.identifier(),
            plan_params: EntropyPlanParams {
                draw_byte_length: probe_width,
            },
        },
        EntropyPortPayload {
            idempotency_key: child_key,
            envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
        },
    )
    .await
    .map_err(
        |error| EntropyPortContractErrorReturn::ActiveMemberProbeCall {
            draw_byte_length: probe_width,
            error,
        },
    )?;

    let view = match output.random_bytes.decode_receipt(expected_form) {
        Ok(decoded) => decoded,
        Err(error) => {
            drop(output);
            return Err(EntropyPortContractErrorReturn::ActiveMemberReceiptDecode {
                expected_form,
                error,
            });
        }
    };

    let inspect_custody = config.inspect_custody;
    match inspect_custody(&view.random_bytes) {
        Ok(_) => {
            let form_descriptor = view.random_bytes.form_descriptor();
            drop(view);
            drop(output);
            return Err(
                EntropyPortContractErrorReturn::MemoryOnlyCustodyUnexpectedlyAdmitted {
                    form_descriptor,
                },
            );
        }
        Err(SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EntropyDraw,
        }) => {}
        Err(error) => {
            let form_descriptor = view.random_bytes.form_descriptor();
            drop(view);
            drop(output);
            return Err(
                EntropyPortContractErrorReturn::UnexpectedMemoryOnlyCustodyError {
                    form_descriptor,
                    error,
                },
            );
        }
    }

    if let Err(error) = output.random_bytes.keyed_digest(KeyedDigestParams {
        digest_key: config.draw_digest_key,
        customization: ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION,
        context: &[],
    }) {
        drop(view);
        drop(output);
        return Err(EntropyPortContractErrorReturn::DrawKeyedDigest(error));
    }

    if let Err(error) = InputFingerprint::from_secret_wrapper(SecretInputFingerprintParams {
        secret: &view.random_bytes,
        digest_key: config.fingerprint_digest_key,
        customization: ENTROPY_PORT_CONTRACT_FINGERPRINT_CUSTOMIZATION,
        public_context: &[],
    }) {
        drop(view);
        drop(output);
        return Err(EntropyPortContractErrorReturn::DrawInputFingerprint(error));
    }

    drop(view);
    drop(output);
    Ok(())
}

pub(super) async fn verify_non_repetition_windows(
    active_call_deps: &EntropyCallDeps,
    declaration: EntropyDeclaration,
    idempotency_key: StageIdempotencyKey,
    config: PortContractExecutionConfig,
) -> WindowVerificationReturn {
    let bounds = declaration.draw_bounds();
    let probe_width = bounds
        .max_draw_byte_length()
        .min(DEFAULT_NON_REPETITION_PROBE_BYTE_LENGTH)
        .max(bounds.min_draw_byte_length());
    let numerator = config
        .window_min_byte_length
        .checked_add(probe_width)
        .and_then(|sum| sum.checked_sub(1))
        .ok_or(EntropyPortContractErrorReturn::SampleCounterOverflow)?;
    let draws_per_window = numerator
        .checked_div(probe_width)
        .filter(|&count| count >= 1)
        .ok_or(EntropyPortContractErrorReturn::SampleCounterOverflow)?;
    let window_byte_length = draws_per_window
        .checked_mul(probe_width)
        .ok_or(EntropyPortContractErrorReturn::SampleCounterOverflow)?;

    let mut first_window = Vec::with_capacity(window_byte_length);
    let mut second_window = Vec::with_capacity(window_byte_length);
    let mut verified_draws = config.initial_counter_offset;
    let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: probe_width,
    };

    for window_index in 0..2_usize {
        for _ in 0..draws_per_window {
            let request =
                match encode_probe_request(probe_width, config.probe_encode_width_override) {
                    Ok(req) => req,
                    Err(err) => {
                        first_window.fill(0_u8);
                        second_window.fill(0_u8);
                        return Err(err);
                    }
                };

            let output = match call_entropy(
                active_call_deps,
                EntropyCallParams {
                    identifier: declaration.identifier(),
                    plan_params: EntropyPlanParams {
                        draw_byte_length: probe_width,
                    },
                },
                EntropyPortPayload {
                    idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
                },
            )
            .await
            {
                Ok(out) => out,
                Err(error) => {
                    first_window.fill(0_u8);
                    second_window.fill(0_u8);
                    return Err(EntropyPortContractErrorReturn::ActiveMemberProbeCall {
                        draw_byte_length: probe_width,
                        error,
                    });
                }
            };

            let view = match output.random_bytes.decode_receipt(expected_form) {
                Ok(decoded) => decoded,
                Err(error) => {
                    first_window.fill(0_u8);
                    second_window.fill(0_u8);
                    drop(output);
                    return Err(EntropyPortContractErrorReturn::ActiveMemberReceiptDecode {
                        expected_form,
                        error,
                    });
                }
            };

            if window_index == 0 {
                first_window.extend_from_slice(view.random_bytes.expose_secret_bytes());
            } else {
                second_window.extend_from_slice(view.random_bytes.expose_secret_bytes());
            }
            drop(view);
            drop(output);

            verified_draws = match add_checked_count(verified_draws, 1) {
                Ok(next) => next,
                Err(err) => {
                    first_window.fill(0_u8);
                    second_window.fill(0_u8);
                    return Err(err);
                }
            };
        }
    }

    let windows_equal = bool::from(first_window.as_slice().ct_eq(second_window.as_slice()));
    first_window.fill(0_u8);
    second_window.fill(0_u8);

    if windows_equal {
        return Err(
            EntropyPortContractErrorReturn::RepeatedConsecutiveDrawWindow {
                window_byte_length,
                draws_per_window,
            },
        );
    }

    Ok(verified_draws)
}
