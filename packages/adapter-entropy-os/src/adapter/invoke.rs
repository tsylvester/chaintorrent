//! Operating-system CSPRNG byte-fill seam, pre-validated form projection, memory-only [`SecretWrapper`] draw encoding, secret-free `tracing` telemetry, and `<OsEntropyAdapter as IEntropyPort>::invoke` execution for [`super`].

use std::fmt::Write;
use std::future::ready;
#[cfg(test)]
use std::sync::Mutex;
use std::time::Instant;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
#[cfg(test)]
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams, SecretFormDescriptor,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use entropy_port::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use entropy_port::declaration::{
    EncodeEntropyDrawParams, EntropyDeclarationError, EntropyDrawBounds, EntropyDrawFormDescriptor,
    EntropyDrawProduct, EntropyDrawView, EntropyIdentifier, EntropyInputForms, EntropyOutput,
    EntropyRequestFormDescriptor, EntropyRequestProduct,
};
use entropy_port::error::{
    EntropyCauseKind, EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
    EntropySlot,
};
use entropy_port::port::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    EntropyPortReturn, IEntropyPort,
};
use zeroize::Zeroize;

use crate::declaration::{OsEntropyDeclaration, OsEntropyResolvedForms};
use crate::error::{OsCsprngFailureParams, OsEntropyError};

use super::interface::{
    OS_ENTROPY_INVOKE_SPAN_NAME, OsAdapterResolvedFormsReturn, OsCsprngSource, OsEntropyAdapter,
    OsKernelCsprngDrawReturn,
};

const fn verify_sys_rng_try_crypto_rng<R: rand_core::TryCryptoRng<Error = getrandom::Error>>() {}

#[cfg(test)]
const TEST_STREAM_KEY_PREFIX: &[u8; 24] = b"chaintorrent.aeo.stream.";
#[cfg(test)]
const TEST_STREAM_CUSTOMIZATION: &[u8; 39] = b"chaintorrent.adapter_entropy_os.test.v1";
#[cfg(test)]
const TEST_LOCK_POISONED_CUSTOM_CODE: u16 = 0x7F01;
#[cfg(test)]
const TEST_COUNTER_OVERFLOW_CUSTOM_CODE: u16 = 0x7F02;
#[cfg(test)]
const TEST_STREAM_DERIVATION_CUSTOM_CODE: u16 = 0x7F03;

/// Projects validated slot and memory-only [`SecretWrapper`] descriptors for `draw_byte_length`, packaging any scope or bound violation via [`OsEntropyError::package_declaration_scope_error`].
pub(super) fn resolve_adapter_draw_forms(
    declaration: &OsEntropyDeclaration,
    draw_byte_length: usize,
) -> OsAdapterResolvedFormsReturn {
    declaration
        .resolve_draw_forms(draw_byte_length)
        .map_err(OsEntropyError::package_declaration_scope_error)
}

#[cfg(test)]
fn package_test_stream_failure(
    mut raw_draw_bytes: Vec<u8>,
    requested_byte_length: usize,
    custom_code: u16,
) -> OsKernelCsprngDrawReturn {
    raw_draw_bytes.zeroize();
    Err(OsEntropyError::package_getrandom_failure(
        OsCsprngFailureParams {
            requested_byte_length,
            vendor_error: getrandom::Error::new_custom(custom_code),
        },
    ))
}

#[cfg(test)]
fn fill_seeded_stream_bytes(
    seed: u64,
    next_draw_sequence: &Mutex<u64>,
    requested_byte_length: usize,
) -> OsKernelCsprngDrawReturn {
    let mut raw_draw_bytes = vec![0_u8; requested_byte_length];
    let draw_sequence = {
        let Ok(mut guard) = next_draw_sequence.lock() else {
            return package_test_stream_failure(
                raw_draw_bytes,
                requested_byte_length,
                TEST_LOCK_POISONED_CUSTOM_CODE,
            );
        };
        let current = *guard;
        let Some(next) = current.checked_add(1) else {
            drop(guard);
            return package_test_stream_failure(
                raw_draw_bytes,
                requested_byte_length,
                TEST_COUNTER_OVERFLOW_CUSTOM_CODE,
            );
        };
        *guard = next;
        current
    };

    let Ok(draw_width_u32) = u32::try_from(requested_byte_length) else {
        return package_test_stream_failure(
            raw_draw_bytes,
            requested_byte_length,
            TEST_COUNTER_OVERFLOW_CUSTOM_CODE,
        );
    };

    let mut digest_key = [0_u8; 32];
    if let Some(prefix_dst) = digest_key.get_mut(..24) {
        prefix_dst.copy_from_slice(TEST_STREAM_KEY_PREFIX);
    }
    if let Some(seed_dst) = digest_key.get_mut(24..32) {
        seed_dst.copy_from_slice(&seed.to_le_bytes());
    }

    let Ok(seed_wrapper) = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: 8,
        },
        secret_bytes: seed.to_le_bytes().to_vec(),
    }) else {
        return package_test_stream_failure(
            raw_draw_bytes,
            requested_byte_length,
            TEST_STREAM_DERIVATION_CUSTOM_CODE,
        );
    };

    let mut block_index: u64 = 0;
    for chunk in raw_draw_bytes.chunks_mut(KEYED_DIGEST_BYTE_LENGTH) {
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

        let Ok(block_digest) = seed_wrapper.keyed_digest(KeyedDigestParams {
            digest_key: &digest_key,
            customization: TEST_STREAM_CUSTOMIZATION,
            context: &context,
        }) else {
            return package_test_stream_failure(
                raw_draw_bytes,
                requested_byte_length,
                TEST_STREAM_DERIVATION_CUSTOM_CODE,
            );
        };
        if let Some(src) = block_digest.bytes.get(..chunk.len()) {
            chunk.copy_from_slice(src);
        }
        let Some(next_block) = block_index.checked_add(1) else {
            return package_test_stream_failure(
                raw_draw_bytes,
                requested_byte_length,
                TEST_COUNTER_OVERFLOW_CUSTOM_CODE,
            );
        };
        block_index = next_block;
    }

    Ok(raw_draw_bytes)
}

/// Fills a pre-sized `requested_byte_length`-byte buffer from `draw_source`, zeroizing the temporary buffer in place before packaging any kernel failure via [`OsEntropyError::package_getrandom_failure`].
pub(super) fn fill_os_csprng_bytes(
    draw_source: &OsCsprngSource,
    requested_byte_length: usize,
) -> OsKernelCsprngDrawReturn {
    verify_sys_rng_try_crypto_rng::<getrandom::SysRng>();
    match draw_source {
        OsCsprngSource::OperatingSystemKernel => {
            let mut raw_draw_bytes = vec![0_u8; requested_byte_length];
            if let Err(vendor_error) = getrandom::fill(&mut raw_draw_bytes) {
                raw_draw_bytes.zeroize();
                return Err(OsEntropyError::package_getrandom_failure(
                    OsCsprngFailureParams {
                        requested_byte_length,
                        vendor_error,
                    },
                ));
            }
            Ok(raw_draw_bytes)
        }
        #[cfg(test)]
        OsCsprngSource::SeededStream {
            seed,
            next_draw_sequence,
        } => fill_seeded_stream_bytes(*seed, next_draw_sequence, requested_byte_length),
        #[cfg(test)]
        OsCsprngSource::InjectedFailure { vendor_error } => {
            let mut raw_draw_bytes = vec![0_u8; requested_byte_length];
            raw_draw_bytes.zeroize();
            Err(OsEntropyError::package_getrandom_failure(
                OsCsprngFailureParams {
                    requested_byte_length,
                    vendor_error: *vendor_error,
                },
            ))
        }
    }
}

/// Moves `raw_draw_bytes` into memory-only zeroize-on-drop [`SecretWrapper`] custody and frames [`EntropyDrawProduct`] inside [`EntropyOutput`], packaging any failure via [`OsEntropyError::package_output_product_error`].
pub(super) fn encode_drawn_entropy_output(
    resolved_forms: OsEntropyResolvedForms,
    raw_draw_bytes: Vec<u8>,
) -> EntropyPortReturn {
    let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: resolved_forms.payload_secret_form,
        secret_bytes: raw_draw_bytes,
    })
    .map_err(|secret_error| {
        OsEntropyError::package_output_product_error(EntropyDeclarationError::SecretWrapper(
            secret_error,
        ))
    })?;
    let random_bytes = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
        form_descriptor: resolved_forms.draw_form,
        view: EntropyDrawView { random_bytes },
    })
    .map_err(OsEntropyError::package_output_product_error)?;
    Ok(EntropyOutput { random_bytes })
}

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn build_os_entropy_invoke_span(
    idempotency_key: &StageIdempotencyKey,
    identifier: EntropyIdentifier,
) -> tracing::Span {
    let run_key = encode_lowercase_hex(idempotency_key.correlation_id());
    let stage_digest_hex = encode_lowercase_hex(idempotency_key.stage_identity_digest());
    let stage_id = format!("{}:{stage_digest_hex}", idempotency_key.scope_kind().name());
    let member_id = identifier.name();
    tracing::info_span!(
        OS_ENTROPY_INVOKE_SPAN_NAME,
        run_key = run_key.as_str(),
        stage_id = stage_id.as_str(),
        member_id = member_id,
    )
}

fn elapsed_duration_micros(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn emit_handle_scope_bound_reached_event(
    duration_micros: u64,
    allowed_bounds: EntropyDrawBounds,
    plan_draw_byte_length: usize,
    request_form: EntropyRequestFormDescriptor,
) {
    let min_draw_byte_length =
        u64::try_from(allowed_bounds.min_draw_byte_length()).unwrap_or(u64::MAX);
    let max_draw_byte_length =
        u64::try_from(allowed_bounds.max_draw_byte_length()).unwrap_or(u64::MAX);
    let plan_width = u64::try_from(plan_draw_byte_length).unwrap_or(u64::MAX);
    tracing::warn!(
        setting = "handle_scope.allowed_draw_bounds",
        min_draw_byte_length = min_draw_byte_length,
        max_draw_byte_length = max_draw_byte_length,
        plan_draw_byte_length = plan_width,
        request_form = %request_form,
        duration_micros = duration_micros,
        "OS entropy handle-scope draw bound reached",
    );
}

fn emit_receipt_form_refusal_event(
    duration_micros: u64,
    member_id: &'static str,
    request_form: EntropyRequestFormDescriptor,
) {
    let refusal = EntropyRefusalDetail::ReceiptFormRefusal {
        expected_slot: EntropySlot::Request,
    };
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member_id = member_id,
        disposition = EntropyDisposition::ValueRefusal.name(),
        cause_kind = EntropyCauseKind::RefusalDetail.name(),
        refusal_detail = refusal.kind_name(),
        expected_slot = EntropySlot::Request.name(),
        request_form = %request_form,
        "OS entropy receipt form refused",
    );
}

fn emit_member_error_warn_event(
    duration_micros: u64,
    member_id: &'static str,
    error: &EntropyError,
    request_form: EntropyRequestFormDescriptor,
) {
    let member_error_kind = OsEntropyError::recover_from_entropy_error(error)
        .map_or("member_source", OsEntropyError::kind_name);
    tracing::warn!(
        outcome = "err",
        duration_micros = duration_micros,
        member_id = member_id,
        disposition = error.disposition().name(),
        cause_kind = error.cause_kind().name(),
        member_error_kind = member_error_kind,
        request_form = %request_form,
        "OS entropy invocation failed",
    );
}

fn emit_draw_ok_event(
    duration_micros: u64,
    member_id: &'static str,
    request_form: EntropyRequestFormDescriptor,
    output_form: EntropyDrawFormDescriptor,
) {
    tracing::info!(
        outcome = "ok",
        duration_micros = duration_micros,
        member_id = member_id,
        request_form = %request_form,
        output_form = %output_form,
        "OS entropy draw completed",
    );
}

impl OsEntropyAdapter {
    fn execute_accepted_request(
        &self,
        input_forms: EntropyInputForms,
        request: &EntropyRequestProduct,
    ) -> EntropyPortReturn {
        let request_view = request
            .decode_receipt(input_forms.request)
            .map_err(OsEntropyError::package_request_receipt_error)?;
        let resolved_forms =
            resolve_adapter_draw_forms(&self.declaration, request_view.draw_byte_length)?;
        let raw_draw_bytes =
            fill_os_csprng_bytes(&self.draw_source, request_view.draw_byte_length)?;
        encode_drawn_entropy_output(resolved_forms, raw_draw_bytes)
    }

    fn evaluate_invoke(
        &self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyPortReturn {
        let started_at = Instant::now();
        let EntropyPortPayload {
            idempotency_key,
            envelope: EntropyInvocationEnvelope::Fresh(input),
        } = payload;
        let member_id = self.identifier().name();
        let span = build_os_entropy_invoke_span(&idempotency_key, self.identifier());
        let span_guard = span.enter();
        let input_forms = input.input_forms();

        let Ok(computed_output_forms) = accept_entropy(
            &EntropyAcceptanceDeps {},
            EntropyAcceptanceParams {
                declaration: self.declaration.scoped_declaration(),
                plan_params: params.plan_params,
            },
            EntropyAcceptancePayload { input_forms },
        ) else {
            let duration_micros = elapsed_duration_micros(started_at);
            let allowed_bounds = self.declaration.allowed_draw_bounds();
            if !allowed_bounds.admits_draw_byte_length(params.plan_params.draw_byte_length)
                || !allowed_bounds.admits_draw_byte_length(input_forms.request.draw_byte_length())
            {
                emit_handle_scope_bound_reached_event(
                    duration_micros,
                    allowed_bounds,
                    params.plan_params.draw_byte_length,
                    input_forms.request,
                );
            }
            emit_receipt_form_refusal_event(duration_micros, member_id, input_forms.request);
            drop(span_guard);
            return Err(EntropyError::from_refusal_detail(EntropyRefusalParams {
                disposition: EntropyDisposition::ValueRefusal,
                detail: EntropyRefusalDetail::ReceiptFormRefusal {
                    expected_slot: EntropySlot::Request,
                },
            }));
        };

        let result = self.execute_accepted_request(input_forms, &input.request);
        let duration_micros = elapsed_duration_micros(started_at);
        match &result {
            Ok(_) => emit_draw_ok_event(
                duration_micros,
                member_id,
                input_forms.request,
                computed_output_forms.random_bytes,
            ),
            Err(error) => {
                emit_member_error_warn_event(
                    duration_micros,
                    member_id,
                    error,
                    input_forms.request,
                );
            }
        }
        drop(span_guard);
        result
    }
}

impl IEntropyPort for OsEntropyAdapter {
    fn invoke<'a>(
        &'a self,
        params: EntropyPortParams,
        payload: EntropyPortPayload,
    ) -> EntropyCallFuture<'a> {
        let outcome = self.evaluate_invoke(params, payload);
        Box::pin(ready(outcome))
    }
}
