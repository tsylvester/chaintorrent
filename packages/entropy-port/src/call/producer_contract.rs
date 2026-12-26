//! `test-support` producer contract runner [`run_entropy_producer_contract`] and secret-free error formatting for [`EntropyProducerContractErrorReturn`].

use std::future::ready;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};

use crate::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use crate::declaration::{
    EncodeEntropyRequestParams, EntropyDrawBounds, EntropyDrawFormDescriptor, EntropyDrawProduct,
    EntropyDrawView, EntropyInput, EntropyPlanParams, EntropyRequestFormDescriptor,
    EntropyRequestProduct, EntropyRequestView, build_seeded_entropy_request_form_samples,
};
use crate::port::{EntropyInvocationEnvelope, EntropyPortPayload};

use super::call_entropy;
use super::interface::{
    EntropyCallDeps, EntropyCallParams, EntropyContractParams, EntropyContractPayload,
    EntropyProducerContractErrorReturn, EntropyProducerContractFuture,
    EntropyProducerContractSuccessReturn, MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};
use super::interface_contract::{
    EncodedRequestProductsReturn, ProducerContractExecutionParams,
    ProducerContractExecutionPayload, ProducerDrawDiagnosticCheckReturn, RenderDrawDiagnosticsFn,
    RenderedDrawDiagnostics,
};

pub(super) fn collect_seeded_draw_widths(
    bounds: EntropyDrawBounds,
    seed: u64,
    interior_sample_count: usize,
) -> Vec<usize> {
    let raw_samples = build_seeded_entropy_request_form_samples(seed, interior_sample_count);
    let min_width = bounds.min_draw_byte_length();
    let max_width = bounds.max_draw_byte_length();
    let mut widths = Vec::with_capacity(interior_sample_count.saturating_add(2));
    widths.push(min_width);
    if max_width > min_width {
        widths.push(max_width);
    }
    if let Some(interior_lower) = min_width.checked_add(1)
        && interior_lower < max_width
        && let Some(span) = max_width.checked_sub(interior_lower)
        && span > 0
    {
        for (index, raw_product) in raw_samples.into_iter().skip(2).enumerate() {
            let raw_width = raw_product.form_descriptor().draw_byte_length();
            let selected_width = if raw_width >= interior_lower && raw_width < max_width {
                raw_width
            } else {
                let shifted = raw_width.wrapping_add(index);
                let offset = shifted.checked_rem(span).unwrap_or(0);
                interior_lower.checked_add(offset).unwrap_or(interior_lower)
            };
            widths.push(selected_width);
        }
    }
    widths
}

pub(super) fn encode_request_products(widths: &[usize]) -> EncodedRequestProductsReturn {
    let mut products = Vec::with_capacity(widths.len());
    for &draw_byte_length in widths {
        let product = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: EntropyRequestFormDescriptor::FreshDraw { draw_byte_length },
            view: EntropyRequestView { draw_byte_length },
        })?;
        products.push(product);
    }
    Ok(products)
}

pub(super) fn render_canonical_draw_diagnostics(
    product: &EntropyDrawProduct,
    view: &EntropyDrawView,
) -> RenderedDrawDiagnostics {
    RenderedDrawDiagnostics {
        product_debug: format!("{product:?}"),
        product_display: format!("{product}"),
        view_debug: format!("{view:?}"),
        view_display: format!("{view}"),
    }
}

fn check_canonical_draw_diagnostics(
    expected_form: EntropyDrawFormDescriptor,
    product: &EntropyDrawProduct,
    view: &EntropyDrawView,
    render_diagnostics: RenderDrawDiagnosticsFn,
) -> ProducerDrawDiagnosticCheckReturn {
    let expected_secret_form = expected_form.secret_form_descriptor();
    let actual_secret_form = view.random_bytes.form_descriptor();
    if actual_secret_form != expected_secret_form
        || actual_secret_form.material_kind() != SecretMaterialKind::EntropyDraw
        || actual_secret_form.custody_class() != SecretCustodyClass::MemoryOnly
        || view.random_bytes.expose_secret_bytes().len() != expected_form.draw_byte_length()
    {
        return Err(
            EntropyProducerContractErrorReturn::NonCanonicalDescriptorDiagnostic { expected_form },
        );
    }
    let rendered = render_diagnostics(product, view);
    let expected_product_debug =
        format!("EntropyDrawProduct {{ form_descriptor: {expected_form:?} }}");
    let expected_product_display = format!("EntropyDrawProduct({expected_form})");
    let expected_view_debug = format!(
        "EntropyDrawView {{ random_bytes: SecretWrapper {{ form_descriptor: {expected_secret_form:?} }} }}"
    );
    let expected_view_display = format!("EntropyDrawView({expected_secret_form})");
    if rendered.product_debug != expected_product_debug
        || rendered.product_display != expected_product_display
        || rendered.view_debug != expected_view_debug
        || rendered.view_display != expected_view_display
    {
        return Err(
            EntropyProducerContractErrorReturn::NonCanonicalDescriptorDiagnostic { expected_form },
        );
    }
    Ok(())
}

pub(super) fn execute_entropy_producer_contract<'a>(
    deps: &'a EntropyCallDeps,
    exec_params: ProducerContractExecutionParams,
    exec_payload: ProducerContractExecutionPayload,
) -> EntropyProducerContractFuture<'a> {
    Box::pin(async move {
        let params = exec_params.contract_params;
        let encoded_samples = encode_request_products(&exec_payload.sample_widths)
            .map_err(EntropyProducerContractErrorReturn::RequestSampleEncoding)?;
        let mut verified_sample_count: usize = 0;
        for request_product in encoded_samples {
            let draw_byte_length = request_product.form_descriptor().draw_byte_length();
            let input = EntropyInput {
                request: request_product,
            };
            let expected_output_forms = accept_entropy(
                &EntropyAcceptanceDeps,
                EntropyAcceptanceParams {
                    declaration: params.declaration,
                    plan_params: EntropyPlanParams { draw_byte_length },
                },
                EntropyAcceptancePayload {
                    input_forms: input.input_forms(),
                },
            )
            .map_err(EntropyProducerContractErrorReturn::UnexpectedCompositionRefusal)?;

            let output = call_entropy(
                deps,
                EntropyCallParams {
                    identifier: params.declaration.identifier(),
                    plan_params: EntropyPlanParams { draw_byte_length },
                },
                EntropyPortPayload {
                    idempotency_key: exec_payload.idempotency_key,
                    envelope: EntropyInvocationEnvelope::Fresh(input),
                },
            )
            .await
            .map_err(|error| EntropyProducerContractErrorReturn::CallInvocation {
                draw_byte_length,
                error,
            })?;

            let actual_output_forms = output.output_forms();
            if actual_output_forms != expected_output_forms {
                drop(output);
                return Err(EntropyProducerContractErrorReturn::OutputFormMismatch {
                    expected: expected_output_forms,
                    actual: actual_output_forms,
                });
            }

            let expected_form = expected_output_forms.random_bytes;
            let view = match output.random_bytes.decode_receipt(expected_form) {
                Ok(view) => view,
                Err(error) => {
                    drop(output);
                    return Err(EntropyProducerContractErrorReturn::DrawReceiptConformance {
                        expected_form,
                        error,
                    });
                }
            };

            if let Err(diagnostic_error) = check_canonical_draw_diagnostics(
                expected_form,
                &output.random_bytes,
                &view,
                exec_params.render_diagnostics,
            ) {
                drop(view);
                drop(output);
                return Err(diagnostic_error);
            }
            drop(view);
            drop(output);

            verified_sample_count = verified_sample_count.checked_add(1).ok_or(
                EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                    requested_count: params.interior_sample_count,
                    max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
                },
            )?;
        }
        Ok(EntropyProducerContractSuccessReturn {
            verified_sample_count,
        })
    })
}

/// Executes the reusable `entropy-port` producer contract runner over boundary and seeded interior `FreshDraw` samples through [`crate::acceptance::accept_entropy`], [`super::call_entropy`], and [`EntropyDrawProduct::decode_receipt`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v3, BRANCH-PRODUCER-CONTRACT-ALL-SAMPLES-VERIFIED, BRANCH-PRODUCER-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM
/// // Contract: run_entropy_producer_contract verifies emitted secret draw products across boundary and seeded interior widths and refuses interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.
/// // Arrange: a conformant IEntropyPort registered under Os in EntropyCallDeps, default EntropyContractParams (8 interior samples), oversized EntropyContractParams (65 interior samples), and default EntropyContractPayload.
/// // Act: poll run_entropy_producer_contract on the default params and on the oversized params.
/// // Assert: default params resolve to Ok(verified_sample_count: 10) and oversized params resolve to Err(InteriorSampleCountExceedsMaximum { requested_count: 65, max_count: 64 }).
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
/// };
/// use entropy_port::call::{
///     EntropyCallDepsOverrides, EntropyContractParamsOverrides,
///     EntropyContractPayloadOverrides, EntropyMemberMap, EntropyProducerContractErrorReturn,
///     EntropyProducerContractSuccessReturnOverrides,
///     MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT, build_entropy_call_deps,
///     build_entropy_contract_params, build_entropy_contract_payload,
///     build_entropy_producer_contract_success_return, run_entropy_producer_contract,
/// };
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParamsOverrides, EntropyDrawFormDescriptorOverrides,
///     EntropyDrawViewOverrides, EntropyIdentifier, EntropyOutputOverrides,
///     build_entropy_draw_form_descriptor, build_entropy_draw_product, build_entropy_draw_view,
///     build_entropy_output,
/// };
/// use entropy_port::port::{
///     EntropyCallFuture, EntropyPortParams, EntropyPortPayload, IEntropyPort,
/// };
///
/// struct ConformantProducerPort;
///
/// impl IEntropyPort for ConformantProducerPort {
///     fn invoke<'a>(
///         &'a self,
///         params: EntropyPortParams,
///         _payload: EntropyPortPayload,
///     ) -> EntropyCallFuture<'a> {
///         let width = params.plan_params.draw_byte_length;
///         let draw_form = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
///             draw_byte_length: Some(width),
///         });
///         let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
///             form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
///                 declared_byte_length: width,
///             }),
///             secret_bytes: Some(vec![0xA5_u8; width]),
///         });
///         let product = build_entropy_draw_product(EncodeEntropyDrawParamsOverrides {
///             form_descriptor: Some(draw_form),
///             view: Some(build_entropy_draw_view(EntropyDrawViewOverrides {
///                 random_bytes: Some(secret),
///             })),
///         });
///         Box::pin(std::future::ready(Ok(build_entropy_output(
///             EntropyOutputOverrides {
///                 random_bytes: Some(product),
///             },
///         ))))
///     }
/// }
///
/// // Arrange
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, Arc::new(ConformantProducerPort));
/// let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
/// let valid_params = build_entropy_contract_params(EntropyContractParamsOverrides::default());
/// let oversized_params = build_entropy_contract_params(EntropyContractParamsOverrides {
///     interior_sample_count: Some(MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.saturating_add(1)),
///     ..Default::default()
/// });
/// let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let mut ok_future = run_entropy_producer_contract(&deps, valid_params, payload);
/// let ok_poll = ok_future.as_mut().poll(&mut cx);
/// let mut err_future = run_entropy_producer_contract(&deps, oversized_params, payload);
/// let err_poll = err_future.as_mut().poll(&mut cx);
///
/// // Assert
/// assert_eq!(
///     ok_poll,
///     Poll::Ready(Ok(build_entropy_producer_contract_success_return(
///         EntropyProducerContractSuccessReturnOverrides::default()
///     )))
/// );
/// assert_eq!(
///     err_poll,
///     Poll::Ready(Err(
///         EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
///             requested_count: 65,
///             max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
///         }
///     ))
/// );
/// ```
#[must_use]
pub fn run_entropy_producer_contract<'a>(
    deps: &'a EntropyCallDeps,
    params: EntropyContractParams,
    payload: EntropyContractPayload,
) -> EntropyProducerContractFuture<'a> {
    if params.interior_sample_count > MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT {
        return Box::pin(ready(Err(
            EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: params.interior_sample_count,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            },
        )));
    }
    let sample_widths = collect_seeded_draw_widths(
        params.declaration.draw_bounds(),
        params.seed,
        params.interior_sample_count,
    );
    execute_entropy_producer_contract(
        deps,
        ProducerContractExecutionParams {
            contract_params: params,
            render_diagnostics: render_canonical_draw_diagnostics,
        },
        ProducerContractExecutionPayload {
            idempotency_key: payload.idempotency_key,
            sample_widths,
        },
    )
}

impl std::fmt::Display for EntropyProducerContractErrorReturn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InteriorSampleCountExceedsMaximum {
                requested_count,
                max_count,
            } => write!(
                f,
                "entropy producer contract interior sample count {requested_count} exceeds maximum {max_count}"
            ),
            Self::RequestSampleEncoding(inner) => write!(
                f,
                "entropy producer contract request sample encoding failed: {inner}"
            ),
            Self::UnexpectedCompositionRefusal(inner) => write!(
                f,
                "entropy producer contract encountered unexpected composition refusal: {inner}"
            ),
            Self::CallInvocation {
                draw_byte_length,
                error,
            } => write!(
                f,
                "entropy producer contract call invocation failed at draw width {draw_byte_length}B: {error}"
            ),
            Self::OutputFormMismatch { expected, actual } => write!(
                f,
                "entropy producer contract output form {} disagreed with expected {}",
                actual.random_bytes, expected.random_bytes
            ),
            Self::DrawReceiptConformance {
                expected_form,
                error,
            } => write!(
                f,
                "entropy producer contract draw receipt conformance failed for {expected_form}: {error}"
            ),
            Self::NonCanonicalDescriptorDiagnostic { expected_form } => write!(
                f,
                "entropy producer contract non-canonical descriptor or diagnostic output for {expected_form}"
            ),
        }
    }
}

impl std::error::Error for EntropyProducerContractErrorReturn {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RequestSampleEncoding(inner) => Some(inner),
            Self::UnexpectedCompositionRefusal(inner) => Some(inner),
            Self::CallInvocation { error, .. } => Some(error),
            Self::DrawReceiptConformance { error, .. } => Some(error),
            Self::InteriorSampleCountExceedsMaximum { .. }
            | Self::OutputFormMismatch { .. }
            | Self::NonCanonicalDescriptorDiagnostic { .. } => None,
        }
    }
}
