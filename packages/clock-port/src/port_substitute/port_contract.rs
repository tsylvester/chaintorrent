//! Secret-free `Debug`, `Display`, `std::error::Error`, and four-slot [`run_clock_port_contract`] runner for [`super`].

use std::error::Error;
use std::fmt;

use crate::declaration::{
    ClockRequestForm, generate_malformed_clock_request_products,
    generate_valid_clock_request_products,
};

use super::interface::{
    ClockFaultProbeMode, ClockPortContractDeps, ClockPortContractFuture, ClockPortContractParams,
    ClockPortContractPayload, ClockPortContractReport, ClockPortContractViolation,
};
use super::port_contract_probes::PortContractContext;
use super::port_contract_synthesis::synthesize_valid_requests;

fn format_request_form(form: ClockRequestForm) -> String {
    let op_name = form.operation_kind().name();
    match form {
        ClockRequestForm::WallClockSample | ClockRequestForm::MonotonicSample => op_name.to_owned(),
        ClockRequestForm::FreshnessWindowCheck(bounds) => {
            match bounds.stricter_local_cap_millis() {
                Some(cap) => format!(
                    "{op_name}(declared_window_millis={}, stricter_local_cap_millis={cap})",
                    bounds.declared_window_millis()
                ),
                None => format!(
                    "{op_name}(declared_window_millis={}, stricter_local_cap_millis=none)",
                    bounds.declared_window_millis()
                ),
            }
        }
        ClockRequestForm::RetryBackoffWait(bounds) => format!(
            "{op_name}(base_delay_millis={}, max_ceiling_millis={}, max_attempts={})",
            bounds.base_delay_millis(),
            bounds.max_ceiling_millis(),
            bounds.max_attempts()
        ),
    }
}

impl fmt::Debug for ClockPortContractDeps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClockPortContractDeps")
            .field("call_deps", &self.call_deps)
            .field(
                "has_pre_effect_fault_port",
                &self.pre_effect_fault_port.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ClockPortContractViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnwiredTargetIdentifier { identifier } => write!(
                f,
                "clock port contract violation: target member {} is not wired in CallClockDeps",
                identifier.name()
            ),
            Self::MissingRequiredFaultProbe => write!(
                f,
                "clock port contract violation: mandatory fault_probe_mode requires Some(pre_effect_fault_port)"
            ),
            Self::IdempotencyPrimitives { source } => write!(
                f,
                "clock port contract violation: child idempotency key derivation failed: {source}"
            ),
            Self::PositiveInvocationFailed { form, error } => write!(
                f,
                "clock port contract violation: valid invocation for {} failed: {error}",
                format_request_form(*form)
            ),
            Self::ClockDeclaration { source } => write!(
                f,
                "clock port contract violation: clock product encoding or receipt decode failed: {source}"
            ),
            Self::ReceiptRefusalViolated { attempted_form } => write!(
                f,
                "clock port contract violation: receipt-before-decode refusal failed for {}",
                format_request_form(*attempted_form)
            ),
            Self::MalformedInputMisclassified {
                accepted_form,
                observed_disposition,
            } => match observed_disposition {
                Some(disposition) => write!(
                    f,
                    "clock port contract violation: malformed request under {} misclassified with disposition {}",
                    format_request_form(*accepted_form),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "clock port contract violation: malformed request under {} succeeded instead of refusing",
                    format_request_form(*accepted_form)
                ),
            },
            Self::MonotonicRegressionObserved {
                previous_millis,
                observed_millis,
            } => write!(
                f,
                "clock port contract violation: monotonic reading regressed from {previous_millis} ms to {observed_millis} ms"
            ),
            Self::FreshnessTransitionViolated {
                bounds,
                expected_verdict,
                observed_verdict,
            } => write!(
                f,
                "clock port contract violation: {} expected verdict {} but observed {}",
                format_request_form(ClockRequestForm::FreshnessWindowCheck(*bounds)),
                expected_verdict.name(),
                observed_verdict.name()
            ),
            Self::RetryWaitAccountingViolated {
                bounds,
                expected_wait_millis,
                observed_wait_millis,
            } => write!(
                f,
                "clock port contract violation: {} expected waited_millis {expected_wait_millis} ms but observed {observed_wait_millis} ms",
                format_request_form(ClockRequestForm::RetryBackoffWait(*bounds))
            ),
            Self::OuterEdgeFaultMisclassified {
                form,
                observed_disposition,
            } => match observed_disposition {
                Some(disposition) => write!(
                    f,
                    "clock port contract violation: outer-edge fault probe for {} misclassified with disposition {}",
                    format_request_form(*form),
                    disposition.name()
                ),
                None => write!(
                    f,
                    "clock port contract violation: outer-edge fault probe for {} succeeded instead of failing pre-effect",
                    format_request_form(*form)
                ),
            },
        }
    }
}

impl Error for ClockPortContractViolation {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdempotencyPrimitives { source } => Some(source),
            Self::PositiveInvocationFailed { error, .. } => Some(error),
            Self::ClockDeclaration { source } => Some(source),
            Self::UnwiredTargetIdentifier { .. }
            | Self::MissingRequiredFaultProbe
            | Self::ReceiptRefusalViolated { .. }
            | Self::MalformedInputMisclassified { .. }
            | Self::MonotonicRegressionObserved { .. }
            | Self::FreshnessTransitionViolated { .. }
            | Self::RetryWaitAccountingViolated { .. }
            | Self::OuterEdgeFaultMisclassified { .. } => None,
        }
    }
}

/// Executes the reusable four-slot [`crate::port::IClockPort`] port-contract verification runner over [`ClockPortContractDeps`].
///
/// # Examples
///
/// ```
/// // Covers: XA-06@v3, XA-10@v3, BRANCH-PORT-CONTRACT-VERIFIED@v2
/// // Contract: run_clock_port_contract verifies all four clock forms, receipt refusals, malformed-input refusals, freshness and retry transitions, and outer-edge PreEffectFailure classification on ClockPortSubstitute.
/// // Arrange: default ClockPortContractDeps, ClockPortContractParams with 1 seeded sample per form, and default ClockPortContractPayload.
/// // Act: invoke run_clock_port_contract and poll the returned ClockPortContractFuture with Waker::noop().
/// // Assert: resolves to Ok(report) for ClockIdentifier::OsClock with verified_form_count 4, fault_probe_check_count 4, and positive sample, refusal, and transition counts.
/// use std::num::NonZeroUsize;
/// use std::task::{Context, Poll, Waker};
/// use clock_port::declaration::ClockIdentifier;
/// use clock_port::port_substitute::{
///     ClockPortContractDepsOverrides, ClockPortContractParamsOverrides,
///     ClockPortContractPayloadOverrides, build_clock_port_contract_deps,
///     build_clock_port_contract_params, build_clock_port_contract_payload,
///     run_clock_port_contract,
/// };
///
/// // Arrange
/// let deps = build_clock_port_contract_deps(ClockPortContractDepsOverrides::default());
/// let params = build_clock_port_contract_params(ClockPortContractParamsOverrides {
///     sample_count_per_form: Some(NonZeroUsize::MIN),
///     ..ClockPortContractParamsOverrides::default()
/// });
/// let payload = build_clock_port_contract_payload(ClockPortContractPayloadOverrides::default());
/// let mut context = Context::from_waker(Waker::noop());
///
/// // Act
/// let mut future = run_clock_port_contract(&deps, params, payload);
/// let polled = future.as_mut().poll(&mut context);
///
/// // Assert
/// let report = match polled {
///     Poll::Ready(Ok(report)) => Some(report),
///     Poll::Ready(Err(_)) | Poll::Pending => None,
/// };
/// assert!(report.is_some());
/// if let Some(verified) = report {
///     assert_eq!(verified.verified_member, ClockIdentifier::OsClock);
///     assert_eq!(verified.verified_form_count, 4_usize);
///     assert!(verified.positive_sample_count > 0_usize);
///     assert!(verified.refusal_check_count > 0_usize);
///     assert!(verified.state_transition_check_count > 0_usize);
///     assert_eq!(verified.fault_probe_check_count, 4_usize);
/// }
/// ```
pub fn run_clock_port_contract<'a>(
    deps: &'a ClockPortContractDeps,
    params: ClockPortContractParams,
    payload: ClockPortContractPayload,
) -> ClockPortContractFuture<'a> {
    Box::pin(async move {
        let Some(wired_member) = deps.call_deps.members.get(&params.identifier) else {
            return Err(ClockPortContractViolation::UnwiredTargetIdentifier {
                identifier: params.identifier,
            });
        };
        if params.fault_probe_mode == ClockFaultProbeMode::Mandatory
            && deps.pre_effect_fault_port.is_none()
        {
            return Err(ClockPortContractViolation::MissingRequiredFaultProbe);
        }

        let mut context = PortContractContext {
            call_deps: &deps.call_deps,
            wired_member,
            identifier: params.identifier,
            base_key: payload.base_idempotency_key,
            sample_key_issued_at_unix_millis: payload.sample_key_issued_at_unix_millis,
            key_step: 0_usize,
            positive_sample_count: 0_usize,
            refusal_check_count: 0_usize,
            state_transition_check_count: 0_usize,
            fault_probe_check_count: 0_usize,
        };
        let _ = context.next_key()?;

        let base_valid = generate_valid_clock_request_products(params.deterministic_seed);
        let base_malformed = generate_malformed_clock_request_products(params.deterministic_seed);
        let declared_forms: Vec<ClockRequestForm> = wired_member
            .declaration
            .accepted_request_forms()
            .iter()
            .copied()
            .collect();
        let mut verified_form_count = 0_usize;

        for (form_index, &accepted_form) in declared_forms.iter().enumerate() {
            let valid_samples = synthesize_valid_requests(
                accepted_form,
                params.sample_count_per_form,
                params.deterministic_seed,
                form_index,
                &base_valid,
            )?;
            context
                .verify_positive_form(accepted_form, &valid_samples)
                .await?;
            verified_form_count = verified_form_count.saturating_add(1_usize);
        }

        context.verify_descriptor_and_envelope_refusals().await?;
        context.verify_malformed_inputs(&base_malformed).await?;
        context.verify_state_transitions().await?;

        if let Some(ref fault_port) = deps.pre_effect_fault_port {
            context
                .verify_outer_edge_fault_port(fault_port.as_ref())
                .await?;
        }

        Ok(ClockPortContractReport {
            verified_member: params.identifier,
            verified_form_count,
            positive_sample_count: context.positive_sample_count,
            refusal_check_count: context.refusal_check_count,
            state_transition_check_count: context.state_transition_check_count,
            fault_probe_check_count: context.fault_probe_check_count,
        })
    })
}
