//! Private `#[cfg(test)]` configurable [`IIngestPort`] test double shared across `call` unit tests.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::{
    SingleUseWrapper, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};

use crate::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, IngestReceivedSlotForm, admit_ingest_composition,
};
use crate::declaration::{
    AdmitFetchedTarballParamsOverrides, BindEscrowProvenanceParams, DecodeEscrowProvenanceParams,
    DecodeReleaseAttestationParams, DecodeUpstreamTarballParams, EscrowProvenanceView,
    EvaluateAttestationParams, IngestDeclarationError, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParamsOverrides, IngestTransientFailureKind,
    ReleaseAttestationView, UpstreamTarballView, build_admit_fetched_tarball_params,
    build_ingest_member_declaration,
};
use crate::error::{
    IngestError, IngestFailedCapability, IngestRecoveryAction, PreEffectIngestDisposition,
    PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams, SyntheticIngestMemberError,
};
use crate::port::{
    IIngestPort, IngestCallFuture, IngestInput, IngestInputFormDescriptor, IngestOutput,
    IngestPortParams, IngestPortPayload, PortValidationIntoIngestErrorParams,
    ValidateIngestInvocationParams,
};

use super::test_harness_outputs::{
    build_aligned_placeholder_output, build_corrupt_output, build_provenance_mismatch_output,
    build_wrong_form_output,
};

const TEST_TARBALL_BYTES: &[u8] = b"\x1f\x8b\x08\x00ingest-port-call-test-tarball-payload";
const MAX_POLL_STEPS: usize = 8;

/// Polls a `Send` future synchronously with a bounded step cap and zero real-time waits.
pub(super) fn poll_send_future<F: Future + Send>(fut: F) -> Result<F::Output, String> {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&fut);
    let mut pinned = Box::pin(fut);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..MAX_POLL_STEPS {
        if let Poll::Ready(output) = Pin::as_mut(&mut pinned).poll(&mut cx) {
            return Ok(output);
        }
    }
    Err("future did not resolve within bounded poll steps".to_owned())
}

pub(super) fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct YieldOnce {
    yielded: bool,
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Fault injection modes for [`TestIngestPort`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum TestPortFault {
    None,
    YieldOnceThenSucceed,
    ReturnOpaqueMemberError {
        detail_code: u16,
        include_single_use: bool,
    },
    ReturnTransientExhausted,
    ReturnTarballBoundViolation,
    EmitWrongOutputForm,
    EmitCorruptOutputBytes,
    EmitProvenanceMismatch,
    AdmitUnacceptedDescriptor,
    AdmitDisallowedScope(IdempotencyScopeKind),
    AdmitOutOfBoundsPlan,
    AdmitMalformedInput,
    WrongMalformedDisposition,
}

/// Private configurable [`IIngestPort`] test double (never exposed publicly or in `mock.rs`).
pub(super) struct TestIngestPort {
    declaration: IngestMemberDeclaration,
    fault: TestPortFault,
    invoke_count: AtomicUsize,
}

impl TestIngestPort {
    pub(super) fn new(declaration: IngestMemberDeclaration, fault: TestPortFault) -> Self {
        Self {
            declaration,
            fault,
            invoke_count: AtomicUsize::new(0),
        }
    }

    pub(super) fn default_conformant() -> Self {
        Self::new(
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            ),
            TestPortFault::None,
        )
    }

    pub(super) fn invoke_count(&self) -> usize {
        self.invoke_count.load(Ordering::SeqCst)
    }
}

fn to_received_slot_form(form: IngestInputFormDescriptor) -> IngestReceivedSlotForm {
    match form {
        IngestInputFormDescriptor::TarballFetch(d) => IngestReceivedSlotForm::TarballFetch(d),
        IngestInputFormDescriptor::AttestationQuery(d) => {
            IngestReceivedSlotForm::AttestationQuery(d)
        }
        IngestInputFormDescriptor::EscrowBinding(d) => IngestReceivedSlotForm::EscrowBinding(d),
    }
}

fn build_conformant_output(
    params: IngestPortParams,
    payload: &IngestPortPayload,
) -> Result<IngestOutput, IngestError> {
    let plan = params.plan_params;
    let map_decl_err = |error: IngestDeclarationError| {
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: plan.source_id,
            operation_kind: plan.operation_kind,
            stage_idempotency_key: Some(payload.stage_idempotency_key),
            detail: RecoverableIngestRefusalDetail::DeclarationOrProductValidation { error },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    };
    match (payload.envelope.input(), params.expected_input_form()) {
        (
            IngestInput::TarballFetchRequest(product),
            IngestInputFormDescriptor::TarballFetch(accepted_form),
        ) => {
            let decoded = product
                .decode_receipt(DecodeUpstreamTarballParams { accepted_form })
                .map_err(map_decl_err)?;
            let UpstreamTarballView::FetchRequest(request) = decoded else {
                return Err(map_decl_err(IngestDeclarationError::ViewDoesNotMatchForm));
            };
            let mut admit_overrides = AdmitFetchedTarballParamsOverrides {
                source_id: Some(plan.source_id),
                namespace: Some(plan.namespace),
                tarball_ceiling: Some(plan.tarball_ceiling),
                ..AdmitFetchedTarballParamsOverrides::default()
            };
            if let Some(expected) = request.expected_lockfile_integrity {
                admit_overrides.computed_integrity = Some(expected);
            }
            let admit_params =
                build_admit_fetched_tarball_params(TEST_TARBALL_BYTES, admit_overrides);
            let verified = request
                .admit_fetched_tarball(admit_params)
                .map_err(map_decl_err)?;
            Ok(IngestOutput::VerifiedUpstreamTarball(verified))
        }
        (
            IngestInput::AttestationVerificationQuery(product),
            IngestInputFormDescriptor::AttestationQuery(accepted_form),
        ) => {
            let decoded = product
                .decode_receipt(DecodeReleaseAttestationParams { accepted_form })
                .map_err(map_decl_err)?;
            let ReleaseAttestationView::VerificationQuery(query) = decoded else {
                return Err(map_decl_err(IngestDeclarationError::ViewDoesNotMatchForm));
            };
            let validated = query
                .evaluate_attestation(EvaluateAttestationParams {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    scheme_policy: plan.scheme_policy,
                })
                .map_err(map_decl_err)?;
            Ok(IngestOutput::ValidatedReleaseAttestation(validated))
        }
        (
            IngestInput::EscrowProvenanceBindingInput(product),
            IngestInputFormDescriptor::EscrowBinding(accepted_form),
        ) => {
            let decoded = product
                .decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
                .map_err(map_decl_err)?;
            let EscrowProvenanceView::BindingInput(input_view) = decoded else {
                return Err(map_decl_err(IngestDeclarationError::ViewDoesNotMatchForm));
            };
            let record = input_view
                .bind_escrow_provenance(BindEscrowProvenanceParams {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    scheme_policy: plan.scheme_policy,
                })
                .map_err(map_decl_err)?;
            Ok(IngestOutput::EscrowProvenanceRecord(record))
        }
        (
            IngestInput::TarballFetchRequest(_)
            | IngestInput::AttestationVerificationQuery(_)
            | IngestInput::EscrowProvenanceBindingInput(_),
            IngestInputFormDescriptor::TarballFetch(_)
            | IngestInputFormDescriptor::AttestationQuery(_)
            | IngestInputFormDescriptor::EscrowBinding(_),
        ) => Err(map_decl_err(IngestDeclarationError::FormDescriptorMismatch)),
    }
}

impl IIngestPort for TestIngestPort {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        self.invoke_count.fetch_add(1, Ordering::SeqCst);
        let declaration = self.declaration.clone();
        let fault = self.fault;
        Box::pin(async move {
            match fault {
                TestPortFault::YieldOnceThenSucceed => {
                    YieldOnce { yielded: false }.await;
                }
                TestPortFault::ReturnOpaqueMemberError {
                    detail_code,
                    include_single_use,
                } => {
                    let mut single_use = BTreeMap::new();
                    if include_single_use {
                        let wrapper: SingleUseWrapper = build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides::default(),
                        );
                        single_use.insert(payload.envelope.input_slot(), wrapper);
                    }
                    return Err(IngestError::from_pre_effect_member_source(
                        PreEffectMemberIngestErrorParams {
                            source_id: params.source_id(),
                            operation_kind: params.operation_kind(),
                            stage_idempotency_key: Some(payload.stage_idempotency_key),
                            disposition: PreEffectIngestDisposition::PreEffectFailure,
                            failed_capability: IngestFailedCapability::UpstreamTransport,
                            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
                            member_source: Box::new(SyntheticIngestMemberError {
                                failed_operation: params.operation_kind(),
                                detail_code,
                            }),
                            unconsumed_single_use_inputs: single_use,
                        },
                    ));
                }
                TestPortFault::ReturnTransientExhausted => {
                    return Err(IngestError::from_recoverable_refusal(
                        RecoverableRefusalIngestErrorParams {
                            source_id: params.source_id(),
                            operation_kind: params.operation_kind(),
                            stage_idempotency_key: Some(payload.stage_idempotency_key),
                            detail: RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                                last_failure: IngestTransientFailureKind::ConnectTimeout,
                                attempts_made: params.plan_params.call_budget.max_attempts(),
                                budget: params.plan_params.call_budget,
                            },
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        },
                    ));
                }
                TestPortFault::ReturnTarballBoundViolation => {
                    return Err(IngestError::from_recoverable_refusal(
                        RecoverableRefusalIngestErrorParams {
                            source_id: params.source_id(),
                            operation_kind: params.operation_kind(),
                            stage_idempotency_key: Some(payload.stage_idempotency_key),
                            detail: RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                                actual_bytes: u64::from(
                                    params.plan_params.tarball_ceiling.max_bytes(),
                                )
                                .saturating_add(1),
                                declared_content_length: None,
                                ceiling: params.plan_params.tarball_ceiling,
                            },
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        },
                    ));
                }
                TestPortFault::AdmitDisallowedScope(scope)
                    if payload.stage_idempotency_key.scope_kind() == scope =>
                {
                    return Ok(build_aligned_placeholder_output(params));
                }
                TestPortFault::AdmitUnacceptedDescriptor => {
                    if payload
                        .validate_invocation(ValidateIngestInvocationParams {
                            declaration: &declaration,
                            port_params: params,
                        })
                        .is_err()
                        || !declaration
                            .admitted_scheme_policies()
                            .contains(&params.plan_params.scheme_policy)
                    {
                        return Ok(build_aligned_placeholder_output(params));
                    }
                }
                TestPortFault::AdmitOutOfBoundsPlan => {
                    let ceiling = params.plan_params.tarball_ceiling;
                    let budget = params.plan_params.call_budget;
                    let out_of_bounds = ceiling < declaration.min_tarball_ceiling()
                        || ceiling > declaration.max_tarball_ceiling()
                        || budget.deadline_millis() < declaration.min_deadline_millis()
                        || budget.deadline_millis() > declaration.max_deadline_millis()
                        || budget.max_attempts() > declaration.max_retry_attempts();
                    if out_of_bounds {
                        return Ok(build_aligned_placeholder_output(params));
                    }
                }
                TestPortFault::None
                | TestPortFault::EmitWrongOutputForm
                | TestPortFault::EmitCorruptOutputBytes
                | TestPortFault::EmitProvenanceMismatch
                | TestPortFault::AdmitDisallowedScope(_)
                | TestPortFault::AdmitMalformedInput
                | TestPortFault::WrongMalformedDisposition => {}
            }

            if let Err(val_err) = payload.validate_invocation(ValidateIngestInvocationParams {
                declaration: &declaration,
                port_params: params,
            }) {
                return Err(
                    val_err.into_ingest_error(PortValidationIntoIngestErrorParams {
                        source_id: params.source_id(),
                        operation_kind: params.operation_kind(),
                        stage_idempotency_key: Some(payload.stage_idempotency_key),
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    }),
                );
            }

            let acceptance = admit_ingest_composition(
                &IngestAcceptanceDeps {},
                IngestAcceptanceParams {
                    declaration: declaration.clone(),
                    plan_params: params.plan_params,
                },
                IngestAcceptancePayload {
                    input_forms: IngestAcceptanceInputForms::ActiveSlot(to_received_slot_form(
                        payload.envelope.input().form_descriptor(),
                    )),
                    plaintext_disclosure_mode:
                        protocol_products::merkle_commitment::PlaintextRootDisclosureMode::Public,
                    presented_single_use_slots: BTreeMap::new(),
                    presented_secret_slots: BTreeMap::new(),
                    execution_key: Some(payload.stage_idempotency_key),
                    required_attestation_schemes: BTreeSet::new(),
                },
            );
            if acceptance.is_err() {
                return Err(IngestError::from_recoverable_refusal(
                    RecoverableRefusalIngestErrorParams {
                        source_id: params.source_id(),
                        operation_kind: params.operation_kind(),
                        stage_idempotency_key: Some(payload.stage_idempotency_key),
                        detail: RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                            error: IngestDeclarationError::FormDescriptorMismatch,
                        },
                        unconsumed_single_use_inputs: BTreeMap::new(),
                    },
                ));
            }

            match build_conformant_output(params, &payload) {
                Ok(output) => match fault {
                    TestPortFault::EmitWrongOutputForm => Ok(build_wrong_form_output(params)),
                    TestPortFault::EmitCorruptOutputBytes => Ok(build_corrupt_output(params)),
                    TestPortFault::EmitProvenanceMismatch => {
                        Ok(build_provenance_mismatch_output(params))
                    }
                    TestPortFault::None
                    | TestPortFault::YieldOnceThenSucceed
                    | TestPortFault::ReturnOpaqueMemberError { .. }
                    | TestPortFault::ReturnTransientExhausted
                    | TestPortFault::ReturnTarballBoundViolation
                    | TestPortFault::AdmitUnacceptedDescriptor
                    | TestPortFault::AdmitDisallowedScope(_)
                    | TestPortFault::AdmitOutOfBoundsPlan
                    | TestPortFault::AdmitMalformedInput
                    | TestPortFault::WrongMalformedDisposition => Ok(output),
                },
                Err(decode_err) => match fault {
                    TestPortFault::AdmitMalformedInput => {
                        Ok(build_aligned_placeholder_output(params))
                    }
                    TestPortFault::WrongMalformedDisposition => {
                        Err(IngestError::from_pre_effect_member_source(
                            PreEffectMemberIngestErrorParams {
                                source_id: params.source_id(),
                                operation_kind: params.operation_kind(),
                                stage_idempotency_key: Some(payload.stage_idempotency_key),
                                disposition: PreEffectIngestDisposition::PreEffectFailure,
                                failed_capability: IngestFailedCapability::ReceiptValidation,
                                recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
                                member_source: Box::new(SyntheticIngestMemberError {
                                    failed_operation: params.operation_kind(),
                                    detail_code: 901,
                                }),
                                unconsumed_single_use_inputs: BTreeMap::new(),
                            },
                        ))
                    }
                    TestPortFault::None
                    | TestPortFault::YieldOnceThenSucceed
                    | TestPortFault::ReturnOpaqueMemberError { .. }
                    | TestPortFault::ReturnTransientExhausted
                    | TestPortFault::ReturnTarballBoundViolation
                    | TestPortFault::EmitWrongOutputForm
                    | TestPortFault::EmitCorruptOutputBytes
                    | TestPortFault::EmitProvenanceMismatch
                    | TestPortFault::AdmitUnacceptedDescriptor
                    | TestPortFault::AdmitDisallowedScope(_)
                    | TestPortFault::AdmitOutOfBoundsPlan => Err(decode_err),
                },
            }
        })
    }
}
