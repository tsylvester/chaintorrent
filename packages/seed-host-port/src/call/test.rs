//! Unit tests for [`super::call_seed_host`] and [`super::SeedHostCallDeps`], [`super::SeedHostCallParams`], and [`super::SeedHostCallPayload`] bundles.

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};

use crate::declaration::{
    SeedHostCapacitySnapshotOverrides, SeedHostIdentifier, SeedHostInputOverrides,
    SeedHostInvocationEnvelope, SeedHostOperationKind, SeedHostOperationPayload, SeedHostOutput,
    SeedHostOutputOverrides, SeedHostOutputPayload, SeedHostPinCustodyRequestOverrides,
    SeedHostPlanParamsOverrides, SeedHostSingleUseTicket, SeedHostSingleUseTicketOverrides,
    SeedHostSingleUseTicketPayload, build_seed_host_capacity_snapshot, build_seed_host_input,
    build_seed_host_output, build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SeedHostDisposition, SeedHostError, SeedHostErrorCause, SeedHostErrorOverrides,
    SeedHostRefusalDetail, build_seed_host_error,
};
use crate::port::{
    ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortParamsOverrides,
    SeedHostPortPayload, SeedHostPortPayloadOverrides, build_seed_host_port_params,
    build_seed_host_port_payload,
};

use super::{
    SeedHostCallDepsOverrides, SeedHostCallParamsOverrides, SeedHostCallPayloadOverrides,
    SeedHostMemberHandle, build_seed_host_call_deps, build_seed_host_call_params,
    build_seed_host_call_payload, call_seed_host,
};

pub(super) fn poll_ready<F: Future + ?Sized>(mut future: Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let ready = match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready.expect("synchronous test future must settle immediately")
}

struct RecordedPortInvocation {
    params: SeedHostPortParams,
    payload: SeedHostPortPayload,
}

pub(super) struct RecordingSuccessPort {
    output: SeedHostOutput,
    call_count: AtomicUsize,
    recorded: Mutex<Vec<RecordedPortInvocation>>,
}

impl RecordingSuccessPort {
    pub(super) fn new(output: SeedHostOutput) -> Self {
        Self {
            output,
            call_count: AtomicUsize::new(0),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.call_count.load(Ordering::SeqCst)
    }

    fn take_recorded(&self) -> Vec<RecordedPortInvocation> {
        let mut guard = self.recorded.lock().expect("recording mutex unpoisoned");
        std::mem::take(&mut *guard)
    }
}

impl ISeedHostPort for RecordingSuccessPort {
    fn invoke<'a>(
        &'a self,
        params: SeedHostPortParams,
        payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        {
            let mut guard = self.recorded.lock().expect("recording mutex unpoisoned");
            guard.push(RecordedPortInvocation { params, payload });
        }
        let output = self.output.clone();
        Box::pin(async move { Ok(output) })
    }
}

struct UnselectedMemberCase {
    name: &'static str,
    envelope: SeedHostInvocationEnvelope,
    expected_ticket: Option<SeedHostSingleUseTicket>,
    expected_error: SeedHostError,
}

struct UnselectedMemberOutcome {
    case_name: &'static str,
    actual_error: SeedHostError,
    expected_ticket: Option<SeedHostSingleUseTicket>,
    expected_error: SeedHostError,
}

/// Covers: SW-03@v4, BRANCH-CALL-UNSELECTED-MEMBER-REFUSED@v3
/// Contract: when params.identifier is absent from deps.members, call_seed_host refuses dispatch prior to any port invocation, constructs ValueRefusal UnselectedIdentifier infallibly via SeedHostError::new, and recovers any unconsumed SeedHostSingleUseTicket intact by move.
/// Arrange: SeedHostCallDeps registering only Owned alongside a 4-row unselected Rqbit table (Fresh with DeploymentAllocation ticket containing sentinel ASCII bytes, Fresh with PresenceConfirmation ticket containing sentinel ASCII bytes, Fresh without ticket, and ResumeByKey).
/// Act: invoke call_seed_host for each row and extract into_unconsumed_single_use_ticket.
/// Assert: the registered Owned port receives 0 calls, every outcome equals the whole expected UnselectedIdentifier SeedHostError, and every handed ticket is recovered intact by constant-time PartialEq.
#[test]
fn call_seed_host_refuses_unselected_member_and_recovers_single_use_ticket_by_move() {
    // Arrange
    let sentinel_dep_bytes = [0x6B_u8; BYTES64_IDENTIFIER_BYTES];
    let sentinel_nonce_ascii = *b"NONCE_TICKET_SENTINEL_32_BYTES!!";
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: sentinel_nonce_ascii.len(),
    };
    let dep_ticket_submitted =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(sentinel_dep_bytes),
                    })),
                }),
            )),
        });
    let dep_ticket_expected = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
            build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                    bytes: Some(sentinel_dep_bytes),
                })),
            }),
        )),
    });
    let dep_ticket_for_error =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::DeploymentAllocation(
                build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
                    form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some(sentinel_dep_bytes),
                    })),
                }),
            )),
        });
    let nonce_ticket_submitted =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(sentinel_nonce_ascii.to_vec())),
                }),
            )),
        });
    let nonce_ticket_expected =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(sentinel_nonce_ascii.to_vec())),
                }),
            )),
        });
    let nonce_ticket_for_error =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(nonce_form),
                    material: Some(SingleUseMaterial::Public(sentinel_nonce_ascii.to_vec())),
                }),
            )),
        });
    let owned_recorder = Arc::new(RecordingSuccessPort::new(build_seed_host_output(
        SeedHostOutputOverrides::default(),
    )));
    let owned_handle: SeedHostMemberHandle = owned_recorder.clone();
    let deps = build_seed_host_call_deps(
        BTreeMap::from([(SeedHostIdentifier::Owned, owned_handle)]),
        SeedHostCallDepsOverrides,
    );
    let cases = [
        UnselectedMemberCase {
            name: "fresh_with_deployment_allocation_ticket",
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            deployment_id: Some(None),
                            single_use_ticket: Some(Some(dep_ticket_submitted)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
            expected_ticket: Some(dep_ticket_expected),
            expected_error: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::ValueRefusal),
                member_id: Some(None),
                operation: Some(Some(SeedHostOperationKind::PinCustody)),
                cause: Some(SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::UnselectedIdentifier {
                        identifier: SeedHostIdentifier::Rqbit,
                    },
                )),
                unconsumed_single_use_ticket: Some(Some(dep_ticket_for_error)),
            }),
        },
        UnselectedMemberCase {
            name: "fresh_with_presence_confirmation_ticket",
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides {
                    payload: Some(SeedHostOperationPayload::PinCustody(
                        build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                            single_use_ticket: Some(Some(nonce_ticket_submitted)),
                            ..Default::default()
                        }),
                    )),
                },
            )),
            expected_ticket: Some(nonce_ticket_expected),
            expected_error: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::ValueRefusal),
                member_id: Some(None),
                operation: Some(Some(SeedHostOperationKind::PinCustody)),
                cause: Some(SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::UnselectedIdentifier {
                        identifier: SeedHostIdentifier::Rqbit,
                    },
                )),
                unconsumed_single_use_ticket: Some(Some(nonce_ticket_for_error)),
            }),
        },
        UnselectedMemberCase {
            name: "fresh_without_ticket",
            envelope: SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                SeedHostInputOverrides::default(),
            )),
            expected_ticket: None,
            expected_error: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::ValueRefusal),
                member_id: Some(None),
                operation: Some(Some(SeedHostOperationKind::PinCustody)),
                cause: Some(SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::UnselectedIdentifier {
                        identifier: SeedHostIdentifier::Rqbit,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
        },
        UnselectedMemberCase {
            name: "resume_by_key",
            envelope: SeedHostInvocationEnvelope::ResumeByKey,
            expected_ticket: None,
            expected_error: build_seed_host_error(SeedHostErrorOverrides {
                disposition: Some(SeedHostDisposition::ValueRefusal),
                member_id: Some(None),
                operation: Some(Some(SeedHostOperationKind::PinCustody)),
                cause: Some(SeedHostErrorCause::from_refusal_detail(
                    SeedHostRefusalDetail::UnselectedIdentifier {
                        identifier: SeedHostIdentifier::Rqbit,
                    },
                )),
                unconsumed_single_use_ticket: Some(None),
            }),
        },
    ];
    // Act
    let results: Vec<UnselectedMemberOutcome> = cases
        .into_iter()
        .map(|case| {
            let params = build_seed_host_call_params(SeedHostCallParamsOverrides {
                identifier: Some(SeedHostIdentifier::Rqbit),
                ..Default::default()
            });
            let payload = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
                envelope: Some(case.envelope),
                ..Default::default()
            });
            let mut fut = call_seed_host(&deps, params, payload);
            let err = poll_ready(fut.as_mut()).expect_err("unselected member must refuse");
            UnselectedMemberOutcome {
                case_name: case.name,
                actual_error: err,
                expected_ticket: case.expected_ticket,
                expected_error: case.expected_error,
            }
        })
        .collect();

    // Assert
    assert_eq!(owned_recorder.calls(), 0);
    for outcome in results {
        assert_eq!(
            outcome.actual_error, outcome.expected_error,
            "{}",
            outcome.case_name
        );
        assert_eq!(
            outcome.actual_error.into_unconsumed_single_use_ticket(),
            outcome.expected_ticket,
            "{}",
            outcome.case_name
        );
    }
} // call_seed_host_refuses_unselected_member_and_recovers_single_use_ticket_by_move

/// Covers: SW-03@v4, BRANCH-CALL-FRESH-DISPATCH-SUCCESS@v3
/// Contract: when deps.members contains params.identifier and payload.envelope is Fresh(input), call_seed_host forwards SeedHostPortParams and SeedHostPortPayload with lease_context None to the selected member alone and resolves directly to Ok(output).
/// Arrange: SeedHostCallDeps wiring both Owned (4096-byte snapshot) and Rqbit (8192-byte snapshot), Rqbit SeedHostCallParams, and a Fresh PinCustody SeedHostCallPayload.
/// Act: invoke call_seed_host selecting Rqbit and inspect recorded port invocations on both members.
/// Assert: Owned receives 0 calls, Rqbit receives 1 call with lease_context None and matching Fresh payload, and the resolved return equals Ok(expected_rqbit_output).
#[test]
fn call_seed_host_dispatches_fresh_envelope_with_none_lease_context_to_selected_member() {
    // Arrange
    let owned_output = build_seed_host_output(SeedHostOutputOverrides {
        capacity_snapshot: Some(build_seed_host_capacity_snapshot(
            SeedHostCapacitySnapshotOverrides {
                obligated_bytes: Some(4_096),
                voluntary_bytes: Some(0),
                total_held_bytes: Some(4_096),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_rqbit_output = build_seed_host_output(SeedHostOutputOverrides {
        capacity_snapshot: Some(build_seed_host_capacity_snapshot(
            SeedHostCapacitySnapshotOverrides {
                obligated_bytes: Some(8_192),
                voluntary_bytes: Some(0),
                total_held_bytes: Some(8_192),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let owned_recorder = Arc::new(RecordingSuccessPort::new(owned_output));
    let rqbit_recorder = Arc::new(RecordingSuccessPort::new(expected_rqbit_output.clone()));
    let owned_handle: SeedHostMemberHandle = owned_recorder.clone();
    let rqbit_handle: SeedHostMemberHandle = rqbit_recorder.clone();
    let deps = build_seed_host_call_deps(
        BTreeMap::from([
            (SeedHostIdentifier::Owned, owned_handle),
            (SeedHostIdentifier::Rqbit, rqbit_handle),
        ]),
        SeedHostCallDepsOverrides,
    );
    let plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides::default());
    let stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_port_params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(plan_params),
    });
    let expected_port_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    let call_params = build_seed_host_call_params(SeedHostCallParamsOverrides {
        identifier: Some(SeedHostIdentifier::Rqbit),
        plan_params: Some(plan_params),
    });
    let call_payload = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        ..Default::default()
    });
    // Act
    let mut fut = call_seed_host(&deps, call_params, call_payload);
    let outcome = poll_ready(fut.as_mut());

    // Assert
    assert_eq!(outcome, Ok(expected_rqbit_output));
    assert_eq!(owned_recorder.calls(), 0);
    assert_eq!(rqbit_recorder.calls(), 1);
    let recorded = rqbit_recorder.take_recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].params, expected_port_params);
    assert_eq!(recorded[0].payload, expected_port_payload);
} // call_seed_host_dispatches_fresh_envelope_with_none_lease_context_to_selected_member

/// Covers: SW-03@v4, BRANCH-CALL-RESUME-BY-KEY-DISPATCH-SUCCESS@v3
/// Contract: when deps.members contains params.identifier and payload.envelope is ResumeByKey, call_seed_host forwards ResumeByKey with lease_context None to ISeedHostPort::invoke without re-supplying moved inputs and resolves directly to Ok(output).
/// Arrange: SeedHostCallDeps wiring Owned (ArchiveSnapshot output) and Rqbit (CustodyPinned output), Owned InspectArchive SeedHostCallParams, and a ResumeByKey SeedHostCallPayload carrying an InnerFamilyCall StageIdempotencyKey.
/// Act: invoke call_seed_host selecting Owned and poll the returned SeedHostCallFuture.
/// Assert: Owned receives 1 call carrying ResumeByKey and lease_context None, Rqbit receives 0 calls, and the future resolves to Ok(expected_archive_output).
#[test]
fn call_seed_host_dispatches_resume_by_key_envelope_with_none_lease_context_to_selected_member() {
    // Arrange
    let expected_archive_output = build_seed_host_output(SeedHostOutputOverrides {
        payload: Some(SeedHostOutputPayload::ArchiveSnapshot {
            holdings: Vec::new(),
        }),
        ..Default::default()
    });
    let rqbit_pinned_output = build_seed_host_output(SeedHostOutputOverrides::default());
    let owned_recorder = Arc::new(RecordingSuccessPort::new(expected_archive_output.clone()));
    let rqbit_recorder = Arc::new(RecordingSuccessPort::new(rqbit_pinned_output));
    let owned_handle: SeedHostMemberHandle = owned_recorder.clone();
    let rqbit_handle: SeedHostMemberHandle = rqbit_recorder.clone();
    let deps = build_seed_host_call_deps(
        BTreeMap::from([
            (SeedHostIdentifier::Owned, owned_handle),
            (SeedHostIdentifier::Rqbit, rqbit_handle),
        ]),
        SeedHostCallDepsOverrides,
    );
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..Default::default()
    });
    let plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        object_role: Some(None),
        holding_kind: Some(None),
        requested_finality: Some(None),
        admits_crash_repetition: Some(false),
        ..Default::default()
    });
    let expected_port_params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(plan_params),
    });
    let expected_port_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });
    let call_params = build_seed_host_call_params(SeedHostCallParamsOverrides {
        identifier: Some(SeedHostIdentifier::Owned),
        plan_params: Some(plan_params),
    });
    let call_payload = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
        idempotency_key: Some(stage_key),
        envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
    });

    // Act
    let mut fut = call_seed_host(&deps, call_params, call_payload);
    let outcome = poll_ready(fut.as_mut());

    // Assert
    assert_eq!(outcome, Ok(expected_archive_output));
    assert_eq!(owned_recorder.calls(), 1);
    assert_eq!(rqbit_recorder.calls(), 0);
    let recorded = owned_recorder.take_recorded();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].params, expected_port_params);
    assert_eq!(recorded[0].payload, expected_port_payload);
} // call_seed_host_dispatches_resume_by_key_envelope_with_none_lease_context_to_selected_member
