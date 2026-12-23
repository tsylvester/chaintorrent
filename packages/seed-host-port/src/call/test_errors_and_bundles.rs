//! Unit tests for unchanged member-error propagation and family-call bundle diagnostics, ordering, and test-configuration equality.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};

use crate::declaration::{
    SeedHostIdentifier, SeedHostInputOverrides, SeedHostInvocationEnvelope, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostOutputOverrides, SeedHostOutputSlot,
    SeedHostPinCustodyRequestOverrides, SeedHostPlanParamsOverrides,
    SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload, build_seed_host_input,
    build_seed_host_output, build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};
use crate::error::{
    SampleSeedHostMemberError, SampleSeedHostMemberErrorOverrides, SeedHostAnyDispositionRefusal,
    SeedHostDisposition, SeedHostDispositionCustody, SeedHostError, SeedHostErrorCause,
    SeedHostErrorOverrides, SeedHostErrorParams, SeedHostInfallibleCause,
    SeedHostPostOrInFlightDisposition, SeedHostPreEffectDisposition, SeedHostRefusalDetail,
    SeedHostSlotBoundary, build_sample_seed_host_member_error, build_seed_host_error,
};
use crate::port::{ISeedHostPort, SeedHostPortFuture, SeedHostPortParams, SeedHostPortPayload};

use super::test::{RecordingSuccessPort, poll_ready};
use super::test_tracing::{CapturingTracingSubscriber, with_captured_tracing};
use super::{
    CallSeedHostFn, SeedHostCallDepsOverrides, SeedHostCallParams, SeedHostCallParamsOverrides,
    SeedHostCallPayloadOverrides, SeedHostMemberHandle, build_seed_host_call_deps,
    build_seed_host_call_params, build_seed_host_call_payload, call_seed_host, mock_call_seed_host,
};

struct QueuedErrorPort {
    queued: Mutex<Vec<SeedHostError>>,
}

impl QueuedErrorPort {
    fn new(errors: Vec<SeedHostError>) -> Self {
        Self {
            queued: Mutex::new(errors),
        }
    }
}

impl ISeedHostPort for QueuedErrorPort {
    fn invoke<'a>(
        &'a self,
        _params: SeedHostPortParams,
        _payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        let err = {
            let mut guard = self.queued.lock().expect("queued error lock unpoisoned");
            guard.remove(0)
        };
        Box::pin(async move { Err(err) })
    }
}

/// Covers: SW-03@v2, BRANCH-CALL-MEMBER-ERROR-SURFACED-UNCHANGED
/// Contract: when a selected member resolves to Err(error) across ValueRefusal, PreEffectFailure, SettledPostEffectFailure, or AmbiguousInFlightFailure and MemberSource or RefusalDetail causes, call_seed_host surfaces error unchanged while preserving downcast_member_source and into_unconsumed_single_use_ticket and emitting secret-free failure events with duration_micros and slot identifiers.
/// Arrange: a 4-error QueuedErrorPort covering ValueRefusal RefusalDetail with ticket, PreEffectFailure MemberSource with SampleSeedHostMemberError and ticket, SettledPostEffectFailure RefusalDetail without ticket, and AmbiguousInFlightFailure MemberSource with SampleSeedHostMemberError.
/// Act: invoke call_seed_host across Fresh and ResumeByKey envelopes inside a capturing tracing subscriber, assert whole-error equality, downcast MemberSource references, and extract unconsumed tickets.
/// Assert: each returned SeedHostError equals its expected whole outer SeedHostError, downcast_member_source recovers the exact SampleSeedHostMemberError on MemberSource cases, pre-effect tickets recover intact by move, and tracing failure events carry duration_micros, dispositions, and slot identifiers while omitting raw ticket payload bytes.
#[test]
fn call_seed_host_surfaces_member_errors_unchanged_preserving_downcast_and_ticket_recovery() {
    // Arrange
    let sentinel_ticket_bytes = *b"TICKET_PAYLOAD_NEVER_LOGGED_32B!";
    let sentinel_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: sentinel_ticket_bytes.len(),
    };
    let vr_ticket_in_err = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(sentinel_form),
                material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
            }),
        )),
    });
    let vr_ticket_expected_outer =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_form),
                    material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
                }),
            )),
        });
    let vr_ticket_expected_recovered =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_form),
                    material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
                }),
            )),
        });
    let pre_ticket_in_err = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(sentinel_form),
                material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
            }),
        )),
    });
    let pre_ticket_expected_outer =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_form),
                    material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
                }),
            )),
        });
    let pre_ticket_expected_recovered =
        build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
            payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
                build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_form),
                    material: Some(SingleUseMaterial::Public(sentinel_ticket_bytes.to_vec())),
                }),
            )),
        });
    let member_pre_sample =
        build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
            member_id: Some(SeedHostIdentifier::Owned),
            operation: Some(SeedHostOperationKind::PinCustody),
            detail: Some(String::from("lease store pre-effect write error")),
        });
    let member_ambig_sample =
        build_sample_seed_host_member_error(SampleSeedHostMemberErrorOverrides {
            member_id: Some(SeedHostIdentifier::Owned),
            operation: Some(SeedHostOperationKind::PinCustody),
            detail: Some(String::from("in-flight rpc connection dropped")),
        });
    let err_value_refusal = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::OutputReceiptForm {
                slot: SeedHostOutputSlot::Root,
            },
            custody: SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::ValueRefusal,
                unconsumed_single_use_ticket: Some(vr_ticket_in_err),
            },
        },
    });
    let expected_value_refusal = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::ValueRefusal),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::Root),
            },
        )),
        unconsumed_single_use_ticket: Some(Some(vr_ticket_expected_outer)),
    });
    let err_pre_effect = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            member_pre_sample.clone(),
            SeedHostDispositionCustody::PreEffect {
                disposition: SeedHostPreEffectDisposition::PreEffectFailure,
                unconsumed_single_use_ticket: Some(pre_ticket_in_err),
            },
        ),
    });
    let expected_pre_effect = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::PreEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            member_pre_sample.clone(),
        )),
        unconsumed_single_use_ticket: Some(Some(pre_ticket_expected_outer)),
    });
    let err_settled = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::AnyDispositionRefusal {
            member_id: Some(SeedHostIdentifier::Owned),
            refusal: SeedHostAnyDispositionRefusal::OutputReceiptForm {
                slot: SeedHostOutputSlot::Locator,
            },
            custody: SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::SettledPostEffect,
            },
        },
    });
    let expected_settled = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::SettledPostEffectFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_refusal_detail(
            SeedHostRefusalDetail::ReceiptFormRefusal {
                slot: SeedHostSlotBoundary::Output(SeedHostOutputSlot::Locator),
            },
        )),
        unconsumed_single_use_ticket: Some(None),
    });
    let err_ambiguous = SeedHostError::new(SeedHostErrorParams {
        operation: Some(SeedHostOperationKind::PinCustody),
        cause: SeedHostInfallibleCause::from_member_source(
            SeedHostIdentifier::Owned,
            member_ambig_sample.clone(),
            SeedHostDispositionCustody::PostOrInFlight {
                disposition: SeedHostPostOrInFlightDisposition::AmbiguousInFlight,
            },
        ),
    });
    let expected_ambiguous = build_seed_host_error(SeedHostErrorOverrides {
        disposition: Some(SeedHostDisposition::AmbiguousInFlightFailure),
        member_id: Some(Some(SeedHostIdentifier::Owned)),
        operation: Some(Some(SeedHostOperationKind::PinCustody)),
        cause: Some(SeedHostErrorCause::from_member_source(
            member_ambig_sample.clone(),
        )),
        unconsumed_single_use_ticket: Some(None),
    });
    let handle: SeedHostMemberHandle = Arc::new(QueuedErrorPort::new(vec![
        err_value_refusal,
        err_pre_effect,
        err_settled,
        err_ambiguous,
    ]));
    let deps = build_seed_host_call_deps(
        BTreeMap::from([(SeedHostIdentifier::Owned, handle)]),
        SeedHostCallDepsOverrides,
    );
    let subscriber = CapturingTracingSubscriber::default();

    // Act
    let (actual_vr, actual_pre, actual_settled, actual_ambig) =
        with_captured_tracing(subscriber.clone(), || {
            let mut f1 = call_seed_host(
                &deps,
                build_seed_host_call_params(SeedHostCallParamsOverrides::default()),
                build_seed_host_call_payload(SeedHostCallPayloadOverrides::default()),
            );
            let mut f2 = call_seed_host(
                &deps,
                build_seed_host_call_params(SeedHostCallParamsOverrides::default()),
                build_seed_host_call_payload(SeedHostCallPayloadOverrides::default()),
            );
            let mut f3 = call_seed_host(
                &deps,
                build_seed_host_call_params(SeedHostCallParamsOverrides::default()),
                build_seed_host_call_payload(SeedHostCallPayloadOverrides {
                    envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
                    ..Default::default()
                }),
            );
            let mut f4 = call_seed_host(
                &deps,
                build_seed_host_call_params(SeedHostCallParamsOverrides::default()),
                build_seed_host_call_payload(SeedHostCallPayloadOverrides {
                    envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
                    ..Default::default()
                }),
            );
            (
                poll_ready(f1.as_mut()).expect_err("value refusal"),
                poll_ready(f2.as_mut()).expect_err("pre-effect failure"),
                poll_ready(f3.as_mut()).expect_err("settled post-effect failure"),
                poll_ready(f4.as_mut()).expect_err("ambiguous in-flight failure"),
            )
        });

    // Assert
    assert_eq!(actual_vr, expected_value_refusal);
    assert_eq!(
        actual_vr.into_unconsumed_single_use_ticket(),
        Some(vr_ticket_expected_recovered)
    );
    assert_eq!(actual_pre, expected_pre_effect);
    assert_eq!(
        actual_pre.downcast_member_source::<SampleSeedHostMemberError>(),
        Some(&member_pre_sample)
    );
    assert_eq!(
        actual_pre.into_unconsumed_single_use_ticket(),
        Some(pre_ticket_expected_recovered)
    );
    assert_eq!(actual_settled, expected_settled);
    assert_eq!(actual_settled.into_unconsumed_single_use_ticket(), None);
    assert_eq!(actual_ambig, expected_ambiguous);
    assert_eq!(
        actual_ambig.downcast_member_source::<SampleSeedHostMemberError>(),
        Some(&member_ambig_sample)
    );
    assert_eq!(actual_ambig.into_unconsumed_single_use_ticket(), None);
    let rendered_events = format!("{:?}", subscriber.events.lock().expect("event lock"));
    assert!(rendered_events.contains("duration_micros"));
    assert!(rendered_events.contains("value_refusal"));
    assert!(rendered_events.contains("pre_effect_failure"));
    assert!(rendered_events.contains("settled_post_effect_failure"));
    assert!(rendered_events.contains("ambiguous_in_flight_failure"));
    assert!(rendered_events.contains("emitted_root"));
    assert!(rendered_events.contains("emitted_locator"));
    assert!(!rendered_events.contains("TICKET_PAYLOAD_NEVER_LOGGED"));
} // call_seed_host_surfaces_member_errors_unchanged_preserving_downcast_and_ticket_recovery

/// Covers: SW-03@v2, BRANCH-CALL-BUNDLE-DIAGNOSTICS-ORDER-AND-TEST-EQUALITY
/// Contract: SeedHostCallDeps Debug renders registered SeedHostIdentifier keys in ascending BTreeMap order, SeedHostCallParams orders deterministically by identifier then plan_params, SeedHostCallPayload formats secret-free Debug and evaluates test-configuration PartialEq, and mock_call_seed_host conforms to CallSeedHostFn.
/// Arrange: SeedHostCallDeps with Owned and Rqbit handles, three SeedHostCallParams differing in identifier and operation, two matching and one differing SeedHostCallPayload carrying single-use tickets with sentinel ASCII bytes, and mock_call_seed_host bound to CallSeedHostFn.
/// Act: format SeedHostCallDeps and SeedHostCallPayload via Debug, sort SeedHostCallParams in a BTreeSet, compare SeedHostCallPayload instances, and poll mock_call_seed_host.
/// Assert: SeedHostCallDeps Debug lists ["owned", "rqbit"], BTreeSet orders Owned PinCustody before Owned InspectArchive before Rqbit PinCustody, SeedHostCallPayload Debug omits sentinel ticket bytes while PartialEq distinguishes ticket contents, and mock_call_seed_host resolves to Ok(default_output).
#[test]
fn call_bundles_format_secret_free_diagnostics_order_deterministically_and_compare_under_test_cfg()
{
    // Arrange
    let handle_a: SeedHostMemberHandle = Arc::new(RecordingSuccessPort::new(
        build_seed_host_output(SeedHostOutputOverrides::default()),
    ));
    let handle_b: SeedHostMemberHandle = Arc::clone(&handle_a);
    let deps = build_seed_host_call_deps(
        BTreeMap::from([
            (SeedHostIdentifier::Rqbit, handle_b),
            (SeedHostIdentifier::Owned, handle_a),
        ]),
        SeedHostCallDepsOverrides,
    );
    let owned_pin = build_seed_host_call_params(SeedHostCallParamsOverrides {
        identifier: Some(SeedHostIdentifier::Owned),
        ..Default::default()
    });
    let owned_inspect = build_seed_host_call_params(SeedHostCallParamsOverrides {
        identifier: Some(SeedHostIdentifier::Owned),
        plan_params: Some(build_seed_host_plan_params(SeedHostPlanParamsOverrides {
            operation: Some(SeedHostOperationKind::InspectArchive),
            object_role: Some(None),
            holding_kind: Some(None),
            requested_finality: Some(None),
            admits_crash_repetition: Some(false),
            ..Default::default()
        })),
    });
    let rqbit_pin = build_seed_host_call_params(SeedHostCallParamsOverrides {
        identifier: Some(SeedHostIdentifier::Rqbit),
        ..Default::default()
    });
    let ticket_bytes_a = *b"SECRET_LIKE_NONCE_BYTES_ALPHA_32";
    let ticket_bytes_b = *b"SECRET_LIKE_NONCE_BYTES_BRAVO_32";
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: ticket_bytes_a.len(),
    };
    let payload_a1 = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
            SeedHostInputOverrides {
                payload: Some(SeedHostOperationPayload::PinCustody(
                    build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                        single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                            SeedHostSingleUseTicketOverrides {
                                payload: Some(
                                    SeedHostSingleUseTicketPayload::PresenceConfirmation(
                                        build_public_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(nonce_form),
                                                material: Some(SingleUseMaterial::Public(
                                                    ticket_bytes_a.to_vec(),
                                                )),
                                            },
                                        ),
                                    ),
                                ),
                            },
                        ))),
                        ..Default::default()
                    }),
                )),
            },
        ))),
        ..Default::default()
    });
    let payload_a2 = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
            SeedHostInputOverrides {
                payload: Some(SeedHostOperationPayload::PinCustody(
                    build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                        single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                            SeedHostSingleUseTicketOverrides {
                                payload: Some(
                                    SeedHostSingleUseTicketPayload::PresenceConfirmation(
                                        build_public_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(nonce_form),
                                                material: Some(SingleUseMaterial::Public(
                                                    ticket_bytes_a.to_vec(),
                                                )),
                                            },
                                        ),
                                    ),
                                ),
                            },
                        ))),
                        ..Default::default()
                    }),
                )),
            },
        ))),
        ..Default::default()
    });
    let payload_b = build_seed_host_call_payload(SeedHostCallPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
            SeedHostInputOverrides {
                payload: Some(SeedHostOperationPayload::PinCustody(
                    build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                        single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                            SeedHostSingleUseTicketOverrides {
                                payload: Some(
                                    SeedHostSingleUseTicketPayload::PresenceConfirmation(
                                        build_public_single_use_wrapper(
                                            SingleUseWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(nonce_form),
                                                material: Some(SingleUseMaterial::Public(
                                                    ticket_bytes_b.to_vec(),
                                                )),
                                            },
                                        ),
                                    ),
                                ),
                            },
                        ))),
                        ..Default::default()
                    }),
                )),
            },
        ))),
        ..Default::default()
    });
    let mock_fn: CallSeedHostFn = mock_call_seed_host;

    // Act
    let deps_debug = format!("{deps:?}");
    let payload_debug = format!("{payload_a1:?}");
    let ordered_params: Vec<SeedHostCallParams> =
        BTreeSet::from([rqbit_pin, owned_inspect, owned_pin])
            .into_iter()
            .collect();
    let equal_same = payload_a1 == payload_a2;
    let equal_diff = payload_a1 == payload_b;
    let mut mock_fut = mock_fn(
        &deps,
        owned_pin,
        build_seed_host_call_payload(SeedHostCallPayloadOverrides::default()),
    );
    let mock_outcome = poll_ready(mock_fut.as_mut());

    // Assert
    assert_eq!(
        deps_debug,
        "SeedHostCallDeps { members: [\"owned\", \"rqbit\"] }"
    );
    assert_eq!(ordered_params, vec![owned_pin, owned_inspect, rqbit_pin]);
    assert!(payload_debug.contains("PresenceConfirmationNonce"));
    assert!(!payload_debug.contains("SECRET_LIKE_NONCE_BYTES"));
    assert!(equal_same);
    assert!(!equal_diff);
    assert_eq!(
        mock_outcome,
        Ok(build_seed_host_output(SeedHostOutputOverrides::default()))
    );
} // call_bundles_format_secret_free_diagnostics_order_deterministically_and_compare_under_test_cfg
