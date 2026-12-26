//! Unit tests for [`super::SeedHostPortParams`], [`super::SeedHostLeaseContext`], move-only [`super::SeedHostPortPayload`], and their `test-support` builders (`SW-03@v2`).

use std::collections::BTreeSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
    build_single_use_deployment_id,
};

use crate::declaration::{
    SEED_HOST_DEDUPLICATION_ID_BYTES, SeedHostDeduplicationIdentityOverrides, SeedHostInput,
    SeedHostInputOverrides, SeedHostInvocationEnvelope, SeedHostOperationKind,
    SeedHostOperationPayload, SeedHostPinCustodyRequestOverrides, SeedHostPlanParamsOverrides,
    SeedHostSingleUseTicketOverrides, SeedHostSingleUseTicketPayload,
    build_seed_host_deduplication_identity, build_seed_host_input,
    build_seed_host_pin_custody_request, build_seed_host_plan_params,
    build_seed_host_single_use_ticket,
};

use super::{
    ISeedHostPort, SeedHostLeaseContext, SeedHostLeaseContextOverrides, SeedHostPortFuture,
    SeedHostPortParams, SeedHostPortParamsOverrides, SeedHostPortPayload,
    SeedHostPortPayloadOverrides, SeedHostPortReturn, build_seed_host_lease_context,
    build_seed_host_port_params, build_seed_host_port_payload,
};

/// Covers: SW-03@v2
/// Contract: build_seed_host_port_params defaults plan_params to PinCustody, applies explicit plan_params overrides, and preserves Copy, Eq, Ord, and Hash across SeedHostPortParams.
/// Arrange: a default SeedHostPortParams and an overridden InspectArchive SeedHostPortParams.
/// Act: insert both values into a BTreeSet in reverse order and compute their hashes.
/// Assert: default operation is PinCustody, overridden operation is InspectArchive, BTreeSet orders PinCustody before InspectArchive, and equal copies produce identical hashes.
#[test]
fn build_seed_host_port_params_defaults_and_total_ordering() {
    // Arrange
    let default_params = build_seed_host_port_params(SeedHostPortParamsOverrides::default());
    let inspect_plan_params = build_seed_host_plan_params(SeedHostPlanParamsOverrides {
        operation: Some(SeedHostOperationKind::InspectArchive),
        ..Default::default()
    });
    let inspect_params = build_seed_host_port_params(SeedHostPortParamsOverrides {
        plan_params: Some(inspect_plan_params),
    });

    // Act
    let copied_default = default_params;
    let ordered: Vec<SeedHostPortParams> =
        BTreeSet::from([inspect_params, default_params, copied_default])
            .into_iter()
            .collect();
    let mut first_hasher = DefaultHasher::new();
    default_params.hash(&mut first_hasher);
    let mut second_hasher = DefaultHasher::new();
    copied_default.hash(&mut second_hasher);

    // Assert
    assert_eq!(
        default_params.plan_params.operation(),
        SeedHostOperationKind::PinCustody
    );
    assert_eq!(
        inspect_params.plan_params.operation(),
        SeedHostOperationKind::InspectArchive
    );
    assert_eq!(ordered, vec![default_params, inspect_params]);
    assert_eq!(first_hasher.finish(), second_hasher.finish());
} // build_seed_host_port_params_defaults_and_total_ordering

/// Covers: SW-03@v2
/// Contract: build_seed_host_lease_context pairs an active FencingToken with a non-zero 64-byte SeedHostDeduplicationIdentity, honors field overrides, and orders deterministically by (fencing_token, deduplication_identity).
/// Arrange: a default SeedHostLeaseContext at sequence 1, a same-sequence SeedHostLeaseContext with 0xEE-filled deduplication bytes, and a higher-sequence (5) SeedHostLeaseContext with lower 0x11-filled deduplication bytes.
/// Act: insert all three contexts into a BTreeSet in reverse order.
/// Assert: default sequence is 1 with non-zero 64-byte identity, overrides take effect on both fields, and BTreeSet orders by fencing_token first and deduplication_identity second.
#[test]
fn build_seed_host_lease_context_defaults_and_total_ordering() {
    // Arrange
    let initial_context = build_seed_host_lease_context(SeedHostLeaseContextOverrides::default());
    let same_token_higher_identity = build_seed_host_lease_context(SeedHostLeaseContextOverrides {
        fencing_token: None,
        deduplication_identity: Some(build_seed_host_deduplication_identity(
            SeedHostDeduplicationIdentityOverrides {
                bytes: Some([0xEE_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]),
            },
        )),
    });
    let higher_token_lower_identity =
        build_seed_host_lease_context(SeedHostLeaseContextOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(5_u64),
                },
            )),
            deduplication_identity: Some(build_seed_host_deduplication_identity(
                SeedHostDeduplicationIdentityOverrides {
                    bytes: Some([0x11_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]),
                },
            )),
        });

    // Act
    let ordered: Vec<SeedHostLeaseContext> = BTreeSet::from([
        higher_token_lower_identity,
        same_token_higher_identity,
        initial_context,
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(initial_context.fencing_token.sequence(), 1_u64);
    assert_ne!(
        initial_context.deduplication_identity.as_bytes(),
        &[0_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]
    );
    assert_eq!(
        same_token_higher_identity.deduplication_identity.as_bytes(),
        &[0xEE_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]
    );
    assert_eq!(higher_token_lower_identity.fencing_token.sequence(), 5_u64);
    assert_eq!(
        higher_token_lower_identity
            .deduplication_identity
            .as_bytes(),
        &[0x11_u8; SEED_HOST_DEDUPLICATION_ID_BYTES]
    );
    assert_eq!(
        ordered,
        vec![
            initial_context,
            same_token_higher_identity,
            higher_token_lower_identity,
        ]
    );
} // build_seed_host_lease_context_defaults_and_total_ordering

/// Covers: SW-03@v2
/// Contract: SeedHostPortPayload Debug formatting renders SingleUseFormDescriptor metadata without exposing raw single-use ticket payload bytes.
/// Arrange: a PresenceConfirmationNonce SeedHostSingleUseTicket carrying 32 bytes of 222_u8 wrapped inside a Fresh SeedHostPortPayload via build_seed_host_port_payload.
/// Act: format the SeedHostPortPayload through std::fmt::Debug.
/// Assert: the Debug string names SeedHostPortPayload and PresenceConfirmationNonce while omitting raw "[222, 222" payload byte dumps and defaulting lease_context to None.
#[test]
fn build_seed_host_port_payload_formats_form_descriptor_without_raw_ticket_bytes() {
    // Arrange
    let ticket_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
            material: Some(SingleUseMaterial::Public(vec![222_u8; 32])),
        });
    let ticket = build_seed_host_single_use_ticket(SeedHostSingleUseTicketOverrides {
        payload: Some(SeedHostSingleUseTicketPayload::PresenceConfirmation(
            ticket_wrapper,
        )),
    });
    let pin_request = build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
        single_use_ticket: Some(Some(ticket)),
        ..Default::default()
    });
    let input: SeedHostInput = build_seed_host_input(SeedHostInputOverrides {
        payload: Some(SeedHostOperationPayload::PinCustody(pin_request)),
    });
    let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(input)),
        ..Default::default()
    });

    // Act
    let rendered = format!("{payload:?}");

    // Assert
    assert!(payload.lease_context.is_none());
    assert!(rendered.contains("SeedHostPortPayload"));
    assert!(rendered.contains("PresenceConfirmationNonce"));
    assert!(!rendered.contains("[222, 222"));
} // build_seed_host_port_payload_formats_form_descriptor_without_raw_ticket_bytes

/// Covers: SW-03@v2
/// Contract: test-configuration PartialEq and Eq on SeedHostPortPayload compare idempotency_key, lease_context, and constant-time SeedHostInvocationEnvelope ticket equality.
/// Arrange: a baseline Fresh SeedHostPortPayload carrying a default CanonicalBytes64 SingleUseDeploymentId ticket alongside a five-row table of direct build_seed_host_port_payload fixtures covering an identical ticket payload, a 0x42-filled ticket payload under the same form descriptor, a ResumeByKey payload, a non-default StageIdempotencyKey counterfactual, and a Some(SeedHostLeaseContext) counterfactual.
/// Act: evaluate PartialEq::eq (==) and PartialEq::ne (!=) between first_payload and each table row's candidate SeedHostPortPayload.
/// Assert: PartialEq::eq equals expected_equal and PartialEq::ne equals !expected_equal for every case (true/false on the identical Fresh ticket payload and false/true on differing ticket bytes, ResumeByKey, differing idempotency_key, and Some(lease_context)).
#[test]
fn build_seed_host_port_payload_test_equality_compares_ticket_payload_bytes() {
    // Arrange
    let first_payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides {
        envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
            SeedHostInputOverrides {
                payload: Some(SeedHostOperationPayload::PinCustody(
                    build_seed_host_pin_custody_request(SeedHostPinCustodyRequestOverrides {
                        single_use_ticket: Some(Some(build_seed_host_single_use_ticket(
                            SeedHostSingleUseTicketOverrides::default(),
                        ))),
                        ..Default::default()
                    }),
                )),
            },
        ))),
        ..Default::default()
    });
    let alternate_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_000_005_000),
            ..Default::default()
        });
    let active_lease_ctx = build_seed_host_lease_context(SeedHostLeaseContextOverrides::default());
    let cases = [
        (
            "identical_ticket",
            build_seed_host_port_payload(SeedHostPortPayloadOverrides {
                envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                    SeedHostInputOverrides {
                        payload: Some(SeedHostOperationPayload::PinCustody(
                            build_seed_host_pin_custody_request(
                                SeedHostPinCustodyRequestOverrides {
                                    single_use_ticket: Some(Some(
                                        build_seed_host_single_use_ticket(
                                            SeedHostSingleUseTicketOverrides::default(),
                                        ),
                                    )),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                ))),
                ..Default::default()
            }),
            true,
        ),
        (
            "different_0x42_ticket",
            build_seed_host_port_payload(SeedHostPortPayloadOverrides {
                envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                    SeedHostInputOverrides {
                        payload: Some(SeedHostOperationPayload::PinCustody(
                            build_seed_host_pin_custody_request(
                                SeedHostPinCustodyRequestOverrides {
                                    single_use_ticket: Some(Some(
                                        build_seed_host_single_use_ticket(
                                            SeedHostSingleUseTicketOverrides {
                                                payload: Some(
                                                    SeedHostSingleUseTicketPayload::DeploymentAllocation(
                                                        build_single_use_deployment_id(
                                                            SingleUseDeploymentIdConstructorParamsOverrides {
                                                                view: Some(build_deployment_id_view(
                                                                    DeploymentIdViewOverrides {
                                                                        bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
                                                                    },
                                                                )),
                                                                ..Default::default()
                                                            },
                                                        ),
                                                    ),
                                                ),
                                            },
                                        ),
                                    )),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                ))),
                ..Default::default()
            }),
            false,
        ),
        (
            "resume_by_key_envelope",
            build_seed_host_port_payload(SeedHostPortPayloadOverrides {
                envelope: Some(SeedHostInvocationEnvelope::ResumeByKey),
                ..Default::default()
            }),
            false,
        ),
        (
            "different_key",
            build_seed_host_port_payload(SeedHostPortPayloadOverrides {
                idempotency_key: Some(alternate_key),
                envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                    SeedHostInputOverrides {
                        payload: Some(SeedHostOperationPayload::PinCustody(
                            build_seed_host_pin_custody_request(
                                SeedHostPinCustodyRequestOverrides {
                                    single_use_ticket: Some(Some(
                                        build_seed_host_single_use_ticket(
                                            SeedHostSingleUseTicketOverrides::default(),
                                        ),
                                    )),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                ))),
                ..Default::default()
            }),
            false,
        ),
        (
            "lease_ctx",
            build_seed_host_port_payload(SeedHostPortPayloadOverrides {
                lease_context: Some(Some(active_lease_ctx)),
                envelope: Some(SeedHostInvocationEnvelope::Fresh(build_seed_host_input(
                    SeedHostInputOverrides {
                        payload: Some(SeedHostOperationPayload::PinCustody(
                            build_seed_host_pin_custody_request(
                                SeedHostPinCustodyRequestOverrides {
                                    single_use_ticket: Some(Some(
                                        build_seed_host_single_use_ticket(
                                            SeedHostSingleUseTicketOverrides::default(),
                                        ),
                                    )),
                                    ..Default::default()
                                },
                            ),
                        )),
                    },
                ))),
                ..Default::default()
            }),
            false,
        ),
    ];

    for (case_name, candidate_payload, expected_equal) in cases {
        // Act
        let is_equal = first_payload == candidate_payload;
        let is_unequal = first_payload != candidate_payload;

        // Assert
        assert_eq!(is_equal, expected_equal, "{case_name}");
        assert_eq!(is_unequal, !expected_equal, "{case_name}");
    }
} // build_seed_host_port_payload_test_equality_compares_ticket_payload_bytes

struct CancelProbePort {
    record_custody_on_first_poll: bool,
    in_flight_custody_recorded: AtomicBool,
    effect_settled: AtomicBool,
}

impl ISeedHostPort for CancelProbePort {
    fn invoke<'a>(
        &'a self,
        _params: SeedHostPortParams,
        _payload: SeedHostPortPayload,
    ) -> SeedHostPortFuture<'a> {
        Box::pin(async move {
            if self.record_custody_on_first_poll {
                self.in_flight_custody_recorded
                    .store(true, Ordering::SeqCst);
            }
            let outcome: SeedHostPortReturn = std::future::pending().await;
            self.effect_settled.store(true, Ordering::SeqCst);
            outcome
        })
    }
}

/// Covers: SW-03@v2
/// Contract: dropping an unpolled or pending SeedHostPortFuture cancels without returning a value, leaving zero effect and zero custody before in-flight store custody and leaving an unsettled in-flight record intact to lapse to reconciliation.
/// Arrange: a three-row table over CancelProbePort viewed as &dyn ISeedHostPort covering unpolled pre-custody drop, pending pre-custody drop, and pending in-flight custody drop.
/// Act: invoke port.invoke(params, payload), optionally poll once observing Poll::Pending, and drop the SeedHostPortFuture.
/// Assert: every polled case returns Poll::Pending (zero resolved value), pre-custody drops leave in_flight_custody_recorded false and effect_settled false, and the in-flight drop leaves in_flight_custody_recorded true with effect_settled false.
#[test]
fn dyn_seed_host_port_future_drop_cancellation_preserves_custody_invariants() {
    // Arrange
    let cases = [
        ("unpolled_pre_custody_drop", false, false, false),
        ("pending_pre_custody_drop", true, false, false),
        ("pending_in_flight_drop", true, true, true),
    ];

    for (case_name, poll_once, record_custody_on_first_poll, expected_in_flight_custody) in cases {
        let adapter = CancelProbePort {
            record_custody_on_first_poll,
            in_flight_custody_recorded: AtomicBool::new(false),
            effect_settled: AtomicBool::new(false),
        };
        let port: &dyn ISeedHostPort = &adapter;
        let params = build_seed_host_port_params(SeedHostPortParamsOverrides::default());
        let payload = build_seed_host_port_payload(SeedHostPortPayloadOverrides::default());

        // Act
        let mut future = port.invoke(params, payload);
        let polled_ready = if poll_once {
            let mut cx = Context::from_waker(Waker::noop());
            matches!(Pin::as_mut(&mut future).poll(&mut cx), Poll::Ready(_))
        } else {
            false
        };
        drop(future);

        // Assert
        assert!(!polled_ready, "{case_name}");
        assert_eq!(
            adapter.in_flight_custody_recorded.load(Ordering::SeqCst),
            expected_in_flight_custody,
            "{case_name}"
        );
        assert!(
            !adapter.effect_settled.load(Ordering::SeqCst),
            "{case_name}"
        );
    }
} // dyn_seed_host_port_future_drop_cancellation_preserves_custody_invariants
