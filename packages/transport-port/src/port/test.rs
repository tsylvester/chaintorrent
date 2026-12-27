//! Unit tests for `transport-port::port` parameter and payload builders, `dyn ITransportPort` object safety, `Send` future dispatch across named handle aliases, and cancel-safe receiver borrowing across `.await`.

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    TransportExecutionContextOverrides, TransportFamilyOutput, TransportFamilyOutputOverrides,
    TransportOperationKind, TransportStagePlanParamsOverrides, TransportTransferEnvelope,
    TransportTransferEnvelopeOverrides, ValidateTransportTransferEnvelopeParams,
    build_object_seeding_transfer_envelope, build_root_to_locator_translation_envelope,
    build_transport_execution_context, build_transport_family_output,
    build_transport_locator_translation_product, build_transport_stage_plan_params,
    build_transport_transfer_envelope, build_verified_piece_acquisition_output,
    build_verified_seed_staging_output,
};
use crate::error::{
    TransportDeclarationValidationRefusalParams, TransportError, TransportReceiptBoundary,
};

use super::{
    BorrowedTransportPort, ITransportPort, OwnedTransportPort, SharedTransportPort,
    TransportPortCallFuture, TransportPortParams, TransportPortParamsOverrides,
    TransportPortPayload, TransportPortPayloadOverrides, TransportPortReturn,
    build_transport_port_params, build_transport_port_payload,
};

pub(super) fn drive_bounded_future<F: Future<Output = TransportPortReturn> + Send + ?Sized>(
    mut future: Pin<Box<F>>,
) -> Option<TransportPortReturn> {
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0_u8..8_u8 {
        if let Poll::Ready(outcome) = future.as_mut().poll(&mut cx) {
            return Some(outcome);
        }
    }
    None
}

struct EchoOperationPort {
    translation_output: TransportFamilyOutput,
    acquisition_output: TransportFamilyOutput,
    seeding_output: TransportFamilyOutput,
}

impl EchoOperationPort {
    fn new_defaults() -> Self {
        Self {
            translation_output: TransportFamilyOutput::LocatorTranslated(
                build_transport_locator_translation_product(Default::default()),
            ),
            acquisition_output: build_transport_family_output(
                TransportFamilyOutputOverrides::default(),
            ),
            seeding_output: TransportFamilyOutput::ObjectStagedForSeeding(
                build_verified_seed_staging_output(Default::default()),
            ),
        }
    }
}

impl ITransportPort for EchoOperationPort {
    fn invoke<'a>(
        &'a self,
        params: TransportPortParams,
        payload: TransportPortPayload,
    ) -> TransportPortCallFuture<'a> {
        Box::pin(async move {
            payload
                .envelope
                .validate_receipt(ValidateTransportTransferEnvelopeParams {
                    accepted_form: params.plan_params.expected_input_form(),
                })
                .map_err(|error| {
                    TransportError::declaration_validation_refusal(
                        TransportDeclarationValidationRefusalParams {
                            member_identifier: None,
                            operation_kind: Some(params.plan_params.operation_kind()),
                            idempotency_key: Some(payload.execution_context.idempotency_key),
                            boundary: TransportReceiptBoundary::InputEnvelope,
                            error,
                        },
                    )
                })?;
            match params.plan_params.operation_kind() {
                TransportOperationKind::TranslateRootToLocator => {
                    Ok(self.translation_output.clone())
                }
                TransportOperationKind::AcquireVerifiedPieces => {
                    Ok(self.acquisition_output.clone())
                }
                TransportOperationKind::StageVerifiedObjectForSeeding => {
                    Ok(self.seeding_output.clone())
                }
            }
        })
    }
}

/// Covers: SW-01@v2, SW-06@v2
/// Contract: build_transport_port_params(Default::default()) and build_transport_port_payload(Default::default()) produce AcquireVerifiedPieces fixtures whose expected_input_form equals envelope.form() and passes receipt validation.
/// Arrange: default TransportPortParamsOverrides and default TransportPortPayloadOverrides.
/// Act: invoke build_transport_port_params and build_transport_port_payload and validate the built envelope against params.plan_params.expected_input_form().
/// Assert: operation_kind is AcquireVerifiedPieces, expected_input_form equals envelope.form(), and validate_receipt returns Ok.
#[test]
fn default_port_builders_align_expected_input_form_with_acquisition_envelope() {
    // Arrange
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let payload = build_transport_port_payload(TransportPortPayloadOverrides::default());

    // Act
    let expected_input_form = params.plan_params.expected_input_form();
    let receipt_result =
        payload
            .envelope
            .validate_receipt(ValidateTransportTransferEnvelopeParams {
                accepted_form: expected_input_form,
            });

    // Assert
    assert_eq!(
        params.plan_params.operation_kind(),
        TransportOperationKind::AcquireVerifiedPieces
    );
    assert_eq!(expected_input_form, payload.envelope.form());
    assert!(receipt_result.is_ok());
} // default_port_builders_align_expected_input_form_with_acquisition_envelope

/// Covers: SW-01@v2, SW-06@v2
/// Contract: build_transport_port_params and build_transport_port_payload honor explicit plan_params, execution_context, and envelope overrides while preserving deterministic Ord ordering across TransportPortParams values.
/// Arrange: TranslateRootToLocator and StageVerifiedObjectForSeeding stage plan parameters, a distinct StageIdempotencyKey execution context, and matching translation and seeding envelopes.
/// Act: construct TransportPortParams and TransportPortPayload with explicit overrides and insert all three operation TransportPortParams into a BTreeSet.
/// Assert: overridden execution_context and envelopes are preserved verbatim, expected_input_form matches envelope.form(), computed_output_form matches each operation_kind, and the BTreeSet orders all three distinct TransportPortParams deterministically.
#[test]
fn port_builders_apply_explicit_overrides_and_preserve_total_order_on_params() {
    // Arrange
    let translate_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::TranslateRootToLocator),
        ..Default::default()
    });
    let seed_plan = build_transport_stage_plan_params(TransportStagePlanParamsOverrides {
        operation_kind: Some(TransportOperationKind::StageVerifiedObjectForSeeding),
        ..Default::default()
    });
    let custom_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_750_000_000_000),
        ..Default::default()
    });
    let custom_context = build_transport_execution_context(TransportExecutionContextOverrides {
        idempotency_key: Some(custom_key),
    });
    let translate_envelope =
        build_transport_transfer_envelope(TransportTransferEnvelopeOverrides {
            envelope: Some(TransportTransferEnvelope::TranslateRootToLocator(
                build_root_to_locator_translation_envelope(Default::default()),
            )),
        });
    let seed_envelope = TransportTransferEnvelope::StageVerifiedObjectForSeeding(
        build_object_seeding_transfer_envelope(Default::default()),
    );

    // Act
    let default_acquire_params =
        build_transport_port_params(TransportPortParamsOverrides::default());
    let translate_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(translate_plan),
    });
    let seed_params = build_transport_port_params(TransportPortParamsOverrides {
        plan_params: Some(seed_plan),
    });
    let translate_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: Some(custom_context),
        envelope: Some(translate_envelope.clone()),
    });
    let seed_payload = build_transport_port_payload(TransportPortPayloadOverrides {
        execution_context: None,
        envelope: Some(seed_envelope.clone()),
    });
    let ordered_params = BTreeSet::from([seed_params, default_acquire_params, translate_params]);

    // Assert
    assert_eq!(translate_payload.execution_context, custom_context);
    assert_eq!(translate_payload.envelope, translate_envelope);
    assert_eq!(seed_payload.envelope, seed_envelope);
    assert_eq!(
        translate_params.plan_params.expected_input_form(),
        translate_payload.envelope.form()
    );
    assert_eq!(
        seed_params.plan_params.expected_input_form(),
        seed_payload.envelope.form()
    );
    assert_eq!(
        translate_params
            .plan_params
            .computed_output_form()
            .operation_kind(),
        TransportOperationKind::TranslateRootToLocator
    );
    assert_eq!(
        seed_params
            .plan_params
            .computed_output_form()
            .operation_kind(),
        TransportOperationKind::StageVerifiedObjectForSeeding
    );
    assert_eq!(ordered_params.len(), 3);
    let ordered_ops: Vec<TransportOperationKind> = ordered_params
        .iter()
        .map(|entry| entry.plan_params.operation_kind())
        .collect();
    assert_eq!(
        ordered_ops,
        vec![
            TransportOperationKind::TranslateRootToLocator,
            TransportOperationKind::AcquireVerifiedPieces,
            TransportOperationKind::StageVerifiedObjectForSeeding,
        ]
    );
} // port_builders_apply_explicit_overrides_and_preserve_total_order_on_params

/// Covers: SW-01@v2, SW-06@v2
/// Contract: BorrowedTransportPort, OwnedTransportPort, and SharedTransportPort satisfy Send + Sync, support concurrent shared-reference invocations without &mut exclusivity, and return Send TransportPortCallFuture values resolving to identical verified outputs.
/// Arrange: EchoOperationPort wired behind BorrowedTransportPort, OwnedTransportPort, and SharedTransportPort, plus default AcquireVerifiedPieces TransportPortParams and TransportPortPayload.
/// Act: create two concurrent TransportPortCallFuture values simultaneously on BorrowedTransportPort and invoke OwnedTransportPort and SharedTransportPort, polling all four Send futures to completion.
/// Assert: all four calls resolve to Ok(VerifiedPiecesAcquired) matching build_verified_piece_acquisition_output(Default::default()).
#[test]
fn polymorphic_handle_aliases_dispatch_send_futures_across_borrowed_owned_and_shared_ports() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}

    // Arrange
    assert_send_sync::<dyn ITransportPort>();
    assert_send_sync::<BorrowedTransportPort<'_>>();
    assert_send_sync::<OwnedTransportPort>();
    assert_send_sync::<SharedTransportPort>();

    let concrete = EchoOperationPort::new_defaults();
    let borrowed: BorrowedTransportPort<'_> = &concrete;
    let owned: OwnedTransportPort = Box::new(EchoOperationPort::new_defaults());
    let shared: SharedTransportPort = Arc::new(EchoOperationPort::new_defaults());
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let payload = build_transport_port_payload(TransportPortPayloadOverrides::default());
    let expected = TransportFamilyOutput::VerifiedPiecesAcquired(
        build_verified_piece_acquisition_output(Default::default()),
    );

    // Act
    let concurrent_first = borrowed.invoke(params, payload.clone());
    let concurrent_second = borrowed.invoke(params, payload.clone());
    let owned_future = owned.invoke(params, payload.clone());
    let shared_future = shared.invoke(params, payload);

    let first_outcome = drive_bounded_future(concurrent_first);
    let second_outcome = drive_bounded_future(concurrent_second);
    let owned_outcome = drive_bounded_future(owned_future);
    let shared_outcome = drive_bounded_future(shared_future);

    // Assert
    assert_eq!(first_outcome, Some(Ok(expected.clone())));
    assert_eq!(second_outcome, Some(Ok(expected.clone())));
    assert_eq!(owned_outcome, Some(Ok(expected.clone())));
    assert_eq!(shared_outcome, Some(Ok(expected)));
} // polymorphic_handle_aliases_dispatch_send_futures_across_borrowed_owned_and_shared_ports

/// Covers: SW-06@v2
/// Contract: TransportPortCallFuture<'a> ties its lifetime to &'a self across pending .await suspension points without requiring 'static on the port receiver, performs zero pre-poll mutation when dropped before polling, and cancels cleanly when dropped mid-flight without committing partial state.
/// Arrange: a stack-borrowing CancelSafeBorrowingPort yielding Poll::Pending once before committing, paired with default AcquireVerifiedPieces TransportPortParams and TransportPortPayload.
/// Act: drop one unpolled invoke future, poll a second invoke future once to Poll::Pending and drop it, then invoke and drive a third future to completion.
/// Assert: dropping the unpolled future leaves committed_count at 0, the second future returns Poll::Pending and leaves committed_count at 0 on drop, and driving the third future past .await increments committed_count to 1 and returns the verified output.
#[test]
fn call_future_borrows_receiver_across_pending_await_and_cancels_cleanly_on_drop() {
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

    struct CancelSafeBorrowingPort<'env> {
        staged_output: &'env TransportFamilyOutput,
        committed_count: &'env AtomicUsize,
    }

    impl ITransportPort for CancelSafeBorrowingPort<'_> {
        fn invoke<'a>(
            &'a self,
            params: TransportPortParams,
            payload: TransportPortPayload,
        ) -> TransportPortCallFuture<'a> {
            Box::pin(async move {
                let _ = (params, payload);
                YieldOnce { yielded: false }.await;
                let _ = self.committed_count.fetch_add(1, Ordering::SeqCst);
                Ok(self.staged_output.clone())
            })
        }
    }

    // Arrange
    let expected_output = build_transport_family_output(TransportFamilyOutputOverrides::default());
    let committed_count = AtomicUsize::new(0);
    let port_impl = CancelSafeBorrowingPort {
        staged_output: &expected_output,
        committed_count: &committed_count,
    };
    let port: BorrowedTransportPort<'_> = &port_impl;
    let params = build_transport_port_params(TransportPortParamsOverrides::default());
    let payload = build_transport_port_payload(TransportPortPayloadOverrides::default());
    let mut cx = Context::from_waker(Waker::noop());

    // Act
    let unpolled_future = port.invoke(params, payload.clone());
    drop(unpolled_future);
    let count_after_pre_poll_drop = committed_count.load(Ordering::SeqCst);
    let mut cancelled_future = port.invoke(params, payload.clone());
    let first_poll_was_pending = cancelled_future.as_mut().poll(&mut cx).is_pending();
    drop(cancelled_future);
    let count_after_cancel = committed_count.load(Ordering::SeqCst);
    let completed_outcome = drive_bounded_future(port.invoke(params, payload));
    let count_after_completion = committed_count.load(Ordering::SeqCst);

    // Assert
    assert_eq!(count_after_pre_poll_drop, 0);
    assert!(first_poll_was_pending);
    assert_eq!(count_after_cancel, 0);
    assert_eq!(completed_outcome, Some(Ok(expected_output)));
    assert_eq!(count_after_completion, 1);
} // call_future_borrows_receiver_across_pending_await_and_cancels_cleanly_on_drop
