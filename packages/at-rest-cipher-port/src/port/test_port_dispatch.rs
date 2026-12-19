//! Unit tests for dynamic dispatch over [`super::IAtRestCipherPort`] and cohesive `Seal`/`Open`/`Erase` state transitions across `&dyn`, `Box<dyn>`, and `Arc<dyn>` handles.

use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::deployment_identity::build_single_use_deployment_id;

use crate::declaration::{
    AtRestCipherOperation, AtRestCipherPlanParamsOverrides,
    AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor, AtRestCustodyPurpose,
    AtRestCustodySubject, AtRestErasureReason, AtRestErasureReceiptReceiptParams,
    AtRestInputSlotForms, build_at_rest_associated_data_context, build_at_rest_cipher_plan_params,
};
use crate::error::{
    AtRestCipherCause, AtRestCipherDisposition, AtRestCipherErrorConstructorParamsOverrides,
    AtRestCipherRefusalDetail, AtRestReceiptSlot, build_at_rest_cipher_error,
};

use super::test_port_harness::{HarnessAtRestPort, poll_ready};
use super::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput,
    AtRestCipherPayloadOverrides, AtRestCipherPortParamsOverrides, AtRestEraseInputOverrides,
    AtRestOpenInputOverrides, AtRestOpenOutputOverrides, AtRestSealInputOverrides,
    IAtRestCipherPort, build_at_rest_cipher_payload, build_at_rest_cipher_port_params,
    build_at_rest_erase_input, build_at_rest_open_input, build_at_rest_open_output,
    build_at_rest_seal_input,
};

/// Covers: CR-07@v2, IW-05@v2, BRANCH-PORT-OUTPUT-COMPLETED-TIMESTAMP
/// Contract: &dyn IAtRestCipherPort, Box<dyn IAtRestCipherPort>, and Arc<dyn IAtRestCipherPort> dispatch cohesive Seal, Open, and Erase calls, committing single-use subjects under DurableStoreCustody on Seal, refusing tampered associated-data contexts and repeated single-use claims fail-closed, and confirming key_material_zeroized == true on Erase.
/// Arrange: an InFlightLease single-use SingleUseDeploymentId sealed via &dyn IAtRestCipherPort and a HolderKeyring multi-use WrappingKey sealed via Box<dyn IAtRestCipherPort> and erased via Arc<dyn IAtRestCipherPort>, plus a tampered InFlightLease context.
/// Act: Seal, tamper-Open, valid-Open, and repeat-Open the single-use lease record, then Seal, Erase, and post-erase Open the multi-use keyring record.
/// Assert: opened_once reports completed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS, single-use Seal emits Some(SingleUseCommitReceipt) under DurableStoreCustody while multi-use Seal emits None, tampered context Open returns whole expected ReceiptFormRefusal(AssociatedDataContext), valid Open reconstructs the exact SingleUseDeploymentId, repeat Open and post-Erase Open both return whole expected AlreadyClaimedSingleUseOutput, and Erase decodes key_material_zeroized == true with erasure_reason == UpgradeRetired.
#[test]
fn cohesive_dyn_port_seals_opens_and_erases_custody_subjects_across_borrowed_boxed_and_shared_handles()
 {
    // Arrange
    let single_use_port = HarnessAtRestPort::default();
    let borrowed_port: &dyn IAtRestCipherPort = &single_use_port;
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let tampered_lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeasePq),
            view: None,
        });
    let expected_deployment = build_single_use_deployment_id(Default::default());
    let seal_deployment = build_single_use_deployment_id(Default::default());
    let lease_seal_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Seal),
                purpose: Some(AtRestCustodyPurpose::InFlightLease),
                device_role: Some(None),
                ..Default::default()
            },
        )),
        expected_input_slots: None,
    });
    let lease_seal_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                subject: Some(AtRestCustodySubject::AllocatedDeploymentId(seal_deployment)),
                context: Some(lease_ctx.clone()),
                pairwise_session_key: Some(None),
            })),
        )),
        ..Default::default()
    });

    let boxed_port: Box<dyn IAtRestCipherPort> = Box::new(HarnessAtRestPort::default());
    let multi_seal_params =
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let multi_seal_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides::default());

    // Act
    let AtRestCipherOutput::SealedCiphertext(lease_sealed) =
        poll_ready(borrowed_port.invoke(lease_seal_params, lease_seal_payload))
            .expect("single-use InFlightLease Seal succeeds")
    else {
        panic!("expected SealedCiphertext output");
    };
    let lease_open_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Open(
            crate::declaration::build_at_rest_open_input_slots(
                crate::declaration::AtRestOpenInputSlotsOverrides {
                    ciphertext_form: Some(lease_sealed.ciphertext.form_descriptor()),
                    context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
                    pairwise_session_key_form: Some(None),
                },
            ),
        )),
    });
    let tampered_open_err = poll_ready(borrowed_port.invoke(
        lease_open_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(lease_sealed.ciphertext.clone()),
                    context: Some(tampered_lease_ctx),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("tampered context form must fail closed on Open");
    let opened_once = poll_ready(borrowed_port.invoke(
        lease_open_params.clone(),
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(lease_sealed.ciphertext.clone()),
                    context: Some(lease_ctx.clone()),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("valid single-use Open succeeds once");
    let repeat_open_err = poll_ready(borrowed_port.invoke(
        lease_open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(lease_sealed.ciphertext),
                    context: Some(lease_ctx),
                    pairwise_session_key: Some(None),
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("repeated single-use Open must fail with AlreadyClaimedSingleUseOutput");

    let AtRestCipherOutput::SealedCiphertext(multi_sealed) =
        poll_ready(boxed_port.invoke(multi_seal_params, multi_seal_payload))
            .expect("multi-use HolderKeyring Seal succeeds")
    else {
        panic!("expected SealedCiphertext output");
    };
    let shared_port: Arc<dyn IAtRestCipherPort> = Arc::from(boxed_port);
    let erase_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: Some(build_at_rest_cipher_plan_params(
            AtRestCipherPlanParamsOverrides {
                operation: Some(AtRestCipherOperation::Erase),
                purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                ..Default::default()
            },
        )),
        expected_input_slots: None,
    });
    let AtRestCipherOutput::ErasureConfirmed(erased_out) = poll_ready(shared_port.invoke(
        erase_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(multi_sealed.ciphertext.clone()),
                    erasure_reason: Some(AtRestErasureReason::UpgradeRetired),
                    ..Default::default()
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect("Erase confirms material erasure") else {
        panic!("expected ErasureConfirmed output");
    };
    let post_erase_open_params =
        build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
            plan_params: Some(build_at_rest_cipher_plan_params(
                AtRestCipherPlanParamsOverrides {
                    operation: Some(AtRestCipherOperation::Open),
                    purpose: Some(AtRestCustodyPurpose::HolderKeyring),
                    ..Default::default()
                },
            )),
            expected_input_slots: None,
        });
    let post_erase_err = poll_ready(shared_port.invoke(
        post_erase_open_params,
        build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(multi_sealed.ciphertext),
                    ..Default::default()
                })),
            )),
            ..Default::default()
        }),
    ))
    .expect_err("Open after Erase must fail closed");

    // Assert
    assert!(
        opened_once.completed_at_unix_millis() >= crate::declaration::MIN_ISSUED_AT_UNIX_MILLIS
    );
    let receipt = lease_sealed
        .single_use_commit_receipt
        .expect("single-use Seal emits commit receipt");
    assert_eq!(
        receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(multi_sealed.single_use_commit_receipt, None);
    assert_eq!(
        opened_once,
        AtRestCipherOutput::OpenedPlaintext(build_at_rest_open_output(AtRestOpenOutputOverrides {
            subject: Some(AtRestCustodySubject::AllocatedDeploymentId(
                expected_deployment
            )),
            completed_at_unix_millis: None,
        }))
    );
    assert_eq!(
        tampered_open_err,
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Open),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::ReceiptFormRefusal {
                    expected_slot: AtRestReceiptSlot::AssociatedDataContext,
                },
            )),
            recoverable_input: Some(None),
        })
    );
    let expected_claimed_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
            disposition: Some(AtRestCipherDisposition::ValueRefusal),
            operation: Some(AtRestCipherOperation::Open),
            cause: Some(AtRestCipherCause::RefusalDetail(
                AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            recoverable_input: Some(None),
        });
    assert_eq!(repeat_open_err, expected_claimed_err);
    assert_eq!(post_erase_err, expected_claimed_err);
    let erasure_view = erased_out
        .erasure_receipt
        .decode_receipt(AtRestErasureReceiptReceiptParams {
            accepted_form: erased_out.erasure_receipt.form_descriptor(),
        })
        .expect("erasure receipt decodes cleanly");
    assert!(erasure_view.key_material_zeroized);
    assert_eq!(
        erasure_view.erasure_reason,
        AtRestErasureReason::UpgradeRetired
    );
} // cohesive_dyn_port_seals_opens_and_erases_custody_subjects_across_borrowed_boxed_and_shared_handles
