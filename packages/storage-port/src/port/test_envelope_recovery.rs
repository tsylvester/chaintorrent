//! Unit tests proving [`StorageInput::into_unconsumed_inputs`], [`StorageInvocationEnvelope::into_unconsumed_inputs`],
//! and infallible pre-custody [`StorageError`] single-use recovery across `XA-03`.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides;
use protocol_products::deployment_identity::SingleUseDeploymentIdConstructorParamsOverrides;

use crate::declaration::{
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageCheckpointForm,
    StorageCheckpointInvocationInputsOverrides, StorageCheckpointRequestConstructorParamsOverrides,
    StorageInputSlot, StorageRootIdentifier, StorageSchemaVersion, StorageTableId,
    build_single_use_storage_checkpoint_ticket, build_storage_checkpoint_invocation_inputs,
    build_storage_checkpoint_request_product,
};
use crate::error::{
    PreCustodyMemberStorageErrorParamsOverrides, PreCustodyRefusalStorageErrorParamsOverrides,
    StorageDisposition, StorageError, StorageErrorCause, StorageErrorOverrides,
    StoragePreCustodyDisposition, StorageRecoverableRefusalDetail, StorageRefusalDetail,
    StorageSingleUseInput, SyntheticStorageMemberError, SyntheticStorageMemberErrorOverrides,
    build_deployment_id_single_use_input, build_pre_custody_member_storage_error_params,
    build_pre_custody_refusal_storage_error_params, build_secret_wrapper_single_use_input,
    build_storage_error, build_synthetic_storage_member_error,
};

use super::{
    StorageInput, StorageInputOverrides, StorageInvocationEnvelope,
    StorageInvocationEnvelopeOverrides,
    StorageTransactionInvocationInputsConstructorParamsOverrides, build_storage_input,
    build_storage_invocation_envelope, build_storage_transaction_invocation_inputs,
};

/// Covers: XA-03, BRANCH-INVOCATION-ENVELOPE-AND-INPUT-INTO-UNCONSUMED-INPUTS
/// Contract: StorageInput::into_unconsumed_inputs and StorageInvocationEnvelope::into_unconsumed_inputs extract bounded StorageUnconsumedInputs across Fresh(Transaction), Fresh(Checkpoint) with Some/None ticket, and ResumeByKey for infallible pre-custody StorageError construction.
/// Arrange: Fresh(Transaction) carrying 2 single-use inputs, Fresh(Checkpoint(PrepareMigration)) carrying 1 migration ticket, Checkpoint(CreateCheckpoint) carrying None ticket, and ResumeByKey, paired with expected whole StorageError and SyntheticStorageMemberError values.
/// Act:     consume each envelope/input via into_unconsumed_inputs and pass the resulting carriers infallibly into StorageError::from_pre_custody_refusal and StorageError::from_pre_custody_member.
/// Assert:  whole outer StorageError equality holds on each error, downcast_member_source recovers the exact SyntheticStorageMemberError, and into_unconsumed_single_use_inputs recovers 2, 1, 0, and 0 items respectively.
#[test]
fn envelope_and_input_into_unconsumed_inputs_transfer_infallibly_into_pre_custody_errors() {
    // Arrange
    let fresh_tx_envelope = build_storage_invocation_envelope(StorageInvocationEnvelopeOverrides {
        envelope: Some(StorageInvocationEnvelope::Fresh(build_storage_input(
            StorageInputOverrides {
                input: Some(StorageInput::Transaction(
                    build_storage_transaction_invocation_inputs(
                        StorageTransactionInvocationInputsConstructorParamsOverrides {
                            attached_single_use_inputs: Some(vec![
                                build_deployment_id_single_use_input(
                                    SingleUseDeploymentIdConstructorParamsOverrides::default(),
                                ),
                                build_secret_wrapper_single_use_input(
                                    SecretWrapperConstructorParamsOverrides::default(),
                                ),
                            ]),
                            ..StorageTransactionInvocationInputsConstructorParamsOverrides::default(
                            )
                        },
                    ),
                )),
            },
        ))),
    });
    let migration_form = StorageCheckpointForm::PrepareMigration {
        store_root: StorageRootIdentifier::JobStore,
        source_version: StorageSchemaVersion::V1,
        target_version: StorageSchemaVersion::V1,
    };
    let fresh_migration_cp_envelope =
        build_storage_invocation_envelope(StorageInvocationEnvelopeOverrides {
            envelope: Some(StorageInvocationEnvelope::Fresh(build_storage_input(
                StorageInputOverrides {
                    input: Some(StorageInput::Checkpoint(
                        build_storage_checkpoint_invocation_inputs(
                            StorageCheckpointInvocationInputsOverrides {
                                request: Some(build_storage_checkpoint_request_product(
                                    StorageCheckpointRequestConstructorParamsOverrides {
                                        form: Some(migration_form),
                                        view: None,
                                    },
                                )),
                                migration_ticket: None,
                            },
                        ),
                    )),
                },
            ))),
        });
    let unticketed_cp_input = build_storage_input(StorageInputOverrides {
        input: Some(StorageInput::Checkpoint(
            build_storage_checkpoint_invocation_inputs(
                StorageCheckpointInvocationInputsOverrides::default(),
            ),
        )),
    });
    let resume_envelope = build_storage_invocation_envelope(StorageInvocationEnvelopeOverrides {
        envelope: Some(StorageInvocationEnvelope::ResumeByKey),
    });

    let expected_tx_recovered = vec![
        build_deployment_id_single_use_input(
            SingleUseDeploymentIdConstructorParamsOverrides::default(),
        ),
        build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides::default()),
    ];
    let expected_tx_refusal = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::LiveLeaseConflict,
        )),
        context: None,
        unconsumed_single_use_inputs: Some(vec![
            build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            ),
            build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides::default(),
            ),
        ]),
    });

    let expected_member_source =
        build_synthetic_storage_member_error(SyntheticStorageMemberErrorOverrides {
            table_id: Some(StorageTableId::Resolutions),
            detail: Some(String::from("checkpoint pre-commit lock timeout")),
            ..SyntheticStorageMemberErrorOverrides::default()
        });
    let expected_cp_recovered = vec![StorageSingleUseInput::CheckpointTicket(
        build_single_use_storage_checkpoint_ticket(
            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                checkpoint_form: Some(migration_form),
                view: None,
            },
        ),
    )];
    let expected_cp_member_error = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::PreEffectFailure),
        cause: None,
        context: None,
        unconsumed_single_use_inputs: Some(vec![StorageSingleUseInput::CheckpointTicket(
            build_single_use_storage_checkpoint_ticket(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    checkpoint_form: Some(migration_form),
                    view: None,
                },
            ),
        )]),
    });

    let expected_unticketed_refusal = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::ReceiptFormRefusal {
                expected_slot: StorageInputSlot::CheckpointRequestSlot,
            },
        )),
        context: None,
        unconsumed_single_use_inputs: Some(Vec::new()),
    });

    let expected_resume_refusal = build_storage_error(StorageErrorOverrides {
        disposition: Some(StorageDisposition::ValueRefusal),
        cause: Some(StorageErrorCause::RefusalDetail(
            StorageRefusalDetail::KeyPayloadMismatch,
        )),
        context: None,
        unconsumed_single_use_inputs: Some(Vec::new()),
    });

    // Act
    let tx_refusal =
        StorageError::from_pre_custody_refusal(build_pre_custody_refusal_storage_error_params(
            PreCustodyRefusalStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::ValueRefusal),
                detail: Some(StorageRecoverableRefusalDetail::LiveLeaseConflict),
                unconsumed_single_use_inputs: Some(fresh_tx_envelope.into_unconsumed_inputs()),
                ..PreCustodyRefusalStorageErrorParamsOverrides::default()
            },
        ));
    let cp_member_error =
        StorageError::from_pre_custody_member(build_pre_custody_member_storage_error_params(
            PreCustodyMemberStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::PreEffectFailure),
                source: Some(Box::new(build_synthetic_storage_member_error(
                    SyntheticStorageMemberErrorOverrides {
                        table_id: Some(StorageTableId::Resolutions),
                        detail: Some(String::from("checkpoint pre-commit lock timeout")),
                        ..SyntheticStorageMemberErrorOverrides::default()
                    },
                ))),
                unconsumed_single_use_inputs: Some(
                    fresh_migration_cp_envelope.into_unconsumed_inputs(),
                ),
                ..PreCustodyMemberStorageErrorParamsOverrides::default()
            },
        ));
    let unticketed_refusal =
        StorageError::from_pre_custody_refusal(build_pre_custody_refusal_storage_error_params(
            PreCustodyRefusalStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::ValueRefusal),
                detail: Some(StorageRecoverableRefusalDetail::ReceiptFormRefusal {
                    expected_slot: StorageInputSlot::CheckpointRequestSlot,
                }),
                unconsumed_single_use_inputs: Some(unticketed_cp_input.into_unconsumed_inputs()),
                ..PreCustodyRefusalStorageErrorParamsOverrides::default()
            },
        ));
    let resume_refusal =
        StorageError::from_pre_custody_refusal(build_pre_custody_refusal_storage_error_params(
            PreCustodyRefusalStorageErrorParamsOverrides {
                disposition: Some(StoragePreCustodyDisposition::ValueRefusal),
                detail: Some(StorageRecoverableRefusalDetail::KeyPayloadMismatch),
                unconsumed_single_use_inputs: Some(resume_envelope.into_unconsumed_inputs()),
                ..PreCustodyRefusalStorageErrorParamsOverrides::default()
            },
        ));

    // Assert
    assert_eq!(tx_refusal, expected_tx_refusal);
    assert_eq!(
        tx_refusal.into_unconsumed_single_use_inputs(),
        expected_tx_recovered
    );

    assert_eq!(cp_member_error, expected_cp_member_error);
    assert_eq!(
        cp_member_error.downcast_member_source::<SyntheticStorageMemberError>(),
        Some(&expected_member_source)
    );
    assert_eq!(
        cp_member_error.into_unconsumed_single_use_inputs(),
        expected_cp_recovered
    );

    assert_eq!(unticketed_refusal, expected_unticketed_refusal);
    assert!(
        unticketed_refusal
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );

    assert_eq!(resume_refusal, expected_resume_refusal);
    assert!(
        resume_refusal
            .into_unconsumed_single_use_inputs()
            .is_empty()
    );
} // envelope_and_input_into_unconsumed_inputs_transfer_infallibly_into_pre_custody_errors
