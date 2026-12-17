//! Unit tests proving [`StorageTransactionInvocationInputs`] and [`super::StorageTransactionInvocationInputsError`]
//! boundary validation, infallible `from_parts`, secret-safe diagnostics, and constant-time equality across `XA-03`.

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretWrapperConstructorParamsOverrides;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
};

use crate::declaration::{
    STORAGE_PRESENCE_NONCE_BYTES, SingleUseCheckpointTicketViewOverrides,
    SingleUseStorageCheckpointTicketConstructorParamsOverrides, StorageSchemaVersion,
    StorageTableSchemaForm, StorageTransactionForm,
    StorageTransactionRequestConstructorParamsOverrides, build_single_use_checkpoint_ticket_view,
    build_single_use_storage_checkpoint_ticket, build_storage_transaction_request_product,
};
use crate::error::{
    CheckpointTicketUnconsumedInputParamsOverrides, EmptyStorageUnconsumedInputsParamsOverrides,
    MAX_UNCONSUMED_SINGLE_USE_INPUTS, SingleStorageUnconsumedInputParamsOverrides,
    StorageSingleUseInput, StorageUnconsumedInputs, build_checkpoint_ticket_single_use_input,
    build_checkpoint_ticket_unconsumed_input_params, build_deployment_id_single_use_input,
    build_empty_storage_unconsumed_inputs_params, build_secret_wrapper_single_use_input,
    build_single_storage_unconsumed_input_params,
};

use super::{
    StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsConstructorParamsOverrides,
    StorageTransactionInvocationInputsErrorOverrides,
    StorageTransactionInvocationInputsPartsOverrides, build_storage_transaction_invocation_inputs,
    build_storage_transaction_invocation_inputs_constructor_params,
    build_storage_transaction_invocation_inputs_error,
    build_storage_transaction_invocation_inputs_parts,
};

/// Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-ZERO-SINGLE-USE-INPUTS
/// Contract: given zero attached single-use inputs, StorageTransactionInvocationInputs::try_new admits an empty bounded StorageUnconsumedInputs carrier.
/// Arrange: default StorageTransactionInvocationInputsConstructorParams carrying an empty attached_single_use_inputs vector.
/// Act:     StorageTransactionInvocationInputs::try_new over the empty-attachment parameters.
/// Assert:  returns Ok(inputs) with empty attached_unconsumed_inputs(), empty attached_single_use_inputs(), and has_attached_single_use_inputs() == false.
#[test]
fn try_new_with_zero_single_use_inputs_admits_empty_unconsumed_carrier() {
    // Arrange
    let params = build_storage_transaction_invocation_inputs_constructor_params(
        StorageTransactionInvocationInputsConstructorParamsOverrides::default(),
    );

    // Act
    let result = StorageTransactionInvocationInputs::try_new(params);

    // Assert
    let inputs = result.expect("zero attached single-use inputs must succeed");
    assert!(inputs.attached_unconsumed_inputs().is_empty());
    assert!(inputs.attached_single_use_inputs().is_empty());
    assert!(!inputs.has_attached_single_use_inputs());
} // try_new_with_zero_single_use_inputs_admits_empty_unconsumed_carrier

/// Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-BOUNDED-SINGLE-USE-INPUTS
/// Contract: given 1..=MAX_UNCONSUMED_SINGLE_USE_INPUTS single-use attachments across CheckpointTicket, DeploymentId, and BoundaryWrapper variants, try_new admits the batch in submission order without cloning.
/// Arrange: lower-edge 1-element DeploymentId batch and upper-ceiling 16-element mixed single-use batch with distinct per-slot payloads, plus independently constructed expected vectors.
/// Act:     StorageTransactionInvocationInputs::try_new on both the 1-element and 16-element parameter sets.
/// Assert:  both return Ok with has_attached_single_use_inputs() == true, lengths 1 and MAX_UNCONSUMED_SINGLE_USE_INPUTS, and consuming into_unconsumed_inputs().into_vec() matching each expected sequence in submission order.
#[test]
fn try_new_with_bounded_single_use_inputs_preserves_submission_order_up_to_ceiling() {
    // Arrange
    let single_params = build_storage_transaction_invocation_inputs_constructor_params(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            attached_single_use_inputs: Some(vec![build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                },
            )]),
            ..StorageTransactionInvocationInputsConstructorParamsOverrides::default()
        },
    );
    let expected_single = vec![build_deployment_id_single_use_input(
        SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x71_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..SingleUseDeploymentIdConstructorParamsOverrides::default()
        },
    )];

    let ceiling_inputs: Vec<StorageSingleUseInput> = (1_u8..=16_u8)
        .map(|slot_tag| match slot_tag {
            1 | 4 | 7 | 10 | 13 | 16 => build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    view: Some(build_single_use_checkpoint_ticket_view(
                        SingleUseCheckpointTicketViewOverrides {
                            presence_nonce: Some([slot_tag; STORAGE_PRESENCE_NONCE_BYTES]),
                            ..SingleUseCheckpointTicketViewOverrides::default()
                        },
                    )),
                    ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                },
            ),
            2 | 5 | 8 | 11 | 14 => build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([slot_tag; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                },
            ),
            _ => build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(vec![slot_tag; 32]),
                ..SecretWrapperConstructorParamsOverrides::default()
            }),
        })
        .collect();
    let expected_ceiling: Vec<StorageSingleUseInput> = (1_u8..=16_u8)
        .map(|slot_tag| match slot_tag {
            1 | 4 | 7 | 10 | 13 | 16 => build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    view: Some(build_single_use_checkpoint_ticket_view(
                        SingleUseCheckpointTicketViewOverrides {
                            presence_nonce: Some([slot_tag; STORAGE_PRESENCE_NONCE_BYTES]),
                            ..SingleUseCheckpointTicketViewOverrides::default()
                        },
                    )),
                    ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                },
            ),
            2 | 5 | 8 | 11 | 14 => build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([slot_tag; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                },
            ),
            _ => build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(vec![slot_tag; 32]),
                ..SecretWrapperConstructorParamsOverrides::default()
            }),
        })
        .collect();
    let ceiling_params = build_storage_transaction_invocation_inputs_constructor_params(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            attached_single_use_inputs: Some(ceiling_inputs),
            ..StorageTransactionInvocationInputsConstructorParamsOverrides::default()
        },
    );

    // Act
    let single_admitted = StorageTransactionInvocationInputs::try_new(single_params)
        .expect("1 attached single-use input must be admitted");
    let ceiling_admitted = StorageTransactionInvocationInputs::try_new(ceiling_params)
        .expect("MAX_UNCONSUMED_SINGLE_USE_INPUTS attached inputs must be admitted");

    // Assert
    assert!(single_admitted.has_attached_single_use_inputs());
    assert_eq!(single_admitted.attached_unconsumed_inputs().len(), 1);
    assert_eq!(
        single_admitted.into_unconsumed_inputs().into_vec(),
        expected_single
    );

    assert!(ceiling_admitted.has_attached_single_use_inputs());
    assert_eq!(
        ceiling_admitted.attached_unconsumed_inputs().len(),
        MAX_UNCONSUMED_SINGLE_USE_INPUTS
    );
    assert_eq!(
        ceiling_admitted.into_unconsumed_inputs().into_vec(),
        expected_ceiling
    );
} // try_new_with_bounded_single_use_inputs_preserves_submission_order_up_to_ceiling

/// Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-TRY-NEW-EXCEEDS-MAX-SINGLE-USE-INPUTS
/// Contract: given more than MAX_UNCONSUMED_SINGLE_USE_INPUTS single-use inputs, try_new fails closed with StorageTransactionInvocationInputsError exposing secret-safe diagnostics, None Error::source, PartialEq, and full by-move recovery.
/// Arrange: 17-item oversized batch starting with a SecretWrapper-backed BoundaryWrapper carrying marker bytes b"TOP_SECRET_SINGLE_USE_BYTES_0017", a DeploymentId, and 15 CheckpointTicket items, plus matching and differing expected errors.
/// Act:     StorageTransactionInvocationInputs::try_new on the oversized batch, followed by actual_count, max_count, unconsumed_single_use_inputs, Error::source, Debug, Display, PartialEq, and into_unconsumed_single_use_inputs.
/// Assert:  returns Err matching expected_error and differing from differing_error, counts are (17, 16) with borrowed unconsumed_single_use_inputs().len() == 17, Error::source is None, Debug and Display emit descriptor summaries without leaking secret marker bytes, and all 17 inputs are recovered intact in submission order.
#[test]
fn try_new_exceeding_max_single_use_inputs_refuses_and_recovers_all_inputs_by_move() {
    // Arrange
    let secret_marker = b"TOP_SECRET_SINGLE_USE_BYTES_0017";
    let params = build_storage_transaction_invocation_inputs_constructor_params(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            attached_single_use_inputs: Some(
                (1_u8..=17_u8)
                    .map(|slot_tag| match slot_tag {
                        1 => build_secret_wrapper_single_use_input(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(secret_marker.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ),
                        2 => build_deployment_id_single_use_input(
                            SingleUseDeploymentIdConstructorParamsOverrides {
                                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                    bytes: Some([0xA2_u8; BYTES64_IDENTIFIER_BYTES]),
                                })),
                                ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                            },
                        ),
                        _ => build_checkpoint_ticket_single_use_input(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(
                                            [slot_tag; STORAGE_PRESENCE_NONCE_BYTES],
                                        ),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                                ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                            },
                        ),
                    })
                    .collect(),
            ),
            ..StorageTransactionInvocationInputsConstructorParamsOverrides::default()
        },
    );
    let expected_error = build_storage_transaction_invocation_inputs_error(
        StorageTransactionInvocationInputsErrorOverrides {
            unconsumed_single_use_inputs: Some(
                (1_u8..=17_u8)
                    .map(|slot_tag| match slot_tag {
                        1 => build_secret_wrapper_single_use_input(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(secret_marker.to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        ),
                        2 => build_deployment_id_single_use_input(
                            SingleUseDeploymentIdConstructorParamsOverrides {
                                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                    bytes: Some([0xA2_u8; BYTES64_IDENTIFIER_BYTES]),
                                })),
                                ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                            },
                        ),
                        _ => build_checkpoint_ticket_single_use_input(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(
                                            [slot_tag; STORAGE_PRESENCE_NONCE_BYTES],
                                        ),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                                ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                            },
                        ),
                    })
                    .collect(),
            ),
        },
    );
    let differing_error = build_storage_transaction_invocation_inputs_error(
        StorageTransactionInvocationInputsErrorOverrides::default(),
    );
    let expected_recovered: Vec<StorageSingleUseInput> = (1_u8..=17_u8)
        .map(|slot_tag| match slot_tag {
            1 => build_secret_wrapper_single_use_input(SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(secret_marker.to_vec()),
                ..SecretWrapperConstructorParamsOverrides::default()
            }),
            2 => build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0xA2_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                },
            ),
            _ => build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                    view: Some(build_single_use_checkpoint_ticket_view(
                        SingleUseCheckpointTicketViewOverrides {
                            presence_nonce: Some([slot_tag; STORAGE_PRESENCE_NONCE_BYTES]),
                            ..SingleUseCheckpointTicketViewOverrides::default()
                        },
                    )),
                    ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                },
            ),
        })
        .collect();

    // Act
    let err = StorageTransactionInvocationInputs::try_new(params)
        .expect_err("17 attached single-use inputs exceeding ceiling 16 must fail closed");
    let actual_count = err.actual_count();
    let max_count = err.max_count();
    let borrowed_len = err.unconsumed_single_use_inputs().len();
    let source_is_none = err.source().is_none();
    let debug_text = format!("{err:?}");
    let display_text = format!("{err}");
    let matches_expected = err == expected_error;
    let differs_from_default = err != differing_error;
    let recovered = err.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(actual_count, 17);
    assert_eq!(max_count, MAX_UNCONSUMED_SINGLE_USE_INPUTS);
    assert_eq!(borrowed_len, 17);
    assert!(source_is_none);
    assert!(matches_expected);
    assert!(differs_from_default);
    assert!(debug_text.contains("StorageTransactionInvocationInputsError"));
    assert!(debug_text.contains("BoundaryWrapper"));
    assert!(debug_text.contains("DeploymentId"));
    assert!(debug_text.contains("CheckpointTicket"));
    assert!(!debug_text.contains("TOP_SECRET_SINGLE_USE_BYTES_0017"));
    assert!(display_text.contains("17"));
    assert!(display_text.contains("16"));
    assert!(display_text.contains("boundary_wrapper("));
    assert!(display_text.contains("deployment_id("));
    assert!(display_text.contains("checkpoint_ticket("));
    assert!(!display_text.contains("TOP_SECRET_SINGLE_USE_BYTES_0017"));
    assert_eq!(recovered, expected_recovered);
} // try_new_exceeding_max_single_use_inputs_refuses_and_recovers_all_inputs_by_move

/// Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-FROM-PARTS
/// Contract: StorageTransactionInvocationInputs::from_parts moves validated StorageTransactionRequestProduct and bounded StorageUnconsumedInputs directly into private fields with zero runtime checks across from_empty, from_single_input, and from_checkpoint_ticket carriers.
/// Arrange: three StorageTransactionInvocationInputsParts instances with distinct request forms backed by StorageUnconsumedInputs::from_empty, from_single_input (DeploymentId), and from_checkpoint_ticket (Some(ticket)), plus independent expected unconsumed carriers.
/// Act:     StorageTransactionInvocationInputs::from_parts over each validated parts object.
/// Assert:  empty-parts inputs preserve read_form and report zero attachments while single-input and checkpoint-ticket parts preserve their exact request forms, report has_attached_single_use_inputs() == true, and match their expected StorageUnconsumedInputs.
#[test]
fn from_parts_moves_validated_request_and_bounded_unconsumed_inputs_infallibly() {
    // Arrange
    let read_form = StorageTransactionForm::ReadSnapshot {
        table_schema: StorageTableSchemaForm::Resolutions {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let single_write_form = StorageTransactionForm::AtomicWrite {
        table_schema: StorageTableSchemaForm::Requests {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let ticket_fenced_form = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: StorageTableSchemaForm::Health {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let empty_parts = build_storage_transaction_invocation_inputs_parts(
        StorageTransactionInvocationInputsPartsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(read_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(StorageUnconsumedInputs::from_empty(
                build_empty_storage_unconsumed_inputs_params(
                    EmptyStorageUnconsumedInputsParamsOverrides,
                ),
            )),
        },
    );
    let single_parts = build_storage_transaction_invocation_inputs_parts(
        StorageTransactionInvocationInputsPartsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(single_write_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(StorageUnconsumedInputs::from_single_input(
                build_single_storage_unconsumed_input_params(
                    SingleStorageUnconsumedInputParamsOverrides {
                        input: Some(build_deployment_id_single_use_input(
                            SingleUseDeploymentIdConstructorParamsOverrides {
                                view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                                    bytes: Some([0xB4_u8; BYTES64_IDENTIFIER_BYTES]),
                                })),
                                ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        },
    );
    let ticket_parts = build_storage_transaction_invocation_inputs_parts(
        StorageTransactionInvocationInputsPartsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(ticket_fenced_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(StorageUnconsumedInputs::from_checkpoint_ticket(
                build_checkpoint_ticket_unconsumed_input_params(
                    CheckpointTicketUnconsumedInputParamsOverrides {
                        migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                                view: Some(build_single_use_checkpoint_ticket_view(
                                    SingleUseCheckpointTicketViewOverrides {
                                        presence_nonce: Some(
                                            [0xC5_u8; STORAGE_PRESENCE_NONCE_BYTES],
                                        ),
                                        ..SingleUseCheckpointTicketViewOverrides::default()
                                    },
                                )),
                                ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                            },
                        ))),
                    },
                ),
            )),
        },
    );
    let expected_single = StorageUnconsumedInputs::from_single_input(
        build_single_storage_unconsumed_input_params(SingleStorageUnconsumedInputParamsOverrides {
            input: Some(build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides {
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0xB4_u8; BYTES64_IDENTIFIER_BYTES]),
                    })),
                    ..SingleUseDeploymentIdConstructorParamsOverrides::default()
                },
            )),
        }),
    );
    let expected_ticket = StorageUnconsumedInputs::from_checkpoint_ticket(
        build_checkpoint_ticket_unconsumed_input_params(
            CheckpointTicketUnconsumedInputParamsOverrides {
                migration_ticket: Some(Some(build_single_use_storage_checkpoint_ticket(
                    SingleUseStorageCheckpointTicketConstructorParamsOverrides {
                        view: Some(build_single_use_checkpoint_ticket_view(
                            SingleUseCheckpointTicketViewOverrides {
                                presence_nonce: Some([0xC5_u8; STORAGE_PRESENCE_NONCE_BYTES]),
                                ..SingleUseCheckpointTicketViewOverrides::default()
                            },
                        )),
                        ..SingleUseStorageCheckpointTicketConstructorParamsOverrides::default()
                    },
                ))),
            },
        ),
    );

    // Act
    let from_empty = StorageTransactionInvocationInputs::from_parts(empty_parts);
    let from_single = StorageTransactionInvocationInputs::from_parts(single_parts);
    let from_ticket = StorageTransactionInvocationInputs::from_parts(ticket_parts);

    // Assert
    assert_eq!(from_empty.request().form(), read_form);
    assert!(!from_empty.has_attached_single_use_inputs());
    assert!(from_empty.attached_unconsumed_inputs().is_empty());

    assert_eq!(from_single.request().form(), single_write_form);
    assert!(from_single.has_attached_single_use_inputs());
    assert_eq!(from_single.attached_unconsumed_inputs(), &expected_single);

    assert_eq!(from_ticket.request().form(), ticket_fenced_form);
    assert!(from_ticket.has_attached_single_use_inputs());
    assert_eq!(from_ticket.attached_unconsumed_inputs(), &expected_ticket);
} // from_parts_moves_validated_request_and_bounded_unconsumed_inputs_infallibly

/// Covers: XA-03, BRANCH-TX-INVOCATION-INPUTS-INSPECT-AND-INTO-PARTS
/// Contract: non-consuming accessors borrow request and bounded single-use slices, Debug renders descriptor-only summaries without reading secret bytes, test PartialEq compares wrapped payloads in constant time, and into_parts plus into_unconsumed_inputs move fields without cloning.
/// Arrange: LeaseFencedAtomicWrite transaction invocation inputs carrying a SecretWrapper-backed BoundaryWrapper (b"SECRET_MATERIAL_NEVER_LOGGED_32B"), a matching instance, and a differing-secret instance (b"DIFFERENT_SECRET_MATERIAL_AT_32B").
/// Act:     call request, attached_unconsumed_inputs, attached_single_use_inputs, has_attached_single_use_inputs, Debug::fmt, PartialEq::eq, into_parts, and into_unconsumed_inputs.
/// Assert:  accessors return fenced_form, 1-item carrier and slice lengths, and has_attached_single_use_inputs() == true; Debug omits the secret marker while naming BoundaryWrapper; PartialEq matches identical secrets and rejects differing secrets; and into_parts plus into_unconsumed_inputs recover exact expected values.
#[test]
fn inspect_diagnostics_equality_and_into_parts_preserve_secret_safety_and_move_semantics() {
    // Arrange
    let fenced_form = StorageTransactionForm::LeaseFencedAtomicWrite {
        table_schema: StorageTableSchemaForm::Jobs {
            schema_version: StorageSchemaVersion::V1,
        },
    };
    let subject = build_storage_transaction_invocation_inputs(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(fenced_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(b"SECRET_MATERIAL_NEVER_LOGGED_32B".to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )]),
        },
    );
    let matching_subject = build_storage_transaction_invocation_inputs(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(fenced_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(b"SECRET_MATERIAL_NEVER_LOGGED_32B".to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )]),
        },
    );
    let differing_secret_subject = build_storage_transaction_invocation_inputs(
        StorageTransactionInvocationInputsConstructorParamsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(fenced_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(vec![build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(b"DIFFERENT_SECRET_MATERIAL_AT_32B".to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )]),
        },
    );
    let expected_parts = build_storage_transaction_invocation_inputs_parts(
        StorageTransactionInvocationInputsPartsOverrides {
            request: Some(build_storage_transaction_request_product(
                StorageTransactionRequestConstructorParamsOverrides {
                    form: Some(fenced_form),
                    view: None,
                },
            )),
            attached_single_use_inputs: Some(StorageUnconsumedInputs::from_single_input(
                build_single_storage_unconsumed_input_params(
                    SingleStorageUnconsumedInputParamsOverrides {
                        input: Some(build_secret_wrapper_single_use_input(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(b"SECRET_MATERIAL_NEVER_LOGGED_32B".to_vec()),
                                ..SecretWrapperConstructorParamsOverrides::default()
                            },
                        )),
                    },
                ),
            )),
        },
    );
    let expected_unconsumed = StorageUnconsumedInputs::from_single_input(
        build_single_storage_unconsumed_input_params(SingleStorageUnconsumedInputParamsOverrides {
            input: Some(build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    secret_bytes: Some(b"SECRET_MATERIAL_NEVER_LOGGED_32B".to_vec()),
                    ..SecretWrapperConstructorParamsOverrides::default()
                },
            )),
        }),
    );

    // Act
    let borrowed_form = subject.request().form();
    let carrier_len = subject.attached_unconsumed_inputs().len();
    let slice_len = subject.attached_single_use_inputs().len();
    let has_attached = subject.has_attached_single_use_inputs();
    let debug_text = format!("{subject:?}");
    let equals_matching = subject == matching_subject;
    let differs_on_secret = subject != differing_secret_subject;
    let extracted_parts = subject.into_parts();
    let extracted_unconsumed = matching_subject.into_unconsumed_inputs();

    // Assert
    assert_eq!(borrowed_form, fenced_form);
    assert_eq!(carrier_len, 1);
    assert_eq!(slice_len, 1);
    assert!(has_attached);
    assert!(debug_text.contains("StorageTransactionInvocationInputs"));
    assert!(debug_text.contains("BoundaryWrapper"));
    assert!(!debug_text.contains("SECRET_MATERIAL_NEVER_LOGGED_32B"));
    assert!(equals_matching);
    assert!(differs_on_secret);
    assert_eq!(extracted_parts, expected_parts);
    assert_eq!(extracted_unconsumed, expected_unconsumed);
} // inspect_diagnostics_equality_and_into_parts_preserve_secret_safety_and_move_semantics
