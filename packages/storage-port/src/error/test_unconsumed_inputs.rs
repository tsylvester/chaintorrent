//! Unit tests for [`StorageUnconsumedInputs`] infallible constructors, capacity-bounded `try_new`, diagnostics,
//! equality, and consuming `into_vec` extraction.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
};
use protocol_products::deployment_identity::SingleUseDeploymentIdConstructorParamsOverrides;

use crate::declaration::SingleUseStorageCheckpointTicketConstructorParamsOverrides;

use super::interface::{
    MAX_UNCONSUMED_SINGLE_USE_INPUTS, StorageErrorConstructionReason, StorageSingleUseInputKind,
    StorageUnconsumedInputs,
};
use super::mock::{
    CheckpointTicketUnconsumedInputParamsOverrides, EmptyStorageUnconsumedInputsParamsOverrides,
    SingleStorageUnconsumedInputParamsOverrides, StorageErrorConstructionErrorOverrides,
    StorageUnconsumedInputsConstructorParamsOverrides, StorageUnconsumedInputsOverrides,
    build_checkpoint_ticket_single_use_input, build_checkpoint_ticket_unconsumed_input_params,
    build_deployment_id_single_use_input, build_empty_storage_unconsumed_inputs_params,
    build_secret_wrapper_single_use_input, build_single_storage_unconsumed_input_params,
    build_storage_error_construction_error, build_storage_unconsumed_inputs,
    build_storage_unconsumed_inputs_constructor_params,
};
use super::single_use_and_causes::single_use_input_descriptors_eq;

/// Covers: XA-03, BRANCH-UNCONSUMED-INPUTS-INFALLIBLE-CONSTRUCTORS-AND-ACCESSORS, BRANCH-UNCONSUMED-INPUTS-TRY-NEW-BOUND-CHECK
/// Contract: StorageUnconsumedInputs constructs 0- or 1-element carriers infallibly via from_empty, from_single_input, and from_checkpoint_ticket, enforces 0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS (16) in try_new while preserving oversized inputs in StorageErrorConstructionError, formats descriptor-only Debug and Display, and implements PartialEq and consuming into_vec extraction.
/// Arrange: EmptyStorageUnconsumedInputsParams, SingleStorageUnconsumedInputParams with a secret-wrapped sentinel BoundaryWrapper, CheckpointTicketUnconsumedInputParams (Some and None), a 16-element valid try_new batch, and a 17-element oversized try_new batch.
/// Act: construct carriers via from_empty, from_single_input, from_checkpoint_ticket, and try_new, inspect as_slice, len, is_empty, Debug, Display, and PartialEq, and extract inputs by move via into_vec and into_unconsumed_single_use_inputs.
/// Assert: empty carriers report len 0 and is_empty true, single-element carriers report len 1 and descriptor-only Debug/Display omitting sentinel secret bytes, 16-element try_new succeeds, 17-element try_new equals the whole expected StorageErrorConstructionError and recovers all 17 inputs intact, and into_vec moves out exact single-use inputs.
#[test]
fn storage_unconsumed_inputs_constructs_infallibly_enforces_try_new_bound_and_formats_secret_free()
{
    // Arrange
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let sentinel = b"UNCONSUMED_CARRIER_SECRET_32BYTE".to_vec();
    let single_params_a =
        build_single_storage_unconsumed_input_params(SingleStorageUnconsumedInputParamsOverrides {
            input: Some(build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(sentinel.clone()),
                },
            )),
        });
    let single_params_b =
        build_single_storage_unconsumed_input_params(SingleStorageUnconsumedInputParamsOverrides {
            input: Some(build_secret_wrapper_single_use_input(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(sentinel.clone()),
                },
            )),
        });
    let single_diff_bytes = build_storage_unconsumed_inputs(StorageUnconsumedInputsOverrides {
        inputs: Some(vec![build_secret_wrapper_single_use_input(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(b"OTHER_UNCONSUMED_SECRET_32_BYTES".to_vec()),
            },
        )]),
    });
    let expected_single_vec = vec![build_secret_wrapper_single_use_input(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_form),
            secret_bytes: Some(sentinel),
        },
    )];

    let cp_some_params = build_checkpoint_ticket_unconsumed_input_params(
        CheckpointTicketUnconsumedInputParamsOverrides::default(),
    );
    let cp_none_params = build_checkpoint_ticket_unconsumed_input_params(
        CheckpointTicketUnconsumedInputParamsOverrides {
            migration_ticket: Some(None),
        },
    );

    let max_batch: Vec<_> = (0..MAX_UNCONSUMED_SINGLE_USE_INPUTS)
        .map(|_| {
            build_deployment_id_single_use_input(
                SingleUseDeploymentIdConstructorParamsOverrides::default(),
            )
        })
        .collect();
    let oversized_batch: Vec<_> = (0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS)
        .map(|_| {
            build_checkpoint_ticket_single_use_input(
                SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
            )
        })
        .collect();
    let expected_oversized_err =
        build_storage_error_construction_error(StorageErrorConstructionErrorOverrides {
            reason: Some(
                StorageErrorConstructionReason::UnconsumedSingleUseInputsExceedMaximum {
                    actual_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1,
                    max_count: MAX_UNCONSUMED_SINGLE_USE_INPUTS,
                },
            ),
            unconsumed_single_use_inputs: Some(
                (0..=MAX_UNCONSUMED_SINGLE_USE_INPUTS)
                    .map(|_| {
                        build_checkpoint_ticket_single_use_input(
                            SingleUseStorageCheckpointTicketConstructorParamsOverrides::default(),
                        )
                    })
                    .collect(),
            ),
        });

    // Act
    let empty_carrier = StorageUnconsumedInputs::from_empty(
        build_empty_storage_unconsumed_inputs_params(EmptyStorageUnconsumedInputsParamsOverrides),
    );
    let single_carrier_a = StorageUnconsumedInputs::from_single_input(single_params_a);
    let single_carrier_b = StorageUnconsumedInputs::from_single_input(single_params_b);
    let cp_some_carrier = StorageUnconsumedInputs::from_checkpoint_ticket(cp_some_params);
    let cp_none_carrier = StorageUnconsumedInputs::from_checkpoint_ticket(cp_none_params);
    let max_res =
        StorageUnconsumedInputs::try_new(build_storage_unconsumed_inputs_constructor_params(
            StorageUnconsumedInputsConstructorParamsOverrides {
                inputs: Some(max_batch),
            },
        ));
    let oversized_res =
        StorageUnconsumedInputs::try_new(build_storage_unconsumed_inputs_constructor_params(
            StorageUnconsumedInputsConstructorParamsOverrides {
                inputs: Some(oversized_batch),
            },
        ));

    let single_debug = format!("{single_carrier_a:?}");
    let single_display = single_carrier_a.to_string();
    let descriptor_eq =
        single_use_input_descriptors_eq(single_carrier_a.as_slice(), single_diff_bytes.as_slice());

    // Assert
    assert!(empty_carrier.is_empty());
    assert_eq!(empty_carrier.len(), 0);
    assert!(empty_carrier.as_slice().is_empty());
    assert_eq!(cp_none_carrier, empty_carrier);

    assert!(!cp_some_carrier.is_empty());
    assert_eq!(cp_some_carrier.len(), 1);
    assert_eq!(
        cp_some_carrier.as_slice()[0].kind(),
        StorageSingleUseInputKind::CheckpointTicket
    );

    assert!(!single_carrier_a.is_empty());
    assert_eq!(single_carrier_a.len(), 1);
    assert_eq!(single_carrier_a, single_carrier_b);
    assert_ne!(single_carrier_a, single_diff_bytes);
    assert!(descriptor_eq);
    assert!(single_debug.contains("WrappingKey"));
    assert!(!single_debug.contains("UNCONSUMED_CARRIER_SECRET"));
    assert!(single_display.contains("wrapping_key"));
    assert!(!single_display.contains("UNCONSUMED_CARRIER_SECRET"));
    assert_eq!(single_carrier_a.into_vec(), expected_single_vec);

    let max_carrier = max_res.expect("16 single-use inputs lie within capacity bound");
    assert_eq!(max_carrier.len(), MAX_UNCONSUMED_SINGLE_USE_INPUTS);

    let oversized_err = oversized_res.expect_err("17 single-use inputs exceed capacity bound");
    assert_eq!(oversized_err, expected_oversized_err);
    assert_eq!(
        oversized_err.into_unconsumed_single_use_inputs().len(),
        MAX_UNCONSUMED_SINGLE_USE_INPUTS + 1
    );
} // storage_unconsumed_inputs_constructs_infallibly_enforces_try_new_bound_and_formats_secret_free
