//! Unit tests proving `RedbIdempotencyStoreError` single-use recovery, split, and family lifting for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use at_rest_cipher_port::error::{
    AtRestCipherError, AtRestCipherErrorConstructorParamsOverrides, build_at_rest_cipher_error,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use clock_port::error::{ClockError, ClockErrorConstructorParamsOverrides, build_clock_error};
use filesystem_port::error::{FilesystemError, FilesystemErrorOverrides, build_filesystem_error};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, SingleUseCustodySlot, SingleUseCustodySlotForm,
    SingleUseCustodySlotOverrides, SingleUseCustodyValue, build_single_use_custody_slot,
};
use idempotency_store_port::error::IdempotencyStoreDisposition;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, SingleUseDeploymentIdConstructorParamsOverrides,
    build_single_use_deployment_id,
};

use super::interface::{RedbErrorCauseKind, RedbIdempotencyStoreError};
use super::mock::{
    RedbIdempotencyStoreCauseOverrides, RedbIdempotencyStoreErrorOverrides,
    build_redb_idempotency_store_cause, build_redb_idempotency_store_error,
};

/// Covers: XA-03@v2, CR-07@v3, BRANCH-ERROR-RECOVER-AND-SPLIT-SINGLE-USE, BRANCH-ERROR-INTO-FAMILY-PRE-CUSTODY, BRANCH-ERROR-INTO-FAMILY-POST-CUSTODY
/// Contract: move recovery preserves encounter order and partitions slots cleanly, split detaches slots while preserving cause, and into_family_error lifts both pre-custody and post-custody errors into IdempotencyStoreError with downcastable RedbIdempotencyStoreError and nested inner family causes.
/// Arrange: pre-custody errors carrying mixed RawWrapper and DeploymentAllocation slots plus Clock/Filesystem/AtRestCipher causes, and post-custody SettledPostEffectFailure and AmbiguousInFlightFailure errors.
/// Act: exercise into_unconsumed_single_use_slots, into_partitioned_single_use_inputs, split_unconsumed_single_use_inputs, and into_family_error across all four dispositions.
/// Assert: recovered slots preserve exact encounter order and content equality across partitions, split error equals the expected stripped member error, and lifted IdempotencyStoreError downcasts to the exact expected RedbIdempotencyStoreError whose Error::source downcasts to the exact expected ClockError/FilesystemError/AtRestCipherError.
#[test]
fn move_recovery_split_and_family_lifting_preserve_slots_and_nested_sources() {
    // Arrange
    let slot_six_secret = b"SECRET_SLOT_SIX!";
    let slot_six_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: slot_six_secret.len(),
    };
    let clock_slot_secret = b"CLOCK_SLOT_BYTES";
    let clock_slot_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: clock_slot_secret.len(),
    };
    let expected_clock_err = build_clock_error(ClockErrorConstructorParamsOverrides::default());
    let expected_cipher_err =
        build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default());
    let expected_fs_err = build_filesystem_error(FilesystemErrorOverrides::default());

    let for_vec = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        unconsumed_single_use_slots: Some(vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(6),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(slot_six_form),
                                secret_bytes: Some(slot_six_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2),
                slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                value: None,
            }),
        ]),
        ..Default::default()
    });
    let for_partition = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        unconsumed_single_use_slots: Some(vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(6),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(slot_six_form),
                                secret_bytes: Some(slot_six_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2),
                slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                value: None,
            }),
        ]),
        ..Default::default()
    });
    let for_split = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        cause: Some(build_redb_idempotency_store_cause(
            RedbIdempotencyStoreCauseOverrides {
                cause: None,
                cause_kind: Some(RedbErrorCauseKind::Clock),
            },
        )),
        unconsumed_single_use_slots: Some(vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(6),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(slot_six_form),
                                secret_bytes: Some(slot_six_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2),
                slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                value: None,
            }),
        ]),
        ..Default::default()
    });
    let pre_value_error = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
        cause: Some(build_redb_idempotency_store_cause(
            RedbIdempotencyStoreCauseOverrides {
                cause: None,
                cause_kind: Some(RedbErrorCauseKind::AtRestCipher),
            },
        )),
        unconsumed_single_use_slots: Some(vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(6),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(slot_six_form),
                                secret_bytes: Some(slot_six_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2),
                slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                value: None,
            }),
        ]),
        ..Default::default()
    });
    let pre_effect_error = build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        cause: Some(build_redb_idempotency_store_cause(
            RedbIdempotencyStoreCauseOverrides {
                cause: None,
                cause_kind: Some(RedbErrorCauseKind::Clock),
            },
        )),
        unconsumed_single_use_slots: Some(vec![build_single_use_custody_slot(
            SingleUseCustodySlotOverrides {
                slot_index: Some(1),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(clock_slot_form),
                                secret_bytes: Some(clock_slot_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            },
        )]),
        ..Default::default()
    });
    let post_settled_error =
        build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::SettledPostEffectFailure),
            cause: Some(build_redb_idempotency_store_cause(
                RedbIdempotencyStoreCauseOverrides {
                    cause: None,
                    cause_kind: Some(RedbErrorCauseKind::Filesystem),
                },
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
            ..Default::default()
        });
    let post_ambiguous_error =
        build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::AmbiguousInFlightFailure),
            cause: Some(build_redb_idempotency_store_cause(
                RedbIdempotencyStoreCauseOverrides {
                    cause: None,
                    cause_kind: Some(RedbErrorCauseKind::Filesystem),
                },
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
            ..Default::default()
        });

    // Act
    let raw_slots = for_vec.into_unconsumed_single_use_slots();
    let partitioned = for_partition.into_partitioned_single_use_inputs();
    let split = for_split.split_unconsumed_single_use_inputs();
    let pre_value_family = pre_value_error.into_family_error();
    let lifted_value_split = pre_value_family.split_unconsumed_single_use_inputs();
    let pre_effect_family = pre_effect_error.into_family_error();
    let lifted_effect_split = pre_effect_family.split_unconsumed_single_use_inputs();
    let post_settled_family = post_settled_error.into_family_error();
    let post_ambiguous_family = post_ambiguous_error.into_family_error();

    // Assert
    let expected_slot_six = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(6),
        slot_form: None,
        value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: None,
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(slot_six_form),
                        secret_bytes: Some(slot_six_secret.to_vec()),
                    },
                ))),
            },
        ))),
    });
    let expected_slot_two = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(2),
        slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
            DeploymentIdFormDescriptor::CanonicalBytes64,
        )),
        value: None,
    });
    assert_eq!(
        raw_slots
            .iter()
            .map(SingleUseCustodySlot::slot_index)
            .collect::<Vec<_>>(),
        vec![6, 2]
    );
    assert_eq!(raw_slots, vec![expected_slot_six, expected_slot_two]);

    assert_eq!(partitioned.total_slot_count(), 2);
    assert_eq!(partitioned.raw_wrappers.len(), 1);
    assert_eq!(partitioned.raw_wrappers[0].slot_index, 6);
    assert_eq!(
        partitioned.raw_wrappers[0].wrapper,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(slot_six_form),
                    secret_bytes: Some(slot_six_secret.to_vec()),
                },
            ))),
        })
    );
    assert_eq!(partitioned.deployment_allocations.len(), 1);
    assert_eq!(partitioned.deployment_allocations[0].slot_index, 2);
    assert_eq!(
        partitioned.deployment_allocations[0].product,
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            ..Default::default()
        })
    );

    let expected_stripped_clock =
        build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
            cause: Some(build_redb_idempotency_store_cause(
                RedbIdempotencyStoreCauseOverrides {
                    cause: None,
                    cause_kind: Some(RedbErrorCauseKind::Clock),
                },
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
            ..Default::default()
        });
    assert!(
        !split
            .error_without_inputs
            .has_unconsumed_single_use_inputs()
    );
    assert_eq!(split.error_without_inputs, expected_stripped_clock);
    assert_eq!(
        split.recovered_slots,
        vec![
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(6),
                slot_form: None,
                value: Some(SingleUseCustodyValue::RawWrapper(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: None,
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(slot_six_form),
                                secret_bytes: Some(slot_six_secret.to_vec()),
                            },
                        ))),
                    },
                ))),
            }),
            build_single_use_custody_slot(SingleUseCustodySlotOverrides {
                slot_index: Some(2),
                slot_form: Some(SingleUseCustodySlotForm::DeploymentAllocation(
                    DeploymentIdFormDescriptor::CanonicalBytes64,
                )),
                value: None,
            }),
        ]
    );

    assert_eq!(
        lifted_value_split.error_without_inputs.disposition(),
        IdempotencyStoreDisposition::ValueRefusal
    );
    assert_eq!(
        lifted_value_split.error_without_inputs.member_identifier(),
        Some(IdempotencyStoreIdentifier::Redb)
    );
    assert_eq!(lifted_value_split.recovered_inputs.total_slot_count(), 2);
    assert_eq!(
        lifted_value_split.recovered_inputs.raw_wrappers[0].wrapper,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(slot_six_form),
                    secret_bytes: Some(slot_six_secret.to_vec()),
                },
            ))),
        })
    );
    let downcast_cipher_member = lifted_value_split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("lifted ValueRefusal downcasts to RedbIdempotencyStoreError");
    let expected_stripped_cipher =
        build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
            disposition: Some(IdempotencyStoreDisposition::ValueRefusal),
            cause: Some(build_redb_idempotency_store_cause(
                RedbIdempotencyStoreCauseOverrides {
                    cause: None,
                    cause_kind: Some(RedbErrorCauseKind::AtRestCipher),
                },
            )),
            unconsumed_single_use_slots: Some(Vec::new()),
            ..Default::default()
        });
    assert_eq!(downcast_cipher_member, &expected_stripped_cipher);
    assert_eq!(
        downcast_cipher_member
            .source()
            .and_then(|src| src.downcast_ref::<AtRestCipherError>()),
        Some(&expected_cipher_err)
    );

    assert_eq!(
        lifted_effect_split.error_without_inputs.disposition(),
        IdempotencyStoreDisposition::PreEffectFailure
    );
    assert_eq!(
        lifted_effect_split.error_without_inputs.member_identifier(),
        Some(IdempotencyStoreIdentifier::Redb)
    );
    assert_eq!(lifted_effect_split.recovered_inputs.total_slot_count(), 1);
    assert_eq!(
        lifted_effect_split.recovered_inputs.raw_wrappers[0].slot_index,
        1
    );
    assert_eq!(
        lifted_effect_split.recovered_inputs.raw_wrappers[0].wrapper,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: None,
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(clock_slot_form),
                    secret_bytes: Some(clock_slot_secret.to_vec()),
                },
            ))),
        })
    );
    let downcast_clock_member = lifted_effect_split
        .error_without_inputs
        .downcast_member_source::<RedbIdempotencyStoreError>()
        .expect("lifted PreEffectFailure downcasts to RedbIdempotencyStoreError");
    assert_eq!(downcast_clock_member, &expected_stripped_clock);
    assert_eq!(
        downcast_clock_member
            .source()
            .and_then(|src| src.downcast_ref::<ClockError>()),
        Some(&expected_clock_err)
    );

    for (post_disp, lifted) in [
        (
            IdempotencyStoreDisposition::SettledPostEffectFailure,
            post_settled_family,
        ),
        (
            IdempotencyStoreDisposition::AmbiguousInFlightFailure,
            post_ambiguous_family,
        ),
    ] {
        let expected_post_member =
            build_redb_idempotency_store_error(RedbIdempotencyStoreErrorOverrides {
                disposition: Some(post_disp),
                cause: Some(build_redb_idempotency_store_cause(
                    RedbIdempotencyStoreCauseOverrides {
                        cause: None,
                        cause_kind: Some(RedbErrorCauseKind::Filesystem),
                    },
                )),
                unconsumed_single_use_slots: Some(Vec::new()),
                ..Default::default()
            });
        assert_eq!(lifted.disposition(), post_disp);
        assert_eq!(
            lifted.member_identifier(),
            Some(IdempotencyStoreIdentifier::Redb)
        );
        assert!(!lifted.has_unconsumed_single_use_inputs());
        let downcast = lifted
            .downcast_member_source::<RedbIdempotencyStoreError>()
            .expect("lifted post-custody error downcasts to RedbIdempotencyStoreError");
        assert_eq!(downcast, &expected_post_member);
        assert_eq!(
            downcast
                .source()
                .and_then(|src| src.downcast_ref::<FilesystemError>()),
            Some(&expected_fs_err)
        );
    }
} // move_recovery_split_and_family_lifting_preserve_slots_and_nested_sources
