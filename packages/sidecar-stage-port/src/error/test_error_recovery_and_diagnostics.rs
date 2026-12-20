//! Unit tests proving [`super::SidecarStageError`] consuming single-use move recovery, outer equality, secret-free diagnostics, and `Error::source`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::deployment_identity::build_single_use_deployment_id;

use crate::declaration::{
    SidecarInputSlot, SidecarStageIdentifier, SidecarStageOperationKind,
    SidecarUnconsumedSingleUseItem,
};

use super::{
    PostCustodyMemberSourceErrorParamsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, RefusalWithoutRecoveryErrorParamsOverrides,
    SidecarRecoveredSingleUseInputsOverrides, SidecarStageCause, SidecarStageDisposition,
    SidecarStageError, SidecarStageErrorConstructorParamsOverrides,
    SidecarStageErrorPartsOverrides, SidecarStageRefusalDetail,
    build_post_custody_member_source_error_params, build_pre_effect_member_source_error_params,
    build_pre_effect_refusal_error_params, build_refusal_without_recovery_error_params,
    build_sidecar_recovered_single_use_inputs, build_sidecar_stage_error_constructor_params,
    build_sidecar_stage_error_parts,
};

#[derive(Debug, PartialEq, Eq)]
struct AlternateConcreteError(u32);

impl Display for AlternateConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate_concrete_error({})", self.0)
    }
}

impl Error for AlternateConcreteError {}

/// Covers: CR-06, EC-01, BRANCH-ERROR-RECOVER-SINGLE-USE-INPUTS
/// Contract: into_unconsumed_single_use_inputs preserves submission order, into_recovered_keys partitions all four SidecarUnconsumedSingleUseItem variants in slot order into SidecarRecoveredSingleUseInputs with accurate is_empty and total_count, and into_parts yields exact SidecarStageErrorParts.
/// Arrange: errors holding all four unconsumed item kinds (including two distinct 32-byte CapsuleCoins in order) plus an empty error and mock-built SidecarRecoveredSingleUseInputs and SidecarStageErrorParts.
/// Act: consume errors via into_recovered_keys, into_unconsumed_single_use_inputs, and into_parts, and query is_empty() and total_count().
/// Assert: partitioned vectors preserve exact slot order and whole-struct constant-time equality across all five items, total_count equals 5, empty recovery reports is_empty == true and total_count == 0, and into_parts matches expected SidecarStageErrorParts.
#[test]
fn consuming_single_use_recovery_partitions_in_slot_order_and_decomposes_parts() {
    // Arrange
    let full_items = vec![
        SidecarUnconsumedSingleUseItem::PieceGroupKey(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
        )),
        SidecarUnconsumedSingleUseItem::EncapsulatedKey(build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
        )),
        SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x11_u8; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )),
        SidecarUnconsumedSingleUseItem::DeploymentIdentity(build_single_use_deployment_id(
            Default::default(),
        )),
        SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(vec![0x22_u8; 32]),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        )),
    ];
    let error_for_partition = SidecarStageError::from_pre_effect_refusal(
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(full_items),
            ..Default::default()
        }),
    );
    let error_for_raw = SidecarStageError::from_pre_effect_member_source(
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![
                SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x33_u8; 32]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
                SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                secret_bytes: Some(vec![0x44_u8; 32]),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            ]),
            ..Default::default()
        }),
    );
    let error_for_parts = SidecarStageError::from_post_custody_member_source(
        build_post_custody_member_source_error_params(
            PostCustodyMemberSourceErrorParamsOverrides::default(),
        ),
    );
    let empty_error = SidecarStageError::from_refusal_without_recovery(
        build_refusal_without_recovery_error_params(
            RefusalWithoutRecoveryErrorParamsOverrides::default(),
        ),
    );

    // Act
    let recovered = error_for_partition.into_recovered_keys();
    let empty_recovered = empty_error.into_recovered_keys();
    let raw_recovered = error_for_raw.into_unconsumed_single_use_inputs();
    let parts = error_for_parts.into_parts();
    let default_empty = build_sidecar_recovered_single_use_inputs(
        SidecarRecoveredSingleUseInputsOverrides::default(),
    );
    let expected_recovered =
        build_sidecar_recovered_single_use_inputs(SidecarRecoveredSingleUseInputsOverrides {
            piece_group_keys: Some(vec![build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
            )]),
            encapsulated_keys: Some(vec![build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
            )]),
            deployment_identities: Some(vec![build_single_use_deployment_id(Default::default())]),
            capsule_coins: Some(vec![
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x11_u8; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x22_u8; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            ]),
        });
    let expected_parts = build_sidecar_stage_error_parts(SidecarStageErrorPartsOverrides {
        disposition: Some(SidecarStageDisposition::SettledPostEffectFailure),
        operation: Some(Some(SidecarStageOperationKind::BuildHeaderSidecar)),
        member_identifier: Some(Some(SidecarStageIdentifier::SidecarStage)),
        ..Default::default()
    });

    // Assert
    assert!(!recovered.is_empty());
    assert_eq!(recovered.total_count(), 5);
    assert_eq!(recovered, expected_recovered);
    assert!(empty_recovered.is_empty());
    assert_eq!(empty_recovered.total_count(), 0);
    assert_eq!(empty_recovered, default_empty);
    assert_eq!(
        raw_recovered,
        vec![
            SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x33_u8; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )),
            SidecarUnconsumedSingleUseItem::CapsuleCoins(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(vec![0x44_u8; 32]),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )),
        ]
    );
    assert_eq!(parts, expected_parts);
} // consuming_single_use_recovery_partitions_in_slot_order_and_decomposes_parts

/// Covers: CR-06, EC-01, BRANCH-ERROR-OUTER-EQUALITY-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: PartialEq/Eq ignores opaque member-source payloads and compares single-use wrappers constant-time across SidecarStageError, SidecarStageErrorParts, SidecarStageErrorTryNewError, SidecarRecoveredSingleUseInputs, and all constructor parameter structs; Debug and Display render closed metadata and form descriptors with zero raw secret bytes; Error::source returns Some on MemberSource and callee RefusalDetail and None otherwise.
/// Arrange: equivalent and mismatched pairs across SidecarStageError, all five constructor parameter structs, SidecarStageErrorParts, SidecarStageErrorTryNewError, and SidecarRecoveredSingleUseInputs carrying recognizable 32-byte ASCII secret bytes, plus MemberSource, callee RefusalDetail, and family RefusalDetail errors.
/// Act: evaluate == and != across all pairs, format Debug and Display across every error/params/parts/recovered instance, and query std::error::Error::source().
/// Assert: matching outer pairs compare equal despite differing opaque sources, every field, arm, or secret-byte mismatch compares unequal, zero ASCII secret markers appear in any Debug or Display output, and Error::source matches each cause arm exactly.
#[test]
fn outer_equality_secret_free_diagnostics_and_error_source_hold_across_all_types() {
    // Arrange
    let secret_a = b"TOP_SECRET_SIDECAR_PAYLOAD_A_32!";
    let secret_b = b"TOP_SECRET_SIDECAR_PAYLOAD_B_32!";
    let pre_member_params_left =
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(1))),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let pre_member_params_right =
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(2))),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let pre_member_params_diff_secret =
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(1))),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let pre_member_params_eq = pre_member_params_left == pre_member_params_right;
    let pre_member_params_ne = pre_member_params_left != pre_member_params_diff_secret;
    let pre_member_params_debug = format!("{pre_member_params_left:?}");

    let post_params_left = build_post_custody_member_source_error_params(
        PostCustodyMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(10))),
            ..Default::default()
        },
    );
    let post_params_right = build_post_custody_member_source_error_params(
        PostCustodyMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(20))),
            ..Default::default()
        },
    );
    let pre_refusal_params_left =
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let pre_refusal_params_right =
        build_pre_effect_refusal_error_params(PreEffectRefusalErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let refusal_no_rec_left = build_refusal_without_recovery_error_params(
        RefusalWithoutRecoveryErrorParamsOverrides::default(),
    );
    let refusal_no_rec_diff =
        build_refusal_without_recovery_error_params(RefusalWithoutRecoveryErrorParamsOverrides {
            detail: Some(SidecarStageRefusalDetail::LiveLeaseConflict),
            ..Default::default()
        });
    let ctor_params_left =
        build_sidecar_stage_error_constructor_params(SidecarStageErrorConstructorParamsOverrides {
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });
    let ctor_params_right =
        build_sidecar_stage_error_constructor_params(SidecarStageErrorConstructorParamsOverrides {
            cause: Some(SidecarStageCause::MemberSource(Box::new(
                AlternateConcreteError(77),
            ))),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        });

    let err_member = SidecarStageError::from_pre_effect_member_source(pre_member_params_left);
    let err_member_eq = SidecarStageError::from_pre_effect_member_source(pre_member_params_right);
    let err_member_diff =
        SidecarStageError::from_pre_effect_member_source(pre_member_params_diff_secret);
    let err_callee = SidecarStageError::from_refusal_without_recovery(
        build_refusal_without_recovery_error_params(RefusalWithoutRecoveryErrorParamsOverrides {
            detail: Some(SidecarStageRefusalDetail::SecretWrapper(
                SecretWrapperError::ZeroDeclaredByteLength,
            )),
            ..Default::default()
        }),
    );
    let err_family = SidecarStageError::from_refusal_without_recovery(
        build_refusal_without_recovery_error_params(RefusalWithoutRecoveryErrorParamsOverrides {
            detail: Some(SidecarStageRefusalDetail::ReceiptFormRefusal {
                expected_slot: SidecarInputSlot::HashCard,
            }),
            ..Default::default()
        }),
    );
    let try_new_err = SidecarStageError::try_new(build_sidecar_stage_error_constructor_params(
        SidecarStageErrorConstructorParamsOverrides {
            disposition: Some(SidecarStageDisposition::SettledPostEffectFailure),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        },
    ))
    .expect_err("expected post-custody try_new refusal");
    let try_new_err_claimed = SidecarStageError::try_new(
        build_sidecar_stage_error_constructor_params(SidecarStageErrorConstructorParamsOverrides {
            disposition: Some(SidecarStageDisposition::ValueRefusal),
            cause: Some(SidecarStageCause::RefusalDetail(
                SidecarStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        }),
    )
    .expect_err("expected claimed-output try_new refusal");
    let recovered_left =
        build_sidecar_recovered_single_use_inputs(SidecarRecoveredSingleUseInputsOverrides {
            capsule_coins: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_a.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });
    let recovered_diff =
        build_sidecar_recovered_single_use_inputs(SidecarRecoveredSingleUseInputsOverrides {
            capsule_coins: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        });

    // Act
    let member_source_is_alternate = err_member
        .source()
        .and_then(|s| s.downcast_ref::<AlternateConcreteError>())
        == Some(&AlternateConcreteError(1));
    let callee_source_is_secret_err = err_callee
        .source()
        .and_then(|s| s.downcast_ref::<SecretWrapperError>())
        == Some(&SecretWrapperError::ZeroDeclaredByteLength);
    let family_source_is_none = err_family.source().is_none();
    let rendered = [
        format!("{err_member:?}"),
        format!("{err_member}"),
        format!("{err_callee:?}"),
        format!("{err_callee}"),
        format!("{err_family:?}"),
        format!("{err_family}"),
        format!("{try_new_err:?}"),
        format!("{try_new_err}"),
        format!("{try_new_err_claimed:?}"),
        format!("{try_new_err_claimed}"),
        pre_member_params_debug,
        format!("{ctor_params_left:?}"),
        format!("{pre_refusal_params_left:?}"),
        format!("{post_params_left:?}"),
        format!("{refusal_no_rec_left:?}"),
        format!("{recovered_left:?}"),
        format!("{recovered_left}"),
    ];
    let parts_diff = err_member_diff.into_parts();
    let parts_debug = format!("{parts_diff:?}");
    let parts_eq_target = build_sidecar_stage_error_parts(SidecarStageErrorPartsOverrides {
        disposition: Some(SidecarStageDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(secret_b.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let parts_ne_target = build_sidecar_stage_error_parts(SidecarStageErrorPartsOverrides {
        disposition: Some(SidecarStageDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(secret_a.to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            }),
        )]),
        ..Default::default()
    });
    let err_member_diff_for_eq = SidecarStageError::from_pre_effect_member_source(
        build_pre_effect_member_source_error_params(PreEffectMemberSourceErrorParamsOverrides {
            source: Some(Box::new(AlternateConcreteError(1))),
            unconsumed_single_use_inputs: Some(vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            secret_bytes: Some(secret_b.to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                }),
            )]),
            ..Default::default()
        }),
    );

    // Assert
    assert!(pre_member_params_eq);
    assert!(pre_member_params_ne);
    assert_eq!(post_params_left, post_params_right);
    assert_eq!(pre_refusal_params_left, pre_refusal_params_right);
    assert_eq!(
        refusal_no_rec_left,
        build_refusal_without_recovery_error_params(
            RefusalWithoutRecoveryErrorParamsOverrides::default(),
        )
    );
    assert_ne!(refusal_no_rec_left, refusal_no_rec_diff);
    assert_eq!(ctor_params_left, ctor_params_right);
    assert_eq!(err_member, err_member_eq);
    assert_ne!(err_member, err_member_diff_for_eq);
    assert_ne!(err_member, err_callee);
    assert_eq!(parts_diff, parts_eq_target);
    assert_ne!(parts_diff, parts_ne_target);
    assert_ne!(try_new_err, try_new_err_claimed);
    assert_ne!(recovered_left, recovered_diff);
    assert!(member_source_is_alternate);
    assert!(callee_source_is_secret_err);
    assert!(family_source_is_none);
    for text in rendered.iter().chain(std::iter::once(&parts_debug)) {
        assert!(!text.contains("TOP_SECRET_SIDECAR_PAYLOAD_A"));
        assert!(!text.contains("TOP_SECRET_SIDECAR_PAYLOAD_B"));
    }
    assert!(rendered[1].contains("pre_effect_failure"));
    assert!(rendered[7].contains("settled_post_effect_failure"));
    assert!(rendered[9].contains("already_claimed_single_use_output"));
} // outer_equality_secret_free_diagnostics_and_error_source_hold_across_all_types
