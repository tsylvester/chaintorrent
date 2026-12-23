//! Unit tests covering [`super::OsFilesystemError::into_filesystem_error`], formatting, equality, and `test-support` builders for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use filesystem_port::declaration::{FilesystemHolderScope, FilesystemOperationKind};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemErrorNewParamsOverrides,
    FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemRecoveredInputsOverrides, FilesystemStageErrorContextOverrides,
    FilesystemTypedFailure, build_filesystem_error_new_params, build_filesystem_recovered_inputs,
    build_filesystem_stage_error_context,
};

use super::interface::{
    OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, OsFilesystemError, OsFilesystemFailureDetail,
    OsFilesystemPhase, OsFilesystemTypedDisposition,
};
use super::mock::{
    OsFilesystemErrorDecomposedPartsOverrides, OsFilesystemErrorNewParamsOverrides,
    OsFilesystemErrorOverrides, OsFilesystemErrorWrapParamsOverrides, OsIoFailureParamsOverrides,
    build_os_filesystem_error, build_os_filesystem_error_decomposed_parts,
    build_os_filesystem_error_new_params, build_os_filesystem_error_wrap_params,
    build_os_io_failure_params,
};

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INTO-FILESYSTEM-ERROR-PRE-CUSTODY
/// Contract: into_filesystem_error lifts PreCustody OsFilesystemError into FilesystemError carrying moved recovered inputs on the outer error and the recovered-input-free OsFilesystemError downcastable by reference.
/// Arrange: a PreCustody OsFilesystemError carrying single-use+secret wrappers and wrap params built via build_os_filesystem_error and build_os_filesystem_error_wrap_params.
/// Act: invoke into_filesystem_error, compare against whole expected FilesystemError, downcast member source, and extract recovered inputs.
/// Assert: outer FilesystemError matches whole expected FilesystemError, downcast_member_source_ref::<OsFilesystemError>() equals the stripped member error, and into_recovered_inputs() returns the exact wrappers.
#[test]
fn member_error_into_filesystem_error_lifts_pre_custody_recovery_and_preserves_downcast() {
    // Arrange
    let wrap_params =
        build_os_filesystem_error_wrap_params(OsFilesystemErrorWrapParamsOverrides::default());
    let detail = OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
        actual_bytes: 1_024,
        max_io_bytes: 512,
    };
    let member_error = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Public(b"LIFT_TOK".to_vec())),
                            ..Default::default()
                        },
                    )]),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"LIFT_SECRET_1234".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        detail: Some(detail.clone()),
        ..Default::default()
    });
    let expected_stripped = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        }),
        detail: Some(detail.clone()),
        ..Default::default()
    });
    let expected_outer = FilesystemError::new(build_filesystem_error_new_params(
        FilesystemErrorNewParamsOverrides {
            stage_context: Some(wrap_params.stage_context.clone()),
            failure: Some(FilesystemTypedFailure::PreCustodyMember {
                disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                source: Box::new(build_os_filesystem_error(OsFilesystemErrorOverrides {
                    typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
                        disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                        optional_recovered_inputs: None,
                    }),
                    detail: Some(detail),
                    ..Default::default()
                })),
                optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                    FilesystemRecoveredInputsOverrides {
                        single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                material: Some(SingleUseMaterial::Public(b"LIFT_TOK".to_vec())),
                                ..Default::default()
                            },
                        )]),
                        optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                    declared_byte_length: 16,
                                }),
                                secret_bytes: Some(b"LIFT_SECRET_1234".to_vec()),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        },
    ));
    let expected_recovered = Some(build_filesystem_recovered_inputs(
        FilesystemRecoveredInputsOverrides {
            single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"LIFT_TOK".to_vec())),
                    ..Default::default()
                },
            )]),
            optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 16,
                    }),
                    secret_bytes: Some(b"LIFT_SECRET_1234".to_vec()),
                },
            ))),
            ..Default::default()
        },
    ));

    // Act
    let lifted = member_error.into_filesystem_error(wrap_params);
    let downcast = lifted.downcast_member_source_ref::<OsFilesystemError>();

    // Assert
    assert_eq!(lifted, expected_outer);
    assert_eq!(downcast, Some(&expected_stripped));
    assert!(lifted.has_unconsumed_single_use_inputs());
    let extracted = lifted.into_recovered_inputs();
    assert_eq!(extracted, expected_recovered);
} // member_error_into_filesystem_error_lifts_pre_custody_recovery_and_preserves_downcast

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INTO-FILESYSTEM-ERROR-POST-CUSTODY
/// Contract: into_filesystem_error lifts SettledOrInFlight OsFilesystemError into FilesystemError with PostCustodyMember, zero recovered inputs, and intact OsFilesystemError downcast.
/// Arrange: an AmbiguousInFlight OsFilesystemError and wrap params built via build_os_filesystem_error and build_os_filesystem_error_wrap_params.
/// Act: lift via into_filesystem_error, compare against whole expected FilesystemError, downcast member source, and extract recovered inputs.
/// Assert: outer FilesystemError matches whole expected FilesystemError, downcast_member_source_ref::<OsFilesystemError>() equals the member error, and into_recovered_inputs() is None.
#[test]
fn member_error_into_filesystem_error_lifts_post_custody_without_recovered_inputs() {
    // Arrange
    let wrap_params =
        build_os_filesystem_error_wrap_params(OsFilesystemErrorWrapParamsOverrides::default());
    let detail = OsFilesystemFailureDetail::BlockingTaskJoin {
        phase: OsFilesystemPhase::AtomicRename,
    };
    let member_error = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
        }),
        detail: Some(detail.clone()),
        ..Default::default()
    });
    let expected_member = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
        }),
        detail: Some(detail.clone()),
        ..Default::default()
    });
    let expected_outer = FilesystemError::new(build_filesystem_error_new_params(
        FilesystemErrorNewParamsOverrides {
            stage_context: Some(wrap_params.stage_context.clone()),
            failure: Some(FilesystemTypedFailure::PostCustodyMember {
                disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
                source: Box::new(build_os_filesystem_error(OsFilesystemErrorOverrides {
                    typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
                        disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
                    }),
                    detail: Some(detail),
                    ..Default::default()
                })),
            }),
        },
    ));

    // Act
    let lifted = member_error.into_filesystem_error(wrap_params);
    let downcast = lifted.downcast_member_source_ref::<OsFilesystemError>();

    // Assert
    assert_eq!(lifted, expected_outer);
    assert_eq!(downcast, Some(&expected_member));
    assert!(!lifted.has_recovered_inputs());
    assert!(lifted.into_recovered_inputs().is_none());
} // member_error_into_filesystem_error_lifts_post_custody_without_recovered_inputs

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-DEBUG-DISPLAY-AND-EQUALITY
/// Contract: Debug and Display render closed-set spellings and form-descriptor-only recovery metadata without secret bytes, and PartialEq compares all fields including recovered wrapper contents under test configuration.
/// Arrange: two identical OsFilesystemError values carrying secret bytes "DO_NOT_LEAK_SECRET01", plus single-field counterfactuals differing in secret bytes, absent recovered inputs, holder_scope, operation_kind, and detail.
/// Act: format Debug and Display and compare equality across identical and single-field-distinct instances.
/// Assert: Debug and Display include canonical spellings and omit raw secret bytes; absent-recovery Display renders recovered_inputs=none; identical instances compare equal while distinct secret content, absent recovery, holder_scope, operation_kind, or detail compares unequal.
#[test]
fn member_error_debug_display_omit_secrets_and_partial_eq_compares_all_fields() {
    // Arrange
    let first = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(Vec::new()),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 20,
                            }),
                            secret_bytes: Some(b"DO_NOT_LEAK_SECRET01".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });
    let identical = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(Vec::new()),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 20,
                            }),
                            secret_bytes: Some(b"DO_NOT_LEAK_SECRET01".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });
    let different_secret = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(Vec::new()),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 20,
                            }),
                            secret_bytes: Some(b"DIFFERENT_SECRET_002".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });
    let no_recovered = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        ..Default::default()
    });
    let different_scope = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        ..Default::default()
    });
    let different_operation = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::RemoveScopedEntry),
        ..Default::default()
    });
    let different_detail = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
        detail: Some(OsFilesystemFailureDetail::CrossVolumeStagingMove {
            phase: OsFilesystemPhase::AtomicRename,
        }),
        ..Default::default()
    });

    // Act
    let debug_text = format!("{first:?}");
    let display_text = format!("{first}");
    let no_recovered_display = format!("{no_recovered}");

    // Assert
    assert!(debug_text.contains("os"));
    assert!(debug_text.contains("custody_keyring_store"));
    assert!(debug_text.contains("atomic_temp_then_rename_write"));
    assert!(debug_text.contains("pre_effect_failure"));
    assert!(!debug_text.contains("DO_NOT_LEAK_SECRET01"));
    assert!(display_text.contains("os"));
    assert!(display_text.contains("custody_keyring_store"));
    assert!(display_text.contains("atomic_temp_then_rename_write"));
    assert!(display_text.contains("pre_effect_failure"));
    assert!(display_text.contains("wrapping_key"));
    assert!(!display_text.contains("DO_NOT_LEAK_SECRET01"));
    assert!(no_recovered_display.contains("recovered_inputs=none"));
    assert_eq!(first, identical);
    assert_ne!(first, different_secret);
    assert_ne!(first, no_recovered);
    assert_ne!(no_recovered, different_scope);
    assert_ne!(no_recovered, different_operation);
    assert_ne!(no_recovered, different_detail);
} // member_error_debug_display_omit_secrets_and_partial_eq_compares_all_fields

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TEST-SUPPORT-BUILDERS
/// Contract: all five test-support builders produce valid default and override-customized owned structs satisfying every declared invariant.
/// Arrange: default and custom override values for all five builders including a member error carrying recovered inputs passed into build_os_filesystem_error_decomposed_parts.
/// Act: invoke default and overridden calls of build_os_io_failure_params, build_os_filesystem_error_new_params, build_os_filesystem_error_wrap_params, build_os_filesystem_error, and build_os_filesystem_error_decomposed_parts.
/// Assert: defaults and overrides apply accurately on all five builders, wrap params default optional_member_identifier to Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER), and decomposed parts strips recovered inputs from error_without_recovered_inputs.
#[test]
fn test_support_builders_produce_valid_defaults_and_apply_overrides() {
    // Arrange
    let io_error = std::io::Error::new(std::io::ErrorKind::TimedOut, "io timeout");
    let custom_stage_context =
        build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            optional_member_identifier: Some(None),
            ..Default::default()
        });
    let with_inputs = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(Vec::new()),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                                declared_byte_length: 20,
                            }),
                            secret_bytes: Some(b"BUILDER_SECRET_00001".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    });

    // Act
    let default_io_params =
        build_os_io_failure_params(&io_error, OsIoFailureParamsOverrides::default());
    let custom_io_params = build_os_io_failure_params(
        &io_error,
        OsIoFailureParamsOverrides {
            phase: Some(OsFilesystemPhase::DeadlineEnforcement),
        },
    );
    let default_new_params =
        build_os_filesystem_error_new_params(OsFilesystemErrorNewParamsOverrides::default());
    let custom_new_params =
        build_os_filesystem_error_new_params(OsFilesystemErrorNewParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CiphertextStore),
            operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
            ..Default::default()
        });
    let default_wrap_params =
        build_os_filesystem_error_wrap_params(OsFilesystemErrorWrapParamsOverrides::default());
    let custom_wrap_params =
        build_os_filesystem_error_wrap_params(OsFilesystemErrorWrapParamsOverrides {
            stage_context: Some(custom_stage_context.clone()),
        });
    let default_error = build_os_filesystem_error(OsFilesystemErrorOverrides::default());
    let custom_error = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let default_parts = build_os_filesystem_error_decomposed_parts(
        OsFilesystemErrorDecomposedPartsOverrides::default(),
    );
    let normalized_parts =
        build_os_filesystem_error_decomposed_parts(OsFilesystemErrorDecomposedPartsOverrides {
            error_without_recovered_inputs: Some(with_inputs),
            optional_recovered_inputs: Some(None),
        });

    // Assert
    assert_eq!(default_io_params.phase, OsFilesystemPhase::StagingWrite);
    assert_eq!(
        custom_io_params.phase,
        OsFilesystemPhase::DeadlineEnforcement
    );
    assert_eq!(
        default_new_params.holder_scope,
        FilesystemHolderScope::ConfigurationStore
    );
    assert_eq!(
        custom_new_params.holder_scope,
        FilesystemHolderScope::CiphertextStore
    );
    assert_eq!(
        custom_new_params.operation_kind,
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert_eq!(
        default_wrap_params
            .stage_context
            .optional_member_identifier(),
        Some(OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER)
    );
    assert_eq!(custom_wrap_params.stage_context, custom_stage_context);
    assert_eq!(
        default_error.member_identifier(),
        OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER
    );
    assert!(!default_error.has_recovered_inputs());
    assert_eq!(
        custom_error.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        custom_error.operation_kind(),
        FilesystemOperationKind::ReadCommittedEntry
    );
    assert!(
        !default_parts
            .error_without_recovered_inputs
            .has_recovered_inputs()
    );
    assert!(default_parts.optional_recovered_inputs.is_some());
    assert_eq!(
        normalized_parts
            .error_without_recovered_inputs
            .disposition(),
        FilesystemDisposition::ValueRefusal
    );
    assert!(
        !normalized_parts
            .error_without_recovered_inputs
            .has_recovered_inputs()
    );
    assert!(normalized_parts.optional_recovered_inputs.is_none());
} // test_support_builders_produce_valid_defaults_and_apply_overrides
