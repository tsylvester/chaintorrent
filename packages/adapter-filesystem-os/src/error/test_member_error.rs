//! Unit tests covering [`super::OsFilesystemTypedDisposition`] and [`super::OsFilesystemError`] construction, inspectors, and recovery decomposition for [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, PrincipalPermissionFormDescriptor,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemPostCustodyDisposition, FilesystemPreCustodyDisposition,
    FilesystemRecoveredInputsOverrides, build_filesystem_recovered_inputs,
};

use super::interface::{
    OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, OsFilesystemError, OsFilesystemErrorAdmissionError,
    OsFilesystemFailureDetail, OsFilesystemFailureKind, OsFilesystemPhase,
    OsFilesystemTypedDisposition, OsIoFailureKind, OsPermissionViolationKind,
};
use super::mock::{
    OsFilesystemErrorNewParamsOverrides, OsFilesystemErrorOverrides, build_os_filesystem_error,
    build_os_filesystem_error_new_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TYPED-DISPOSITION-PRE-CUSTODY, BRANCH-TYPED-DISPOSITION-SETTLED-OR-IN-FLIGHT
/// Contract: OsFilesystemTypedDisposition widens PreCustody and SettledOrInFlight into FilesystemDisposition and exposes recovered_inputs only on PreCustody.
/// Arrange: PreCustody variants with ValueRefusal + Some(recovered) and PreEffectFailure + None, and SettledOrInFlight variants for SettledPostEffect and AmbiguousInFlight.
/// Act: query disposition() and recovered_inputs() on each OsFilesystemTypedDisposition variant.
/// Assert: all four narrowed dispositions widen accurately, PreCustody exposes Some/None recovered inputs, and SettledOrInFlight always returns None.
#[test]
fn typed_disposition_widens_all_four_dispositions_and_confines_recovered_inputs_to_pre_custody() {
    // Arrange
    let recovered =
        build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides::default());
    let pre_with_inputs = OsFilesystemTypedDisposition::PreCustody {
        disposition: FilesystemPreCustodyDisposition::ValueRefusal,
        optional_recovered_inputs: Some(recovered),
    };
    let pre_without_inputs = OsFilesystemTypedDisposition::PreCustody {
        disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
        optional_recovered_inputs: None,
    };
    let settled = OsFilesystemTypedDisposition::SettledOrInFlight {
        disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
    };
    let ambiguous = OsFilesystemTypedDisposition::SettledOrInFlight {
        disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
    };

    // Act
    let pre_with_disp = pre_with_inputs.disposition();
    let pre_with_has_inputs = pre_with_inputs.recovered_inputs().is_some();
    let pre_without_disp = pre_without_inputs.disposition();
    let pre_without_is_none = pre_without_inputs.recovered_inputs().is_none();
    let settled_disp = settled.disposition();
    let settled_is_none = settled.recovered_inputs().is_none();
    let ambiguous_disp = ambiguous.disposition();
    let ambiguous_is_none = ambiguous.recovered_inputs().is_none();

    // Assert
    assert_eq!(pre_with_disp, FilesystemDisposition::ValueRefusal);
    assert!(pre_with_has_inputs);
    assert_eq!(pre_without_disp, FilesystemDisposition::PreEffectFailure);
    assert!(pre_without_is_none);
    assert_eq!(
        settled_disp,
        FilesystemDisposition::SettledPostEffectFailure
    );
    assert!(settled_is_none);
    assert_eq!(
        ambiguous_disp,
        FilesystemDisposition::AmbiguousInFlightFailure
    );
    assert!(ambiguous_is_none);
} // typed_disposition_widens_all_four_dispositions_and_confines_recovered_inputs_to_pre_custody

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-NEW-AND-INSPECTORS@v2
/// Contract: OsFilesystemError::new returns a pointer-sized (size_of::<usize>(), < 128 bytes) error binding OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER, satisfies Send + Sync + 'static, projects all accessors accurately, and delegates Error::source to OsFilesystemFailureDetail::source_error.
/// Arrange: three OsFilesystemErrorNewParams built via build_os_filesystem_error_new_params: secret-only PreCustody with upstream SecretWrapperError, single-use+secret PreCustody with local IoOperation, and post-custody AmbiguousInFlight.
/// Act: construct via OsFilesystemError::new, read std::mem::size_of::<OsFilesystemError>(), and evaluate every non-consuming inspector and Error::source().
/// Assert: OsFilesystemError has size_of::<OsFilesystemError>() == size_of::<usize>() (< 128), OsFilesystemError and OsFilesystemErrorAdmissionError satisfy Send + Sync + 'static, and member_identifier, holder_scope, operation_kind, disposition, detail, failure_kind, recovered_inputs, has_recovered_inputs, has_unconsumed_single_use_inputs, and Error::source() match exact expectations.
#[test]
fn member_error_new_and_inspectors_project_fields_recovery_flags_and_source() {
    // Arrange
    let secret_only = build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
        single_use_wrappers: Some(Vec::new()),
        optional_custody_secret_payload: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 20,
                }),
                secret_bytes: Some(b"CUSTODY_KEY_BYTES_01".to_vec()),
            },
        ))),
        ..Default::default()
    });
    let wrapper_and_secret =
        build_filesystem_recovered_inputs(FilesystemRecoveredInputsOverrides {
            single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"TOKEN_01".to_vec())),
                    ..Default::default()
                },
            )]),
            optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 20,
                    }),
                    secret_bytes: Some(b"CUSTODY_SEED_BYTES01".to_vec()),
                },
            ))),
            ..Default::default()
        });
    let upstream_detail =
        OsFilesystemFailureDetail::SecretWrapper(SecretWrapperError::EmptyDigestKey);
    let local_detail = OsFilesystemFailureDetail::IoOperation {
        phase: OsFilesystemPhase::StagingWrite,
        io_kind: OsIoFailureKind::StorageFull,
        optional_raw_os_error: Some(28),
    };

    let params_secret_only =
        build_os_filesystem_error_new_params(OsFilesystemErrorNewParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
            operation_kind: Some(FilesystemOperationKind::AtomicTempThenRenameWrite),
            typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
                disposition: FilesystemPreCustodyDisposition::ValueRefusal,
                optional_recovered_inputs: Some(secret_only),
            }),
            detail: Some(upstream_detail.clone()),
        });
    let params_with_single_use =
        build_os_filesystem_error_new_params(OsFilesystemErrorNewParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::JobAndIdempotencyStore),
            typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
                disposition: FilesystemPreCustodyDisposition::PreEffectFailure,
                optional_recovered_inputs: Some(wrapper_and_secret),
            }),
            detail: Some(local_detail.clone()),
            ..Default::default()
        });
    let params_post_custody =
        build_os_filesystem_error_new_params(OsFilesystemErrorNewParamsOverrides {
            holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
            operation_kind: Some(FilesystemOperationKind::FinalizeProvisionalWrite),
            typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
                disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
            }),
            detail: Some(OsFilesystemFailureDetail::CallDeadlineExceeded {
                deadline_millis: 5_000,
                phase: OsFilesystemPhase::BackupRetirement,
            }),
        });

    // Act
    let error_size = std::mem::size_of::<OsFilesystemError>();
    let err_secret_only = OsFilesystemError::new(params_secret_only);
    let err_with_single_use = OsFilesystemError::new(params_with_single_use);
    let err_post_custody = OsFilesystemError::new(params_post_custody);
    let upstream_source = err_secret_only
        .source()
        .and_then(|cause| cause.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(error_size, std::mem::size_of::<usize>());
    assert!(error_size < 128);
    assert_send_sync_static::<OsFilesystemError>();
    assert_send_sync_static::<OsFilesystemErrorAdmissionError>();
    assert_eq!(
        err_secret_only.member_identifier(),
        OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER
    );
    assert_eq!(
        err_secret_only.holder_scope(),
        FilesystemHolderScope::CustodyKeyringStore
    );
    assert_eq!(
        err_secret_only.operation_kind(),
        FilesystemOperationKind::AtomicTempThenRenameWrite
    );
    assert_eq!(
        err_secret_only.disposition(),
        FilesystemDisposition::ValueRefusal
    );
    assert_eq!(err_secret_only.detail(), &upstream_detail);
    assert_eq!(
        err_secret_only.failure_kind(),
        OsFilesystemFailureKind::SecretWrapper
    );
    assert!(err_secret_only.has_recovered_inputs());
    assert!(err_secret_only.recovered_inputs().is_some());
    assert!(!err_secret_only.has_unconsumed_single_use_inputs());
    assert_eq!(upstream_source, Some(&SecretWrapperError::EmptyDigestKey));

    assert_eq!(
        err_with_single_use.member_identifier(),
        OS_FILESYSTEM_ERROR_MEMBER_IDENTIFIER
    );
    assert_eq!(
        err_with_single_use.holder_scope(),
        FilesystemHolderScope::JobAndIdempotencyStore
    );
    assert_eq!(
        err_with_single_use.disposition(),
        FilesystemDisposition::PreEffectFailure
    );
    assert_eq!(err_with_single_use.detail(), &local_detail);
    assert_eq!(
        err_with_single_use.failure_kind(),
        OsFilesystemFailureKind::IoOperation
    );
    assert!(err_with_single_use.has_recovered_inputs());
    assert!(err_with_single_use.has_unconsumed_single_use_inputs());
    assert!(err_with_single_use.source().is_none());

    assert_eq!(
        err_post_custody.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        err_post_custody.operation_kind(),
        FilesystemOperationKind::FinalizeProvisionalWrite
    );
    assert_eq!(
        err_post_custody.disposition(),
        FilesystemDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        err_post_custody.failure_kind(),
        OsFilesystemFailureKind::CallDeadlineExceeded
    );
    assert!(!err_post_custody.has_recovered_inputs());
    assert!(!err_post_custody.has_unconsumed_single_use_inputs());
    assert!(err_post_custody.recovered_inputs().is_none());
    assert!(err_post_custody.source().is_none());
} // member_error_new_and_inspectors_project_fields_recovery_flags_and_source

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INTO-RECOVERED-INPUTS-AND-INTO-PARTS-PRE-CUSTODY
/// Contract: into_recovered_inputs and into_parts move PreCustody recovered wrappers out intact while preserving all other fields on error_without_recovered_inputs.
/// Arrange: two PreCustody OsFilesystemError values carrying single-use+secret wrappers and one PreCustody OsFilesystemError carrying None, built via build_os_filesystem_error.
/// Act: consume via into_recovered_inputs and into_parts.
/// Assert: wrappers are extracted intact with exact expected bytes, and error_without_recovered_inputs equals the same error with optional_recovered_inputs: None.
#[test]
fn member_error_pre_custody_into_recovered_inputs_and_into_parts_extract_wrappers_intact() {
    // Arrange
    let expected_recovered = Some(build_filesystem_recovered_inputs(
        FilesystemRecoveredInputsOverrides {
            single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    material: Some(SingleUseMaterial::Public(b"MOVE_TOKEN_1".to_vec())),
                    ..Default::default()
                },
            )]),
            optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                        declared_byte_length: 16,
                    }),
                    secret_bytes: Some(b"MOVE_SECRET_0001".to_vec()),
                },
            ))),
            ..Default::default()
        },
    ));
    let detail = OsFilesystemFailureDetail::PermissionPosture {
        permission_form: PrincipalPermissionFormDescriptor::FileReadWrite,
        violation: OsPermissionViolationKind::OverPermissiveAccessMode,
    };
    let error_for_direct_extract = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Public(b"MOVE_TOKEN_1".to_vec())),
                            ..Default::default()
                        },
                    )]),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"MOVE_SECRET_0001".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
        detail: Some(detail.clone()),
        ..Default::default()
    });
    let error_for_parts = build_os_filesystem_error(OsFilesystemErrorOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: Some(build_filesystem_recovered_inputs(
                FilesystemRecoveredInputsOverrides {
                    single_use_wrappers: Some(vec![build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            material: Some(SingleUseMaterial::Public(b"MOVE_TOKEN_1".to_vec())),
                            ..Default::default()
                        },
                    )]),
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"MOVE_SECRET_0001".to_vec()),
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
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        typed_disposition: Some(OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        }),
        detail: Some(detail),
        ..Default::default()
    });
    let pre_none = build_os_filesystem_error(OsFilesystemErrorOverrides::default());

    // Act
    let direct_extracted = error_for_direct_extract.into_recovered_inputs();
    let decomposed = error_for_parts.into_parts();
    let none_extracted = pre_none.into_recovered_inputs();

    // Assert
    assert_eq!(direct_extracted, expected_recovered);
    assert_eq!(decomposed.error_without_recovered_inputs, expected_stripped);
    assert!(
        !decomposed
            .error_without_recovered_inputs
            .has_recovered_inputs()
    );
    assert_eq!(decomposed.optional_recovered_inputs, expected_recovered);
    assert!(none_extracted.is_none());
} // member_error_pre_custody_into_recovered_inputs_and_into_parts_extract_wrappers_intact

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ERROR-INTO-RECOVERED-INPUTS-AND-INTO-PARTS-POST-CUSTODY
/// Contract: into_recovered_inputs and into_parts on SettledOrInFlight return None and preserve self unchanged.
/// Arrange: SettledPostEffect and AmbiguousInFlight OsFilesystemError instances.
/// Act: consume via into_recovered_inputs and into_parts.
/// Assert: both yield None recovered inputs and into_parts returns the exact unchanged OsFilesystemError.
#[test]
fn member_error_post_custody_into_recovered_inputs_and_into_parts_yield_none() {
    // Arrange
    let settled_for_extract = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
            disposition: FilesystemPostCustodyDisposition::SettledPostEffect,
        }),
        ..Default::default()
    });
    let ambiguous_for_parts = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
        }),
        ..Default::default()
    });
    let expected_ambiguous = build_os_filesystem_error(OsFilesystemErrorOverrides {
        typed_disposition: Some(OsFilesystemTypedDisposition::SettledOrInFlight {
            disposition: FilesystemPostCustodyDisposition::AmbiguousInFlight,
        }),
        ..Default::default()
    });

    // Act
    let settled_recovered = settled_for_extract.into_recovered_inputs();
    let ambiguous_parts = ambiguous_for_parts.into_parts();

    // Assert
    assert!(settled_recovered.is_none());
    assert_eq!(
        ambiguous_parts.error_without_recovered_inputs,
        expected_ambiguous
    );
    assert!(ambiguous_parts.optional_recovered_inputs.is_none());
} // member_error_post_custody_into_recovered_inputs_and_into_parts_yield_none
