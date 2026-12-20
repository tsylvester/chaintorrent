//! Unit tests covering `StoreRootDirectoryView` accessors and `StoreRootDirectoryProduct` encode and POSIX/Windows path validation in [`super`].

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    MIN_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PrincipalPermissionScope, StoreRootKind,
    StoreRootPathByteLimit, StoreRootPersistenceClass, StoreRootRelocationMode,
    StoreRootSlotSpecConstructorParamsOverrides, build_store_root_slot_spec,
};

use super::{
    PlatformPathsPortProductError, StoreRootDirectoryProduct,
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootDirectoryViewOverrides,
    StoreRootReceiptParamsOverrides, build_store_root_directory_product_constructor_params,
    build_store_root_directory_view, build_store_root_receipt_params,
};

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-VIEW-PROJECTION, BRANCH-STORE-ROOT-ENCODE-FORM-MISMATCH, BRANCH-STORE-ROOT-ENCODE-EMPTY-PATH, BRANCH-STORE-ROOT-ENCODE-PATH-EXCEEDS-LIMIT
/// Contract: StoreRootDirectoryView projects exact slot_spec, form_descriptor, persistence_class, and relocation_mode; StoreRootDirectoryProduct::try_new refuses mismatched descriptors, empty paths, and paths exceeding path_byte_limit.
/// Arrange: valid durable and ephemeral views alongside mismatched descriptor, empty path, and 17-byte path under 16-byte min_limit.
/// Act: inspect StoreRootDirectoryView accessors and invoke StoreRootDirectoryProduct::try_new on each invalid input.
/// Assert: projected properties match StoreRootKind and StoreRootSlotSpec exactly, and each invalid encode returns the exact expected error variant.
#[test]
fn store_root_view_projection_and_encode_form_empty_and_limit_refusals() {
    // Arrange
    let cas_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::PlaintextCas),
        holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        path_byte_limit: Some(StoreRootPathByteLimit::min_limit()),
        directory_path: Some("/var/cas".to_owned()),
    });
    let tmp_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::Temporary),
        directory_path: Some("/tmp/ct".to_owned()),
        ..Default::default()
    });
    let empty_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::PlaintextCas),
        holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        path_byte_limit: Some(StoreRootPathByteLimit::min_limit()),
        directory_path: Some(String::new()),
    });
    let over_limit_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::PlaintextCas),
        holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        path_syntax: Some(PathSyntaxKind::PosixAbsolute),
        permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
        path_byte_limit: Some(StoreRootPathByteLimit::min_limit()),
        directory_path: Some("/abcdefghijklmnop".to_owned()),
    });

    // Act
    let form_mismatch =
        StoreRootDirectoryProduct::try_new(build_store_root_directory_product_constructor_params(
            StoreRootDirectoryProductConstructorParamsOverrides {
                form_descriptor: Some(tmp_view.form_descriptor()),
                view: Some(cas_view.clone()),
            },
        ));
    let empty_err =
        StoreRootDirectoryProduct::try_new(build_store_root_directory_product_constructor_params(
            StoreRootDirectoryProductConstructorParamsOverrides {
                form_descriptor: Some(empty_view.form_descriptor()),
                view: Some(empty_view),
            },
        ));
    let over_limit_err =
        StoreRootDirectoryProduct::try_new(build_store_root_directory_product_constructor_params(
            StoreRootDirectoryProductConstructorParamsOverrides {
                form_descriptor: Some(over_limit_view.form_descriptor()),
                view: Some(over_limit_view),
            },
        ));

    // Assert
    assert_eq!(
        cas_view.slot_spec(),
        build_store_root_slot_spec(StoreRootSlotSpecConstructorParamsOverrides {
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            max_path_bytes: Some(MIN_STORE_ROOT_PATH_BYTES),
        })
    );
    assert_eq!(
        cas_view.persistence_class(),
        StoreRootPersistenceClass::DurableAcrossRestart
    );
    assert_eq!(
        cas_view.relocation_mode(),
        StoreRootRelocationMode::RepointableMigrationRequired
    );
    assert_eq!(
        tmp_view.persistence_class(),
        StoreRootPersistenceClass::EphemeralRepointable
    );
    assert_eq!(
        tmp_view.relocation_mode(),
        StoreRootRelocationMode::RepointableMigrationWithRestart
    );
    assert_eq!(
        form_mismatch,
        Err(PlatformPathsPortProductError::StoreRootFormMismatch {
            expected_form: tmp_view.form_descriptor(),
            actual_form: cas_view.form_descriptor(),
        })
    );
    assert_eq!(
        empty_err,
        Err(PlatformPathsPortProductError::EmptyStoreRootPath {
            store_root_kind: StoreRootKind::PlaintextCas,
        })
    );
    assert_eq!(
        over_limit_err,
        Err(
            PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
                store_root_kind: StoreRootKind::PlaintextCas,
                actual_bytes: 17,
                max_path_bytes: MIN_STORE_ROOT_PATH_BYTES,
            }
        )
    );
} // store_root_view_projection_and_encode_form_empty_and_limit_refusals

/// Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-ENCODE-INVALID-POSIX-SYNTAX, BRANCH-STORE-ROOT-ENCODE-INVALID-WINDOWS-SYNTAX, BRANCH-STORE-ROOT-ENCODE-VALID, BRANCH-STORE-ROOT-DECODE-VALID
/// Contract: StoreRootDirectoryProduct::try_new refuses every non-canonical, root, relative, device-namespace, control-byte, or traversal POSIX and Windows path and encodes valid POSIX, Windows drive, and Windows UNC paths that round-trip via decode_receipt.
/// Arrange: invalid POSIX path table, invalid Windows path table, and valid POSIX, Windows drive, and Windows UNC StoreRootDirectoryView fixtures.
/// Act: invoke try_new across every invalid and valid path and decode_receipt on every valid product.
/// Assert: every invalid path returns InvalidStoreRootPathSyntax for its expected_syntax; every valid product preserves form_descriptor()/store_root_kind() and round-trips to the exact StoreRootDirectoryView.
#[test]
fn store_root_encode_validates_posix_and_windows_syntax_and_round_trips_valid()
-> Result<(), PlatformPathsPortProductError> {
    // Arrange
    let invalid_posix = [
        "/",
        "var/lib/ct",
        "/var/lib/ct/",
        "/var//lib/ct",
        "/var/./ct",
        "/var/../ct",
        "/var\\lib\\ct",
        "/var/ct\0bad",
        "/var/ct\nbad",
        "/var/ct\x7fbad",
    ];
    let invalid_windows = [
        "C:\\",
        "C:relative\\ct",
        "relative\\ct",
        "1:\\ct\\cfg",
        "C:\\ct\\cfg\\",
        "C:/ct/cfg",
        "C:\\ct\\\\cfg",
        "C:\\ct\\.\\cfg",
        "C:\\ct\\..\\cfg",
        "C:\\ct\\cfg ",
        "C:\\ct\\cfg.",
        "C:\\ct\\a:b",
        "C:\\ct\\a<b",
        "C:\\ct\\a|b",
        "C:\\ct\\a?b",
        "C:\\ct\\a*b",
        "C:\\ct\\bad\x01dir",
        "\\\\server\\share",
        "\\\\server\\share\\",
        "\\\\.\\pipe\\ct",
        "\\\\?\\C:\\ct\\cfg",
        "\\\\server\\..\\ct",
        "\\\\server \\share\\ct",
    ];
    let valid_views = [
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::Config),
            holder_principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            path_syntax: Some(PathSyntaxKind::PosixAbsolute),
            directory_path: Some("/var/lib/chaintorrent/config".to_owned()),
            ..Default::default()
        }),
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::JobStore),
            holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            directory_path: Some("C:\\ProgramData\\ChainTorrent\\job_store".to_owned()),
            ..Default::default()
        }),
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::LogsAndMetrics),
            holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::HolderUserExclusive),
            directory_path: Some("\\\\filesrv01\\ctshare\\logs_and_metrics".to_owned()),
            ..Default::default()
        }),
    ];

    // Act
    let posix_outcomes: Vec<_> = invalid_posix
        .iter()
        .map(|bad| {
            let view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                store_root_kind: Some(StoreRootKind::Config),
                path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                directory_path: Some((*bad).to_owned()),
                ..Default::default()
            });
            (
                *bad,
                StoreRootDirectoryProduct::try_new(
                    build_store_root_directory_product_constructor_params(
                        StoreRootDirectoryProductConstructorParamsOverrides {
                            form_descriptor: Some(view.form_descriptor()),
                            view: Some(view),
                        },
                    ),
                ),
            )
        })
        .collect();
    let windows_outcomes: Vec<_> = invalid_windows
        .iter()
        .map(|bad| {
            let view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                store_root_kind: Some(StoreRootKind::JobStore),
                path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                directory_path: Some((*bad).to_owned()),
                ..Default::default()
            });
            (
                *bad,
                StoreRootDirectoryProduct::try_new(
                    build_store_root_directory_product_constructor_params(
                        StoreRootDirectoryProductConstructorParamsOverrides {
                            form_descriptor: Some(view.form_descriptor()),
                            view: Some(view),
                        },
                    ),
                ),
            )
        })
        .collect();
    let mut valid_results = Vec::new();
    for view in valid_views {
        let expected_form = view.form_descriptor();
        let product = StoreRootDirectoryProduct::try_new(
            build_store_root_directory_product_constructor_params(
                StoreRootDirectoryProductConstructorParamsOverrides {
                    form_descriptor: Some(expected_form),
                    view: Some(view.clone()),
                },
            ),
        )?;
        let decoded = product.decode_receipt(build_store_root_receipt_params(
            StoreRootReceiptParamsOverrides {
                accepted_form: Some(expected_form),
                expected_holder_principal_form: Some(view.holder_principal_form),
            },
        ))?;
        valid_results.push((view, expected_form, product, decoded));
    }

    // Assert
    for (bad, outcome) in posix_outcomes {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
                store_root_kind: StoreRootKind::Config,
                expected_syntax: PathSyntaxKind::PosixAbsolute,
            }),
            "POSIX path {bad:?} must be refused"
        );
    }
    for (bad, outcome) in windows_outcomes {
        assert_eq!(
            outcome,
            Err(PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
                store_root_kind: StoreRootKind::JobStore,
                expected_syntax: PathSyntaxKind::WindowsAbsolute,
            }),
            "Windows path {bad:?} must be refused"
        );
    }
    for (view, expected_form, product, decoded) in valid_results {
        assert_eq!(product.form_descriptor(), expected_form);
        assert_eq!(product.store_root_kind(), view.store_root_kind);
        assert_eq!(decoded, view);
    }
    Ok(())
} // store_root_encode_validates_posix_and_windows_syntax_and_round_trips_valid
