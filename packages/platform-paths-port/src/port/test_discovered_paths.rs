//! Unit tests covering `DiscoveredPlatformPathsView` and `DiscoveredPlatformPaths` six-root validation, POSIX/Windows non-coincidence, total accessors, receipt decoding, and proptest conformance in [`super`].

use proptest::test_runner::{Config, FileFailurePersistence, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    MAX_STORE_ROOT_PATH_BYTES, PathSyntaxKind, PlatformPathsOutputForms, PrincipalPermissionScope,
    ST02_STORE_ROOT_COUNT, StoreRootKind, StoreRootPathByteLimit,
    StoreRootSlotSpecConstructorParamsOverrides, UniformOutputFormsParamsOverrides,
    build_store_root_slot_spec, build_uniform_output_forms_params,
};

use super::{
    DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParamsOverrides,
    DiscoveredPlatformPathsReceiptParamsOverrides, DiscoveredPlatformPathsView,
    DiscoveredPlatformPathsViewConstructorParamsOverrides, PlatformPathsPortProductError,
    StoreRootDirectoryProductConstructorParamsOverrides, StoreRootDirectoryViewOverrides,
    arb_discovered_platform_paths, build_discovered_platform_paths,
    build_discovered_platform_paths_constructor_params,
    build_discovered_platform_paths_receipt_params, build_discovered_platform_paths_view,
    build_discovered_platform_paths_view_constructor_params, build_store_root_directory_product,
    build_store_root_directory_view,
};

const BUNDLE_SEED: [u8; 32] = [0x6B_u8; 32];

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERED-PATHS-MISSING-ROOT, BRANCH-DISCOVERED-PATHS-SLOT-DECODE-OR-FORM-REFUSAL
/// Contract: DiscoveredPlatformPathsView::try_new and DiscoveredPlatformPaths::try_new refuse missing ST-02 roots in canonical StoreRootKind::ALL order and propagate slot-form or principal-form mismatches unchanged.
/// Arrange: constructor params missing JobStore, view params with mismatched principal form on CiphertextStore, and product params with mismatched slot descriptor on Temporary.
/// Act: invoke DiscoveredPlatformPathsView::try_new and DiscoveredPlatformPaths::try_new on each defective input.
/// Assert: missing roots return MissingDiscoveredStoreRoot { missing_root: JobStore }, principal mismatch returns EncodedStoreRootPrincipalFormMismatch, and slot descriptor mismatch returns StoreRootFormMismatch.
#[test]
fn discovered_paths_try_new_refuses_missing_roots_and_slot_mismatches() {
    // Arrange
    let mut missing_view_params =
        build_discovered_platform_paths_view_constructor_params(Default::default());
    missing_view_params
        .store_roots
        .remove(&StoreRootKind::JobStore);

    let mut missing_product_params =
        build_discovered_platform_paths_constructor_params(Default::default());
    missing_product_params
        .store_roots
        .remove(&StoreRootKind::JobStore);

    let mut wrong_principal_view_params =
        build_discovered_platform_paths_view_constructor_params(Default::default());
    let bad_principal_view = build_store_root_directory_view(StoreRootDirectoryViewOverrides {
        store_root_kind: Some(StoreRootKind::CiphertextStore),
        holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        ..Default::default()
    });
    wrong_principal_view_params
        .store_roots
        .insert(StoreRootKind::CiphertextStore, bad_principal_view);

    let mut wrong_slot_product_params =
        build_discovered_platform_paths_constructor_params(Default::default());
    let expected_temp_form = wrong_slot_product_params
        .output_forms
        .store_root(StoreRootKind::Temporary);
    let mismatched_product =
        build_store_root_directory_product(StoreRootDirectoryProductConstructorParamsOverrides {
            view: Some(build_store_root_directory_view(
                StoreRootDirectoryViewOverrides {
                    store_root_kind: Some(StoreRootKind::Config),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let actual_wrong_form = mismatched_product.form_descriptor();
    wrong_slot_product_params
        .store_roots
        .insert(StoreRootKind::Temporary, mismatched_product);

    // Act
    let missing_view_res = DiscoveredPlatformPathsView::try_new(missing_view_params);
    let missing_product_res = DiscoveredPlatformPaths::try_new(missing_product_params);
    let wrong_principal_res = DiscoveredPlatformPathsView::try_new(wrong_principal_view_params);
    let wrong_slot_res = DiscoveredPlatformPaths::try_new(wrong_slot_product_params);

    // Assert
    assert_eq!(
        missing_view_res,
        Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
            missing_root: StoreRootKind::JobStore,
        })
    );
    assert_eq!(
        missing_product_res,
        Err(PlatformPathsPortProductError::MissingDiscoveredStoreRoot {
            missing_root: StoreRootKind::JobStore,
        })
    );
    assert_eq!(
        wrong_principal_res,
        Err(
            PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
                store_root_kind: StoreRootKind::CiphertextStore,
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                decoded_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        wrong_slot_res,
        Err(PlatformPathsPortProductError::StoreRootFormMismatch {
            expected_form: expected_temp_form,
            actual_form: actual_wrong_form,
        })
    );
} // discovered_paths_try_new_refuses_missing_roots_and_slot_mismatches

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERED-PATHS-COINCIDING-POSIX-ROOTS, BRANCH-DISCOVERED-PATHS-COINCIDING-WINDOWS-ROOTS
/// Contract: DiscoveredPlatformPathsView::try_new refuses identical and ancestor/descendant nested POSIX paths (case-sensitively) and Windows drive/UNC paths (under ASCII case-folding), while admitting distinct sibling prefixes and case-differing POSIX paths.
/// Arrange: coinciding POSIX identical and nested pairs, coinciding Windows case-aliased drive and UNC nested pairs, plus valid POSIX sibling-prefix and case-distinct pairs and distinct Windows drive/share pairs.
/// Act: invoke DiscoveredPlatformPathsView::try_new across all coinciding and distinct bundles.
/// Assert: coinciding bundles fail with CoincidingStoreRootDirectories { left_root, right_root } with left_root < right_root; distinct sibling and case-distinct POSIX bundles succeed.
#[test]
fn discovered_paths_enforces_posix_and_windows_non_coincidence()
-> Result<(), PlatformPathsPortProductError> {
    // Arrange: POSIX identical & nested
    let mut posix_identical =
        build_discovered_platform_paths_view_constructor_params(Default::default());
    let shared_posix = "/var/lib/ct/shared".to_owned();
    for kind in [StoreRootKind::Config, StoreRootKind::Temporary] {
        posix_identical.store_roots.insert(
            kind,
            build_store_root_directory_view(StoreRootDirectoryViewOverrides {
                store_root_kind: Some(kind),
                directory_path: Some(shared_posix.clone()),
                ..Default::default()
            }),
        );
    }

    let mut posix_nested =
        build_discovered_platform_paths_view_constructor_params(Default::default());
    posix_nested.store_roots.insert(
        StoreRootKind::PlaintextCas,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::PlaintextCas),
            directory_path: Some("/var/lib/ct/store".to_owned()),
            ..Default::default()
        }),
    );
    posix_nested.store_roots.insert(
        StoreRootKind::CiphertextStore,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::CiphertextStore),
            directory_path: Some("/var/lib/ct/store/encrypted".to_owned()),
            ..Default::default()
        }),
    );

    // Arrange: POSIX sibling prefix & case distinction (valid!)
    let mut posix_distinct_sibling =
        build_discovered_platform_paths_view_constructor_params(Default::default());
    posix_distinct_sibling.store_roots.insert(
        StoreRootKind::PlaintextCas,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::PlaintextCas),
            directory_path: Some("/var/lib/ct/Data".to_owned()),
            ..Default::default()
        }),
    );
    posix_distinct_sibling.store_roots.insert(
        StoreRootKind::CiphertextStore,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::CiphertextStore),
            directory_path: Some("/var/lib/ct/data".to_owned()),
            ..Default::default()
        }),
    );
    posix_distinct_sibling.store_roots.insert(
        StoreRootKind::JobStore,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::JobStore),
            directory_path: Some("/var/lib/ct/data2".to_owned()),
            ..Default::default()
        }),
    );

    // Arrange: Windows case-aliased drive & UNC nested
    let win_forms = PlatformPathsOutputForms::from_uniform_slot_spec(
        build_uniform_output_forms_params(UniformOutputFormsParamsOverrides {
            holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            slot_spec: Some(build_store_root_slot_spec(
                StoreRootSlotSpecConstructorParamsOverrides {
                    path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                    max_path_bytes: Some(MAX_STORE_ROOT_PATH_BYTES),
                },
            )),
        }),
    );
    let mut win_case_alias = build_discovered_platform_paths_view_constructor_params(
        DiscoveredPlatformPathsViewConstructorParamsOverrides {
            output_forms: Some(win_forms.clone()),
            store_roots: None,
        },
    );
    win_case_alias.store_roots.insert(
        StoreRootKind::Config,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::Config),
            holder_principal_form: Some(win_forms.holder_principal()),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            path_byte_limit: Some(StoreRootPathByteLimit::max_limit()),
            directory_path: Some("c:\\Data\\App".to_owned()),
        }),
    );
    win_case_alias.store_roots.insert(
        StoreRootKind::LogsAndMetrics,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::LogsAndMetrics),
            holder_principal_form: Some(win_forms.holder_principal()),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            path_byte_limit: Some(StoreRootPathByteLimit::max_limit()),
            directory_path: Some("C:\\data\\app\\Logs".to_owned()),
        }),
    );

    let mut win_unc_nested = build_discovered_platform_paths_view_constructor_params(
        DiscoveredPlatformPathsViewConstructorParamsOverrides {
            output_forms: Some(win_forms.clone()),
            store_roots: None,
        },
    );
    win_unc_nested.store_roots.insert(
        StoreRootKind::JobStore,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::JobStore),
            holder_principal_form: Some(win_forms.holder_principal()),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            path_byte_limit: Some(StoreRootPathByteLimit::max_limit()),
            directory_path: Some("\\\\FileSrv\\Share\\Jobs\\Sub".to_owned()),
        }),
    );
    win_unc_nested.store_roots.insert(
        StoreRootKind::Temporary,
        build_store_root_directory_view(StoreRootDirectoryViewOverrides {
            store_root_kind: Some(StoreRootKind::Temporary),
            holder_principal_form: Some(win_forms.holder_principal()),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
            path_byte_limit: Some(StoreRootPathByteLimit::max_limit()),
            directory_path: Some("\\\\filesrv\\share\\jobs".to_owned()),
        }),
    );

    // Act
    let posix_identical_res = DiscoveredPlatformPathsView::try_new(posix_identical);
    let posix_nested_res = DiscoveredPlatformPathsView::try_new(posix_nested);
    let posix_sibling_view = DiscoveredPlatformPathsView::try_new(posix_distinct_sibling)?;
    let win_case_alias_res = DiscoveredPlatformPathsView::try_new(win_case_alias);
    let win_unc_nested_res = DiscoveredPlatformPathsView::try_new(win_unc_nested);

    // Assert
    assert_eq!(
        posix_identical_res,
        Err(
            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::Temporary,
            }
        )
    );
    assert_eq!(
        posix_nested_res,
        Err(
            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                left_root: StoreRootKind::PlaintextCas,
                right_root: StoreRootKind::CiphertextStore,
            }
        )
    );
    assert_eq!(
        posix_sibling_view.store_roots().len(),
        ST02_STORE_ROOT_COUNT
    );
    assert_eq!(
        win_case_alias_res,
        Err(
            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                left_root: StoreRootKind::Config,
                right_root: StoreRootKind::LogsAndMetrics,
            }
        )
    );
    assert_eq!(
        win_unc_nested_res,
        Err(
            PlatformPathsPortProductError::CoincidingStoreRootDirectories {
                left_root: StoreRootKind::JobStore,
                right_root: StoreRootKind::Temporary,
            }
        )
    );
    Ok(())
} // discovered_paths_enforces_posix_and_windows_non_coincidence

/// Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERED-PATHS-VALID-AND-INSPECT, BRANCH-DISCOVERED-PATHS-DECODE-OUTPUT-FORMS-MISMATCH, BRANCH-DISCOVERED-PATHS-DECODE-VALID
/// Contract: DiscoveredPlatformPaths and DiscoveredPlatformPathsView expose total store_root(kind) and map accessors across all six ST-02 roots; decode_receipt refuses mismatched expected_output_forms and validates matching bundles.
/// Arrange: built POSIX DiscoveredPlatformPaths, built DiscoveredPlatformPathsView, and mismatched Windows output forms.
/// Act: inspect all accessors, call decode_receipt with mismatched output forms and matching output forms, and run seeded proptest over arb_discovered_platform_paths.
/// Assert: accessors match across all six StoreRootKind::ALL slots, mismatched decode_receipt returns DiscoveredOutputFormsMismatch, matching decode_receipt equals the expected view, and all generated proptest bundles conform.
#[test]
fn discovered_paths_inspect_decode_receipt_and_proptest_conform()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let bundle = build_discovered_platform_paths(
        DiscoveredPlatformPathsConstructorParamsOverrides::default(),
    );
    let expected_view = build_discovered_platform_paths_view(Default::default());
    let wrong_forms = PlatformPathsOutputForms::from_uniform_slot_spec(
        build_uniform_output_forms_params(UniformOutputFormsParamsOverrides {
            holder_principal: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            slot_spec: Some(build_store_root_slot_spec(
                StoreRootSlotSpecConstructorParamsOverrides {
                    path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                    permission_scope: Some(PrincipalPermissionScope::ServicePrincipalExclusive),
                    max_path_bytes: Some(MAX_STORE_ROOT_PATH_BYTES),
                },
            )),
        }),
    );
    let config = Config {
        cases: 16,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..Config::default()
    };
    let mut runner = TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &BUNDLE_SEED),
    );

    // Act
    let mismatch = bundle.decode_receipt(build_discovered_platform_paths_receipt_params(
        DiscoveredPlatformPathsReceiptParamsOverrides {
            expected_output_forms: Some(wrong_forms),
        },
    ));
    let decoded = bundle.decode_receipt(build_discovered_platform_paths_receipt_params(
        DiscoveredPlatformPathsReceiptParamsOverrides {
            expected_output_forms: Some(bundle.output_forms().clone()),
        },
    ))?;

    // Assert
    assert_eq!(
        mismatch,
        Err(PlatformPathsPortProductError::DiscoveredOutputFormsMismatch)
    );
    assert_eq!(decoded, expected_view);
    assert_eq!(decoded.output_forms(), bundle.output_forms());
    assert_eq!(
        decoded.holder_principal_form(),
        bundle.output_forms().holder_principal()
    );
    assert_eq!(decoded.slot_spec(), bundle.output_forms().slot_spec());
    assert_eq!(bundle.store_roots().len(), ST02_STORE_ROOT_COUNT);
    assert_eq!(decoded.store_roots().len(), ST02_STORE_ROOT_COUNT);
    for kind in StoreRootKind::ALL {
        assert_eq!(bundle.store_root(kind).store_root_kind(), kind);
        assert_eq!(decoded.store_root(kind).store_root_kind, kind);
        assert_eq!(
            bundle.store_roots().get(&kind),
            Some(bundle.store_root(kind))
        );
        assert_eq!(
            decoded.store_roots().get(&kind),
            Some(decoded.store_root(kind))
        );
    }
    runner
        .run(&arb_discovered_platform_paths(), |generated| {
            let view = generated
                .decode_receipt(build_discovered_platform_paths_receipt_params(
                    DiscoveredPlatformPathsReceiptParamsOverrides {
                        expected_output_forms: Some(generated.output_forms().clone()),
                    },
                ))
                .map_err(|err| proptest::test_runner::TestCaseError::fail(err.to_string()))?;
            assert_eq!(view.store_roots().len(), ST02_STORE_ROOT_COUNT);
            Ok(())
        })
        .map_err(|err| format!("discovered platform paths proptest failed: {err}"))?;
    Ok(())
} // discovered_paths_inspect_decode_receipt_and_proptest_conform
