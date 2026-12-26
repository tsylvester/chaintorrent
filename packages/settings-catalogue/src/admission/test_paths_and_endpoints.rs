//! Unit tests for validated `ST-02` store-root paths and six-root sets in [`super`].

#![allow(clippy::expect_used)]

use platform_paths_port::declaration::{MAX_STORE_ROOT_PATH_BYTES, PathSyntaxKind, StoreRootKind};

use crate::declaration::{SettingIdentifier, SettingValueDomainKind};
use crate::error::{
    CoincidingStoreRootsPair, DistinctStoreRootPair, DistinctStoreRootPairParams,
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsLocalRefusalCause,
};

use super::{
    UpdateStoreRootPathParamsOverrides, ValidatedStoreRootPath,
    ValidatedStoreRootPathConstructorParamsOverrides, ValidatedStoreRootSet,
    ValidatedStoreRootSetConstructorParamsOverrides, build_update_store_root_path_params,
    build_validated_store_root_path, build_validated_store_root_path_constructor_params,
    build_validated_store_root_set, build_validated_store_root_set_constructor_params,
};

fn expected_store_root_path_err(root: StoreRootKind) -> SettingsCatalogueError {
    let setting = SettingIdentifier::for_store_root_kind(root);
    SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
        cause: SettingsLocalRefusalCause::ConstraintViolation {
            setting,
            violation: SettingsConstraintViolationKind::InvalidStoreRootPath,
            expected_domain: Some(SettingValueDomainKind::StoreRootPath),
            bound_field: None,
        },
        context: Some(SettingsCatalogueFailureContext::from_scope(
            ScopedSettingsCatalogueFailureContextParams {
                scope: SettingsCatalogueFailureScope::Setting(setting),
                surface: None,
                consent_operation: None,
                table_id: None,
                stage_idempotency_key: None,
                fencing_token: None,
            },
        )),
        unconsumed_single_use_input: None,
    })
}

/// Covers: ST-02, ST-03@v2, XA-01, BRANCH-STORE-ROOT-PATH-LENGTH-OUT-OF-BOUNDS
/// Contract: ValidatedStoreRootPath::try_new refuses empty paths and paths exceeding MAX_STORE_ROOT_PATH_BYTES with InvalidStoreRootPath attributed to the root's SettingIdentifier.
/// Arrange: empty raw_path and 4097-byte raw_path targeting StoreRootKind::PlaintextCas.
/// Act: invoke ValidatedStoreRootPath::try_new on both candidates.
/// Assert: both return exact whole SettingsCatalogueError carrying InvalidStoreRootPath scoped to PlaintextCasRoot.
#[test]
fn store_root_path_refuses_empty_and_over_ceiling_lengths() {
    // Arrange
    let over_ceiling = format!("/{}", "a".repeat(usize::from(MAX_STORE_ROOT_PATH_BYTES)));
    let cases = [String::new(), over_ceiling];

    // Act & Assert
    for raw_path in cases {
        let result =
            ValidatedStoreRootPath::try_new(build_validated_store_root_path_constructor_params(
                ValidatedStoreRootPathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::PlaintextCas),
                    path_syntax: Some(PathSyntaxKind::PosixAbsolute),
                    raw_path: Some(raw_path),
                },
            ));
        assert_eq!(
            result,
            Err(expected_store_root_path_err(StoreRootKind::PlaintextCas))
        );
    }
} // store_root_path_refuses_empty_and_over_ceiling_lengths

/// Covers: ST-02, ST-03@v2, BRANCH-STORE-ROOT-PATH-INVALID-SYNTAX-OR-TRAVERSAL, BRANCH-STORE-ROOT-PATH-VALID-NORMALIZED
/// Contract: ValidatedStoreRootPath::try_new refuses control bytes, whitespace padding, traversal segments, bare filesystem roots, and syntax mismatches, while admitting short and long absolute POSIX/Windows/UNC paths with canonical normalized keys.
/// Arrange: table of invalid POSIX/Windows path candidates and valid POSIX, Windows drive, and Windows UNC candidates.
/// Act: invoke ValidatedStoreRootPath::try_new across all invalid and valid cases.
/// Assert: every invalid candidate fails with exact InvalidStoreRootPath; every valid candidate succeeds with exact normalized_key and Display output.
#[test]
fn store_root_path_enforces_syntax_traversal_and_canonical_normalization() {
    // Arrange
    let invalid_cases = [
        (PathSyntaxKind::PosixAbsolute, "/"),
        (PathSyntaxKind::PosixAbsolute, "///"),
        (PathSyntaxKind::PosixAbsolute, "relative/cas"),
        (PathSyntaxKind::PosixAbsolute, "/var/ct/./cas"),
        (PathSyntaxKind::PosixAbsolute, "/var/ct/../cas"),
        (PathSyntaxKind::PosixAbsolute, " /var/ct/cas"),
        (PathSyntaxKind::PosixAbsolute, "/var/ct/cas "),
        (PathSyntaxKind::PosixAbsolute, "/var/ct\0cas"),
        (PathSyntaxKind::PosixAbsolute, "/var/ct\ncas"),
        (PathSyntaxKind::PosixAbsolute, "/var/ct\\cas"),
        (PathSyntaxKind::WindowsAbsolute, "C:\\"),
        (PathSyntaxKind::WindowsAbsolute, "C:/"),
        (PathSyntaxKind::WindowsAbsolute, "relative\\cas"),
        (PathSyntaxKind::WindowsAbsolute, "/var/ct/cas"),
        (PathSyntaxKind::WindowsAbsolute, "1:\\ct\\cas"),
        (PathSyntaxKind::WindowsAbsolute, "C:\\ct\\..\\cas"),
        (PathSyntaxKind::WindowsAbsolute, "C:\\ct\\.\\cas"),
        (PathSyntaxKind::WindowsAbsolute, "\\\\server\\share"),
        (PathSyntaxKind::WindowsAbsolute, "\\\\server\\share\\"),
        (PathSyntaxKind::WindowsAbsolute, "C:relative"),
    ];
    let valid_cases = [
        (PathSyntaxKind::PosixAbsolute, "/var/ct/cas", "/var/ct/cas"),
        (
            PathSyntaxKind::PosixAbsolute,
            "/var//ct/cas///",
            "/var/ct/cas",
        ),
        (PathSyntaxKind::WindowsAbsolute, "D:\\ct\\cas", "d:/ct/cas"),
        (
            PathSyntaxKind::WindowsAbsolute,
            "C:\\ChainTorrent\\\\PlaintextCAS\\",
            "c:/chaintorrent/plaintextcas",
        ),
        (
            PathSyntaxKind::WindowsAbsolute,
            "C:/ChainTorrent/Jobs/",
            "c:/chaintorrent/jobs",
        ),
        (
            PathSyntaxKind::WindowsAbsolute,
            "\\\\FileSrv\\Share\\ChainTorrent\\CAS\\",
            "//filesrv/share/chaintorrent/cas",
        ),
    ];

    // Act & Assert: invalid cases
    for (path_syntax, raw) in invalid_cases {
        let err =
            ValidatedStoreRootPath::try_new(build_validated_store_root_path_constructor_params(
                ValidatedStoreRootPathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::JobStore),
                    path_syntax: Some(path_syntax),
                    raw_path: Some(raw.to_owned()),
                },
            ));
        assert_eq!(
            err,
            Err(expected_store_root_path_err(StoreRootKind::JobStore))
        );
    }

    // Act & Assert: valid cases
    for (path_syntax, raw, expected_norm) in valid_cases {
        let admitted =
            ValidatedStoreRootPath::try_new(build_validated_store_root_path_constructor_params(
                ValidatedStoreRootPathConstructorParamsOverrides {
                    store_root: Some(StoreRootKind::PlaintextCas),
                    path_syntax: Some(path_syntax),
                    raw_path: Some(raw.to_owned()),
                },
            ))
            .expect("valid absolute store-root path must be admitted");
        assert_eq!(admitted.path_syntax(), path_syntax);
        assert_eq!(admitted.raw_path(), raw);
        assert_eq!(admitted.normalized_key(), expected_norm);
        assert_eq!(admitted.to_string(), raw);
    }
} // store_root_path_enforces_syntax_traversal_and_canonical_normalization

/// Covers: ST-02, ST-03@v2, BRANCH-STORE-ROOT-SET-INCOMPLETE-OR-SYNTAX-MISMATCH, BRANCH-STORE-ROOT-SET-COINCIDING-PAIR-REFUSED, BRANCH-STORE-ROOT-SET-VALID-DISTINCT
/// Contract: ValidatedStoreRootSet refuses missing roots, mixed path_syntax, and normalized coinciding pairs in ascending DistinctStoreRootPair order, while admitting six distinct roots and supporting total get/path_for_setting/with_updated_root.
/// Arrange: an incomplete 5-root map, a syntax-mismatched root, a case-folded Windows coinciding pair, and a valid six-root POSIX set.
/// Act: invoke try_new, with_updated_root, path_syntax, get, and path_for_setting.
/// Assert: missing/mismatched roots return InvalidStoreRootPath, coinciding roots return exact CoincidingStoreRoots { pair }, and valid set exposes all six roots and None for non-store-root settings.
#[test]
fn store_root_set_enforces_completeness_syntax_coinciding_pairs_and_lookups() {
    // Arrange
    let mut incomplete = build_validated_store_root_set_constructor_params(
        ValidatedStoreRootSetConstructorParamsOverrides::default(),
    );
    incomplete.roots.remove(&StoreRootKind::Temporary);

    let mut mixed_syntax = build_validated_store_root_set_constructor_params(
        ValidatedStoreRootSetConstructorParamsOverrides::default(),
    );
    mixed_syntax.roots.insert(
        StoreRootKind::JobStore,
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::JobStore),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            raw_path: Some("D:\\ct\\jobs".to_owned()),
        }),
    );

    let mut colliding = build_validated_store_root_set_constructor_params(
        ValidatedStoreRootSetConstructorParamsOverrides {
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            roots: None,
        },
    );
    let config_lowercase = colliding.roots[&StoreRootKind::Config]
        .raw_path()
        .to_ascii_lowercase();
    colliding.roots.insert(
        StoreRootKind::Temporary,
        build_validated_store_root_path(ValidatedStoreRootPathConstructorParamsOverrides {
            store_root: Some(StoreRootKind::Temporary),
            path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
            raw_path: Some(format!("{config_lowercase}\\")),
        }),
    );

    let valid_set =
        build_validated_store_root_set(ValidatedStoreRootSetConstructorParamsOverrides::default());
    let update_params =
        build_update_store_root_path_params(UpdateStoreRootPathParamsOverrides::default());
    let wrong_syntax_update = UpdateStoreRootPathParamsOverrides {
        root: Some(StoreRootKind::Config),
        new_path: Some(build_validated_store_root_path(
            ValidatedStoreRootPathConstructorParamsOverrides {
                store_root: Some(StoreRootKind::Config),
                path_syntax: Some(PathSyntaxKind::WindowsAbsolute),
                raw_path: Some("D:\\ct\\config".to_owned()),
            },
        )),
    };
    let colliding_update = UpdateStoreRootPathParamsOverrides {
        root: Some(StoreRootKind::Temporary),
        new_path: Some(valid_set.get(StoreRootKind::JobStore).clone()),
    };

    // Act
    let incomplete_err = ValidatedStoreRootSet::try_new(incomplete);
    let mixed_err = ValidatedStoreRootSet::try_new(mixed_syntax);
    let colliding_err = ValidatedStoreRootSet::try_new(colliding);
    let updated_set = valid_set
        .with_updated_root(update_params.clone())
        .expect("distinct repointed root must succeed");
    let update_syntax_err =
        valid_set.with_updated_root(build_update_store_root_path_params(wrong_syntax_update));
    let update_collide_err =
        valid_set.with_updated_root(build_update_store_root_path_params(colliding_update));

    // Assert
    assert_eq!(
        incomplete_err,
        Err(expected_store_root_path_err(StoreRootKind::Temporary))
    );
    assert_eq!(
        mixed_err,
        Err(expected_store_root_path_err(StoreRootKind::JobStore))
    );
    assert_eq!(
        colliding_err,
        Err(SettingsCatalogueError::from_local_refusal(
            LocalRefusalSettingsErrorParams {
                cause: SettingsLocalRefusalCause::CoincidingStoreRoots {
                    pair: CoincidingStoreRootsPair::from_distinct_pair(
                        DistinctStoreRootPairParams {
                            pair: DistinctStoreRootPair::ConfigurationAndTemporary,
                        },
                    ),
                },
                context: None,
                unconsumed_single_use_input: None,
            },
        ))
    );
    assert_eq!(
        update_syntax_err,
        Err(expected_store_root_path_err(StoreRootKind::Config))
    );
    assert_eq!(
        update_collide_err,
        Err(SettingsCatalogueError::from_local_refusal(
            LocalRefusalSettingsErrorParams {
                cause: SettingsLocalRefusalCause::CoincidingStoreRoots {
                    pair: CoincidingStoreRootsPair::from_distinct_pair(
                        DistinctStoreRootPairParams {
                            pair: DistinctStoreRootPair::JobStoreAndTemporary,
                        },
                    ),
                },
                context: None,
                unconsumed_single_use_input: None,
            },
        ))
    );
    assert_eq!(valid_set.path_syntax(), PathSyntaxKind::PosixAbsolute);
    assert_eq!(
        updated_set.get(StoreRootKind::PlaintextCas),
        &update_params.new_path
    );
    for root in StoreRootKind::ALL {
        let setting = SettingIdentifier::for_store_root_kind(root);
        assert_eq!(
            valid_set.path_for_setting(setting),
            Some(valid_set.get(root))
        );
    }
    assert_eq!(
        valid_set.path_for_setting(SettingIdentifier::PinLiveProjectArtifacts),
        None
    );
} // store_root_set_enforces_completeness_syntax_coinciding_pairs_and_lookups
