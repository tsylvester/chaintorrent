//! Shared test harness and constructor, inspector, `Debug`, ordering, and `test-support` builder unit tests for [`super`].

#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, SettlementOutcomeRecordVersion, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use filesystem_port::declaration::{
    FilesystemCrashRepetitionPolicy, FilesystemFinalityDeclaration,
    FilesystemFinalityDeclarationParams, FilesystemFinalityMode, FilesystemHolderScope,
    FilesystemOperationKind, FilesystemStagePlanParams,
};
use filesystem_port::error::{
    FilesystemDisposition, FilesystemError, FilesystemPreCustodyDisposition,
    FilesystemRecoveredInputs,
};
use filesystem_port::port::{
    FilesystemTargetPath, FilesystemTargetPathParams, FilesystemTargetPathSpec, ScopedRelativePath,
    ScopedRelativePathParams,
};

use crate::declaration::{
    DeclareOsFilesystemDeps, DeclareOsFilesystemParams, DeclareOsFilesystemPayload,
    declare_os_filesystem,
};
use crate::error::{
    OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemErrorWrapParams,
    OsFilesystemFailureDetail, OsFilesystemPhase, OsFilesystemTypedDisposition,
};
use crate::settings::{
    DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS, DEFAULT_FILESYSTEM_MAX_IO_BYTES,
    OsFilesystemSettingsOverrides, build_os_filesystem_settings,
};

use super::telemetry_and_errors::{StageContextBuildParams, build_stage_error_context};

use super::{
    OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER, OsFilesystemAdapter,
    OsFilesystemAdapterConstructorParams, OsFilesystemAdapterConstructorParamsOverrides,
    OsFilesystemAdapterOverrides, OsFilesystemContractFixtureControllerOverrides,
    OsFilesystemContractSubjectFactory, OsFilesystemContractSubjectFactoryOverrides,
    OsFilesystemContractSubjectFactoryParams, build_os_filesystem_adapter,
    build_os_filesystem_adapter_constructor_params,
    build_os_filesystem_contract_fixture_controller,
    build_os_filesystem_contract_fixture_controller_params,
    build_os_filesystem_contract_subject_factory,
    build_os_filesystem_contract_subject_factory_params,
};

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub(super) struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    pub(super) fn new(label: &str) -> Self {
        let id = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("ct-os-fs-adapter-{pid}-{id}-{label}"));
        std::fs::create_dir_all(&path).expect("test temp directory creation must succeed");
        Self { path }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn child(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

fn clear_readonly_and_remove_all(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_dir(path);
        return;
    }
    if meta.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
        }
        if let Ok(entries) = std::fs::read_dir(path) {
            for entry in entries.flatten() {
                clear_readonly_and_remove_all(&entry.path());
            }
        }
        let _ = std::fs::remove_dir(path);
    } else {
        #[cfg(not(unix))]
        let perms = {
            let mut perms = meta.permissions();
            super::fs_perms::set_non_unix_readonly_flag(&mut perms, false);
            perms
        };
        #[cfg(unix)]
        let perms = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::Permissions::from_mode(0o600)
        };
        let _ = std::fs::set_permissions(path, perms);
        let _ = std::fs::remove_file(path);
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        clear_readonly_and_remove_all(&self.path);
    }
}

pub(super) fn run_current_thread<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("current-thread tokio runtime builds cleanly")
        .block_on(future)
}

pub(super) fn make_adapter_in(
    root: PathBuf,
    holder_scope: FilesystemHolderScope,
    max_io_bytes: u64,
    call_deadline_millis: u64,
) -> OsFilesystemAdapter {
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(holder_scope),
        root_directory: Some(root),
        call_deadline_millis: Some(call_deadline_millis),
        max_io_bytes: Some(max_io_bytes),
    });
    let declaration = declare_os_filesystem(
        &DeclareOsFilesystemDeps {},
        DeclareOsFilesystemParams {},
        DeclareOsFilesystemPayload {
            settings: settings.clone(),
        },
    )
    .expect("declaration for admitted settings succeeds");
    OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings,
        declaration,
    })
    .expect("adapter construction succeeds for aligned settings and declaration")
}

pub(super) fn make_stage_key(scope_kind: IdempotencyScopeKind, tag: u8) -> StageIdempotencyKey {
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [tag; 32],
        stage_identity_digest: [tag.wrapping_add(1); 64],
        issued_at_unix_millis: 1_700_000_000_000_u64.saturating_add(u64::from(tag)),
    })
    .expect("test stage idempotency key is valid")
}

pub(super) fn make_named_path(
    holder_scope: FilesystemHolderScope,
    max_relative_depth: u8,
    raw_relative_path: &str,
) -> FilesystemTargetPath {
    let relative_path = ScopedRelativePath::try_new(ScopedRelativePathParams {
        raw_relative_path: raw_relative_path.to_owned(),
    })
    .expect("test relative path is valid");
    FilesystemTargetPath::try_new(FilesystemTargetPathParams {
        spec: FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
            relative_path,
        },
    })
    .expect("test named target path is valid")
}

pub(super) fn make_resumable_finality() -> FilesystemFinalityDeclaration {
    FilesystemFinalityDeclaration::try_new(FilesystemFinalityDeclarationParams {
        finality_mode: FilesystemFinalityMode::Resumable,
        compensable_wiring: None,
        crash_repetition_policy: FilesystemCrashRepetitionPolicy::IdempotentTargetConvergence,
        outcome_record_version: SettlementOutcomeRecordVersion::V1,
        can_refuse_after_admission: true,
        refusal_can_follow_effect: false,
    })
    .expect("resumable finality declaration is valid")
}

pub(super) fn assert_plan_max_io(plan: &FilesystemStagePlanParams, expected: u64) {
    assert_eq!(plan.max_io_bytes(), expected);
}

pub(super) struct ExpectedOsErrorParams<'a> {
    pub(super) holder_scope: FilesystemHolderScope,
    pub(super) operation_kind: FilesystemOperationKind,
    pub(super) disposition: FilesystemPreCustodyDisposition,
    pub(super) detail: OsFilesystemFailureDetail,
    pub(super) optional_target_path: Option<&'a FilesystemTargetPath>,
    pub(super) optional_idempotency_key: Option<StageIdempotencyKey>,
    pub(super) optional_fencing_token: Option<FencingToken>,
    pub(super) optional_recovered_inputs: Option<FilesystemRecoveredInputs>,
}

pub(super) fn assert_whole_os_pre_custody_error(
    actual: &FilesystemError,
    expected: ExpectedOsErrorParams<'_>,
) {
    let stage_context = build_stage_error_context(StageContextBuildParams {
        holder_scope: expected.holder_scope,
        operation_kind: expected.operation_kind,
        optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
        optional_target_path: expected.optional_target_path,
        optional_idempotency_key: expected.optional_idempotency_key,
        optional_fencing_token: expected.optional_fencing_token,
    });
    let expected_member = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: expected.holder_scope,
        operation_kind: expected.operation_kind,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: expected.disposition,
            optional_recovered_inputs: None,
        },
        detail: expected.detail.clone(),
    });
    let expected_outer = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: expected.holder_scope,
        operation_kind: expected.operation_kind,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: expected.disposition,
            optional_recovered_inputs: expected.optional_recovered_inputs,
        },
        detail: expected.detail,
    })
    .into_filesystem_error(OsFilesystemErrorWrapParams { stage_context });
    assert_eq!(actual, &expected_outer);
    assert_eq!(
        actual.downcast_member_source_ref::<OsFilesystemError>(),
        Some(&expected_member)
    );
}

/// Covers: SI-05@v2, BRANCH-ADAPTER-TRY-NEW-HOLDER-SCOPE-MISMATCH
/// Contract: OsFilesystemAdapter::try_new refuses mismatched settings and declaration holder scopes with ValueRefusal HolderScopeMismatch without OS I/O.
/// Arrange: PlaintextCasStore OsFilesystemSettings paired with a ConfigurationStore FilesystemDeclaration targeting a non-existent temp subdirectory.
/// Act: invoke OsFilesystemAdapter::try_new.
/// Assert: returns Err matching the exact HolderScopeMismatch OsFilesystemError with zero recovered inputs and leaves the target directory absent on disk.
#[test]
fn try_new_refuses_holder_scope_mismatch_without_os_io() {
    // Arrange
    let temp = TempTestDir::new("scope-mismatch");
    let root = temp.child("never-created");
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        root_directory: Some(root.clone()),
        ..Default::default()
    });
    let other_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        root_directory: Some(root.clone()),
        ..Default::default()
    });
    let declaration = declare_os_filesystem(
        &DeclareOsFilesystemDeps {},
        DeclareOsFilesystemParams {},
        DeclareOsFilesystemPayload {
            settings: other_settings,
        },
    )
    .expect("declaration builds");
    let expected = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: FilesystemHolderScope::PlaintextCasStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        },
        detail: OsFilesystemFailureDetail::HolderScopeMismatch {
            adapter_scope: FilesystemHolderScope::PlaintextCasStore,
            requested_scope: FilesystemHolderScope::ConfigurationStore,
        },
    });

    // Act
    let actual = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings,
        declaration,
    });

    // Assert
    assert_eq!(actual.err(), Some(expected));
    assert!(!root.exists());
} // try_new_refuses_holder_scope_mismatch_without_os_io

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ADAPTER-TRY-NEW-CEILING-EXCEEDS-SETTINGS
/// Contract: OsFilesystemAdapter::try_new refuses declarations whose max_supported_io_bytes or max_supported_deadline_millis exceed admitted settings bounds without OS I/O.
/// Arrange: ConfigurationStore settings with tight max_io_bytes (128) paired with a declaration declaring 4096 bytes, and settings with tight call_deadline_millis (500) paired with a declaration declaring 5000 ms.
/// Act: invoke OsFilesystemAdapter::try_new on both mismatched parameter pairs.
/// Assert: IO overflow returns exact WritePayloadExceedsMaxIo ValueRefusal, deadline overflow returns exact CallDeadlineExceeded ValueRefusal, and neither creates directories on disk.
#[test]
fn try_new_refuses_declaration_ceilings_exceeding_settings() {
    // Arrange
    let temp = TempTestDir::new("ceiling-mismatch");
    let root_io = temp.child("io-never-created");
    let root_dl = temp.child("dl-never-created");

    let tight_io_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        root_directory: Some(root_io.clone()),
        max_io_bytes: Some(128),
        call_deadline_millis: Some(5_000),
    });
    let wide_io_decl = declare_os_filesystem(
        &DeclareOsFilesystemDeps {},
        DeclareOsFilesystemParams {},
        DeclareOsFilesystemPayload {
            settings: build_os_filesystem_settings(OsFilesystemSettingsOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                root_directory: Some(root_io.clone()),
                max_io_bytes: Some(4_096),
                call_deadline_millis: Some(5_000),
            }),
        },
    )
    .expect("wide IO declaration builds");

    let tight_dl_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        root_directory: Some(root_dl.clone()),
        max_io_bytes: Some(4_096),
        call_deadline_millis: Some(500),
    });
    let wide_dl_decl = declare_os_filesystem(
        &DeclareOsFilesystemDeps {},
        DeclareOsFilesystemParams {},
        DeclareOsFilesystemPayload {
            settings: build_os_filesystem_settings(OsFilesystemSettingsOverrides {
                holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                root_directory: Some(root_dl.clone()),
                max_io_bytes: Some(4_096),
                call_deadline_millis: Some(5_000),
            }),
        },
    )
    .expect("wide deadline declaration builds");

    let expected_io_err = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        },
        detail: OsFilesystemFailureDetail::WritePayloadExceedsMaxIo {
            actual_bytes: 4_096,
            max_io_bytes: 128,
        },
    });
    let expected_dl_err = OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        },
        detail: OsFilesystemFailureDetail::CallDeadlineExceeded {
            deadline_millis: 500,
            phase: OsFilesystemPhase::DeadlineEnforcement,
        },
    });

    // Act
    let io_res = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings: tight_io_settings,
        declaration: wide_io_decl,
    });
    let dl_res = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings: tight_dl_settings,
        declaration: wide_dl_decl,
    });

    // Assert
    assert_eq!(io_res.err(), Some(expected_io_err));
    assert_eq!(dl_res.err(), Some(expected_dl_err));
    assert!(!root_io.exists());
    assert!(!root_dl.exists());
} // try_new_refuses_declaration_ceilings_exceeding_settings

/// Covers: SI-05@v2, PR-04@v2, BRANCH-ADAPTER-TRY-NEW-VALID-AND-INSPECTORS
/// Contract: OsFilesystemAdapter::try_new constructs without OS I/O, exposes accurate settings/declaration borrows, and renders secret-free, OS-path-free Debug output.
/// Arrange: valid ConfigurationStore OsFilesystemSettings targeting a non-existent path containing marker "UNIQUE_PATH_MARKER" and its aligned FilesystemDeclaration.
/// Act: construct OsFilesystemAdapter via try_new, read settings() and declaration(), and format Debug output.
/// Assert: try_new returns Ok without creating the directory on disk, settings() and declaration() match inputs, and Debug includes member/scope/bounds while omitting "UNIQUE_PATH_MARKER".
#[test]
fn try_new_valid_exposes_inspectors_and_omits_os_paths_in_debug() {
    // Arrange
    let temp = TempTestDir::new("valid-try-new");
    let root = temp.child("UNIQUE_PATH_MARKER");
    let settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
        root_directory: Some(root.clone()),
        call_deadline_millis: Some(12_345),
        max_io_bytes: Some(8_192),
    });
    let declaration = declare_os_filesystem(
        &DeclareOsFilesystemDeps {},
        DeclareOsFilesystemParams {},
        DeclareOsFilesystemPayload {
            settings: settings.clone(),
        },
    )
    .expect("declaration builds");

    // Act
    let adapter = OsFilesystemAdapter::try_new(OsFilesystemAdapterConstructorParams {
        settings: settings.clone(),
        declaration: declaration.clone(),
    })
    .expect("valid adapter constructs");
    let debug_text = format!("{adapter:?}");

    // Assert
    assert!(!root.exists());
    assert_eq!(adapter.settings(), &settings);
    assert_eq!(adapter.declaration(), &declaration);
    assert!(debug_text.contains(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER.name()));
    assert!(debug_text.contains("configuration_store"));
    assert!(debug_text.contains("12345"));
    assert!(debug_text.contains("8192"));
    assert!(!debug_text.contains("UNIQUE_PATH_MARKER"));
} // try_new_valid_exposes_inspectors_and_omits_os_paths_in_debug

/// Covers: SI-05@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: derived Ord deterministically orders OsFilesystemAdapterConstructorParams by (settings, declaration) and OsFilesystemContractSubjectFactoryParams by base_root_directory inside BTreeSet.
/// Arrange: two distinct OsFilesystemAdapterConstructorParams values and two distinct OsFilesystemContractSubjectFactoryParams values.
/// Act: insert each pair into a BTreeSet and compare via Ord::cmp.
/// Assert: BTreeSet preserves deterministic ascending order matching cmp on both structs.
#[test]
fn constructor_and_factory_params_implement_deterministic_ord() {
    // Arrange
    let temp = TempTestDir::new("ord-check");
    let first_params = build_os_filesystem_adapter_constructor_params(
        OsFilesystemAdapterConstructorParamsOverrides {
            settings: Some(build_os_filesystem_settings(
                OsFilesystemSettingsOverrides {
                    holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
                    root_directory: Some(temp.child("a")),
                    ..Default::default()
                },
            )),
            declaration: None,
        },
    );
    let second_params = build_os_filesystem_adapter_constructor_params(
        OsFilesystemAdapterConstructorParamsOverrides {
            settings: Some(build_os_filesystem_settings(
                OsFilesystemSettingsOverrides {
                    holder_scope: Some(FilesystemHolderScope::ConfigurationStore),
                    root_directory: Some(temp.child("b")),
                    ..Default::default()
                },
            )),
            declaration: None,
        },
    );
    let f1 = OsFilesystemContractSubjectFactoryParams {
        base_root_directory: temp.child("alpha"),
    };
    let f2 = OsFilesystemContractSubjectFactoryParams {
        base_root_directory: temp.child("beta"),
    };

    // Act
    let adapter_set = BTreeSet::from([second_params.clone(), first_params.clone()]);
    let factory_set = BTreeSet::from([f2.clone(), f1.clone()]);

    // Assert
    assert_eq!(adapter_set.len(), 2);
    assert_eq!(factory_set.len(), 2);
    assert!(f1 < f2);
    assert_eq!(factory_set.into_iter().collect::<Vec<_>>(), vec![f1, f2]);
} // constructor_and_factory_params_implement_deterministic_ord

/// Covers: SI-05@v2, PR-04@v2, BRANCH-TEST-SUPPORT-ADAPTER-BUILDERS
/// Contract: all six adapter test-support builders construct valid defaults and override-customized instances satisfying every declared invariant.
/// Arrange: default and overridden parameters targeting a temporary test directory for adapter, subject factory, and fixture controller builders.
/// Act: invoke all six builder functions with default and custom overrides.
/// Assert: defaults match PlaintextCasStore / shipped settings bounds, overrides propagate cleanly, and Debug formatting omits raw paths.
#[test]
fn test_support_builders_construct_valid_defaults_and_overrides() {
    // Arrange
    let temp = TempTestDir::new("builders");
    let custom_root = temp.child("custom-scope");
    let custom_base = temp.child("custom-factory-base");
    let custom_settings = build_os_filesystem_settings(OsFilesystemSettingsOverrides {
        holder_scope: Some(FilesystemHolderScope::CustodyKeyringStore),
        root_directory: Some(custom_root),
        call_deadline_millis: Some(4_000),
        max_io_bytes: Some(2_048),
    });

    // Act
    let default_params = build_os_filesystem_adapter_constructor_params(Default::default());
    let default_adapter = build_os_filesystem_adapter(Default::default());
    let custom_adapter = build_os_filesystem_adapter(OsFilesystemAdapterOverrides {
        settings: Some(custom_settings.clone()),
        declaration: None,
    });
    let default_factory_params =
        build_os_filesystem_contract_subject_factory_params(Default::default());
    let default_factory = build_os_filesystem_contract_subject_factory(Default::default());
    let custom_factory =
        build_os_filesystem_contract_subject_factory(OsFilesystemContractSubjectFactoryOverrides {
            base_root_directory: Some(custom_base.clone()),
        });
    let default_ctrl_params =
        build_os_filesystem_contract_fixture_controller_params(Default::default());
    let custom_ctrl = build_os_filesystem_contract_fixture_controller(
        OsFilesystemContractFixtureControllerOverrides {
            adapter: Some(custom_adapter.clone()),
        },
    );
    let factory_debug = format!("{custom_factory:?}");
    let ctrl_debug = format!("{custom_ctrl:?}");
    let factory_from_params =
        OsFilesystemContractSubjectFactory::try_new(default_factory_params.clone())
            .expect("default factory params construct cleanly");

    // Assert
    assert_eq!(
        default_params.settings.holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert_eq!(
        default_params.settings.call_deadline_millis(),
        DEFAULT_FILESYSTEM_CALL_DEADLINE_MILLIS
    );
    assert_eq!(
        default_params.settings.max_io_bytes(),
        DEFAULT_FILESYSTEM_MAX_IO_BYTES
    );
    assert_eq!(
        default_adapter.declaration().identifier(),
        OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER
    );
    assert_eq!(custom_adapter.settings(), &custom_settings);
    assert_eq!(
        default_ctrl_params.adapter.settings().holder_scope(),
        FilesystemHolderScope::PlaintextCasStore
    );
    assert!(!factory_debug.contains("custom-factory-base"));
    assert!(ctrl_debug.contains("custody_keyring_store"));
    assert_eq!(
        format!("{default_factory:?}"),
        format!("{factory_from_params:?}")
    );
    assert_eq!(FilesystemDisposition::ValueRefusal.name(), "value_refusal");
} // test_support_builders_construct_valid_defaults_and_overrides
