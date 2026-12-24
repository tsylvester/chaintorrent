//! `test-support` [`OsFilesystemContractSubjectFactory`] implementation of [`IFilesystemPortContractSubjectFactory`] for [`super`].

use std::collections::BTreeMap;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};

use filesystem_port::declaration::{
    FilesystemHolderScope, FilesystemOperationKind, FilesystemPathFormKind,
};
use filesystem_port::error::FilesystemPreCustodyDisposition;
use filesystem_port::port_substitute::{
    IFilesystemPortContractSubjectFactory, PrepareFilesystemContractSubjectFuture,
    PrepareFilesystemContractSubjectParams, PrepareFilesystemContractSubjectPayload,
    PreparedFilesystemContractSubject,
};

use crate::error::{
    OsFilesystemError, OsFilesystemErrorNewParams, OsFilesystemErrorWrapParams,
    OsFilesystemFailureDetail, OsFilesystemPhase, OsFilesystemTypedDisposition, OsIoFailureKind,
};
use crate::settings::{
    AdmitOsFilesystemSettingsDeps, AdmitOsFilesystemSettingsParams,
    OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION, OsFilesystemSettingsField, admit_os_filesystem_settings,
};

use super::fs_path::{is_symlink_or_reparse_point, normalize_os_path};
use super::interface::{
    MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES, OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER,
    OsFilesystemAdapter, OsFilesystemAdapterConstructorParams,
    OsFilesystemContractFixtureController, OsFilesystemContractFixtureControllerParams,
    OsFilesystemContractSubjectFactory, OsFilesystemContractSubjectFactoryParams,
    OsFilesystemContractSubjectFactoryTryNewReturn,
};
use super::telemetry_and_errors::{
    StageContextBuildParams, build_stage_error_context, lift_os_pre_custody_error,
};

fn factory_value_refusal(detail: OsFilesystemFailureDetail) -> OsFilesystemError {
    OsFilesystemError::new(OsFilesystemErrorNewParams {
        holder_scope: FilesystemHolderScope::ConfigurationStore,
        operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
        typed_disposition: OsFilesystemTypedDisposition::PreCustody {
            disposition: FilesystemPreCustodyDisposition::ValueRefusal,
            optional_recovered_inputs: None,
        },
        detail,
    })
}

fn validate_factory_base_root(path: &Path) -> Result<(), OsFilesystemError> {
    let Some(raw) = path.to_str() else {
        return Err(factory_value_refusal(
            OsFilesystemFailureDetail::IoOperation {
                phase: OsFilesystemPhase::PathResolution,
                io_kind: OsIoFailureKind::InvalidFilename,
                optional_raw_os_error: None,
            },
        ));
    };
    if raw.is_empty()
        || raw.len() > MAX_CONTRACT_FACTORY_BASE_ROOT_BYTES
        || raw.chars().any(char::is_control)
    {
        return Err(factory_value_refusal(
            OsFilesystemFailureDetail::IoOperation {
                phase: OsFilesystemPhase::PathResolution,
                io_kind: OsIoFailureKind::InvalidInput,
                optional_raw_os_error: None,
            },
        ));
    }
    if !path.is_absolute() {
        return Err(factory_value_refusal(
            OsFilesystemFailureDetail::RootConfinementEscape {
                path_form_kind: FilesystemPathFormKind::RootDirectory,
                phase: OsFilesystemPhase::PathResolution,
            },
        ));
    }
    for segment in raw.split(['/', '\\']) {
        if segment == "." || segment == ".." {
            return Err(factory_value_refusal(
                OsFilesystemFailureDetail::RootConfinementEscape {
                    path_form_kind: FilesystemPathFormKind::RootDirectory,
                    phase: OsFilesystemPhase::PathResolution,
                },
            ));
        }
    }
    let mut has_root_dir = false;
    let mut normal_count = 0_usize;
    for comp in path.components() {
        match comp {
            Component::Prefix(_) => {}
            Component::RootDir => {
                has_root_dir = true;
            }
            Component::Normal(_) => {
                normal_count = normal_count.saturating_add(1);
            }
            Component::CurDir | Component::ParentDir => {
                return Err(factory_value_refusal(
                    OsFilesystemFailureDetail::RootConfinementEscape {
                        path_form_kind: FilesystemPathFormKind::RootDirectory,
                        phase: OsFilesystemPhase::PathResolution,
                    },
                ));
            }
        }
    }
    if !has_root_dir || normal_count == 0 {
        return Err(factory_value_refusal(
            OsFilesystemFailureDetail::RootConfinementEscape {
                path_form_kind: FilesystemPathFormKind::RootDirectory,
                phase: OsFilesystemPhase::PathResolution,
            },
        ));
    }
    let norm = normalize_os_path(path);
    if let Ok(meta) = std::fs::symlink_metadata(&norm)
        && is_symlink_or_reparse_point(&meta)
    {
        return Err(factory_value_refusal(
            OsFilesystemFailureDetail::SymlinkOrReparsePoint {
                path_form_kind: FilesystemPathFormKind::RootDirectory,
                phase: OsFilesystemPhase::PathResolution,
            },
        ));
    }
    Ok(())
}

impl OsFilesystemContractSubjectFactory {
    /// Validates `params.base_root_directory` without performing disk mutations and constructs [`OsFilesystemContractSubjectFactory`].
    pub fn try_new(
        params: OsFilesystemContractSubjectFactoryParams,
    ) -> OsFilesystemContractSubjectFactoryTryNewReturn {
        validate_factory_base_root(&params.base_root_directory)?;
        Ok(Self {
            base_root_directory: params.base_root_directory,
            scope_locks: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }
}

impl std::fmt::Debug for OsFilesystemContractSubjectFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let initialized_lock_count = self
            .scope_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("OsFilesystemContractSubjectFactory")
            .field(
                "member_identifier",
                &OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER.name(),
            )
            .field("initialized_scope_lock_count", &initialized_lock_count)
            .finish()
    }
}

impl IFilesystemPortContractSubjectFactory for OsFilesystemContractSubjectFactory {
    fn prepare_contract_subject<'a>(
        &'a self,
        params: PrepareFilesystemContractSubjectParams,
        _payload: PrepareFilesystemContractSubjectPayload,
    ) -> PrepareFilesystemContractSubjectFuture<'a> {
        let holder_scope = params.declaration.holder_scope();
        let stage_context = build_stage_error_context(StageContextBuildParams {
            holder_scope,
            operation_kind: FilesystemOperationKind::EnsureScopedDirectory,
            optional_member_identifier: Some(OS_FILESYSTEM_ADAPTER_MEMBER_IDENTIFIER),
            optional_target_path: None,
            optional_idempotency_key: None,
            optional_fencing_token: None,
        });

        let env_root = self
            .base_root_directory
            .join(format!("env-{}", params.host_environment_id))
            .join(holder_scope.name());
        let Some(root_str) = env_root.to_str() else {
            let err = lift_os_pre_custody_error(
                stage_context,
                holder_scope,
                FilesystemOperationKind::EnsureScopedDirectory,
                FilesystemPreCustodyDisposition::ValueRefusal,
                OsFilesystemFailureDetail::IoOperation {
                    phase: OsFilesystemPhase::PathResolution,
                    io_kind: OsIoFailureKind::InvalidFilename,
                    optional_raw_os_error: None,
                },
                None,
            );
            return Box::pin(std::future::ready(Err(*err)));
        };

        let mut doc = serde_json::Map::new();
        doc.insert(
            String::from(OsFilesystemSettingsField::SchemaVersion.name()),
            serde_json::Value::Number(u64::from(OS_FILESYSTEM_SETTINGS_SCHEMA_VERSION).into()),
        );
        doc.insert(
            String::from(OsFilesystemSettingsField::HolderScope.name()),
            serde_json::Value::String(String::from(holder_scope.name())),
        );
        doc.insert(
            String::from(OsFilesystemSettingsField::RootDirectory.name()),
            serde_json::Value::String(root_str.to_owned()),
        );
        doc.insert(
            String::from(OsFilesystemSettingsField::CallDeadlineMillis.name()),
            serde_json::Value::Number(params.declaration.max_supported_deadline_millis().into()),
        );
        doc.insert(
            String::from(OsFilesystemSettingsField::MaxIoBytes.name()),
            serde_json::Value::Number(params.declaration.max_supported_io_bytes().into()),
        );

        let settings = match admit_os_filesystem_settings(
            &AdmitOsFilesystemSettingsDeps {},
            AdmitOsFilesystemSettingsParams {},
            serde_json::Value::Object(doc),
        ) {
            Ok(s) => s,
            Err(_) => {
                let err = lift_os_pre_custody_error(
                    stage_context,
                    holder_scope,
                    FilesystemOperationKind::EnsureScopedDirectory,
                    FilesystemPreCustodyDisposition::ValueRefusal,
                    OsFilesystemFailureDetail::IoOperation {
                        phase: OsFilesystemPhase::PathResolution,
                        io_kind: OsIoFailureKind::InvalidInput,
                        optional_raw_os_error: None,
                    },
                    None,
                );
                return Box::pin(std::future::ready(Err(*err)));
            }
        };

        let shared_lock = {
            let mut guard = self
                .scope_locks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                guard
                    .entry((params.host_environment_id, holder_scope))
                    .or_insert_with(|| Arc::new(Mutex::new(()))),
            )
        };

        let adapter = match OsFilesystemAdapter::try_new_with_lock(
            OsFilesystemAdapterConstructorParams {
                settings,
                declaration: params.declaration.clone(),
            },
            shared_lock,
        ) {
            Ok(a) => a,
            Err(os_err) => {
                return Box::pin(std::future::ready(Err(
                    os_err.into_filesystem_error(OsFilesystemErrorWrapParams { stage_context })
                )));
            }
        };
        let controller = OsFilesystemContractFixtureController::from_adapter(
            OsFilesystemContractFixtureControllerParams {
                adapter: adapter.clone(),
            },
        );
        let subject = PreparedFilesystemContractSubject {
            declaration: params.declaration,
            port: Arc::new(adapter),
            fixture_controller: Arc::new(controller),
        };
        Box::pin(std::future::ready(Ok(subject)))
    }
}
