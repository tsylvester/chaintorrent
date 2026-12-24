//! Disjoint holder-scoped path mapping, Windows extended-length verbatim normalization, zero-symlink/reparse-point traversal confinement, and OS I/O error confinement for [`super`].

use std::path::{Path, PathBuf};

use filesystem_port::declaration::{
    ContentShardingLayout, FilesystemPathFormKind, StagingTempKeyDescriptor,
};
use filesystem_port::port::{
    FilesystemEntryKind, FilesystemTargetPath, FilesystemTargetPathSpec, StagingArtifactRole,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, PrincipalIdReceiptParams, PrincipalIdView,
};

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsIoFailureParams};
use crate::settings::SAME_VOLUME_STAGING_DIR_NAME;

use super::fs_perms::verify_directory_permission;
use super::integrity::encode_hex_lower;
use super::interface::OS_FILESYSTEM_METADATA_SUBDIR_NAME;

#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400_u32;

/// Normalizes a host-absolute path for extended-length Windows verbatim API calls (`\\?\...`) while passing non-Windows paths through unchanged.
#[must_use]
pub(super) fn normalize_os_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(text) = path.to_str() {
            if text.starts_with(r"\\?\") || text.starts_with(r"\\.\") {
                return path.to_path_buf();
            }
            let normalized = text.replace('/', "\\");
            if let Some(unc_tail) = normalized.strip_prefix(r"\\") {
                return PathBuf::from(format!(r"\\?\UNC\{unc_tail}"));
            }
            if path.is_absolute() {
                return PathBuf::from(format!(r"\\?\{normalized}"));
            }
        }
        path.to_path_buf()
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Returns `true` if `metadata` represents a symbolic link on any platform or a Windows reparse point (`SI-05`).
#[must_use]
pub(super) fn is_symlink_or_reparse_point(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (metadata.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Confines `std::io::Error` into [`OsFilesystemFailureDetail`], mapping `ErrorKind::CrossesDevices` during `AtomicRename` onto `CrossVolumeStagingMove`.
#[must_use]
pub(super) fn map_io_error(
    phase: OsFilesystemPhase,
    io_error: &std::io::Error,
) -> OsFilesystemFailureDetail {
    if phase == OsFilesystemPhase::AtomicRename
        && io_error.kind() == std::io::ErrorKind::CrossesDevices
    {
        return OsFilesystemFailureDetail::CrossVolumeStagingMove { phase };
    }
    OsFilesystemFailureDetail::from_io_error(OsIoFailureParams { phase, io_error })
}

/// Resolved disjoint on-disk path beneath `{holder_root}` paired with its `.adapter-meta/` logical key.
#[derive(Clone, Debug)]
pub(super) struct ResolvedTargetPath {
    pub(super) disk_path: PathBuf,
    pub(super) relative_components: Vec<String>,
    pub(super) logical_key: String,
    pub(super) path_form_kind: FilesystemPathFormKind,
    pub(super) is_root_directory: bool,
}

/// Builds the disjoint on-disk path and logical metadata key for a staging `.tmp` or `.bak` artifact inside `{holder_root}/tmp/`.
#[must_use]
pub(super) fn staging_artifact_disk_path(
    root: &Path,
    staging_key: &StagingTempKeyDescriptor,
    artifact_role: StagingArtifactRole,
) -> (PathBuf, String, String) {
    let file_name = match artifact_role {
        StagingArtifactRole::StagingTemp => staging_key.staging_temp_file_name(),
        StagingArtifactRole::ProvisionalBackup => staging_key.provisional_backup_file_name(),
    };
    let disk_path = normalize_os_path(&root.join(SAME_VOLUME_STAGING_DIR_NAME).join(file_name));
    let logical_key = format!("staging:{file_name}");
    (disk_path, logical_key, file_name.to_owned())
}

/// Maps any validated [`FilesystemTargetPath`] onto its disjoint on-disk layout beneath `root` (`SI-05`, `PR-04`).
pub(super) fn resolve_target_path(
    root: &Path,
    target_path: &FilesystemTargetPath,
) -> Result<ResolvedTargetPath, OsFilesystemFailureDetail> {
    let path_form_kind = target_path.path_form_kind();
    let (relative_components, logical_key, is_root_directory) = match target_path.spec() {
        FilesystemTargetPathSpec::RootDirectory { .. } => {
            (Vec::new(), String::from("committed:root"), true)
        }
        FilesystemTargetPathSpec::NamedRelativeEntry { relative_path, .. } => {
            let mut comps = Vec::with_capacity(relative_path.segments().len().saturating_add(1));
            comps.push(String::from("entries"));
            comps.extend(relative_path.segments().iter().cloned());
            let key = format!("committed:entries/{}", relative_path.as_str());
            (comps, key, false)
        }
        FilesystemTargetPathSpec::IdentityPartitioned {
            principal_id,
            optional_deployment_id,
            relative_path,
            ..
        } => {
            let principal_seg = match principal_id.decode_receipt(PrincipalIdReceiptParams {
                accepted_form: principal_id.form_descriptor(),
            }) {
                Ok(PrincipalIdView::EvmBytes20(view)) => {
                    format!("evm20-{}", encode_hex_lower(&view.bytes))
                }
                Ok(PrincipalIdView::ProtocolBytes64(view)) => {
                    format!("proto64-{}", encode_hex_lower(&view.bytes))
                }
                Err(_) => {
                    return Err(OsFilesystemFailureDetail::RootConfinementEscape {
                        path_form_kind,
                        phase: OsFilesystemPhase::PathResolution,
                    });
                }
            };
            let dep_seg = match optional_deployment_id {
                None => String::from("none"),
                Some(dep_id) => match dep_id.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: dep_id.form_descriptor(),
                }) {
                    Ok(view) => format!("dep-{}", encode_hex_lower(&view.bytes)),
                    Err(_) => {
                        return Err(OsFilesystemFailureDetail::RootConfinementEscape {
                            path_form_kind,
                            phase: OsFilesystemPhase::PathResolution,
                        });
                    }
                },
            };
            let mut comps = Vec::with_capacity(relative_path.segments().len().saturating_add(3));
            comps.push(String::from("identities"));
            comps.push(principal_seg.clone());
            comps.push(dep_seg.clone());
            comps.extend(relative_path.segments().iter().cloned());
            let key = format!(
                "committed:identities/{principal_seg}/{dep_seg}/{}",
                relative_path.as_str()
            );
            (comps, key, false)
        }
        FilesystemTargetPathSpec::ContentAddressedMerkle {
            object_role,
            sharding_layout,
            artifact_kind,
            merkle_root,
            ..
        } => {
            let shard = sharding_layout.derive_merkle_shard_path(merkle_root);
            let comps = match sharding_layout {
                ContentShardingLayout::TwoPrefixLevels => {
                    let second = shard
                        .second_prefix_str()
                        .unwrap_or(shard.first_prefix_str());
                    vec![
                        shard.first_prefix_str().to_owned(),
                        second.to_owned(),
                        shard.root_hex().to_owned(),
                        artifact_kind.name().to_owned(),
                    ]
                }
                ContentShardingLayout::SinglePrefixTier => vec![
                    shard.first_prefix_str().to_owned(),
                    shard.root_hex().to_owned(),
                    format!(
                        "{}-{}-{}",
                        object_role.name(),
                        merkle_root.scheme_id().name(),
                        artifact_kind.name()
                    ),
                ],
            };
            let key = format!("committed:cas/{}", comps.join("/"));
            (comps, key, false)
        }
        FilesystemTargetPathSpec::SameVolumeStagingTemp {
            staging_key,
            artifact_role,
            ..
        } => {
            let (_, logical_key, file_name) =
                staging_artifact_disk_path(root, staging_key, *artifact_role);
            let comps = vec![String::from(SAME_VOLUME_STAGING_DIR_NAME), file_name];
            (comps, logical_key, false)
        }
    };

    let mut joined = root.to_path_buf();
    for segment in &relative_components {
        joined.push(segment);
    }
    Ok(ResolvedTargetPath {
        disk_path: normalize_os_path(&joined),
        relative_components,
        logical_key,
        path_form_kind,
        is_root_directory,
    })
}

/// Parameters controlling zero-symlink, root-confinement, and ancestor-directory inspection.
pub(super) struct ConfinementCheckParams<'a> {
    pub(super) root: &'a Path,
    pub(super) relative_components: &'a [String],
    pub(super) path_form_kind: FilesystemPathFormKind,
    pub(super) inspect_staging_dir: bool,
    pub(super) optional_staging_file_name: Option<&'a str>,
    pub(super) optional_backup_file_name: Option<&'a str>,
    pub(super) phase: OsFilesystemPhase,
}

fn ancestor_logical_key(prefix_components: &[String]) -> Option<String> {
    match prefix_components.first().map(String::as_str) {
        Some("entries") if prefix_components.len() >= 2 => {
            Some(format!("committed:{}", prefix_components.join("/")))
        }
        Some("identities") if prefix_components.len() >= 4 => {
            Some(format!("committed:{}", prefix_components.join("/")))
        }
        _ => None,
    }
}

fn inspect_existing_component(
    root: &Path,
    canonical_root: &Path,
    current_path: &Path,
    path_form_kind: FilesystemPathFormKind,
    must_be_directory: bool,
    logical_key: Option<&str>,
    phase: OsFilesystemPhase,
) -> Result<bool, OsFilesystemFailureDetail> {
    let norm = normalize_os_path(current_path);
    let meta = match std::fs::symlink_metadata(&norm) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(io_err) => return Err(map_io_error(phase, &io_err)),
    };
    if is_symlink_or_reparse_point(&meta) {
        return Err(OsFilesystemFailureDetail::SymlinkOrReparsePoint {
            path_form_kind,
            phase,
        });
    }
    let canonical = std::fs::canonicalize(&norm).map_err(|io_err| map_io_error(phase, &io_err))?;
    if !canonical.starts_with(canonical_root) {
        return Err(OsFilesystemFailureDetail::RootConfinementEscape {
            path_form_kind,
            phase,
        });
    }
    if must_be_directory && !meta.is_dir() {
        return Err(OsFilesystemFailureDetail::UnexpectedEntryKind {
            expected_kind: FilesystemEntryKind::Directory,
            phase,
        });
    }
    if meta.is_dir() {
        verify_directory_permission(root, &norm, logical_key, phase)?;
    }
    Ok(true)
}

/// Verifies zero symlinks/reparse points, canonical root confinement, and directory permission posture from `{holder_root}` through every existing ancestor, staging path, and target component (`SI-05`).
pub(super) fn verify_confinement_chain(
    params: ConfinementCheckParams<'_>,
) -> Result<(), OsFilesystemFailureDetail> {
    let norm_root = normalize_os_path(params.root);
    let root_meta = match std::fs::symlink_metadata(&norm_root) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(io_err) => return Err(map_io_error(params.phase, &io_err)),
    };
    if is_symlink_or_reparse_point(&root_meta) {
        return Err(OsFilesystemFailureDetail::SymlinkOrReparsePoint {
            path_form_kind: params.path_form_kind,
            phase: params.phase,
        });
    }
    if !root_meta.is_dir() {
        return Err(OsFilesystemFailureDetail::UnexpectedEntryKind {
            expected_kind: FilesystemEntryKind::Directory,
            phase: params.phase,
        });
    }
    let canonical_root =
        std::fs::canonicalize(&norm_root).map_err(|io_err| map_io_error(params.phase, &io_err))?;
    verify_directory_permission(
        params.root,
        &norm_root,
        Some("committed:root"),
        params.phase,
    )?;

    if params.inspect_staging_dir {
        let tmp_dir = params.root.join(SAME_VOLUME_STAGING_DIR_NAME);
        if inspect_existing_component(
            params.root,
            &canonical_root,
            &tmp_dir,
            params.path_form_kind,
            true,
            None,
            params.phase,
        )? {
            let meta_dir = tmp_dir.join(OS_FILESYSTEM_METADATA_SUBDIR_NAME);
            let _ = inspect_existing_component(
                params.root,
                &canonical_root,
                &meta_dir,
                params.path_form_kind,
                true,
                None,
                params.phase,
            )?;
            if let Some(file_name) = params.optional_staging_file_name {
                let artifact_path = tmp_dir.join(file_name);
                let _ = inspect_existing_component(
                    params.root,
                    &canonical_root,
                    &artifact_path,
                    params.path_form_kind,
                    false,
                    None,
                    params.phase,
                )?;
            }
            if let Some(backup_file_name) = params.optional_backup_file_name {
                let backup_path = tmp_dir.join(backup_file_name);
                let _ = inspect_existing_component(
                    params.root,
                    &canonical_root,
                    &backup_path,
                    FilesystemPathFormKind::SameVolumeStagingTemp,
                    false,
                    None,
                    params.phase,
                )?;
            }
        }
    }

    let mut current = params.root.to_path_buf();
    let total = params.relative_components.len();
    for (idx, segment) in params.relative_components.iter().enumerate() {
        current.push(segment);
        let is_ancestor = idx.saturating_add(1) < total;
        let logical_key = params
            .relative_components
            .get(..=idx)
            .and_then(ancestor_logical_key);
        let exists = inspect_existing_component(
            params.root,
            &canonical_root,
            &current,
            params.path_form_kind,
            is_ancestor,
            logical_key.as_deref(),
            params.phase,
        )?;
        if !exists {
            break;
        }
    }
    Ok(())
}
