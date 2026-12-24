//! Cross-platform `SI-05` principal-permission posture and `PR-04` immutable write-seal enforcement, verification, safe scrubbing, and parent-directory sync for [`super`].

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use filesystem_port::declaration::PrincipalPermissionFormDescriptor;

use crate::error::{OsFilesystemFailureDetail, OsFilesystemPhase, OsPermissionViolationKind};

use super::fs_path::{map_io_error, normalize_os_path};
use super::metadata::{EntryMetadataRecord, read_entry_metadata};

const SCRUB_ZERO_CHUNK_BYTES: usize = 65_536;

#[cfg(not(unix))]
pub(super) fn set_non_unix_readonly_flag(perms: &mut std::fs::Permissions, readonly: bool) {
    perms.set_readonly(readonly);
}

#[cfg(unix)]
fn unix_mode_for_permission(permission_form: PrincipalPermissionFormDescriptor) -> u32 {
    match permission_form {
        PrincipalPermissionFormDescriptor::DirectoryExclusive => 0o700_u32,
        PrincipalPermissionFormDescriptor::FileReadWrite => 0o600_u32,
        PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile => 0o400_u32,
        PrincipalPermissionFormDescriptor::ProjectConfigReadWrite => 0o600_u32,
    }
}

/// Applies `DirectoryExclusive` permissions to `dir_path` (`0o700` on Unix).
pub(super) fn apply_directory_permission(
    dir_path: &Path,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let norm = normalize_os_path(dir_path);
        let perms = std::fs::Permissions::from_mode(unix_mode_for_permission(
            PrincipalPermissionFormDescriptor::DirectoryExclusive,
        ));
        std::fs::set_permissions(&norm, perms).map_err(|io_err| {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                    violation: OsPermissionViolationKind::PermissionApplicationDenied,
                }
            } else {
                map_io_error(phase, &io_err)
            }
        })
    }
    #[cfg(not(unix))]
    {
        let _ = (dir_path, phase);
        Ok(())
    }
}

/// Creates `{holder_root}` and every segment in `relative_components` step-by-step under `DirectoryExclusive` permissions, returning `true` iff the final directory was newly created.
pub(super) fn create_exclusive_dir_chain(
    root: &Path,
    relative_components: &[String],
    phase: OsFilesystemPhase,
) -> Result<bool, OsFilesystemFailureDetail> {
    let mut created_final = false;
    let mut current = root.to_path_buf();

    let norm_root = normalize_os_path(&current);
    if !norm_root.exists() {
        create_single_exclusive_dir(&norm_root, phase)?;
        if relative_components.is_empty() {
            created_final = true;
        }
    }

    let total = relative_components.len();
    for (idx, segment) in relative_components.iter().enumerate() {
        current.push(segment);
        let norm = normalize_os_path(&current);
        if !norm.exists() {
            create_single_exclusive_dir(&norm, phase)?;
            if idx.saturating_add(1) == total {
                created_final = true;
            }
        }
    }
    Ok(created_final)
}

fn create_single_exclusive_dir(
    dir_path: &Path,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700_u32);
    }
    builder
        .create(dir_path)
        .map_err(|io_err| map_io_error(phase, &io_err))?;
    apply_directory_permission(dir_path, phase)
}

/// Opens a private truncated write file at `path` (`0o600` creation mode on Unix).
pub(super) fn open_private_write_file(
    path: &Path,
    phase: OsFilesystemPhase,
) -> Result<File, OsFilesystemFailureDetail> {
    let norm = normalize_os_path(path);
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600_u32);
    }
    opts.open(&norm)
        .map_err(|io_err| map_io_error(phase, &io_err))
}

/// Applies the declared file [`PrincipalPermissionFormDescriptor`] posture to `path`, mapping `PermissionDenied` onto `PermissionApplicationDenied`.
pub(super) fn apply_file_permission(
    path: &Path,
    permission_form: PrincipalPermissionFormDescriptor,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let norm = normalize_os_path(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(unix_mode_for_permission(permission_form));
        std::fs::set_permissions(&norm, perms).map_err(|io_err| {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form,
                    violation: OsPermissionViolationKind::PermissionApplicationDenied,
                }
            } else {
                map_io_error(phase, &io_err)
            }
        })
    }
    #[cfg(not(unix))]
    {
        let meta =
            std::fs::symlink_metadata(&norm).map_err(|io_err| map_io_error(phase, &io_err))?;
        let mut perms = meta.permissions();
        let should_seal_readonly =
            permission_form == PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile;
        perms.set_readonly(should_seal_readonly);
        std::fs::set_permissions(&norm, perms).map_err(|io_err| {
            if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                OsFilesystemFailureDetail::PermissionPosture {
                    permission_form,
                    violation: OsPermissionViolationKind::PermissionApplicationDenied,
                }
            } else {
                map_io_error(phase, &io_err)
            }
        })
    }
}

/// Clears read-only write seals on `path` ahead of atomic replacement or zeroizing file scrub.
pub(super) fn make_file_writable_for_replace_or_scrub(
    path: &Path,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let norm = normalize_os_path(path);
    let meta = match std::fs::symlink_metadata(&norm) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(io_err) => return Err(map_io_error(phase, &io_err)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = meta;
        let perms = std::fs::Permissions::from_mode(0o600_u32);
        std::fs::set_permissions(&norm, perms).map_err(|io_err| map_io_error(phase, &io_err))
    }
    #[cfg(not(unix))]
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            set_non_unix_readonly_flag(&mut perms, false);
            std::fs::set_permissions(&norm, perms)
                .map_err(|io_err| map_io_error(phase, &io_err))?;
        }
        Ok(())
    }
}

/// Verifies `DirectoryExclusive` ownership and access mode on an existing directory alongside `.adapter-meta/` widened-permission sentinels (`SI-05`).
pub(super) fn verify_directory_permission(
    root: &Path,
    dir_path: &Path,
    optional_logical_key: Option<&str>,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let norm = normalize_os_path(dir_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta =
            std::fs::symlink_metadata(&norm).map_err(|io_err| map_io_error(phase, &io_err))?;
        let mode_bits = meta.mode() & 0o777_u32;
        if (mode_bits & 0o077_u32) != 0 {
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            });
        }
        let norm_root = normalize_os_path(root);
        if let Ok(root_meta) = std::fs::symlink_metadata(&norm_root)
            && meta.uid() != root_meta.uid()
        {
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
                violation: OsPermissionViolationKind::ForeignPrincipalOwner,
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = norm;
    }

    if let Some(logical_key) = optional_logical_key
        && let Some(record) = read_entry_metadata(root, logical_key, phase)?
        && record.permission_widened
    {
        return Err(OsFilesystemFailureDetail::PermissionPosture {
            permission_form: PrincipalPermissionFormDescriptor::DirectoryExclusive,
            violation: OsPermissionViolationKind::OverPermissiveAccessMode,
        });
    }
    Ok(())
}

/// Verifies file ownership, OS access mode / immutable write seal, and `.adapter-meta/` permission parity on an existing regular file (`SI-05`, `PR-04`).
pub(super) fn verify_file_permission(
    root: &Path,
    meta: &std::fs::Metadata,
    expected: PrincipalPermissionFormDescriptor,
    optional_record: Option<&EntryMetadataRecord>,
) -> Result<(), OsFilesystemFailureDetail> {
    if let Some(record) = optional_record {
        if record.permission_widened {
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: expected,
                violation: OsPermissionViolationKind::OverPermissiveAccessMode,
            });
        }
        if record.permission_form != expected {
            let violation = match expected {
                PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile => {
                    OsPermissionViolationKind::ImmutableWriteSealMissing
                }
                PrincipalPermissionFormDescriptor::DirectoryExclusive
                | PrincipalPermissionFormDescriptor::FileReadWrite
                | PrincipalPermissionFormDescriptor::ProjectConfigReadWrite => {
                    OsPermissionViolationKind::OverPermissiveAccessMode
                }
            };
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: expected,
                violation,
            });
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let norm_root = normalize_os_path(root);
        if let Ok(root_meta) = std::fs::symlink_metadata(&norm_root)
            && meta.uid() != root_meta.uid()
        {
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: expected,
                violation: OsPermissionViolationKind::ForeignPrincipalOwner,
            });
        }
        let mode_bits = meta.mode() & 0o777_u32;
        match expected {
            PrincipalPermissionFormDescriptor::DirectoryExclusive => {
                if (mode_bits & 0o077_u32) != 0 {
                    return Err(OsFilesystemFailureDetail::PermissionPosture {
                        permission_form: expected,
                        violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                    });
                }
            }
            PrincipalPermissionFormDescriptor::FileReadWrite => {
                if (mode_bits & 0o077_u32) != 0 || (mode_bits & 0o111_u32) != 0 {
                    return Err(OsFilesystemFailureDetail::PermissionPosture {
                        permission_form: expected,
                        violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                    });
                }
            }
            PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile => {
                if (mode_bits & 0o077_u32) != 0 {
                    return Err(OsFilesystemFailureDetail::PermissionPosture {
                        permission_form: expected,
                        violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                    });
                }
                if (mode_bits & 0o222_u32) != 0 {
                    return Err(OsFilesystemFailureDetail::PermissionPosture {
                        permission_form: expected,
                        violation: OsPermissionViolationKind::ImmutableWriteSealMissing,
                    });
                }
            }
            PrincipalPermissionFormDescriptor::ProjectConfigReadWrite => {
                if (mode_bits & 0o002_u32) != 0 {
                    return Err(OsFilesystemFailureDetail::PermissionPosture {
                        permission_form: expected,
                        violation: OsPermissionViolationKind::OverPermissiveAccessMode,
                    });
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = root;
        if expected == PrincipalPermissionFormDescriptor::ImmutableReadOnlyFile
            && !meta.permissions().readonly()
        {
            return Err(OsFilesystemFailureDetail::PermissionPosture {
                permission_form: expected,
                violation: OsPermissionViolationKind::ImmutableWriteSealMissing,
            });
        }
    }
    Ok(())
}

/// Clears any read-only seal, overwrites file bytes with `0_u8`, flushes, and unlinks `path`.
pub(super) fn scrub_and_remove_file(
    path: &Path,
    phase: OsFilesystemPhase,
) -> Result<(), OsFilesystemFailureDetail> {
    let norm = normalize_os_path(path);
    let meta = match std::fs::symlink_metadata(&norm) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(io_err) => return Err(map_io_error(phase, &io_err)),
    };
    let len = meta.len();
    make_file_writable_for_replace_or_scrub(&norm, phase)?;
    if len > 0 {
        let mut file = OpenOptions::new()
            .write(true)
            .open(&norm)
            .map_err(|io_err| map_io_error(phase, &io_err))?;
        file.seek(SeekFrom::Start(0))
            .map_err(|io_err| map_io_error(phase, &io_err))?;
        let zero_chunk = [0_u8; SCRUB_ZERO_CHUNK_BYTES];
        let mut remaining = len;
        while remaining > 0 {
            let chunk_u64 = u64::try_from(SCRUB_ZERO_CHUNK_BYTES).unwrap_or(65_536_u64);
            let to_write = usize::try_from(remaining.min(chunk_u64)).unwrap_or(0_usize);
            if to_write == 0 {
                break;
            }
            file.write_all(&zero_chunk[..to_write])
                .map_err(|io_err| map_io_error(phase, &io_err))?;
            remaining = remaining.saturating_sub(u64::try_from(to_write).unwrap_or(0_u64));
        }
        file.flush()
            .map_err(|io_err| map_io_error(phase, &io_err))?;
    }
    std::fs::remove_file(&norm).map_err(|io_err| map_io_error(phase, &io_err))
}

/// Syncs `path`'s parent directory on Unix for atomic-rename durability (`ParentDirectorySync`).
pub(super) fn sync_parent_directory(path: &Path) -> Result<(), OsFilesystemFailureDetail> {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = File::open(parent)
                .map_err(|io_err| map_io_error(OsFilesystemPhase::ParentDirectorySync, &io_err))?;
            dir.sync_all()
                .map_err(|io_err| map_io_error(OsFilesystemPhase::ParentDirectorySync, &io_err))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}
