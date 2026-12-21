//! Deterministic holder-scoped six-root directory tree synthesis (full OS-idiomatic and compact `<= 16`-byte FNV-1a paths) and syntax-aware path-coincidence checking for [`super`].

use std::fmt::Write;

use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdView};

use crate::declaration::{PathSyntaxKind, PrincipalPermissionScope, StoreRootKind};

use super::interface_identifiers::{
    PlatformPathsSubstituteLayoutProfile, SUBSTITUTE_COMPACT_SLUG_FNV_OFFSET_BASIS,
    SUBSTITUTE_COMPACT_SLUG_FNV_PRIME,
};
use super::interface_substitute::{
    PlatformPathsRepointedRootOverrideMap, SynthesizedSixRootPaths, SynthesizedStoreRootPath,
};

fn encode_hex_slug(principal: &PrincipalIdView) -> String {
    let (prefix, bytes): (&str, &[u8]) = match principal {
        PrincipalIdView::EvmBytes20(view) => ("evm20_", &view.bytes),
        PrincipalIdView::ProtocolBytes64(view) => ("pq64_", &view.bytes),
    };
    let capacity = prefix
        .len()
        .saturating_add(bytes.len().saturating_mul(2_usize));
    let mut slug = String::with_capacity(capacity);
    slug.push_str(prefix);
    for &byte in bytes {
        let _ = write!(slug, "{byte:02x}");
    }
    slug
}

fn compact_principal_tag(principal: &PrincipalIdView) -> String {
    let (form, bytes): (PrincipalIdFormDescriptor, &[u8]) = match principal {
        PrincipalIdView::EvmBytes20(view) => (PrincipalIdFormDescriptor::EvmBytes20, &view.bytes),
        PrincipalIdView::ProtocolBytes64(view) => {
            (PrincipalIdFormDescriptor::ProtocolBytes64, &view.bytes)
        }
    };
    let mut hash = SUBSTITUTE_COMPACT_SLUG_FNV_OFFSET_BASIS;
    hash ^= u64::from(form.wire_code());
    hash = hash.wrapping_mul(SUBSTITUTE_COMPACT_SLUG_FNV_PRIME);
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(SUBSTITUTE_COMPACT_SLUG_FNV_PRIME);
    }
    let folded_u64 = (hash ^ (hash >> 32_u32)) & 0xFFFF_FFFF_u64;
    let folded_u32 = u32::try_from(folded_u64).unwrap_or(0_u32);
    format!("{folded_u32:08x}")
}

fn full_idiomatic_path(
    profile: PlatformPathsSubstituteLayoutProfile,
    permission_scope: PrincipalPermissionScope,
    slug: &str,
    root: StoreRootKind,
) -> String {
    match (profile, permission_scope, root) {
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Config,
        ) => format!("/home/{slug}/.config/chaintorrent"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("/home/{slug}/.local/share/chaintorrent/plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("/home/{slug}/.local/share/chaintorrent/ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::JobStore,
        ) => format!("/home/{slug}/.local/state/chaintorrent/job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("/home/{slug}/.local/state/chaintorrent/logs_and_metrics"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Temporary,
        ) => format!("/home/{slug}/.cache/chaintorrent/tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Config,
        ) => format!("/etc/chaintorrent/{slug}/config"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("/var/lib/chaintorrent/{slug}/plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("/var/lib/chaintorrent/{slug}/ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::JobStore,
        ) => format!("/var/lib/chaintorrent/{slug}/job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("/var/log/chaintorrent/{slug}/logs_and_metrics"),
        (
            PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Temporary,
        ) => format!("/run/chaintorrent/{slug}/tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Config,
        ) => format!("/Users/{slug}/Library/Application Support/ChainTorrent/config"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("/Users/{slug}/Library/Application Support/ChainTorrent/plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("/Users/{slug}/Library/Application Support/ChainTorrent/ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::JobStore,
        ) => format!("/Users/{slug}/Library/Application Support/ChainTorrent/job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("/Users/{slug}/Library/Logs/ChainTorrent"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Temporary,
        ) => format!("/Users/{slug}/Library/Caches/ChainTorrent/tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Config,
        ) => format!("/Library/Application Support/ChainTorrent/{slug}/config"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("/Library/Application Support/ChainTorrent/{slug}/plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("/Library/Application Support/ChainTorrent/{slug}/ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::JobStore,
        ) => format!("/Library/Application Support/ChainTorrent/{slug}/job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("/Library/Logs/ChainTorrent/{slug}"),
        (
            PlatformPathsSubstituteLayoutProfile::MacosLibrary,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Temporary,
        ) => format!("/Library/Caches/ChainTorrent/{slug}/tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Config,
        ) => format!("C:\\Users\\{slug}\\AppData\\Roaming\\ChainTorrent\\config"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("C:\\Users\\{slug}\\AppData\\Local\\ChainTorrent\\plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("C:\\Users\\{slug}\\AppData\\Local\\ChainTorrent\\ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::JobStore,
        ) => format!("C:\\Users\\{slug}\\AppData\\Local\\ChainTorrent\\job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("C:\\Users\\{slug}\\AppData\\Local\\ChainTorrent\\logs_and_metrics"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Temporary,
        ) => format!("C:\\Users\\{slug}\\AppData\\Local\\Temp\\ChainTorrent\\tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Config,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\config"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::JobStore,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\logs_and_metrics"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Temporary,
        ) => format!("C:\\ProgramData\\ChainTorrent\\{slug}\\tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Config,
        ) => format!("\\\\cthost\\profiles\\{slug}\\AppData\\Roaming\\ChainTorrent\\config"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("\\\\cthost\\profiles\\{slug}\\AppData\\Local\\ChainTorrent\\plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::CiphertextStore,
        ) => {
            format!("\\\\cthost\\profiles\\{slug}\\AppData\\Local\\ChainTorrent\\ciphertext_store")
        }
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::JobStore,
        ) => format!("\\\\cthost\\profiles\\{slug}\\AppData\\Local\\ChainTorrent\\job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => {
            format!("\\\\cthost\\profiles\\{slug}\\AppData\\Local\\ChainTorrent\\logs_and_metrics")
        }
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::HolderUserExclusive,
            StoreRootKind::Temporary,
        ) => format!("\\\\cthost\\profiles\\{slug}\\AppData\\Local\\Temp\\ChainTorrent\\tmp"),

        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Config,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\config"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::PlaintextCas,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\plaintext_cas"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::CiphertextStore,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\ciphertext_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::JobStore,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\job_store"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::LogsAndMetrics,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\logs_and_metrics"),
        (
            PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare,
            PrincipalPermissionScope::ServicePrincipalExclusive,
            StoreRootKind::Temporary,
        ) => format!("\\\\cthost\\svcdata\\{slug}\\tmp"),
    }
}

fn compact_canonical_path(
    profile: PlatformPathsSubstituteLayoutProfile,
    permission_scope: PrincipalPermissionScope,
    tag: &str,
    root: StoreRootKind,
) -> String {
    let scope_char = match permission_scope {
        PrincipalPermissionScope::HolderUserExclusive => 'u',
        PrincipalPermissionScope::ServicePrincipalExclusive => 's',
    };
    let root_char = match root {
        StoreRootKind::Config => 'c',
        StoreRootKind::PlaintextCas => 'p',
        StoreRootKind::CiphertextStore => 'x',
        StoreRootKind::JobStore => 'j',
        StoreRootKind::LogsAndMetrics => 'l',
        StoreRootKind::Temporary => 't',
    };
    match profile {
        PlatformPathsSubstituteLayoutProfile::LinuxXdgFhs => {
            format!("/l{scope_char}{tag}/{root_char}")
        }
        PlatformPathsSubstituteLayoutProfile::MacosLibrary => {
            format!("/m{scope_char}{tag}/{root_char}")
        }
        PlatformPathsSubstituteLayoutProfile::WindowsDriveKnownFolders => {
            format!("C:\\w{scope_char}{tag}\\{root_char}")
        }
        PlatformPathsSubstituteLayoutProfile::WindowsUncProfileShare => {
            format!("\\\\h\\{scope_char}\\{tag}\\{root_char}")
        }
    }
}

pub(super) fn synthesize_six_root_paths(
    profile: PlatformPathsSubstituteLayoutProfile,
    permission_scope: PrincipalPermissionScope,
    principal: &PrincipalIdView,
    max_path_bytes: u16,
    repointed_store_roots: &PlatformPathsRepointedRootOverrideMap,
) -> SynthesizedSixRootPaths {
    let slug = encode_hex_slug(principal);
    let max_bytes_usize = usize::from(max_path_bytes);
    let full_paths = StoreRootKind::ALL.map(|kind| SynthesizedStoreRootPath {
        store_root: kind,
        directory_path: full_idiomatic_path(profile, permission_scope, &slug, kind),
    });
    let all_full_fit = full_paths
        .iter()
        .all(|entry| entry.directory_path.len() <= max_bytes_usize);
    let base_paths = if all_full_fit {
        full_paths
    } else {
        let tag = compact_principal_tag(principal);
        StoreRootKind::ALL.map(|kind| SynthesizedStoreRootPath {
            store_root: kind,
            directory_path: compact_canonical_path(profile, permission_scope, &tag, kind),
        })
    };
    base_paths.map(|entry| match repointed_store_roots.get(&entry.store_root) {
        Some(override_path) => SynthesizedStoreRootPath {
            store_root: entry.store_root,
            directory_path: override_path.clone(),
        },
        None => entry,
    })
}

enum ParsedWindowsRoot<'a> {
    Drive {
        drive: u8,
        rest: &'a str,
    },
    Unc {
        server: &'a str,
        share: &'a str,
        rest: &'a str,
    },
}

fn parse_windows_root(path: &str) -> Option<ParsedWindowsRoot<'_>> {
    if let Some(unc_tail) = path.strip_prefix("\\\\") {
        let (server, after_server) = unc_tail.split_once('\\')?;
        let (share, rest) = after_server.split_once('\\')?;
        if rest.is_empty() {
            return None;
        }
        return Some(ParsedWindowsRoot::Unc {
            server,
            share,
            rest,
        });
    }
    let bytes = path.as_bytes();
    let (&drive, &colon, &sep) = (bytes.first()?, bytes.get(1)?, bytes.get(2)?);
    if !drive.is_ascii_alphabetic() || colon != b':' || sep != b'\\' {
        return None;
    }
    let rest = path.get(3..)?;
    if rest.is_empty() {
        return None;
    }
    Some(ParsedWindowsRoot::Drive { drive, rest })
}

pub(super) fn paths_coincide(path_syntax: PathSyntaxKind, left: &str, right: &str) -> bool {
    match path_syntax {
        PathSyntaxKind::PosixAbsolute => {
            let (Some(left_rest), Some(right_rest)) =
                (left.strip_prefix('/'), right.strip_prefix('/'))
            else {
                return false;
            };
            left_rest
                .split('/')
                .zip(right_rest.split('/'))
                .all(|(l, r)| l == r)
        }
        PathSyntaxKind::WindowsAbsolute => {
            let (Some(left_parsed), Some(right_parsed)) =
                (parse_windows_root(left), parse_windows_root(right))
            else {
                return false;
            };
            match (left_parsed, right_parsed) {
                (
                    ParsedWindowsRoot::Drive {
                        drive: ld,
                        rest: lr,
                    },
                    ParsedWindowsRoot::Drive {
                        drive: rd,
                        rest: rr,
                    },
                ) => {
                    ld.eq_ignore_ascii_case(&rd)
                        && lr
                            .split('\\')
                            .zip(rr.split('\\'))
                            .all(|(l, r)| l.eq_ignore_ascii_case(r))
                }
                (
                    ParsedWindowsRoot::Unc {
                        server: ls,
                        share: lsh,
                        rest: lr,
                    },
                    ParsedWindowsRoot::Unc {
                        server: rs,
                        share: rsh,
                        rest: rr,
                    },
                ) => {
                    ls.eq_ignore_ascii_case(rs)
                        && lsh.eq_ignore_ascii_case(rsh)
                        && lr
                            .split('\\')
                            .zip(rr.split('\\'))
                            .all(|(l, r)| l.eq_ignore_ascii_case(r))
                }
                (ParsedWindowsRoot::Drive { .. }, ParsedWindowsRoot::Unc { .. })
                | (ParsedWindowsRoot::Unc { .. }, ParsedWindowsRoot::Drive { .. }) => false,
            }
        }
    }
}
