//! Canonical POSIX and Windows absolute store-root path validation and pairwise non-coincidence checks for [`super`].

use crate::declaration::{PathSyntaxKind, StoreRootKind, StoreRootPathByteLimit};

use super::interface_port::PlatformPathsPortProductError;

const RESERVED_WINDOWS_CHARS: [char; 9] = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

fn has_ascii_control_byte(path: &str) -> bool {
    path.as_bytes()
        .iter()
        .any(|&byte| byte <= 0x1F_u8 || byte == 0x7F_u8)
}

fn is_valid_posix_absolute(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || path.ends_with('/') || path.contains('\\') {
        return false;
    }
    rest.split('/')
        .all(|component| !component.is_empty() && component != "." && component != "..")
}

fn is_valid_windows_component(component: &str) -> bool {
    !component.is_empty()
        && component != "."
        && component != ".."
        && !component.ends_with(' ')
        && !component.ends_with('.')
        && !component
            .chars()
            .any(|ch| RESERVED_WINDOWS_CHARS.contains(&ch))
}

enum ParsedWindowsPath<'a> {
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

fn parse_windows_absolute(path: &str) -> Option<ParsedWindowsPath<'_>> {
    if path.contains('/') || path.ends_with('\\') {
        return None;
    }
    if let Some(unc_tail) = path.strip_prefix("\\\\") {
        let (server, after_server) = unc_tail.split_once('\\')?;
        let (share, rest) = after_server.split_once('\\')?;
        if rest.is_empty() {
            return None;
        }
        return Some(ParsedWindowsPath::Unc {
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
    Some(ParsedWindowsPath::Drive { drive, rest })
}

fn is_valid_windows_absolute(path: &str) -> bool {
    let Some(parsed) = parse_windows_absolute(path) else {
        return false;
    };
    match parsed {
        ParsedWindowsPath::Drive { rest, .. } => rest.split('\\').all(is_valid_windows_component),
        ParsedWindowsPath::Unc {
            server,
            share,
            rest,
        } => {
            is_valid_windows_component(server)
                && is_valid_windows_component(share)
                && rest.split('\\').all(is_valid_windows_component)
        }
    }
}

/// Validates a store-root directory path identically on [`super::StoreRootDirectoryProduct::try_new`] and [`super::StoreRootDirectoryProduct::decode_receipt`].
pub(super) fn validate_store_root_path(
    store_root_kind: StoreRootKind,
    path_syntax: PathSyntaxKind,
    path_byte_limit: StoreRootPathByteLimit,
    directory_path: &str,
) -> Result<(), PlatformPathsPortProductError> {
    if directory_path.is_empty() {
        return Err(PlatformPathsPortProductError::EmptyStoreRootPath { store_root_kind });
    }
    let max_path_bytes = path_byte_limit.as_u16();
    if directory_path.len() > usize::from(max_path_bytes) {
        return Err(
            PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
                store_root_kind,
                actual_bytes: directory_path.len(),
                max_path_bytes,
            },
        );
    }
    if has_ascii_control_byte(directory_path) {
        return Err(PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
            store_root_kind,
            expected_syntax: path_syntax,
        });
    }
    let syntax_ok = match path_syntax {
        PathSyntaxKind::PosixAbsolute => is_valid_posix_absolute(directory_path),
        PathSyntaxKind::WindowsAbsolute => is_valid_windows_absolute(directory_path),
    };
    if !syntax_ok {
        return Err(PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
            store_root_kind,
            expected_syntax: path_syntax,
        });
    }
    Ok(())
}

/// Returns `true` if `left` and `right` are identical or ancestor/descendant nested under `path_syntax`.
pub(super) fn store_roots_coincide(path_syntax: PathSyntaxKind, left: &str, right: &str) -> bool {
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
                .all(|(left_part, right_part)| left_part == right_part)
        }
        PathSyntaxKind::WindowsAbsolute => {
            let (Some(left_parsed), Some(right_parsed)) =
                (parse_windows_absolute(left), parse_windows_absolute(right))
            else {
                return false;
            };
            match (left_parsed, right_parsed) {
                (
                    ParsedWindowsPath::Drive {
                        drive: left_drive,
                        rest: left_rest,
                    },
                    ParsedWindowsPath::Drive {
                        drive: right_drive,
                        rest: right_rest,
                    },
                ) => {
                    left_drive.eq_ignore_ascii_case(&right_drive)
                        && left_rest
                            .split('\\')
                            .zip(right_rest.split('\\'))
                            .all(|(l, r)| l.eq_ignore_ascii_case(r))
                }
                (
                    ParsedWindowsPath::Unc {
                        server: left_server,
                        share: left_share,
                        rest: left_rest,
                    },
                    ParsedWindowsPath::Unc {
                        server: right_server,
                        share: right_share,
                        rest: right_rest,
                    },
                ) => {
                    left_server.eq_ignore_ascii_case(right_server)
                        && left_share.eq_ignore_ascii_case(right_share)
                        && left_rest
                            .split('\\')
                            .zip(right_rest.split('\\'))
                            .all(|(l, r)| l.eq_ignore_ascii_case(r))
                }
                (ParsedWindowsPath::Drive { .. }, ParsedWindowsPath::Unc { .. })
                | (ParsedWindowsPath::Unc { .. }, ParsedWindowsPath::Drive { .. }) => false,
            }
        }
    }
}
