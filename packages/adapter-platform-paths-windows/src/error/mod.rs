//! Thread-safe, uniquely owned `WindowsPlatformPathsError` confining Win32 KnownFolders (`LocalAppData`/`ProgramData`) and Windows path-resolution failures locally and mapping into `PlatformPathsError` over [`crate::declaration`], [`platform_paths_port::declaration`], and [`platform_paths_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] with zero Win32 handles, `std::io::Error` leakage, filesystem I/O, runtime tasks, or sibling adapter dependencies, and owns the concrete member error carried as an opaque `OpaqueMemberError` source inside `PlatformPathsError`.
//! Keeping raw Win32 handles, OS error strings, environment variable values, and user filesystem paths strictly out of `WindowsPlatformPathsError` guarantees secret-free `Display` and `Debug` output naming the failed capability and safe recovery action without suggesting insecure permission or coincidence bypasses (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//! Because `adapter-platform-paths-windows` declares `WINDOWS_PLATFORM_PATHS_IRREVERSIBILITY_MODE == NonIrreversibleReadOnly`, `WINDOWS_PLATFORM_PATHS_CAN_REFUSE_AFTER_OWN_EFFECT == false`, and `WINDOWS_PLATFORM_PATHS_HAS_INNER_FAMILY_SELECTIONS == false` in [`crate::declaration`], every variant maps strictly to `PlatformPathsDisposition::ValueRefusal` or `PlatformPathsDisposition::PreEffectFailure` with zero inner family error sources and zero single-use input recovery (rationale: makes post-effect and ambiguous in-flight failure dispositions unrepresentable on a read-only leaf host-discovery adapter).
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Arc`/`Rc`, zero OS, Win32, runtime, or vendor types on the public surface, and zero struct override builders because all owned types are closed-set enums):
//! - Closed-set unit identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each declaring `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` (`1_u8..=N_u8`; `0_u8` reserved), total lowercase snake-case `const fn name(self) -> &'static str`, and total `const fn wire_code(self) -> u8`:
//!   - `WindowsKnownFolderKind` (`ALL: [Self; 2]`; `LocalAppData` `"local_app_data"` `1_u8`, `ProgramData` `"program_data"` `2_u8`) identifying the Windows KnownFolders base root queried by the adapter, exposing total `const fn permission_scope(self) -> PrincipalPermissionScope` mapping `LocalAppData` to `PrincipalPermissionScope::HolderUserExclusive` and `ProgramData` to `PrincipalPermissionScope::ServicePrincipalExclusive` (`SI-03`, `SI-05`).
//!   - `WindowsPlatformPathsErrorKind` (`ALL: [Self; 10]`) supplying canonical snake-case classification for structured diagnostics and `tracing` outcome events (`XA-04`):
//!     - Host/scope/layout kinds: `UnsupportedPathSyntax` `"unsupported_path_syntax"` `1_u8`, `UnsupportedHostArchitecture` `"unsupported_host_architecture"` `2_u8`, `UnsupportedPermissionScope` `"unsupported_permission_scope"` `3_u8`, `PrincipalScopeDirectoryAccessDenied` `"principal_scope_directory_access_denied"` `4_u8`, `ResolvedPathExceedsByteLimit` `"resolved_path_exceeds_byte_limit"` `5_u8`, `InvalidWindowsAbsolutePath` `"invalid_windows_absolute_path"` `6_u8`, `CoincidentStoreRoots` `"coincident_store_roots"` `7_u8`.
//!     - Discovery-boundary kinds: `KnownFolderUnavailable` `"known_folder_unavailable"` `8_u8`, `TransientOsDiscoveryFailure` `"transient_os_discovery_failure"` `9_u8`, `DiscoveryDeadlineExceeded` `"discovery_deadline_exceeded"` `10_u8`.
//! - Uniquely owned thread-safe member error `WindowsPlatformPathsError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!   - Host and platform-selection refusal variants (`SI-03`):
//!     - `UnsupportedPathSyntax { actual_syntax: PathSyntaxKind }` — requested path syntax does not match `WINDOWS_PLATFORM_PATHS_PATH_SYNTAX` (`PathSyntaxKind::WindowsAbsolute`).
//!     - `UnsupportedHostArchitecture { architecture: HostArchitectureIdentifier }` — requested host architecture is unsupported by the Windows adapter.
//!   - Principal-exclusive permission scope refusal variants (`SI-05`):
//!     - `UnsupportedPermissionScope { permission_scope: PrincipalPermissionScope }` — requested permission scope is outside admitted exclusive Windows scopes.
//!     - `PrincipalScopeDirectoryAccessDenied { folder: WindowsKnownFolderKind, permission_scope: PrincipalPermissionScope, store_root: Option<StoreRootKind>, win32_error_code: Option<u32> }` — Win32 KnownFolders lookup or principal ACL check refused exclusive access for the target principal.
//!   - Store-root layout, path-byte ceiling, and ASCII case-folding non-coincidence refusal variants (`ST-02`):
//!     - `ResolvedPathExceedsByteLimit { store_root: StoreRootKind, actual_bytes: usize, max_allowed_bytes: u16 }` — resolved default or override path exceeds the admitted `StoreRootPathByteLimit`.
//!     - `InvalidWindowsAbsolutePath { store_root: StoreRootKind }` — resolved base or override path violates drive-letter `WindowsAbsolute` syntax.
//!     - `CoincidentStoreRoots { first_root: StoreRootKind, second_root: StoreRootKind }` — two `ST-02` store roots coincide after Windows ASCII case-folding and separator normalization.
//!   - Confined Win32 OS discovery boundary failure variants (`SI-03`, `XA-04`):
//!     - `KnownFolderUnavailable { folder: WindowsKnownFolderKind, store_root: Option<StoreRootKind>, win32_error_code: Option<u32> }` — permanent Win32 KnownFolders lookup failure or unmapped folder result.
//!     - `TransientOsDiscoveryFailure { transient_class: PlatformPathsTransientFailureClass, folder: WindowsKnownFolderKind, store_root: Option<StoreRootKind>, win32_error_code: Option<u32> }` — transient Win32 environment or KnownFolders API failure after retry budget exhaustion.
//!     - `DiscoveryDeadlineExceeded { deadline_millis: u64, store_root: Option<StoreRootKind> }` — bounded per-call discovery deadline elapsed before Windows directory discovery completed.
//!   - Classification, projection, and family-error conversion methods:
//!     - `const fn kind(&self) -> WindowsPlatformPathsErrorKind`, `const fn disposition(&self) -> PlatformPathsDisposition`, `const fn failed_capability(&self) -> PlatformPathsFailedCapability`, `const fn recovery_action(&self) -> PlatformPathsRecoveryAction`.
//!     - `const fn store_root(&self) -> Option<StoreRootKind>`, `const fn known_folder(&self) -> Option<WindowsKnownFolderKind>`, `const fn transient_failure_class(&self) -> Option<PlatformPathsTransientFailureClass>`, `const fn win32_error_code(&self) -> Option<u32>`.
//!     - `fn into_platform_paths_error(self) -> PlatformPathsError` (also delegated by `From<WindowsPlatformPathsError> for PlatformPathsError`) and `fn into_platform_paths_error_with_context(self, context: PlatformPathsFailureContext) -> PlatformPathsError`.
//!
//! Branches (canonical `Ord`, `ALL`, `name`, and `wire_code` on `WindowsKnownFolderKind` and `WindowsPlatformPathsErrorKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `WindowsKnownFolderKind` (`2` variants) and `WindowsPlatformPathsErrorKind` (`10` variants) is inspected across adjacent pairs and `BTreeSet` insertion, and `WindowsPlatformPathsError` values are compared across distinct variants and single-field differences.
//!   Decision: derived `Ord` ranks every unit identifier in strictly ascending `ALL` and `wire_code` order (`1_u8..=N_u8`) and orders `WindowsPlatformPathsError` by variant declaration order then field declaration order.
//!   Dependency: `Ord::cmp` and each unit identifier's `wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes and deterministic error ordering.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: `self` is any variant of `WindowsKnownFolderKind` or `WindowsPlatformPathsErrorKind`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=N_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling and nonzero `u8` wire code.
//!
//! Branches (`WindowsKnownFolderKind::permission_scope`):
//! - `BRANCH-KNOWN-FOLDER-LOCAL-APP-DATA-SCOPE`: Condition: `self` is `WindowsKnownFolderKind::LocalAppData`.
//!   Decision: exhaustive `match` binds per-user `LocalAppData` resolution to holder-user exclusive permissions (`SI-05`).
//!   Dependency: none.
//!   Outcome: returns `PrincipalPermissionScope::HolderUserExclusive`.
//! - `BRANCH-KNOWN-FOLDER-PROGRAM-DATA-SCOPE`: Condition: `self` is `WindowsKnownFolderKind::ProgramData`.
//!   Decision: exhaustive `match` binds machine-service `ProgramData` resolution to service-principal exclusive permissions (`SI-05`).
//!   Dependency: none.
//!   Outcome: returns `PrincipalPermissionScope::ServicePrincipalExclusive`.
//!
//! Branches (`WindowsPlatformPathsError::kind`, `disposition`, `failed_capability`, and `recovery_action`):
//! - `BRANCH-CLASSIFY-HOST-SELECTION-REFUSAL`: Condition: `self` is `UnsupportedPathSyntax` or `UnsupportedHostArchitecture`.
//!   Decision: exhaustive `match` classifies host/syntax incompatibility as a pre-effect value refusal under host-detection capability with platform-member selection recovery (`SI-03`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `WindowsPlatformPathsErrorKind`, `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::AdapterSelectionAndHostDetection`, and `PlatformPathsRecoveryAction::SelectSupportedPlatformMember`.
//! - `BRANCH-CLASSIFY-PERMISSION-SCOPE-REFUSAL`: Condition: `self` is `UnsupportedPermissionScope` or `PrincipalScopeDirectoryAccessDenied`.
//!   Decision: exhaustive `match` classifies `UnsupportedPermissionScope` as `PlatformPathsDisposition::ValueRefusal` and `PrincipalScopeDirectoryAccessDenied` as `PlatformPathsDisposition::PreEffectFailure`, both under holder-principal scope capability with permission-verification recovery (`SI-05`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `WindowsPlatformPathsErrorKind`, disposition (`ValueRefusal` or `PreEffectFailure`), `PlatformPathsFailedCapability::HolderPrincipalScope`, and `PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions`.
//! - `BRANCH-CLASSIFY-STORE-ROOT-LAYOUT-REFUSAL`: Condition: `self` is `ResolvedPathExceedsByteLimit`, `InvalidWindowsAbsolutePath`, or `CoincidentStoreRoots`.
//!   Decision: exhaustive `match` classifies store-root byte-limit, Windows-absolute syntax, and ASCII case-folding coincidence violations as `PlatformPathsDisposition::ValueRefusal` under store-root directory layout capability with distinct bounded-root configuration recovery (`SI-03`, `ST-02`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `WindowsPlatformPathsErrorKind`, `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::StoreRootDirectoryLayout`, and `PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots`.
//! - `BRANCH-CLASSIFY-OS-DISCOVERY-FAILURE`: Condition: `self` is `KnownFolderUnavailable`, `TransientOsDiscoveryFailure`, or `DiscoveryDeadlineExceeded`.
//!   Decision: exhaustive `match` classifies Win32 KnownFolders lookup failures, exhausted transient OS lookup retries, and discovery deadline expirations as `PlatformPathsDisposition::PreEffectFailure` under OS directory discovery boundary capability with retry-or-repair recovery (`SI-03`, `ST-02`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns the matching `WindowsPlatformPathsErrorKind`, `PlatformPathsDisposition::PreEffectFailure`, `PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary`, and `PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair`.
//!
//! Branches (`WindowsPlatformPathsError::store_root`, `known_folder`, `transient_failure_class`, and `win32_error_code`):
//! - `BRANCH-PROJECT-OPTIONAL-DIAGNOSTICS`: Condition: `self` is any variant of `WindowsPlatformPathsError`.
//!   Decision: exhaustive `match` projects `store_root` (`Some(store_root)` on `ResolvedPathExceedsByteLimit` and `InvalidWindowsAbsolutePath`, `Some(first_root)` on `CoincidentStoreRoots`, the carried `Option<StoreRootKind>` on `PrincipalScopeDirectoryAccessDenied`, `KnownFolderUnavailable`, `TransientOsDiscoveryFailure`, and `DiscoveryDeadlineExceeded`, and `None` on host-wide variants), `known_folder` (`Some(folder)` on KnownFolders-backed variants and `None` otherwise), `transient_failure_class` (`Some(transient_class)` solely on `TransientOsDiscoveryFailure`), and `win32_error_code` (the carried numeric `Option<u32>` on Win32-backed variants and `None` otherwise).
//!   Dependency: none.
//!   Outcome: returns exact closed-set and numeric diagnostic projections without exposing vendor handles or raw OS path strings.
//!
//! Branches (`WindowsPlatformPathsError::into_platform_paths_error`, `From<WindowsPlatformPathsError> for PlatformPathsError`, and `into_platform_paths_error_with_context`):
//! - `BRANCH-MAP-INTO-PLATFORM-PATHS-ERROR-DEFAULT-CONTEXT`: Condition: `into_platform_paths_error(self)` or `PlatformPathsError::from(error)` is invoked on any `WindowsPlatformPathsError`.
//!   Decision: builds `PlatformPathsFailureContext` with `execution_key: None`, `member: Some(WINDOWS_PLATFORM_PATHS_MEMBER)`, `principal_form: None`, `store_root: self.store_root()`, `failed_capability: self.failed_capability()`, and `recovery_action: self.recovery_action()`, then delegates to `PlatformPathsError::from_member_source` with `disposition: self.disposition()` and `source: Box::new(self)` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   Dependency: `WINDOWS_PLATFORM_PATHS_MEMBER` (from [`crate::declaration`]) and `PlatformPathsError::from_member_source` (from [`platform_paths_port::error`]).
//!   Outcome: returns `PlatformPathsError` carrying `self` unchanged as an opaque `OpaqueMemberError` recoverable via `PlatformPathsError::downcast_member_source::<WindowsPlatformPathsError>()` and `std::error::Error::source()`, with zero unconsumed single-use inputs.
//! - `BRANCH-MAP-INTO-PLATFORM-PATHS-ERROR-WITH-CONTEXT`: Condition: `into_platform_paths_error_with_context(self, context)` is invoked with caller-supplied `PlatformPathsFailureContext`.
//!   Decision: preserves `context.execution_key` and `context.principal_form`, pins `member` to `Some(WINDOWS_PLATFORM_PATHS_MEMBER)`, resolves `store_root` via `self.store_root().or(context.store_root)`, pins `failed_capability` to `self.failed_capability()` and `recovery_action` to `self.recovery_action()`, and delegates to `PlatformPathsError::from_member_source` with `disposition: self.disposition()` and `source: Box::new(self)` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   Dependency: `WINDOWS_PLATFORM_PATHS_MEMBER` (from [`crate::declaration`]) and `PlatformPathsError::from_member_source` (from [`platform_paths_port::error`]).
//!   Outcome: returns `PlatformPathsError` preserving caller `execution_key` and `principal_form` while pinning Windows member attribution, capability, recovery action, and opaque `WindowsPlatformPathsError` source.
//!
//! Branches (`Display` and `std::error::Error` on `WindowsPlatformPathsError`):
//! - `BRANCH-SECRET-SAFE-DISPLAY-AND-LEAF-SOURCE`: Condition: any `WindowsPlatformPathsError` variant is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: renders canonical snake-case identifier spellings (`name()`) for `WindowsPlatformPathsErrorKind`, `PlatformPathsFailedCapability`, `PlatformPathsRecoveryAction`, and any carried `PathSyntaxKind`, `HostArchitectureIdentifier`, `PrincipalPermissionScope`, `StoreRootKind`, `WindowsKnownFolderKind`, or `PlatformPathsTransientFailureClass`, plus bounded numeric diagnostics (`actual_bytes`, `max_allowed_bytes`, `deadline_millis`, optional `win32_error_code`), with zero raw filesystem paths, environment values, or bypass suggestions (`XA-04`); `std::error::Error::source` returns `None` because `has_inner_family_selections == false`.
//!   Dependency: `WindowsPlatformPathsErrorKind::name`, `WindowsKnownFolderKind::name`, `PathSyntaxKind::name`, `HostArchitectureIdentifier::name`, `PrincipalPermissionScope::name`, `StoreRootKind::name`, `PlatformPathsTransientFailureClass::name`, `PlatformPathsFailedCapability::name`, and `PlatformPathsRecoveryAction::name`.
//!   Outcome: writes non-empty secret-free `Display` output naming the failed capability and safe recovery action, and returns `None` from `std::error::Error::source`.

mod interface;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_mapping_and_fmt;

pub use interface::*;

use std::fmt;

use platform_paths_port::declaration::{
    PlatformPathsTransientFailureClass, PrincipalPermissionScope, StoreRootKind,
};
use platform_paths_port::error::{
    MemberSourceErrorParams, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
};

use crate::declaration::WINDOWS_PLATFORM_PATHS_MEMBER;

impl WindowsKnownFolderKind {
    /// All [`WindowsKnownFolderKind`] variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=2_u8`).
    pub const ALL: [Self; 2] = [Self::LocalAppData, Self::ProgramData];

    /// Returns the canonical lowercase snake-case spelling for this Windows KnownFolders root.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::LocalAppData => "local_app_data",
            Self::ProgramData => "program_data",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=2_u8`; `0_u8` reserved) for this Windows KnownFolders root.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::LocalAppData => 1_u8,
            Self::ProgramData => 2_u8,
        }
    }

    /// Maps this Windows KnownFolders root to its exclusive [`PrincipalPermissionScope`] (`SI-03`, `SI-05`).
    #[must_use]
    pub const fn permission_scope(self) -> PrincipalPermissionScope {
        match self {
            Self::LocalAppData => PrincipalPermissionScope::HolderUserExclusive,
            Self::ProgramData => PrincipalPermissionScope::ServicePrincipalExclusive,
        }
    }
}

impl WindowsPlatformPathsErrorKind {
    /// All [`WindowsPlatformPathsErrorKind`] variants in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=10_u8`).
    pub const ALL: [Self; 10] = [
        Self::UnsupportedPathSyntax,
        Self::UnsupportedHostArchitecture,
        Self::UnsupportedPermissionScope,
        Self::PrincipalScopeDirectoryAccessDenied,
        Self::ResolvedPathExceedsByteLimit,
        Self::InvalidWindowsAbsolutePath,
        Self::CoincidentStoreRoots,
        Self::KnownFolderUnavailable,
        Self::TransientOsDiscoveryFailure,
        Self::DiscoveryDeadlineExceeded,
    ];

    /// Returns the canonical lowercase snake-case spelling for structured diagnostics and `tracing` outcome events (`XA-04`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnsupportedPathSyntax => "unsupported_path_syntax",
            Self::UnsupportedHostArchitecture => "unsupported_host_architecture",
            Self::UnsupportedPermissionScope => "unsupported_permission_scope",
            Self::PrincipalScopeDirectoryAccessDenied => "principal_scope_directory_access_denied",
            Self::ResolvedPathExceedsByteLimit => "resolved_path_exceeds_byte_limit",
            Self::InvalidWindowsAbsolutePath => "invalid_windows_absolute_path",
            Self::CoincidentStoreRoots => "coincident_store_roots",
            Self::KnownFolderUnavailable => "known_folder_unavailable",
            Self::TransientOsDiscoveryFailure => "transient_os_discovery_failure",
            Self::DiscoveryDeadlineExceeded => "discovery_deadline_exceeded",
        }
    }

    /// Returns the distinct nonzero wire code (`1_u8..=10_u8`; `0_u8` reserved) for this error kind.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::UnsupportedPathSyntax => 1_u8,
            Self::UnsupportedHostArchitecture => 2_u8,
            Self::UnsupportedPermissionScope => 3_u8,
            Self::PrincipalScopeDirectoryAccessDenied => 4_u8,
            Self::ResolvedPathExceedsByteLimit => 5_u8,
            Self::InvalidWindowsAbsolutePath => 6_u8,
            Self::CoincidentStoreRoots => 7_u8,
            Self::KnownFolderUnavailable => 8_u8,
            Self::TransientOsDiscoveryFailure => 9_u8,
            Self::DiscoveryDeadlineExceeded => 10_u8,
        }
    }
}

impl WindowsPlatformPathsError {
    /// Returns the canonical [`WindowsPlatformPathsErrorKind`] classifying this error (`XA-04`).
    #[must_use]
    pub const fn kind(&self) -> WindowsPlatformPathsErrorKind {
        match self {
            Self::UnsupportedPathSyntax { .. } => {
                WindowsPlatformPathsErrorKind::UnsupportedPathSyntax
            }
            Self::UnsupportedHostArchitecture { .. } => {
                WindowsPlatformPathsErrorKind::UnsupportedHostArchitecture
            }
            Self::UnsupportedPermissionScope { .. } => {
                WindowsPlatformPathsErrorKind::UnsupportedPermissionScope
            }
            Self::PrincipalScopeDirectoryAccessDenied { .. } => {
                WindowsPlatformPathsErrorKind::PrincipalScopeDirectoryAccessDenied
            }
            Self::ResolvedPathExceedsByteLimit { .. } => {
                WindowsPlatformPathsErrorKind::ResolvedPathExceedsByteLimit
            }
            Self::InvalidWindowsAbsolutePath { .. } => {
                WindowsPlatformPathsErrorKind::InvalidWindowsAbsolutePath
            }
            Self::CoincidentStoreRoots { .. } => {
                WindowsPlatformPathsErrorKind::CoincidentStoreRoots
            }
            Self::KnownFolderUnavailable { .. } => {
                WindowsPlatformPathsErrorKind::KnownFolderUnavailable
            }
            Self::TransientOsDiscoveryFailure { .. } => {
                WindowsPlatformPathsErrorKind::TransientOsDiscoveryFailure
            }
            Self::DiscoveryDeadlineExceeded { .. } => {
                WindowsPlatformPathsErrorKind::DiscoveryDeadlineExceeded
            }
        }
    }

    /// Returns the concrete-independent [`PlatformPathsDisposition`] (`ValueRefusal` or `PreEffectFailure` only, because this leaf adapter is read-only).
    #[must_use]
    pub const fn disposition(&self) -> PlatformPathsDisposition {
        match self {
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPermissionScope { .. }
            | Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. } => PlatformPathsDisposition::ValueRefusal,
            Self::PrincipalScopeDirectoryAccessDenied { .. }
            | Self::KnownFolderUnavailable { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => PlatformPathsDisposition::PreEffectFailure,
        }
    }

    /// Returns the [`PlatformPathsFailedCapability`] naming the failed Windows platform-paths capability (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub const fn failed_capability(&self) -> PlatformPathsFailedCapability {
        match self {
            Self::UnsupportedPathSyntax { .. } | Self::UnsupportedHostArchitecture { .. } => {
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
            }
            Self::UnsupportedPermissionScope { .. }
            | Self::PrincipalScopeDirectoryAccessDenied { .. } => {
                PlatformPathsFailedCapability::HolderPrincipalScope
            }
            Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. } => {
                PlatformPathsFailedCapability::StoreRootDirectoryLayout
            }
            Self::KnownFolderUnavailable { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
            }
        }
    }

    /// Returns the safe [`PlatformPathsRecoveryAction`] without suggesting insecure permission or coincidence bypasses (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> PlatformPathsRecoveryAction {
        match self {
            Self::UnsupportedPathSyntax { .. } | Self::UnsupportedHostArchitecture { .. } => {
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember
            }
            Self::UnsupportedPermissionScope { .. }
            | Self::PrincipalScopeDirectoryAccessDenied { .. } => {
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
            }
            Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. } => {
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
            }
            Self::KnownFolderUnavailable { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
            }
        }
    }

    /// Projects the associated [`StoreRootKind`] diagnostic, if any.
    #[must_use]
    pub const fn store_root(&self) -> Option<StoreRootKind> {
        match self {
            Self::ResolvedPathExceedsByteLimit { store_root, .. }
            | Self::InvalidWindowsAbsolutePath { store_root } => Some(*store_root),
            Self::CoincidentStoreRoots { first_root, .. } => Some(*first_root),
            Self::PrincipalScopeDirectoryAccessDenied { store_root, .. }
            | Self::KnownFolderUnavailable { store_root, .. }
            | Self::TransientOsDiscoveryFailure { store_root, .. }
            | Self::DiscoveryDeadlineExceeded { store_root, .. } => *store_root,
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPermissionScope { .. } => None,
        }
    }

    /// Projects the associated [`WindowsKnownFolderKind`] diagnostic, if any.
    #[must_use]
    pub const fn known_folder(&self) -> Option<WindowsKnownFolderKind> {
        match self {
            Self::PrincipalScopeDirectoryAccessDenied { folder, .. }
            | Self::KnownFolderUnavailable { folder, .. }
            | Self::TransientOsDiscoveryFailure { folder, .. } => Some(*folder),
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPermissionScope { .. }
            | Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
        }
    }

    /// Projects the associated [`PlatformPathsTransientFailureClass`] diagnostic, if any.
    #[must_use]
    pub const fn transient_failure_class(&self) -> Option<PlatformPathsTransientFailureClass> {
        match self {
            Self::TransientOsDiscoveryFailure {
                transient_class, ..
            } => Some(*transient_class),
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPermissionScope { .. }
            | Self::PrincipalScopeDirectoryAccessDenied { .. }
            | Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. }
            | Self::KnownFolderUnavailable { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
        }
    }

    /// Projects the associated numeric Win32 error code, if any.
    #[must_use]
    pub const fn win32_error_code(&self) -> Option<u32> {
        match self {
            Self::PrincipalScopeDirectoryAccessDenied {
                win32_error_code, ..
            }
            | Self::KnownFolderUnavailable {
                win32_error_code, ..
            }
            | Self::TransientOsDiscoveryFailure {
                win32_error_code, ..
            } => *win32_error_code,
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPermissionScope { .. }
            | Self::ResolvedPathExceedsByteLimit { .. }
            | Self::InvalidWindowsAbsolutePath { .. }
            | Self::CoincidentStoreRoots { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
        }
    }

    /// Converts this member error into a concrete-independent [`PlatformPathsError`] carrying `self` unchanged as an opaque member source with default Windows attribution (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub fn into_platform_paths_error(self) -> PlatformPathsError {
        let context = PlatformPathsFailureContext {
            execution_key: None,
            member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
            principal_form: None,
            store_root: self.store_root(),
            failed_capability: self.failed_capability(),
            recovery_action: self.recovery_action(),
        };
        PlatformPathsError::from_member_source(MemberSourceErrorParams {
            disposition: self.disposition(),
            context,
            source: Box::new(self),
        })
    }

    /// Converts this member error into a [`PlatformPathsError`] preserving caller `execution_key` and `principal_form` while pinning Windows member attribution, capability, recovery action, and opaque source (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub fn into_platform_paths_error_with_context(
        self,
        context: PlatformPathsFailureContext,
    ) -> PlatformPathsError {
        let pinned_context = PlatformPathsFailureContext {
            execution_key: context.execution_key,
            member: Some(WINDOWS_PLATFORM_PATHS_MEMBER),
            principal_form: context.principal_form,
            store_root: self.store_root().or(context.store_root),
            failed_capability: self.failed_capability(),
            recovery_action: self.recovery_action(),
        };
        PlatformPathsError::from_member_source(MemberSourceErrorParams {
            disposition: self.disposition(),
            context: pinned_context,
            source: Box::new(self),
        })
    }
}

impl From<WindowsPlatformPathsError> for PlatformPathsError {
    fn from(error: WindowsPlatformPathsError) -> Self {
        error.into_platform_paths_error()
    }
}

fn write_optional_store_root(
    f: &mut fmt::Formatter<'_>,
    store_root: Option<StoreRootKind>,
) -> fmt::Result {
    if let Some(root) = store_root {
        write!(f, ", store_root={}", root.name())?;
    }
    Ok(())
}

fn write_optional_win32_code(
    f: &mut fmt::Formatter<'_>,
    win32_error_code: Option<u32>,
) -> fmt::Result {
    if let Some(code) = win32_error_code {
        write!(f, ", win32_error_code={code}")?;
    }
    Ok(())
}

impl fmt::Display for WindowsPlatformPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "windows platform paths error ({}, capability={}, recovery={})",
            self.kind().name(),
            self.failed_capability().name(),
            self.recovery_action().name(),
        )?;
        match self {
            Self::UnsupportedPathSyntax { actual_syntax } => {
                write!(f, ": actual_syntax={}", actual_syntax.name())
            }
            Self::UnsupportedHostArchitecture { architecture } => {
                write!(f, ": architecture={}", architecture.name())
            }
            Self::UnsupportedPermissionScope { permission_scope } => {
                write!(f, ": permission_scope={}", permission_scope.name())
            }
            Self::PrincipalScopeDirectoryAccessDenied {
                folder,
                permission_scope,
                store_root,
                win32_error_code,
            } => {
                write!(
                    f,
                    ": folder={}, permission_scope={}",
                    folder.name(),
                    permission_scope.name(),
                )?;
                write_optional_store_root(f, *store_root)?;
                write_optional_win32_code(f, *win32_error_code)
            }
            Self::ResolvedPathExceedsByteLimit {
                store_root,
                actual_bytes,
                max_allowed_bytes,
            } => {
                write!(
                    f,
                    ": store_root={}, actual_bytes={actual_bytes}, max_allowed_bytes={max_allowed_bytes}",
                    store_root.name(),
                )
            }
            Self::InvalidWindowsAbsolutePath { store_root } => {
                write!(f, ": store_root={}", store_root.name())
            }
            Self::CoincidentStoreRoots {
                first_root,
                second_root,
            } => {
                write!(
                    f,
                    ": first_root={}, second_root={}",
                    first_root.name(),
                    second_root.name(),
                )
            }
            Self::KnownFolderUnavailable {
                folder,
                store_root,
                win32_error_code,
            } => {
                write!(f, ": folder={}", folder.name())?;
                write_optional_store_root(f, *store_root)?;
                write_optional_win32_code(f, *win32_error_code)
            }
            Self::TransientOsDiscoveryFailure {
                transient_class,
                folder,
                store_root,
                win32_error_code,
            } => {
                write!(
                    f,
                    ": transient_class={}, folder={}",
                    transient_class.name(),
                    folder.name(),
                )?;
                write_optional_store_root(f, *store_root)?;
                write_optional_win32_code(f, *win32_error_code)
            }
            Self::DiscoveryDeadlineExceeded {
                deadline_millis,
                store_root,
            } => {
                write!(f, ": deadline_millis={deadline_millis}")?;
                write_optional_store_root(f, *store_root)
            }
        }
    }
}

impl std::error::Error for WindowsPlatformPathsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
