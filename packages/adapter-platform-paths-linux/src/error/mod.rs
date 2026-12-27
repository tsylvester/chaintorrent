//! Thread-safe, uniquely owned `LinuxPlatformPathsError` confining Linux XDG/FHS environment and path-resolution failures locally and mapping them into `PlatformPathsError` over [`crate::declaration`], [`platform_paths_port::declaration`], and [`platform_paths_port::error`].
//!
//! This adapter-error folder owns the concrete Linux failure vocabulary consumed by `adapter-platform-paths-linux/adapter` with zero OS or vendor error types (`std::io::Error`, `std::env::VarError`, `std::ffi::OsString`, raw `errno` codes, or raw host paths) on its public surface, zero production `Default` implementations, zero `Arc` or `Rc`, and zero edges to sibling concretes, sibling adapters, `boundary-wrappers`, or `protocol-products`:
//! - Rationale for confining OS failures to closed-set identifiers and bounded integers: Linux environment variables and host directory APIs can carry unredacted usernames, custom host paths, or non-UTF-8 bytes that must never leak into diagnostics or cross family boundaries (`XA-04`), while `adapter-platform-paths-linux` is a leaf `NonIrreversibleReadOnly` adapter with `has_inner_family_selections == false` (zero inner family errors, zero secret wrappers, and zero single-use inputs).
//! - Rationale for accepting `Option<PlatformPathsFailureContext>` when mapping into `PlatformPathsError`: forwarding an optional caller-supplied `PlatformPathsFailureContext` from [`platform_paths_port::error`] preserves any caller-attached `execution_key` and `principal_form` while stamping `member = Some(LINUX_PLATFORM_PATHS_IDENTIFIER)` from [`crate::declaration`] and authoritative `store_root`, `failed_capability`, and `recovery_action` values without adding package-internal edges to `boundary-wrappers` or `protocol-products`.
//!
//! Cross-references:
//! - [`crate::declaration`]
//! - [`platform_paths_port::declaration`]
//! - [`platform_paths_port::error`]
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//!
//! Architectural surface and owned types (strictly data-only, zero production `Default` implementations, zero OS/vendor types on the public surface):
//! - Named fallible-return alias:
//!   - `LinuxEnvironmentVariableAdmissionReturn = Result<LinuxEnvironmentVariable, LinuxEnvironmentVariableAdmissionError>`.
//! - Wire-coded closed-set Linux environment variable identifier (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `LinuxEnvironmentVariable` (`ALL: [Self; 7]`; `Home` `"home"` `"HOME"` `1_u8`, `XdgConfigHome` `"xdg_config_home"` `"XDG_CONFIG_HOME"` `2_u8`, `XdgDataHome` `"xdg_data_home"` `"XDG_DATA_HOME"` `3_u8`, `XdgCacheHome` `"xdg_cache_home"` `"XDG_CACHE_HOME"` `4_u8`, `XdgStateHome` `"xdg_state_home"` `"XDG_STATE_HOME"` `5_u8`, `XdgRuntimeDir` `"xdg_runtime_dir"` `"XDG_RUNTIME_DIR"` `6_u8`, `Tmpdir` `"tmpdir"` `"TMPDIR"` `7_u8`).
//!   - Declares `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=7_u8`; `0_u8` reserved and refused so zero-initialized bytes never alias a valid variable), total canonical lowercase snake-case `const fn name(self) -> &'static str`, total POSIX uppercase environment-variable spelling `const fn env_var_name(self) -> &'static str`, total `const fn wire_code(self) -> u8`, boundary text admission `fn try_from_name(name: &str) -> LinuxEnvironmentVariableAdmissionReturn` (delegated by `TryFrom<&str>`), and boundary wire-code admission `fn try_from_wire_code(wire_code: u8) -> LinuxEnvironmentVariableAdmissionReturn` (delegated by `TryFrom<u8>`).
//! - Leaf admission error (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!   - `LinuxEnvironmentVariableAdmissionError` enumerating `UnknownEnvironmentVariableName` and `OutOfRangeWireCode { wire_code: u8 }`, returning `None` from `std::error::Error::source`.
//! - Concrete Linux adapter member error (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, returning `None` from `std::error::Error::source` because `has_inner_family_selections == false`):
//!   - `LinuxPlatformPathsError` enumerating:
//!     - `UnsupportedPathSyntax { requested_syntax: PathSyntaxKind }` (`SI-03`; requested path syntax differs from `LINUX_PATH_SYNTAX` `PathSyntaxKind::PosixAbsolute`);
//!     - `UnsupportedHostArchitecture { requested_architecture: HostArchitectureIdentifier }` (`SI-03`; requested host architecture is not admitted by the active Linux member declaration);
//!     - `MissingRequiredEnvironmentVariable { variable: LinuxEnvironmentVariable, permission_scope: PrincipalPermissionScope, store_root: StoreRootKind }` (`SI-03`, `SI-05`, `ST-02`; required Linux environment variable is unset or empty, refusing fallback to shared or relative roots);
//!     - `InvalidEnvironmentVariableEncoding { variable: LinuxEnvironmentVariable, store_root: StoreRootKind }` (`SI-03`, `ST-02`, `XA-04`; environment variable holds non-UTF-8 bytes, NUL bytes, or malformed POSIX path syntax, with raw OS bytes confined locally);
//!     - `RelativeOrNonCanonicalPath { store_root: StoreRootKind }` (`SI-03`, `ST-02`; resolved Linux store root is relative, contains `..` traversal segments, or contains NUL bytes);
//!     - `PathExceedsByteLimit { store_root: StoreRootKind, actual_bytes: usize, max_allowed_bytes: u16 }` (`ST-02`; resolved Linux store-root path exceeds the admitted `StoreRootPathByteLimit`);
//!     - `CoincidentStoreRoots { first_root: StoreRootKind, second_root: StoreRootKind }` (`ST-02`; two distinct `ST-02` store roots resolved to the same canonical Linux path);
//!     - `PrincipalPermissionBoundaryViolation { store_root: StoreRootKind, permission_scope: PrincipalPermissionScope }` (`SI-05`; resolved Linux store root violates exclusive principal ownership or scope isolation);
//!     - `TransientOsLookupFailure { transient_class: PlatformPathsTransientFailureClass, store_root: Option<StoreRootKind>, attempts_exhausted: u8 }` (`SI-03`, `XA-04`; bounded Linux environment or directory API lookup remained transiently unavailable after exhausting the admitted retry budget);
//!     - `DiscoveryDeadlineExceeded { deadline_millis: u64, store_root: Option<StoreRootKind> }` (`SI-03`, `XA-04`; Linux environment or directory discovery exceeded the admitted `PlatformPathsCallBounds` deadline).
//!   - Exposes total classification accessors `const fn disposition(&self) -> PlatformPathsDisposition` (yielding strictly `ValueRefusal` or `PreEffectFailure`, never `SettledPostEffectFailure` or `AmbiguousInFlightFailure` because `LINUX_IRREVERSIBILITY_MODE` is `NonIrreversibleReadOnly`), `const fn failed_capability(&self) -> PlatformPathsFailedCapability`, `const fn recovery_action(&self) -> PlatformPathsRecoveryAction`, `const fn transient_class(&self) -> Option<PlatformPathsTransientFailureClass>`, and `const fn store_root(&self) -> Option<StoreRootKind>`.
//!   - Exposes consuming family-error mapper `fn into_platform_paths_error(self, params: LinuxPlatformPathsErrorMappingParams) -> PlatformPathsError` over `LinuxPlatformPathsErrorMappingParams { pub base_context: Option<PlatformPathsFailureContext> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), wrapping `Box::new(self)` unchanged via `PlatformPathsError::from_member_source` so callers naming `adapter-platform-paths-linux` recover `&LinuxPlatformPathsError` through `PlatformPathsError::downcast_member_source::<LinuxPlatformPathsError>()`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `LinuxPlatformPathsErrorMappingParamsOverrides` (wrapping `pub base_context: Option<Option<PlatformPathsFailureContext>>` so defaults can be cleared to `None` or replaced with `Some(...)`) and `build_linux_platform_paths_error_mapping_params` (with zero enum builders on `LinuxEnvironmentVariable`, `LinuxEnvironmentVariableAdmissionError`, or `LinuxPlatformPathsError`).
//!
//! Branches (canonical `Ord` and `ALL` ordering on `LinuxEnvironmentVariable` and `LinuxPlatformPathsErrorMappingParams`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `LinuxEnvironmentVariable::ALL` is inspected across adjacent pairs and `BTreeSet` insertion, and `LinuxPlatformPathsErrorMappingParams` values are compared across `None` and `Some` contexts.
//!   Decision: derived `Ord` ranks `LinuxEnvironmentVariable::ALL` in strictly ascending declaration and nonzero `wire_code` order (`1_u8..=7_u8`), and orders `LinuxPlatformPathsErrorMappingParams` by its `base_context` field.
//!   Dependency: `Ord::cmp` and `LinuxEnvironmentVariable::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending wire codes and deterministic parameter ordering.
//!
//! Branches (`LinuxEnvironmentVariable::name`, `env_var_name`, and `wire_code`):
//! - `BRANCH-ENV-VAR-SPELLING-AND-WIRE-CODE`: Condition: `self` is any variant of `LinuxEnvironmentVariable`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `name()`, its distinct POSIX uppercase `env_var_name()`, and its distinct nonzero `wire_code()` in `1_u8..=7_u8` ascending with `ALL`.
//!   Dependency: none.
//!   Outcome: returns the variant's exact canonical `&'static str` name, POSIX `&'static str` environment-variable spelling, and nonzero `u8` wire code.
//!
//! Branches (`LinuxEnvironmentVariable::try_from_name` and `TryFrom<&str>`):
//! - `BRANCH-ENV-VAR-ADMIT-NAME-VALID`: Condition: `name` equals the canonical lowercase snake-case `name()` spelling of one variant in `LinuxEnvironmentVariable::ALL`.
//!   Decision: matches the canonical spelling to its unique `LinuxEnvironmentVariable` variant (`TryFrom<&str>` delegates to `try_from_name`).
//!   Dependency: none.
//!   Outcome: returns `Ok(variable)`.
//! - `BRANCH-ENV-VAR-ADMIT-NAME-UNKNOWN`: Condition: `name` matches no canonical `name()` spelling (including empty text, whitespace, uppercase POSIX variable names, or unrelated strings).
//!   Decision: refuses unrecognized variable names fail-closed without echoing untrusted text.
//!   Dependency: none.
//!   Outcome: returns `Err(LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName)`.
//!
//! Branches (`LinuxEnvironmentVariable::try_from_wire_code` and `TryFrom<u8>`):
//! - `BRANCH-ENV-VAR-ADMIT-WIRE-CODE-VALID`: Condition: `wire_code` lies within `1_u8..=7_u8`.
//!   Decision: matches the nonzero wire code to its unique `LinuxEnvironmentVariable` variant (`TryFrom<u8>` delegates to `try_from_wire_code`).
//!   Dependency: none.
//!   Outcome: returns `Ok(variable)`.
//! - `BRANCH-ENV-VAR-ADMIT-WIRE-CODE-OUT-OF-RANGE`: Condition: `wire_code` is `0_u8` or exceeds `7_u8`.
//!   Decision: refuses reserved-zero and out-of-range wire codes fail-closed.
//!   Dependency: none.
//!   Outcome: returns `Err(LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code })`.
//!
//! Branches (`LinuxPlatformPathsError::disposition`, `failed_capability`, `recovery_action`, `transient_class`, and `store_root`):
//! - `BRANCH-CLASSIFY-HOST-SELECTION-REFUSAL`: Condition: `self` is `UnsupportedPathSyntax` or `UnsupportedHostArchitecture` (`SI-03`).
//!   Decision: exhaustive `match` classifies incompatible Linux path syntax or host architecture as a non-transient host-selection value refusal.
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::AdapterSelectionAndHostDetection`, `PlatformPathsRecoveryAction::SelectSupportedPlatformMember`, `None` for `transient_class`, and `None` for `store_root`.
//! - `BRANCH-CLASSIFY-MISSING-ENV-VAR-FAILURE`: Condition: `self` is `MissingRequiredEnvironmentVariable { store_root, .. }` (`SI-03`, `SI-05`, `ST-02`).
//!   Decision: exhaustive `match` classifies a missing required Linux environment variable as a non-transient pre-effect OS directory-discovery failure attributed to `store_root`.
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::PreEffectFailure`, `PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary`, `PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair`, `None` for `transient_class`, and `Some(store_root)` for `store_root`.
//! - `BRANCH-CLASSIFY-LAYOUT-AND-COINCIDENCE-REFUSAL`: Condition: `self` is `InvalidEnvironmentVariableEncoding { store_root, .. }`, `RelativeOrNonCanonicalPath { store_root }`, `PathExceedsByteLimit { store_root, .. }`, or `CoincidentStoreRoots { first_root, .. }` (`SI-03`, `ST-02`).
//!   Decision: exhaustive `match` classifies malformed environment path encoding, non-canonical paths, byte-ceiling overflows, and coincident store roots as non-transient store-root layout value refusals attributed to the offending `StoreRootKind` (`first_root` for `CoincidentStoreRoots`).
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::StoreRootDirectoryLayout`, `PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots`, `None` for `transient_class`, and `Some(store_root)` (or `Some(first_root)`) for `store_root`.
//! - `BRANCH-CLASSIFY-PRINCIPAL-PERMISSION-REFUSAL`: Condition: `self` is `PrincipalPermissionBoundaryViolation { store_root, .. }` (`SI-05`).
//!   Decision: exhaustive `match` classifies non-exclusive or scope-mismatched Linux directory ownership as a non-transient holder-principal value refusal attributed to `store_root`.
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::HolderPrincipalScope`, `PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions`, `None` for `transient_class`, and `Some(store_root)` for `store_root`.
//! - `BRANCH-CLASSIFY-TRANSIENT-AND-DEADLINE-FAILURE`: Condition: `self` is `TransientOsLookupFailure { transient_class, store_root, .. }` or `DiscoveryDeadlineExceeded { store_root, .. }` (`SI-03`, `XA-04`).
//!   Decision: exhaustive `match` classifies exhausted transient OS lookups and discovery deadline expirations as pre-effect OS directory-discovery failures, preserving `Some(transient_class)` on `TransientOsLookupFailure`, `None` on `DiscoveryDeadlineExceeded`, and `store_root`.
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::PreEffectFailure`, `PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary`, `PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair`, `Some(transient_class)` or `None` for `transient_class`, and `store_root` for `store_root`.
//!
//! Branches (`LinuxPlatformPathsError::into_platform_paths_error`):
//! - `BRANCH-MAP-ERROR-WITH-BASE-CONTEXT`: Condition: `params.base_context` is `Some(base_context)`.
//!   Decision: constructs `PlatformPathsFailureContext` preserving `base_context.execution_key` and `base_context.principal_form`, stamping `member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER)`, resolving `store_root: self.store_root().or(base_context.store_root)`, and setting `failed_capability: self.failed_capability()` and `recovery_action: self.recovery_action()`, then delegates to `PlatformPathsError::from_member_source` with `disposition: self.disposition()` and `source: Box::new(self)` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   Dependency: `LINUX_PLATFORM_PATHS_IDENTIFIER` from [`crate::declaration`], `LinuxPlatformPathsError::disposition`, `LinuxPlatformPathsError::failed_capability`, `LinuxPlatformPathsError::recovery_action`, `LinuxPlatformPathsError::store_root`, and `PlatformPathsError::from_member_source`.
//!   Outcome: returns `PlatformPathsError` carrying the preserved `execution_key` and `principal_form`, `member == Some(PlatformPathsIdentifier::Linux)`, authoritative disposition/capability/recovery/store-root metadata, zero unconsumed single-use inputs, and `self` recoverable by shared reference via `PlatformPathsError::downcast_member_source::<LinuxPlatformPathsError>()`.
//! - `BRANCH-MAP-ERROR-WITHOUT-BASE-CONTEXT`: Condition: `params.base_context` is `None`.
//!   Decision: constructs `PlatformPathsFailureContext` with `execution_key: None`, `member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER)`, `principal_form: None`, `store_root: self.store_root()`, `failed_capability: self.failed_capability()`, and `recovery_action: self.recovery_action()`, then delegates to `PlatformPathsError::from_member_source` with `disposition: self.disposition()` and `source: Box::new(self)` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   Dependency: `LINUX_PLATFORM_PATHS_IDENTIFIER` from [`crate::declaration`], `LinuxPlatformPathsError::disposition`, `LinuxPlatformPathsError::failed_capability`, `LinuxPlatformPathsError::recovery_action`, `LinuxPlatformPathsError::store_root`, and `PlatformPathsError::from_member_source`.
//!   Outcome: returns `PlatformPathsError` carrying `execution_key == None`, `principal_form == None`, `member == Some(PlatformPathsIdentifier::Linux)`, authoritative disposition/capability/recovery/store-root metadata, zero unconsumed single-use inputs, and `self` recoverable by shared reference via `PlatformPathsError::downcast_member_source::<LinuxPlatformPathsError>()`.
//!
//! Branches (`Display`, `Debug`, and `std::error::Error` on `LinuxPlatformPathsError` and `LinuxEnvironmentVariableAdmissionError`):
//! - `BRANCH-SECRET-SAFE-DISPLAY-AND-SOURCE`: Condition: any variant of `LinuxPlatformPathsError` or `LinuxEnvironmentVariableAdmissionError` is formatted via `Display` or `Debug`, or queried via `std::error::Error::source`.
//!   Decision: renders canonical identifier spellings (`name()` / `env_var_name()`) for `PathSyntaxKind`, `HostArchitectureIdentifier`, `PrincipalPermissionScope`, `StoreRootKind`, `PlatformPathsTransientFailureClass`, `LinuxEnvironmentVariable`, `PlatformPathsFailedCapability`, and `PlatformPathsRecoveryAction` plus bounded integer limits without exposing raw host paths, raw environment-variable values, or insecure bypass suggestions (`XA-04`), and returns `None` from `std::error::Error::source`.
//!   Dependency: `PathSyntaxKind::name`, `HostArchitectureIdentifier::name`, `PrincipalPermissionScope::name`, `StoreRootKind::name`, `PlatformPathsTransientFailureClass::name`, `LinuxEnvironmentVariable::env_var_name`, `PlatformPathsFailedCapability::name`, and `PlatformPathsRecoveryAction::name`.
//!   Outcome: writes non-empty secret-free, vendor-free `Display` and `Debug` text identifying the failed capability and safe recovery action, and returns `None` from `std::error::Error::source`.

mod interface;

pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_mapping;

use std::fmt;

use platform_paths_port::declaration::{PlatformPathsTransientFailureClass, StoreRootKind};
use platform_paths_port::error::{
    MemberSourceErrorParams, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
};

use crate::declaration::LINUX_PLATFORM_PATHS_IDENTIFIER;

impl LinuxEnvironmentVariable {
    /// Complete closed set of Linux environment variables in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=7_u8`).
    pub const ALL: [Self; 7] = [
        Self::Home,
        Self::XdgConfigHome,
        Self::XdgDataHome,
        Self::XdgCacheHome,
        Self::XdgStateHome,
        Self::XdgRuntimeDir,
        Self::Tmpdir,
    ];

    /// Returns the canonical lowercase snake-case identifier spelling for this Linux environment variable.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Home => "home",
            Self::XdgConfigHome => "xdg_config_home",
            Self::XdgDataHome => "xdg_data_home",
            Self::XdgCacheHome => "xdg_cache_home",
            Self::XdgStateHome => "xdg_state_home",
            Self::XdgRuntimeDir => "xdg_runtime_dir",
            Self::Tmpdir => "tmpdir",
        }
    }

    /// Returns the canonical POSIX uppercase environment-variable spelling for this Linux environment variable.
    #[must_use]
    pub const fn env_var_name(self) -> &'static str {
        match self {
            Self::Home => "HOME",
            Self::XdgConfigHome => "XDG_CONFIG_HOME",
            Self::XdgDataHome => "XDG_DATA_HOME",
            Self::XdgCacheHome => "XDG_CACHE_HOME",
            Self::XdgStateHome => "XDG_STATE_HOME",
            Self::XdgRuntimeDir => "XDG_RUNTIME_DIR",
            Self::Tmpdir => "TMPDIR",
        }
    }

    /// Returns the nonzero wire code (`1_u8..=7_u8`) for this Linux environment variable.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Home => 1_u8,
            Self::XdgConfigHome => 2_u8,
            Self::XdgDataHome => 3_u8,
            Self::XdgCacheHome => 4_u8,
            Self::XdgStateHome => 5_u8,
            Self::XdgRuntimeDir => 6_u8,
            Self::Tmpdir => 7_u8,
        }
    }

    /// Admits a canonical lowercase snake-case Linux environment variable name (`SI-03`, `XA-04`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName`] when `name` matches no canonical [`Self::name`] spelling.
    pub fn try_from_name(name: &str) -> LinuxEnvironmentVariableAdmissionReturn {
        match name {
            "home" => Ok(Self::Home),
            "xdg_config_home" => Ok(Self::XdgConfigHome),
            "xdg_data_home" => Ok(Self::XdgDataHome),
            "xdg_cache_home" => Ok(Self::XdgCacheHome),
            "xdg_state_home" => Ok(Self::XdgStateHome),
            "xdg_runtime_dir" => Ok(Self::XdgRuntimeDir),
            "tmpdir" => Ok(Self::Tmpdir),
            _ => Err(LinuxEnvironmentVariableAdmissionError::UnknownEnvironmentVariableName),
        }
    }

    /// Admits a nonzero wire code (`1_u8..=7_u8`) into a [`LinuxEnvironmentVariable`] (`SI-03`, `XA-04`).
    ///
    /// # Errors
    ///
    /// Returns [`LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode`] when `wire_code` is `0_u8` or exceeds `7_u8`.
    pub fn try_from_wire_code(wire_code: u8) -> LinuxEnvironmentVariableAdmissionReturn {
        match wire_code {
            1_u8 => Ok(Self::Home),
            2_u8 => Ok(Self::XdgConfigHome),
            3_u8 => Ok(Self::XdgDataHome),
            4_u8 => Ok(Self::XdgCacheHome),
            5_u8 => Ok(Self::XdgStateHome),
            6_u8 => Ok(Self::XdgRuntimeDir),
            7_u8 => Ok(Self::Tmpdir),
            _ => Err(LinuxEnvironmentVariableAdmissionError::OutOfRangeWireCode { wire_code }),
        }
    }
}

impl TryFrom<&str> for LinuxEnvironmentVariable {
    type Error = LinuxEnvironmentVariableAdmissionError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for LinuxEnvironmentVariable {
    type Error = LinuxEnvironmentVariableAdmissionError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::try_from_wire_code(value)
    }
}

impl fmt::Display for LinuxEnvironmentVariableAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownEnvironmentVariableName => {
                f.write_str("unknown linux environment variable name")
            }
            Self::OutOfRangeWireCode { wire_code } => write!(
                f,
                "linux environment variable wire code {wire_code} is out of range (expected 1..=7)"
            ),
        }
    }
}

impl std::error::Error for LinuxEnvironmentVariableAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

impl LinuxPlatformPathsError {
    /// Returns the concrete-independent [`PlatformPathsDisposition`] for this Linux error (strictly `ValueRefusal` or `PreEffectFailure`).
    #[must_use]
    pub const fn disposition(&self) -> PlatformPathsDisposition {
        match self {
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::InvalidEnvironmentVariableEncoding { .. }
            | Self::RelativeOrNonCanonicalPath { .. }
            | Self::PathExceedsByteLimit { .. }
            | Self::CoincidentStoreRoots { .. }
            | Self::PrincipalPermissionBoundaryViolation { .. } => {
                PlatformPathsDisposition::ValueRefusal
            }
            Self::MissingRequiredEnvironmentVariable { .. }
            | Self::TransientOsLookupFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => PlatformPathsDisposition::PreEffectFailure,
        }
    }

    /// Returns the concrete-independent [`PlatformPathsFailedCapability`] for this Linux error.
    #[must_use]
    pub const fn failed_capability(&self) -> PlatformPathsFailedCapability {
        match self {
            Self::UnsupportedPathSyntax { .. } | Self::UnsupportedHostArchitecture { .. } => {
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
            }
            Self::MissingRequiredEnvironmentVariable { .. }
            | Self::TransientOsLookupFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
            }
            Self::InvalidEnvironmentVariableEncoding { .. }
            | Self::RelativeOrNonCanonicalPath { .. }
            | Self::PathExceedsByteLimit { .. }
            | Self::CoincidentStoreRoots { .. } => {
                PlatformPathsFailedCapability::StoreRootDirectoryLayout
            }
            Self::PrincipalPermissionBoundaryViolation { .. } => {
                PlatformPathsFailedCapability::HolderPrincipalScope
            }
        }
    }

    /// Returns the safe [`PlatformPathsRecoveryAction`] for this Linux error.
    #[must_use]
    pub const fn recovery_action(&self) -> PlatformPathsRecoveryAction {
        match self {
            Self::UnsupportedPathSyntax { .. } | Self::UnsupportedHostArchitecture { .. } => {
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember
            }
            Self::MissingRequiredEnvironmentVariable { .. }
            | Self::TransientOsLookupFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
            }
            Self::InvalidEnvironmentVariableEncoding { .. }
            | Self::RelativeOrNonCanonicalPath { .. }
            | Self::PathExceedsByteLimit { .. }
            | Self::CoincidentStoreRoots { .. } => {
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
            }
            Self::PrincipalPermissionBoundaryViolation { .. } => {
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
            }
        }
    }

    /// Returns the [`PlatformPathsTransientFailureClass`] when this error is a [`Self::TransientOsLookupFailure`], or `None` otherwise.
    #[must_use]
    pub const fn transient_class(&self) -> Option<PlatformPathsTransientFailureClass> {
        match self {
            Self::TransientOsLookupFailure {
                transient_class, ..
            } => Some(*transient_class),
            Self::UnsupportedPathSyntax { .. }
            | Self::UnsupportedHostArchitecture { .. }
            | Self::MissingRequiredEnvironmentVariable { .. }
            | Self::InvalidEnvironmentVariableEncoding { .. }
            | Self::RelativeOrNonCanonicalPath { .. }
            | Self::PathExceedsByteLimit { .. }
            | Self::CoincidentStoreRoots { .. }
            | Self::PrincipalPermissionBoundaryViolation { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
        }
    }

    /// Returns the attributed `ST-02` [`StoreRootKind`] for this Linux error, or `None` when not attributed to a specific store root.
    #[must_use]
    pub const fn store_root(&self) -> Option<StoreRootKind> {
        match self {
            Self::UnsupportedPathSyntax { .. } | Self::UnsupportedHostArchitecture { .. } => None,
            Self::MissingRequiredEnvironmentVariable { store_root, .. }
            | Self::InvalidEnvironmentVariableEncoding { store_root, .. }
            | Self::RelativeOrNonCanonicalPath { store_root }
            | Self::PathExceedsByteLimit { store_root, .. }
            | Self::PrincipalPermissionBoundaryViolation { store_root, .. } => Some(*store_root),
            Self::CoincidentStoreRoots { first_root, .. } => Some(*first_root),
            Self::TransientOsLookupFailure { store_root, .. }
            | Self::DiscoveryDeadlineExceeded { store_root, .. } => *store_root,
        }
    }

    /// Consumes this Linux member error and wraps it unchanged into [`PlatformPathsError`] with Linux member attribution (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub fn into_platform_paths_error(
        self,
        params: LinuxPlatformPathsErrorMappingParams,
    ) -> PlatformPathsError {
        let context = match params.base_context {
            Some(base_context) => PlatformPathsFailureContext {
                execution_key: base_context.execution_key,
                member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                principal_form: base_context.principal_form,
                store_root: self.store_root().or(base_context.store_root),
                failed_capability: self.failed_capability(),
                recovery_action: self.recovery_action(),
            },
            None => PlatformPathsFailureContext {
                execution_key: None,
                member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER),
                principal_form: None,
                store_root: self.store_root(),
                failed_capability: self.failed_capability(),
                recovery_action: self.recovery_action(),
            },
        };
        PlatformPathsError::from_member_source(MemberSourceErrorParams {
            disposition: self.disposition(),
            context,
            source: Box::new(self),
        })
    }
}

impl fmt::Display for LinuxPlatformPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let capability = self.failed_capability().name();
        let recovery = self.recovery_action().name();
        match self {
            Self::UnsupportedPathSyntax { requested_syntax } => write!(
                f,
                "linux platform paths rejected unsupported path syntax {} (capability={capability}, recovery={recovery})",
                requested_syntax.name()
            ),
            Self::UnsupportedHostArchitecture {
                requested_architecture,
            } => write!(
                f,
                "linux platform paths rejected unsupported host architecture {} (capability={capability}, recovery={recovery})",
                requested_architecture.name()
            ),
            Self::MissingRequiredEnvironmentVariable {
                variable,
                permission_scope,
                store_root,
            } => write!(
                f,
                "linux platform paths missing required environment variable {} for store_root={} scope={} (capability={capability}, recovery={recovery})",
                variable.env_var_name(),
                store_root.name(),
                permission_scope.name()
            ),
            Self::InvalidEnvironmentVariableEncoding {
                variable,
                store_root,
            } => write!(
                f,
                "linux platform paths refused invalid encoding in environment variable {} for store_root={} (capability={capability}, recovery={recovery})",
                variable.env_var_name(),
                store_root.name()
            ),
            Self::RelativeOrNonCanonicalPath { store_root } => write!(
                f,
                "linux platform paths refused relative or non-canonical path for store_root={} (capability={capability}, recovery={recovery})",
                store_root.name()
            ),
            Self::PathExceedsByteLimit {
                store_root,
                actual_bytes,
                max_allowed_bytes,
            } => write!(
                f,
                "linux platform paths refused path exceeding byte limit for store_root={} ({actual_bytes} > {max_allowed_bytes}; capability={capability}, recovery={recovery})",
                store_root.name()
            ),
            Self::CoincidentStoreRoots {
                first_root,
                second_root,
            } => write!(
                f,
                "linux platform paths refused coincident store roots {} and {} (capability={capability}, recovery={recovery})",
                first_root.name(),
                second_root.name()
            ),
            Self::PrincipalPermissionBoundaryViolation {
                store_root,
                permission_scope,
            } => write!(
                f,
                "linux platform paths refused principal permission boundary violation for store_root={} scope={} (capability={capability}, recovery={recovery})",
                store_root.name(),
                permission_scope.name()
            ),
            Self::TransientOsLookupFailure {
                transient_class,
                store_root,
                attempts_exhausted,
            } => match store_root {
                Some(root) => write!(
                    f,
                    "linux platform paths transient OS lookup failure {} after {attempts_exhausted} attempts for store_root={} (capability={capability}, recovery={recovery})",
                    transient_class.name(),
                    root.name()
                ),
                None => write!(
                    f,
                    "linux platform paths transient OS lookup failure {} after {attempts_exhausted} attempts (capability={capability}, recovery={recovery})",
                    transient_class.name()
                ),
            },
            Self::DiscoveryDeadlineExceeded {
                deadline_millis,
                store_root,
            } => match store_root {
                Some(root) => write!(
                    f,
                    "linux platform paths discovery deadline exceeded ({deadline_millis} ms) for store_root={} (capability={capability}, recovery={recovery})",
                    root.name()
                ),
                None => write!(
                    f,
                    "linux platform paths discovery deadline exceeded ({deadline_millis} ms; capability={capability}, recovery={recovery})"
                ),
            },
        }
    }
}

impl std::error::Error for LinuxPlatformPathsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}
