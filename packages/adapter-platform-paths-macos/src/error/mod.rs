//! Thread-safe uniquely owned `MacosPlatformPathsError` confining macOS directory and environment errors locally and mapping into `PlatformPathsError` over [`crate::declaration`], [`platform_paths_port::declaration`], [`platform_paths_port::error`], and [`platform_paths_port::port`].
//!
//! This adapter error folder owns the vendor-free, secret-free member error surface for `PlatformPathsIdentifier::Macos` (`SI-03`, `SI-05`, `ST-02`, `XA-04`) with zero leaked OS or vendor error types (`std::io::Error`, CoreFoundation, or libc types never cross the folder boundary), zero `Arc`/`Rc` handles, zero production `Default` implementations, zero `tracing` calls, and zero `unsafe`:
//! - Upstream cross-reference invariants and rationale:
//!   - Member attribution and expected path syntax bind to `MACOS_PLATFORM_PATHS_MEMBER` (`PlatformPathsIdentifier::Macos`) and `MACOS_PLATFORM_PATHS_SYNTAX` (`PathSyntaxKind::PosixAbsolute`) from [`crate::declaration`] so macOS error diagnostics and family-error conversions never hardcode duplicate member identifiers or path-syntax literals (`SI-03`, `ST-02`).
//!   - Host architecture, path syntax, principal permission scope, store-root kind, path-byte ceiling, transient failure class, and declaration errors come from [`platform_paths_port::declaration`] so closed-set identifiers are never held or compared as text (`SI-03`, `SI-05`, `ST-02`).
//!   - Family-error dispositions, failure contexts, capabilities, safe recovery actions, and `PlatformPathsError::from_member_source` come from [`platform_paths_port::error`]; because `platform-paths-port` is a non-irreversible read-only host-boundary family with multi-use inputs and zero single-use custody, member errors map strictly to `ValueRefusal` or `PreEffectFailure` with empty single-use recovery (`XA-04`).
//!   - Propagated product encoding, receipt-decode, layout, non-coincidence, and execution-scope errors come from `PlatformPathsPortProductError` and `ProductErrorToFamilyErrorParams` in [`platform_paths_port::port`], allowing `into_platform_paths_error` to carry `execution_key` and `principal_form` context while delegating `PortProduct` conversions directly to `PlatformPathsPortProductError::into_platform_paths_error` so outer slot-form mismatches preserve `PlatformPathsRefusalDetail::ReceiptFormRefusal` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//!
//! Architectural surface and owned types:
//! - Closed-set macOS directory source identifier `MacosDirectorySourceKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), declaring `ALL: [Self; 6]` in strictly ascending derived `Ord` and nonzero `wire_code` (`1_u8..=6_u8`; `0_u8` reserved so zero-initialized bytes never alias a valid source), total lowercase snake-case `const fn name(self) -> &'static str`, and total `const fn wire_code(self) -> u8`:
//!   - `HomeEnvironment` (`"home_environment"`, `1_u8`) — `HOME` environment lookup for ordinary-user macOS Library roots.
//!   - `ApplicationSupportDirectory` (`"application_support_directory"`, `2_u8`) — macOS Application Support directory backing durable config, plaintext CAS, ciphertext, and job store roots.
//!   - `CachesDirectory` (`"caches_directory"`, `3_u8`) — macOS Caches directory backing repointable cache and ephemeral store roots.
//!   - `LogsDirectory` (`"logs_directory"`, `4_u8`) — macOS Logs directory backing `StoreRootKind::LogsAndMetrics`.
//!   - `TemporaryDirectory` (`"temporary_directory"`, `5_u8`) — macOS per-user or service temporary directory backing `StoreRootKind::Temporary`.
//!   - `ServicePrincipalRootDirectory` (`"service_principal_root_directory"`, `6_u8`) — macOS local-service root directory backing `PrincipalPermissionScope::ServicePrincipalExclusive`.
//! - Thread-safe, uniquely owned, vendor-free, secret-free member error `MacosPlatformPathsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, implementing `From<PlatformPathsDeclarationError>` and `From<PlatformPathsPortProductError>`):
//!   - Host and syntax selection refusal variants (`SI-03`, `ST-02`):
//!     - `UnsupportedHostOperatingSystem` — runtime host operating system is not macOS.
//!     - `UnsupportedHostArchitecture { architecture: HostArchitectureIdentifier }` — requested or detected host CPU architecture is outside macOS supported architectures.
//!     - `UnsupportedPathSyntax { actual_syntax: PathSyntaxKind }` — requested path syntax differs from `MACOS_PLATFORM_PATHS_SYNTAX` (`PathSyntaxKind::PosixAbsolute`).
//!   - Principal-scope and store-root layout refusal variants (`SI-05`, `ST-02`):
//!     - `NonExclusivePermissionScope { store_root: StoreRootKind, permission_scope: PrincipalPermissionScope }` — resolved macOS store-root directory cannot satisfy exclusive access for `permission_scope`.
//!     - `StoreRootPathExceedsLimit { store_root: StoreRootKind, actual_bytes: usize, max_path_bytes: StoreRootPathByteLimit }` — resolved macOS store-root path byte length exceeds the admitted `StoreRootPathByteLimit`.
//!     - `CoincidingStoreRoots { left_root: StoreRootKind, right_root: StoreRootKind }` — two of the six macOS `ST-02` store roots coincide or nest as ancestor and descendant.
//!   - Host directory-discovery pre-effect failure variants (`SI-03`, `SI-05`, `XA-04`):
//!     - `MissingMacosBaseDirectory { source: MacosDirectorySourceKind, permission_scope: PrincipalPermissionScope }` — required macOS environment or system base directory is absent or unresolvable for `permission_scope`.
//!     - `TransientOsDiscoveryFailure { source: MacosDirectorySourceKind, failure_class: PlatformPathsTransientFailureClass, attempts_made: u8 }` — transient macOS lookup or directory API failure persisted after bounded retry attempts.
//!     - `DiscoveryDeadlineExceeded { source: MacosDirectorySourceKind, deadline_millis: u64 }` — macOS directory discovery exceeded the admitted per-call deadline ceiling.
//!   - Propagated family-port error variants (`SI-03`, `SI-05`, `ST-02`, `XA-04`):
//!     - `Declaration(PlatformPathsDeclarationError)` — propagated declaration validation refusal from [`platform_paths_port::declaration`].
//!     - `PortProduct(PlatformPathsPortProductError)` — propagated product, receipt-decode, non-coincidence, or execution-scope refusal from [`platform_paths_port::port`].
//! - Classification, inspection, and family-error conversion methods on `MacosPlatformPathsError`:
//!   - `const fn disposition(&self) -> PlatformPathsDisposition`
//!   - `const fn failed_capability(&self) -> PlatformPathsFailedCapability`
//!   - `const fn recovery_action(&self) -> PlatformPathsRecoveryAction`
//!   - `const fn store_root(&self) -> Option<StoreRootKind>`
//!   - `const fn is_retryable(&self) -> bool`
//!   - `const fn transient_failure_class(&self) -> Option<PlatformPathsTransientFailureClass>`
//!   - `fn into_platform_paths_error(self, params: ProductErrorToFamilyErrorParams) -> PlatformPathsError`
//! - Both `MacosDirectorySourceKind` and `MacosPlatformPathsError` are closed enums constructed directly with zero enum builders; tests supply `ProductErrorToFamilyErrorParams` via `build_product_error_to_family_error_params` from [`platform_paths_port::port`].
//!
//! Branches (`MacosDirectorySourceKind` `ALL`, `Ord`, `name`, and `wire_code`):
//! - `BRANCH-MACOS-SOURCE-CLOSED-SET-ORDER`: Condition: `MacosDirectorySourceKind::ALL` is inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every variant in strictly ascending `ALL` and `wire_code` order (`1_u8..=6_u8`).
//!   Dependency: `Ord::cmp` and `MacosDirectorySourceKind::wire_code`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero wire codes.
//! - `BRANCH-MACOS-SOURCE-SPELLING-AND-WIRE-CODE`: Condition: `self` is any closed variant of `MacosDirectorySourceKind`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code in `1_u8..=6_u8`.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `name()` and nonzero `wire_code()`.
//!
//! Branches (`MacosPlatformPathsError::disposition`, `failed_capability`, `recovery_action`, `store_root`, `is_retryable`, and `transient_failure_class`):
//! - `BRANCH-CLASSIFY-HOST-AND-SYNTAX-REFUSAL`: Condition: `self` is `UnsupportedHostOperatingSystem`, `UnsupportedHostArchitecture`, or `UnsupportedPathSyntax`.
//!   Decision: exhaustive `match` classifies host and path-syntax mismatches as pre-effect value refusals under adapter selection with no single-root attribution and no retry eligibility (`SI-03`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::AdapterSelectionAndHostDetection`, `PlatformPathsRecoveryAction::SelectSupportedPlatformMember`, `store_root() == None`, `is_retryable() == false`, and `transient_failure_class() == None`.
//! - `BRANCH-CLASSIFY-PERMISSION-SCOPE-REFUSAL`: Condition: `self` is `NonExclusivePermissionScope { store_root, .. }`.
//!   Decision: exhaustive `match` classifies non-exclusive macOS directory permissions as a holder-principal scope value refusal attributed to `store_root` with no retry eligibility (`SI-05`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::HolderPrincipalScope`, `PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions`, `store_root() == Some(store_root)`, `is_retryable() == false`, and `transient_failure_class() == None`.
//! - `BRANCH-CLASSIFY-LAYOUT-AND-DECLARATION-REFUSAL`: Condition: `self` is `StoreRootPathExceedsLimit { store_root, .. }`, `CoincidingStoreRoots { left_root, .. }`, or `Declaration(declaration_error)`.
//!   Decision: exhaustive `match` classifies path-limit, root-coincidence, and declaration refusals as store-root layout value refusals, extracting `Some(store_root)` from `StoreRootPathExceedsLimit`, `Some(left_root)` from `CoincidingStoreRoots`, and root-carrying `PlatformPathsDeclarationError` variants (`MissingStoreRootDescriptor`, `StoreRootDescriptorKindMismatch`, `InconsistentStoreRootSlotSpec`), or `None` otherwise (`ST-02`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::StoreRootDirectoryLayout`, `PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots`, exact `Option<StoreRootKind>`, `is_retryable() == false`, and `transient_failure_class() == None`.
//! - `BRANCH-CLASSIFY-PRE-EFFECT-OS-DISCOVERY-FAILURE`: Condition: `self` is `MissingMacosBaseDirectory`, `TransientOsDiscoveryFailure { failure_class, .. }`, or `DiscoveryDeadlineExceeded`.
//!   Decision: exhaustive `match` classifies macOS environment/directory absence, transient OS lookup failure, and deadline exhaustion as `PreEffectFailure` under the OS directory-discovery boundary, marking `TransientOsDiscoveryFailure` alone as retryable with `Some(failure_class)` and leaving `MissingMacosBaseDirectory` and `DiscoveryDeadlineExceeded` non-retryable (`SI-03`, `XA-04`).
//!   Dependency: none.
//!   Outcome: returns `PlatformPathsDisposition::PreEffectFailure`, `PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary`, `PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair`, `store_root() == None`, `is_retryable() == true` with `Some(failure_class)` only on `TransientOsDiscoveryFailure`, and `false` with `None` otherwise.
//! - `BRANCH-CLASSIFY-PORT-PRODUCT-REFUSAL`: Condition: `self` is `PortProduct(product_error)`.
//!   Decision: exhaustive `match` over `product_error` matches `PlatformPathsPortProductError::into_platform_paths_error`, classifying `HolderPrincipalSlotFormMismatch`, `DeploymentIdentity(_)`, and `EncodedStoreRootPrincipalFormMismatch` under `HolderPrincipalScope` / `VerifyHolderPrincipalPermissions`, `UnadmittedExecutionScope` and `IdempotencyPrimitive(_)` under `ExecutionIdempotencyGuard` / `InspectExecutionStateWithFreshKey`, `HostTargetFormMismatch`, `InvalidHostTargetEncodingLength`, and `EncodedHostTargetDescriptorMismatch` under `AdapterSelectionAndHostDetection` / `SelectSupportedPlatformMember`, and all remaining variants under `StoreRootDirectoryLayout` / `ConfigureDistinctBoundedStoreRoots`, extracting `Some(store_root)` from store-root-carrying variants including root-carrying `Declaration(_)` (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   Dependency: `StoreRootFormDescriptor::store_root_kind` from [`platform_paths_port::declaration`].
//!   Outcome: returns `PlatformPathsDisposition::ValueRefusal`, the matching `PlatformPathsFailedCapability`, `PlatformPathsRecoveryAction`, and `Option<StoreRootKind>`, `is_retryable() == false`, and `transient_failure_class() == None`.
//!
//! Branches (`From<PlatformPathsDeclarationError>` and `From<PlatformPathsPortProductError>` on `MacosPlatformPathsError`):
//! - `BRANCH-FROM-UPSTREAM-ERRORS`: Condition: a `PlatformPathsDeclarationError` or `PlatformPathsPortProductError` is converted via `From::from`.
//!   Decision: wraps the upstream error unchanged in `MacosPlatformPathsError::Declaration` or `MacosPlatformPathsError::PortProduct`.
//!   Dependency: none.
//!   Outcome: returns `MacosPlatformPathsError::Declaration(error)` or `MacosPlatformPathsError::PortProduct(error)` preserving equality and `std::error::Error::source`.
//!
//! Branches (`MacosPlatformPathsError::into_platform_paths_error`):
//! - `BRANCH-INTO-FAMILY-ERROR-PORT-PRODUCT`: Condition: `self` is `MacosPlatformPathsError::PortProduct(product_error)` with any `ProductErrorToFamilyErrorParams`.
//!   Decision: normalizes `member` to `Some(MACOS_PLATFORM_PATHS_MEMBER)` while preserving `params.execution_key` and `params.principal_form`, and delegates directly to `PlatformPathsPortProductError::into_platform_paths_error` so outer slot-form mismatches become `PlatformPathsRefusalDetail::ReceiptFormRefusal` under `ValueRefusal` and all other product errors stay recoverable via `downcast_member_source::<PlatformPathsPortProductError>()`.
//!   Dependency: `MACOS_PLATFORM_PATHS_MEMBER` from [`crate::declaration`] and `PlatformPathsPortProductError::into_platform_paths_error` from [`platform_paths_port::port`].
//!   Outcome: returns `PlatformPathsError` carrying `context().member == Some(PlatformPathsIdentifier::Macos)` and the exact `PlatformPathsPortProductError` refusal detail or opaque member source.
//! - `BRANCH-INTO-FAMILY-ERROR-MEMBER-SOURCE`: Condition: `self` is any non-`PortProduct` variant of `MacosPlatformPathsError` (`UnsupportedHostOperatingSystem`, `UnsupportedHostArchitecture`, `UnsupportedPathSyntax`, `NonExclusivePermissionScope`, `StoreRootPathExceedsLimit`, `CoincidingStoreRoots`, `MissingMacosBaseDirectory`, `TransientOsDiscoveryFailure`, `DiscoveryDeadlineExceeded`, or `Declaration`) with any `ProductErrorToFamilyErrorParams`.
//!   Decision: captures `self.disposition()`, `self.store_root()`, `self.failed_capability()`, and `self.recovery_action()`, builds `PlatformPathsFailureContext` with `execution_key: params.execution_key`, `member: Some(MACOS_PLATFORM_PATHS_MEMBER)`, and `principal_form: params.principal_form`, and wraps `Box::new(self)` via `PlatformPathsError::from_member_source`.
//!   Dependency: `MACOS_PLATFORM_PATHS_MEMBER` from [`crate::declaration`] and `PlatformPathsError::from_member_source` from [`platform_paths_port::error`].
//!   Outcome: returns `PlatformPathsError` carrying `disposition`, `context` with `member == Some(PlatformPathsIdentifier::Macos)`, zero unconsumed single-use inputs, and `&MacosPlatformPathsError` recoverable via `PlatformPathsError::downcast_member_source::<MacosPlatformPathsError>()`.
//!
//! Branches (`Display` and `std::error::Error::source` on `MacosPlatformPathsError`):
//! - `BRANCH-DISPLAY-SECRET-FREE-AND-SOURCE`: Condition: any variant of `MacosPlatformPathsError` is formatted via `std::fmt::Display` and queried via `std::error::Error::source`.
//!   Decision: `Display` writes secret-free, vendor-free diagnostics naming `MACOS_PLATFORM_PATHS_MEMBER.name()`, `self.failed_capability().name()`, `self.recovery_action().name()`, and canonical closed-set `name()` spellings plus numeric bounds without exposing raw filesystem paths, environment values, secret bytes, or insecure bypasses (`XA-04`); `Error::source` returns `Some(inner)` for `Declaration(inner)` and `PortProduct(inner)` and `None` for all leaf macOS variants.
//!   Dependency: `MACOS_PLATFORM_PATHS_MEMBER`, `PlatformPathsIdentifier::name`, `PlatformPathsFailedCapability::name`, `PlatformPathsRecoveryAction::name`, `MacosDirectorySourceKind::name`, `HostArchitectureIdentifier::name`, `PathSyntaxKind::name`, `PrincipalPermissionScope::name`, `StoreRootKind::name`, `PlatformPathsTransientFailureClass::name`, and `StoreRootPathByteLimit::as_u16`.
//!   Outcome: writes non-empty secret-free `Display` output naming the failed capability and safe recovery action, and returns `Some` from `Error::source` solely on `Declaration` and `PortProduct`.

mod interface;

pub use interface::{MacosDirectorySourceKind, MacosPlatformPathsError};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conversion_and_fmt;

use platform_paths_port::declaration::{
    PlatformPathsDeclarationError, PlatformPathsTransientFailureClass, StoreRootKind,
};
use platform_paths_port::error::{
    BorrowedStdError, MemberSourceErrorParams, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsFailedCapability, PlatformPathsFailureContext, PlatformPathsRecoveryAction,
};
use platform_paths_port::port::{PlatformPathsPortProductError, ProductErrorToFamilyErrorParams};

use crate::declaration::{MACOS_PLATFORM_PATHS_MEMBER, MACOS_PLATFORM_PATHS_SYNTAX};

impl MacosDirectorySourceKind {
    /// Closed set of all macOS directory sources in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=6_u8`).
    pub const ALL: [Self; 6] = [
        Self::HomeEnvironment,
        Self::ApplicationSupportDirectory,
        Self::CachesDirectory,
        Self::LogsDirectory,
        Self::TemporaryDirectory,
        Self::ServicePrincipalRootDirectory,
    ];

    /// Canonical lowercase snake-case identifier spelling for diagnostics and structured metadata.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::HomeEnvironment => "home_environment",
            Self::ApplicationSupportDirectory => "application_support_directory",
            Self::CachesDirectory => "caches_directory",
            Self::LogsDirectory => "logs_directory",
            Self::TemporaryDirectory => "temporary_directory",
            Self::ServicePrincipalRootDirectory => "service_principal_root_directory",
        }
    }

    /// Distinct nonzero wire code (`1_u8..=6_u8`; `0_u8` reserved) ascending identically with [`Self::ALL`].
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::HomeEnvironment => 1_u8,
            Self::ApplicationSupportDirectory => 2_u8,
            Self::CachesDirectory => 3_u8,
            Self::LogsDirectory => 4_u8,
            Self::TemporaryDirectory => 5_u8,
            Self::ServicePrincipalRootDirectory => 6_u8,
        }
    }
}

const fn declaration_error_store_root(
    error: &PlatformPathsDeclarationError,
) -> Option<StoreRootKind> {
    match error {
        PlatformPathsDeclarationError::MissingStoreRootDescriptor { missing_root } => {
            Some(*missing_root)
        }
        PlatformPathsDeclarationError::StoreRootDescriptorKindMismatch { slot, .. }
        | PlatformPathsDeclarationError::InconsistentStoreRootSlotSpec { slot } => Some(*slot),
        PlatformPathsDeclarationError::UnknownIdentifierName { .. }
        | PlatformPathsDeclarationError::UnknownWireCode { .. }
        | PlatformPathsDeclarationError::PathBytesOutOfBounds { .. }
        | PlatformPathsDeclarationError::IncompleteOutputFieldInheritance
        | PlatformPathsDeclarationError::DeadlineMillisOutOfBounds { .. }
        | PlatformPathsDeclarationError::RetryAttemptsExceedMaximum { .. }
        | PlatformPathsDeclarationError::RetryConfigInconsistentWithZeroAttempts
        | PlatformPathsDeclarationError::RetryBackoffMillisOutOfBounds { .. }
        | PlatformPathsDeclarationError::EmptyRetryableTransientFailures
        | PlatformPathsDeclarationError::EmptyAcceptedPrincipalForms
        | PlatformPathsDeclarationError::EmptySupportedArchitectures
        | PlatformPathsDeclarationError::EmptySupportedPermissionScopes
        | PlatformPathsDeclarationError::IncompleteRequiredSlotRelations { .. }
        | PlatformPathsDeclarationError::EmptyAdmittedExecutionScopes
        | PlatformPathsDeclarationError::NonCrashSafeReadOnlyDeclaration
        | PlatformPathsDeclarationError::PostAdmissionRefusalMustBeDeclared
        | PlatformPathsDeclarationError::PostEffectRefusalImpossibleForReadOnlyPort
        | PlatformPathsDeclarationError::InnerFamilySelectionForbiddenOnLeafAdapter => None,
    }
}

struct PortProductClassification {
    capability: PlatformPathsFailedCapability,
    recovery: PlatformPathsRecoveryAction,
}

const fn port_product_classification(
    error: &PlatformPathsPortProductError,
) -> PortProductClassification {
    match error {
        PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch { .. }
        | PlatformPathsPortProductError::DeploymentIdentity(_)
        | PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch { .. } => {
            PortProductClassification {
                capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                recovery: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            }
        }
        PlatformPathsPortProductError::UnadmittedExecutionScope { .. }
        | PlatformPathsPortProductError::IdempotencyPrimitive(_) => PortProductClassification {
            capability: PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
            recovery: PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
        },
        PlatformPathsPortProductError::HostTargetFormMismatch { .. }
        | PlatformPathsPortProductError::InvalidHostTargetEncodingLength { .. }
        | PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch { .. } => {
            PortProductClassification {
                capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                recovery: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            }
        }
        PlatformPathsPortProductError::Declaration(_)
        | PlatformPathsPortProductError::SecretWrapper(_)
        | PlatformPathsPortProductError::UnrecognizedIdentifierName { .. }
        | PlatformPathsPortProductError::OutOfRangeWireCode { .. }
        | PlatformPathsPortProductError::EmptyProductEncoding
        | PlatformPathsPortProductError::ProductEncodingExceedsMaximum { .. }
        | PlatformPathsPortProductError::UnsupportedProductEncodingVersion { .. }
        | PlatformPathsPortProductError::DigestContextExceedsMaximum { .. }
        | PlatformPathsPortProductError::DigestTranscriptLengthOverflow { .. }
        | PlatformPathsPortProductError::StoreRootFormMismatch { .. }
        | PlatformPathsPortProductError::TruncatedStoreRootHeader { .. }
        | PlatformPathsPortProductError::StoreRootPayloadLengthMismatch { .. }
        | PlatformPathsPortProductError::InvalidStoreRootUtf8 { .. }
        | PlatformPathsPortProductError::EmptyStoreRootPath { .. }
        | PlatformPathsPortProductError::StoreRootPathExceedsByteLimit { .. }
        | PlatformPathsPortProductError::InvalidStoreRootPathSyntax { .. }
        | PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch { .. }
        | PlatformPathsPortProductError::MissingDiscoveredStoreRoot { .. }
        | PlatformPathsPortProductError::DiscoveredOutputFormsMismatch
        | PlatformPathsPortProductError::CoincidingStoreRootDirectories { .. } => {
            PortProductClassification {
                capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                recovery: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            }
        }
    }
}

const fn port_product_store_root(error: &PlatformPathsPortProductError) -> Option<StoreRootKind> {
    match error {
        PlatformPathsPortProductError::Declaration(declaration_error) => {
            declaration_error_store_root(declaration_error)
        }
        PlatformPathsPortProductError::StoreRootFormMismatch { expected_form, .. }
        | PlatformPathsPortProductError::EncodedStoreRootDescriptorMismatch {
            expected_form, ..
        } => Some(expected_form.store_root_kind()),
        PlatformPathsPortProductError::InvalidStoreRootUtf8 { store_root_kind }
        | PlatformPathsPortProductError::EmptyStoreRootPath { store_root_kind }
        | PlatformPathsPortProductError::StoreRootPathExceedsByteLimit {
            store_root_kind, ..
        }
        | PlatformPathsPortProductError::InvalidStoreRootPathSyntax {
            store_root_kind, ..
        }
        | PlatformPathsPortProductError::EncodedStoreRootPrincipalFormMismatch {
            store_root_kind,
            ..
        } => Some(*store_root_kind),
        PlatformPathsPortProductError::MissingDiscoveredStoreRoot { missing_root } => {
            Some(*missing_root)
        }
        PlatformPathsPortProductError::CoincidingStoreRootDirectories { left_root, .. } => {
            Some(*left_root)
        }
        PlatformPathsPortProductError::DeploymentIdentity(_)
        | PlatformPathsPortProductError::SecretWrapper(_)
        | PlatformPathsPortProductError::IdempotencyPrimitive(_)
        | PlatformPathsPortProductError::UnrecognizedIdentifierName { .. }
        | PlatformPathsPortProductError::OutOfRangeWireCode { .. }
        | PlatformPathsPortProductError::EmptyProductEncoding
        | PlatformPathsPortProductError::ProductEncodingExceedsMaximum { .. }
        | PlatformPathsPortProductError::UnsupportedProductEncodingVersion { .. }
        | PlatformPathsPortProductError::DigestContextExceedsMaximum { .. }
        | PlatformPathsPortProductError::DigestTranscriptLengthOverflow { .. }
        | PlatformPathsPortProductError::HostTargetFormMismatch { .. }
        | PlatformPathsPortProductError::InvalidHostTargetEncodingLength { .. }
        | PlatformPathsPortProductError::EncodedHostTargetDescriptorMismatch { .. }
        | PlatformPathsPortProductError::TruncatedStoreRootHeader { .. }
        | PlatformPathsPortProductError::StoreRootPayloadLengthMismatch { .. }
        | PlatformPathsPortProductError::DiscoveredOutputFormsMismatch
        | PlatformPathsPortProductError::HolderPrincipalSlotFormMismatch { .. }
        | PlatformPathsPortProductError::UnadmittedExecutionScope { .. } => None,
    }
}

impl MacosPlatformPathsError {
    /// Returns the concrete-independent failure disposition (`ValueRefusal` or `PreEffectFailure` only).
    #[must_use]
    pub const fn disposition(&self) -> PlatformPathsDisposition {
        match self {
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::NonExclusivePermissionScope { .. }
            | Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::Declaration(_)
            | Self::PortProduct(_) => PlatformPathsDisposition::ValueRefusal,
            Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => PlatformPathsDisposition::PreEffectFailure,
        }
    }

    /// Returns the failed `platform-paths-port` capability classification (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub const fn failed_capability(&self) -> PlatformPathsFailedCapability {
        match self {
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. } => {
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection
            }
            Self::NonExclusivePermissionScope { .. } => {
                PlatformPathsFailedCapability::HolderPrincipalScope
            }
            Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::Declaration(_) => PlatformPathsFailedCapability::StoreRootDirectoryLayout,
            Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary
            }
            Self::PortProduct(product_error) => {
                port_product_classification(product_error).capability
            }
        }
    }

    /// Returns the safe recovery action classification without suggesting insecure bypasses (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
    #[must_use]
    pub const fn recovery_action(&self) -> PlatformPathsRecoveryAction {
        match self {
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. } => {
                PlatformPathsRecoveryAction::SelectSupportedPlatformMember
            }
            Self::NonExclusivePermissionScope { .. } => {
                PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions
            }
            Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::Declaration(_) => {
                PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots
            }
            Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => {
                PlatformPathsRecoveryAction::RetryDiscoveryOrRunRepair
            }
            Self::PortProduct(product_error) => port_product_classification(product_error).recovery,
        }
    }

    /// Returns the attributed `ST-02` [`StoreRootKind`], if this error targets a specific store root.
    #[must_use]
    pub const fn store_root(&self) -> Option<StoreRootKind> {
        match self {
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
            Self::NonExclusivePermissionScope { store_root, .. }
            | Self::StoreRootPathExceedsLimit { store_root, .. } => Some(*store_root),
            Self::CoincidingStoreRoots { left_root, .. } => Some(*left_root),
            Self::Declaration(declaration_error) => declaration_error_store_root(declaration_error),
            Self::PortProduct(product_error) => port_product_store_root(product_error),
        }
    }

    /// Returns `true` solely when this error is a retryable [`Self::TransientOsDiscoveryFailure`].
    #[must_use]
    pub const fn is_retryable(&self) -> bool {
        match self {
            Self::TransientOsDiscoveryFailure { .. } => true,
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::NonExclusivePermissionScope { .. }
            | Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::MissingMacosBaseDirectory { .. }
            | Self::DiscoveryDeadlineExceeded { .. }
            | Self::Declaration(_)
            | Self::PortProduct(_) => false,
        }
    }

    /// Returns the closed [`PlatformPathsTransientFailureClass`] solely for [`Self::TransientOsDiscoveryFailure`].
    #[must_use]
    pub const fn transient_failure_class(&self) -> Option<PlatformPathsTransientFailureClass> {
        match self {
            Self::TransientOsDiscoveryFailure { failure_class, .. } => Some(*failure_class),
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::NonExclusivePermissionScope { .. }
            | Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::MissingMacosBaseDirectory { .. }
            | Self::DiscoveryDeadlineExceeded { .. }
            | Self::Declaration(_)
            | Self::PortProduct(_) => None,
        }
    }

    /// Converts this macOS member error into [`PlatformPathsError`] with `member == Some(MACOS_PLATFORM_PATHS_MEMBER)` and zero single-use custody.
    #[must_use]
    pub fn into_platform_paths_error(
        self,
        params: ProductErrorToFamilyErrorParams,
    ) -> PlatformPathsError {
        match self {
            Self::PortProduct(product_error) => {
                product_error.into_platform_paths_error(ProductErrorToFamilyErrorParams {
                    execution_key: params.execution_key,
                    member: Some(MACOS_PLATFORM_PATHS_MEMBER),
                    principal_form: params.principal_form,
                })
            }
            member_error @ (Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::NonExclusivePermissionScope { .. }
            | Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. }
            | Self::Declaration(_)) => {
                let disposition = member_error.disposition();
                let context = PlatformPathsFailureContext {
                    execution_key: params.execution_key,
                    member: Some(MACOS_PLATFORM_PATHS_MEMBER),
                    principal_form: params.principal_form,
                    store_root: member_error.store_root(),
                    failed_capability: member_error.failed_capability(),
                    recovery_action: member_error.recovery_action(),
                };
                PlatformPathsError::from_member_source(MemberSourceErrorParams {
                    disposition,
                    context,
                    source: Box::new(member_error),
                })
            }
        }
    }
}

impl From<PlatformPathsDeclarationError> for MacosPlatformPathsError {
    fn from(error: PlatformPathsDeclarationError) -> Self {
        Self::Declaration(error)
    }
}

impl From<PlatformPathsPortProductError> for MacosPlatformPathsError {
    fn from(error: PlatformPathsPortProductError) -> Self {
        Self::PortProduct(error)
    }
}

impl std::fmt::Display for MacosPlatformPathsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let member = MACOS_PLATFORM_PATHS_MEMBER.name();
        let capability = self.failed_capability().name();
        let recovery = self.recovery_action().name();

        match self {
            Self::UnsupportedHostOperatingSystem => write!(
                f,
                "{member} platform-paths refusal ({capability}): host operating system is unsupported; recovery={recovery}"
            ),
            Self::UnsupportedHostArchitecture { architecture } => write!(
                f,
                "{member} platform-paths refusal ({capability}): host architecture {} is unsupported; recovery={recovery}",
                architecture.name()
            ),
            Self::UnsupportedPathSyntax { actual_syntax } => write!(
                f,
                "{member} platform-paths refusal ({capability}): requested path syntax {} differs from expected {}; recovery={recovery}",
                actual_syntax.name(),
                MACOS_PLATFORM_PATHS_SYNTAX.name()
            ),
            Self::NonExclusivePermissionScope {
                store_root,
                permission_scope,
            } => write!(
                f,
                "{member} platform-paths refusal ({capability}): store root {} does not satisfy exclusive permission scope {}; recovery={recovery}",
                store_root.name(),
                permission_scope.name()
            ),
            Self::StoreRootPathExceedsLimit {
                store_root,
                actual_bytes,
                max_path_bytes,
            } => write!(
                f,
                "{member} platform-paths refusal ({capability}): store root {} path length {actual_bytes} bytes exceeds limit {} bytes; recovery={recovery}",
                store_root.name(),
                max_path_bytes.as_u16()
            ),
            Self::CoincidingStoreRoots {
                left_root,
                right_root,
            } => write!(
                f,
                "{member} platform-paths refusal ({capability}): store roots {} and {} coincide or nest; recovery={recovery}",
                left_root.name(),
                right_root.name()
            ),
            Self::MissingMacosBaseDirectory {
                source,
                permission_scope,
            } => write!(
                f,
                "{member} platform-paths discovery failure ({capability}): required base directory source {} is absent for scope {}; recovery={recovery}",
                source.name(),
                permission_scope.name()
            ),
            Self::TransientOsDiscoveryFailure {
                source,
                failure_class,
                attempts_made,
            } => write!(
                f,
                "{member} platform-paths discovery failure ({capability}): transient OS failure {} on source {} persisted after {attempts_made} attempts; recovery={recovery}",
                failure_class.name(),
                source.name()
            ),
            Self::DiscoveryDeadlineExceeded {
                source,
                deadline_millis,
            } => write!(
                f,
                "{member} platform-paths discovery failure ({capability}): discovery on source {} exceeded {deadline_millis}ms deadline; recovery={recovery}",
                source.name()
            ),
            Self::Declaration(declaration_error) => write!(
                f,
                "{member} platform-paths declaration refusal ({capability}): {declaration_error}; recovery={recovery}"
            ),
            Self::PortProduct(product_error) => write!(
                f,
                "{member} platform-paths port product refusal ({capability}): {product_error}; recovery={recovery}"
            ),
        }
    }
}

impl std::error::Error for MacosPlatformPathsError {
    fn source(&self) -> Option<BorrowedStdError<'_>> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::PortProduct(error) => Some(error),
            Self::UnsupportedHostOperatingSystem
            | Self::UnsupportedHostArchitecture { .. }
            | Self::UnsupportedPathSyntax { .. }
            | Self::NonExclusivePermissionScope { .. }
            | Self::StoreRootPathExceedsLimit { .. }
            | Self::CoincidingStoreRoots { .. }
            | Self::MissingMacosBaseDirectory { .. }
            | Self::TransientOsDiscoveryFailure { .. }
            | Self::DiscoveryDeadlineExceeded { .. } => None,
        }
    }
}
