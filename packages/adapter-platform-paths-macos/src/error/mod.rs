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
