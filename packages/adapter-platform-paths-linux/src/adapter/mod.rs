//! Linux XDG/FHS operating-system process-boundary `IPlatformPathsPort` adapter resolving distinct principal-exclusive store roots across all six `ST-02` directories with secret-free direct `tracing` spans and outcome events (zero measured durations) over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], and [`platform_paths_port::call`].
//!
//! This adapter folder owns `LinuxPlatformPathsAdapter`, implementing the dynamically dispatchable `Send`-future `IPlatformPathsPort` trait from [`platform_paths_port::port`] for `PlatformPathsIdentifier::Linux` with zero production `Default` implementations, zero OS or vendor types (`std::ffi::OsString`, `std::env::VarError`, `std::io::Error`, raw `errno` codes, or raw host paths) on its public surface, zero lock guards held across `.await`, zero measured durations or timers, and zero production edges to sibling concretes, sibling adapters, or inner family ports (`has_inner_family_selections == false`).
//! Verification in `#[cfg(test)]` executes the reusable `platform_paths_port::call` producer and consumer contract runners, the `platform_paths_port::port_substitute` deterministic port-contract runner (`run_platform_paths_port_contract` in `CompleteDeterministic` mode), and direct `tracing` span/event assertions captured exclusively through `telemetry_capture::capture` (declared strictly in `[dev-dependencies]`).
//!
//! Cross-references:
//! - [`crate::settings`]
//! - [`crate::declaration`]
//! - [`crate::error`]
//! - [`boundary_wrappers::idempotency_primitives`]
//! - [`boundary_wrappers::secret_wrapper`]
//! - [`boundary_wrappers::single_use_wrapper`]
//! - [`protocol_products::deployment_identity`]
//! - [`platform_paths_port::declaration`]
//! - [`platform_paths_port::error`]
//! - [`platform_paths_port::port`]
//! - [`platform_paths_port::acceptance`]
//! - [`platform_paths_port::call`]
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero production `Default`, zero OS/vendor types on the public surface, zero measured durations):
//! - Telemetry target and span-name constants (`RO-04`, `RO-05@v2`):
//!   - `LINUX_PLATFORM_PATHS_TELEMETRY_TARGET: &str = "adapter_platform_paths_linux::adapter"` — direct `tracing` target for all spans and structured outcome/bound events emitted by this adapter.
//!   - `LINUX_PLATFORM_PATHS_DISCOVER_SPAN: &str = "platform_paths.discover"` — span name wrapping every `IPlatformPathsPort::discover` invocation, carrying closed-set identifiers (`member`, `execution_scope`, `holder_principal_form`, `path_syntax`, `architecture`, `permission_scope`, `max_path_bytes`) with zero raw host paths, zero environment-variable values, zero secret bytes, and zero duration fields.
//!   - Rationale for zero measured durations: the collector timestamps every span start and event using its own clock, and durations are calculated by readers; this folder never calls `Instant::now`, `.elapsed()`, or any duration timer (`RO-04`, `RO-05@v2`).
//! - Compact principal-slug constants for tight admitted `StoreRootPathByteLimit` ceilings (`MIN_STORE_ROOT_PATH_BYTES = 16`):
//!   - `LINUX_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325` and `LINUX_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3` — deterministic `64`-bit FNV-1a parameters folding `(principal_form.wire_code(), principal_bytes)` via `u64::wrapping_mul` and bitwise XOR/shifts into an `8`-hex-character tag whenever the full Linux XDG/FHS tree exceeds `plan_parameters.max_path_bytes()` (producing `13`-byte canonical POSIX paths `/l<s><8-hex>/<r>` where `<s>` is `u` for `HolderUserExclusive` or `s` for `ServicePrincipalExclusive` and `<r>` is `c`/`p`/`x`/`j`/`l`/`t`, strictly within `MIN_STORE_ROOT_PATH_BYTES = 16` while keeping distinct principals and scopes pairwise non-coincident).
//! - Construction parameters and adapter type:
//!   - `LinuxPlatformPathsAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, zero production `Default`) holding `pub settings: LinuxPlatformPathsSettings` from [`crate::settings`].
//!   - `LinuxPlatformPathsAdapter` (`Send + Sync`, metadata-only `std::fmt::Debug` rendering `declaration` and `settings` without exposing private OS lookup internals, zero production `Default`, implementing `IPlatformPathsPort` from [`platform_paths_port::port`]):
//!     - Holds private `settings: LinuxPlatformPathsSettings` from [`crate::settings`], private `declaration: PlatformPathsMemberDeclaration` derived infallibly via `declare_linux_platform_paths_member` from [`crate::declaration`], and a private host environment-lookup backend (`std::env::var_os` in production, confining `std::ffi::OsString` and `std::env::VarError` strictly inside private implementation modules; deterministic in-memory environment fixtures available solely behind `#[cfg(any(test, feature = "test-support"))]`).
//!     - Rationale for infallible `LinuxPlatformPathsAdapter::from_validated(params: LinuxPlatformPathsAdapterParams) -> LinuxPlatformPathsAdapter`: [`crate::settings`] already validates `schema_version`, `StoreRootPathByteLimit`, `PlatformPathsCallBounds`, and pairwise non-coinciding/non-overlapping `store_root_overrides`, and `declare_linux_platform_paths_member` from [`crate::declaration`] projects `LinuxPlatformPathsSettings` into `PlatformPathsMemberDeclaration` infallibly with zero runtime checks and zero panics.
//!     - Exposes `const fn member(&self) -> PlatformPathsIdentifier` (`PlatformPathsIdentifier::Linux`), `const fn settings(&self) -> &LinuxPlatformPathsSettings`, `const fn declaration(&self) -> &PlatformPathsMemberDeclaration`, `fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort>`, `fn into_registered_member(self) -> PlatformPathsRegisteredMember` (via `PlatformPathsRegisteredMember::from_validated` from [`platform_paths_port::call`]), and `IPlatformPathsPort::discover`.
//! - Linux XDG/FHS resolution policy across all six `ST-02` `StoreRootKind::ALL` roots (`SI-03`, `SI-05`, `ST-02`):
//!   - Principal slug formatting from `PrincipalIdView` ([`protocol_products::deployment_identity`]): `evm20_<40-lowercase-hex>` for `PrincipalIdView::EvmBytes20` and `pq64_<128-lowercase-hex>` for `PrincipalIdView::ProtocolBytes64`.
//!   - Under `PrincipalPermissionScope::HolderUserExclusive`, resolves XDG Base Directory variables (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `XDG_RUNTIME_DIR`, `TMPDIR`, `XDG_CACHE_HOME`) with fallback to `HOME` (`$HOME/.config`, `$HOME/.local/share`, `$HOME/.local/state`, `$HOME/.cache`) for each non-overridden root (`config`, `plaintext-cas`, `ciphertext-store`, `job-store`, `logs-and-metrics`, `tmp` beneath `chaintorrent/<slug>/`), failing closed with `LinuxPlatformPathsError::MissingRequiredEnvironmentVariable` when `HOME` is unset or empty and no higher-precedence XDG variable supplies that root (never falling back to shared `/tmp` or relative `.`).
//!   - Under `PrincipalPermissionScope::ServicePrincipalExclusive`, resolves principal-exclusive FHS service paths (`/etc/chaintorrent/<slug>/config`, `/var/lib/chaintorrent/<slug>/plaintext-cas`, `/var/lib/chaintorrent/<slug>/ciphertext-store`, `/var/lib/chaintorrent/<slug>/job-store`, `/var/log/chaintorrent/<slug>/logs-and-metrics`, `/run/chaintorrent/<slug>/tmp`), strictly isolated from `HolderUserExclusive` paths and across distinct principals.
//!   - Operator-configured `store_root_overrides` from `self.settings.override_for(store_root)` always apply verbatim without compaction, failing closed with `LinuxPlatformPathsError::PathExceedsByteLimit` when an override exceeds `params.plan_parameters.max_path_bytes()` and with `LinuxPlatformPathsError::CoincidentStoreRoots` when any pair of resolved roots coincides or nests inside one another.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `#[derive(Default)]` `LinuxPlatformPathsAdapterParamsOverrides`, `build_linux_platform_paths_adapter_params`, and `build_linux_platform_paths_adapter`.
//!   - Deterministic Linux environment fixture types (`LinuxTestEnvironmentSnapshot`, `LinuxTestEnvironmentSnapshotOverrides`, `build_linux_test_environment_snapshot`, and `build_linux_platform_paths_adapter_with_test_env`) enabling hermetic cross-platform unit, producer-contract, consumer-contract, and port-contract verification without mutating process-global environment variables.
//!   - `build_linux_platform_paths_port_contract_deps` (behind `#[cfg(test)]`) wiring real `LinuxPlatformPathsAdapter` instances for `healthy_member`, all six `PlatformPathsOuterRefusalScenario::ALL` fixtures, and `Some(transient_recovery_port)` for `platform_paths_port::port_substitute::run_platform_paths_port_contract` in `CompleteDeterministic` mode.
//!
//! Branches (`LinuxPlatformPathsAdapter::from_validated`, `member`, `settings`, `declaration`, `into_port_arc`, `into_registered_member`, and metadata-only `Debug`):
//! - `BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT`: Condition: `LinuxPlatformPathsAdapter::from_validated` is invoked with any validated `LinuxPlatformPathsAdapterParams`, and `member`, `settings`, `declaration`, `std::fmt::Debug`, `into_port_arc`, or `into_registered_member` is inspected.
//!   Decision: projects `declaration` infallibly via `declare_linux_platform_paths_member` from [`crate::declaration`], stores `settings` and `declaration` alongside the private production host-environment lookup backend, exposes immutable accessors (`member() == PlatformPathsIdentifier::Linux`), renders secret-free metadata-only `Debug`, and coerces `Arc::new(self)` into `Arc<dyn IPlatformPathsPort>` or `PlatformPathsRegisteredMember::from_validated` with zero `as` casts (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `declare_linux_platform_paths_member` from [`crate::declaration`], `PlatformPathsMemberDeclaration::member` from [`platform_paths_port::declaration`], `PlatformPathsRegisteredMember::from_validated` from [`platform_paths_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `LinuxPlatformPathsAdapter` exposing exact `member`, `settings`, `declaration`, secret-free `Debug`, and `dyn`-compatible `IPlatformPathsPort` registration.
//!
//! Branches (`IPlatformPathsPort::discover` on `LinuxPlatformPathsAdapter`):
//! - `BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL`: Condition: `accept_platform_paths` over `self.declaration`, `params.plan_parameters`, `payload.execution_scope_kind()`, and `payload.input_forms()` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(expected_slot)` (`HolderPrincipal` or `HostTarget`).
//!   Decision: inside the `LINUX_PLATFORM_PATHS_DISCOVER_SPAN` `tracing` span, refuses the unaccepted input-slot form descriptor ahead of receipt decoding or any OS environment lookup, builds `PlatformPathsFailureContext` exhaustively from `composition_refusal`, constructs `NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`, and emits a structured `tracing` refusal event carrying disposition, failed capability, recovery action, and `expected_slot.name()` with zero raw paths or durations (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`] over [`boundary_wrappers::single_use_wrapper`], `PlatformPathsError::from_pre_effect_refusal_with_recovery` from [`platform_paths_port::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL`: Condition: `accept_platform_paths` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (`UnadmittedExecutionScope`, `PlanPathSyntaxMismatch`, `UnsupportedPlanArchitecture`, `UnsupportedPlanPermissionScope`, or `PathByteLimitExceedsMemberMaximum`).
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses host discovery ahead of receipt decoding or OS lookup, classifies `PlatformPathsFailureContext` exhaustively by refusal arm, boxes `composition_refusal` intact into `PlatformPathsError::from_pre_effect_member_source_with_recovery` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`, and emits a structured `tracing` refusal event (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`], `PlatformPathsError::from_pre_effect_member_source_with_recovery` from [`platform_paths_port::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&PlatformPathsCompositionRefusal`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL`: Condition: `accept_platform_paths` returns `Ok(expected_output_forms)`, and `payload.input().decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms: payload.input_forms() })` returns `Err(product_error)` (malformed `PrincipalId` or `HostTargetProduct` encoding).
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses corrupt input receipts before any OS environment lookup, converts `product_error` via `PlatformPathsPortProductError::into_platform_paths_error` with `member: Some(LINUX_PLATFORM_PATHS_IDENTIFIER)`, and emits a structured `tracing` refusal event (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt` and `PlatformPathsPortProductError::into_platform_paths_error` from [`platform_paths_port::port`] over [`protocol_products::deployment_identity`], `LINUX_PLATFORM_PATHS_IDENTIFIER` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&PlatformPathsPortProductError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-HOST-PLATFORM-UNSUPPORTED`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and the private Linux host-boundary probe reports an unsupported Linux host path syntax or unsupported host architecture.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, maps `LinuxPlatformPathsError::UnsupportedPathSyntax` or `LinuxPlatformPathsError::UnsupportedHostArchitecture` via `into_platform_paths_error` preserving `execution_key` and `principal_form`, and emits a structured `tracing` refusal event (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`] and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `AdapterSelectionAndHostDetection`, `SelectSupportedPlatformMember`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-PRINCIPAL-PERMISSION-VIOLATION`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and the private Linux host-boundary probe detects that the resolved directory boundary violates exclusive `HolderUserExclusive` or `ServicePrincipalExclusive` principal ownership for a `StoreRootKind`.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses shared or inaccessible principal roots fail-closed by mapping `LinuxPlatformPathsError::PrincipalPermissionBoundaryViolation { store_root, permission_scope }` via `into_platform_paths_error` and emits a structured `tracing` refusal event (`SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`] and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `HolderPrincipalScope`, `VerifyHolderPrincipalPermissions`, attributed `store_root`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-MISSING-REQUIRED-ENV-VAR`: Condition: `accept_platform_paths` and `decode_receipt` succeed under `PrincipalPermissionScope::HolderUserExclusive`, a `StoreRootKind` has no explicit override in `self.settings`, no higher-precedence XDG variable supplies it, and `HOME` is unset or empty.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses falling back to shared `/tmp` or relative directories by mapping `LinuxPlatformPathsError::MissingRequiredEnvironmentVariable { variable, permission_scope, store_root }` via `into_platform_paths_error` and emits a structured `tracing` refusal event (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`] and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `OsDirectoryDiscoveryBoundary`, `RetryDiscoveryOrRunRepair`, attributed `store_root`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-INVALID-ENV-VAR-ENCODING-OR-PATH`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and a consulted Linux environment variable holds non-UTF-8 bytes, NUL/ASCII control bytes, bare `"/"`, a relative path, or non-canonical/traversal segments (`""`, `"."`, `".."`).
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, confines raw OS bytes locally, maps `LinuxPlatformPathsError::InvalidEnvironmentVariableEncoding { variable, store_root }` or `LinuxPlatformPathsError::RelativeOrNonCanonicalPath { store_root }` via `into_platform_paths_error`, and emits a structured `tracing` refusal event without echoing raw environment values (`SI-03`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`] and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `StoreRootDirectoryLayout`, `ConfigureDistinctBoundedStoreRoots`, attributed `store_root`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-PATH-EXCEEDS-BYTE-LIMIT`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and an explicit `self.settings.override_for(store_root)` or a consulted environment-variable base directory exceeds `params.plan_parameters.max_path_bytes()`.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses over-ceiling paths fail-closed without truncating or compacting operator overrides, maps `LinuxPlatformPathsError::PathExceedsByteLimit { store_root, actual_bytes, max_allowed_bytes }` via `into_platform_paths_error`, and emits a structured `tracing` refusal event (`ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsSettings::override_for` from [`crate::settings`], `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `StoreRootDirectoryLayout`, `ConfigureDistinctBoundedStoreRoots`, attributed `store_root`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-COINCIDENT-STORE-ROOTS`: Condition: `accept_platform_paths` and `decode_receipt` succeed, all six individual root paths are valid POSIX absolute paths within `params.plan_parameters.max_path_bytes()`, and two distinct `StoreRootKind` entries (`first_root < second_root` in `StoreRootKind` `Ord` order) resolve to equal or ancestor/descendant nested paths.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, refuses coinciding or nested `ST-02` store roots fail-closed, maps `LinuxPlatformPathsError::CoincidentStoreRoots { first_root, second_root }` via `into_platform_paths_error`, and emits a structured `tracing` refusal event (`ST-02`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`] and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `StoreRootDirectoryLayout`, `ConfigureDistinctBoundedStoreRoots`, `store_root == Some(first_root)`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-TRANSIENT-RETRY-RECOVERY`: Condition: `accept_platform_paths` and `decode_receipt` succeed, the private Linux host-boundary lookup raises a transient failure classified in `self.settings.call_bounds().retryable_transient_failures()`, remaining attempts within `max_retry_attempts` exist, and a subsequent attempt succeeds before `deadline_millis` elapses.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, emits a structured `tracing` retry event naming `call_bounds.max_retry_attempts`, `call_bounds.retry_base_backoff_millis`, and `transient_class.name()`, awaits bounded exponential backoff via `tokio::time::sleep` inside the outer `tokio::time::timeout` deadline (holding zero lock guards across `.await`), retries lookup, encodes all six `StoreRootDirectoryProduct` entries, verifies `DiscoveredPlatformPaths::try_new`, and emits the structured success outcome event (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsSettings::call_bounds` from [`crate::settings`], `tokio::time::timeout`, `tokio::time::sleep`, `StoreRootDirectoryProduct::try_new` and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], and `tracing`.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` covering all six distinct non-coincident Linux `ST-02` store roots.
//! - `BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and the private Linux host-boundary lookup raises a transient failure whose `PlatformPathsTransientFailureClass` is either not admitted in `retryable_transient_failures()` or persists after exhausting `max_retry_attempts`.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, emits a structured `tracing` bound-reached event naming `call_bounds.max_retry_attempts` and `attempts_exhausted`, maps `LinuxPlatformPathsError::TransientOsLookupFailure { transient_class, store_root, attempts_exhausted }` via `into_platform_paths_error`, and emits the structured refusal outcome event (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsSettings::call_bounds` from [`crate::settings`], `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `OsDirectoryDiscoveryBoundary`, `RetryDiscoveryOrRunRepair`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-DEADLINE-EXCEEDED`: Condition: `accept_platform_paths` and `decode_receipt` succeed, and the private Linux host-boundary lookup (including any retry backoff) exceeds `self.settings.call_bounds().deadline_millis()` under `tokio::time::timeout`.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, cancels the inner lookup future cleanly (holding zero lock guards across `.await`), emits a structured `tracing` deadline-elapsed event naming `call_bounds.deadline_millis`, maps `LinuxPlatformPathsError::DiscoveryDeadlineExceeded { deadline_millis, store_root }` via `into_platform_paths_error`, and emits the structured refusal outcome event (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsSettings::call_bounds` from [`crate::settings`], `tokio::time::timeout`, `LinuxPlatformPathsError::into_platform_paths_error` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `OsDirectoryDiscoveryBoundary`, `RetryDiscoveryOrRunRepair`, and opaque member source downcasting to `&LinuxPlatformPathsError`.
//! - `BRANCH-DISCOVER-FULL-XDG-FHS-SUCCESS`: Condition: `accept_platform_paths` and `decode_receipt` succeed, `self.settings.store_root_overrides()` is empty, all required Linux environment variables (`HolderUserExclusive`) or FHS service bases (`ServicePrincipalExclusive`) are valid, and all six full principal-scoped XDG/FHS paths fit within `params.plan_parameters.max_path_bytes()` and are pairwise non-coincident.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, resolves all six distinct `StoreRootKind::ALL` paths under XDG/FHS layout with the full injective principal slug (`evm20_<40-hex>` or `pq64_<128-hex>`), encodes each via `StoreRootDirectoryProduct::try_new`, constructs `DiscoveredPlatformPaths::try_new`, and emits a structured `tracing` success outcome event (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt`, `StoreRootDirectoryProduct::try_new`, and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], and `tracing`.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` conforming to `expected_output_forms` across all six distinct Linux XDG/FHS `ST-02` store roots.
//! - `BRANCH-DISCOVER-COMPACT-BOUNDED-SUCCESS`: Condition: `accept_platform_paths` and `decode_receipt` succeed, all required environment variables are valid and within `params.plan_parameters.max_path_bytes()`, and at least one non-overridden full XDG/FHS path exceeds `params.plan_parameters.max_path_bytes()` (down to `MIN_STORE_ROOT_PATH_BYTES = 16`).
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, formats deterministic `13`-byte canonical principal- and scope-isolated POSIX paths (`/l<s><8-hex>/<r>`) via FNV-1a (`LINUX_COMPACT_SLUG_FNV_OFFSET_BASIS`, `LINUX_COMPACT_SLUG_FNV_PRIME`) for non-overridden roots, verifies six-root non-coincidence, encodes each via `StoreRootDirectoryProduct::try_new`, constructs `DiscoveredPlatformPaths::try_new`, and emits a structured `tracing` success outcome event (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `StoreRootDirectoryProduct::try_new` and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], and `tracing`.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` conforming to `expected_output_forms` within the tight `StoreRootPathByteLimit` ceiling.
//! - `BRANCH-DISCOVER-EXPLICIT-OVERRIDES-SUCCESS`: Condition: `accept_platform_paths` and `decode_receipt` succeed, `self.settings.store_root_overrides()` supplies one or more operator-configured canonical POSIX overrides, every override fits within `params.plan_parameters.max_path_bytes()`, remaining non-overridden roots resolve cleanly, and all six resulting paths are pairwise distinct and non-overlapping.
//!   Decision: inside `LINUX_PLATFORM_PATHS_DISCOVER_SPAN`, applies each `self.settings.override_for(kind)` verbatim, resolves any non-overridden roots, verifies six-root non-coincidence, encodes each via `StoreRootDirectoryProduct::try_new`, constructs `DiscoveredPlatformPaths::try_new`, and emits a structured `tracing` success outcome event (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `LinuxPlatformPathsSettings::override_for` from [`crate::settings`], `StoreRootDirectoryProduct::try_new` and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], and `tracing`.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` carrying exact operator overrides alongside distinct non-coincident Linux defaults for any non-overridden `ST-02` roots.

mod discover;
mod interface;
mod resolve;

pub use interface::*;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts;
#[cfg(test)]
mod test_discover;
#[cfg(test)]
mod test_retry;

use std::fmt;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::AtomicU8;

use platform_paths_port::call::{
    PlatformPathsRegisteredMember, ValidatedPlatformPathsRegisteredMemberParams,
};
use platform_paths_port::declaration::{PlatformPathsIdentifier, PlatformPathsMemberDeclaration};
use platform_paths_port::port::{
    IPlatformPathsPort, PlatformPathsCallFuture, PlatformPathsPortParams, PlatformPathsPortPayload,
};

use crate::declaration::{
    LinuxPlatformPathsDeclarationDeps, LinuxPlatformPathsDeclarationParams,
    LinuxPlatformPathsDeclarationPayload, declare_linux_platform_paths_member,
};
use crate::settings::LinuxPlatformPathsSettings;

use self::interface::LinuxEnvironmentBackend;
#[cfg(any(test, feature = "test-support"))]
use self::interface::LinuxTestEnvironmentBackendState;

impl LinuxPlatformPathsAdapter {
    /// Constructs a production Linux platform-paths adapter infallibly from already-admitted [`LinuxPlatformPathsAdapterParams`] (`SI-03`, `SI-05`, `ST-02`).
    #[must_use]
    pub fn from_validated(params: LinuxPlatformPathsAdapterParams) -> Self {
        let declaration = declare_linux_platform_paths_member(
            &LinuxPlatformPathsDeclarationDeps {},
            LinuxPlatformPathsDeclarationParams {},
            LinuxPlatformPathsDeclarationPayload {
                settings: &params.settings,
            },
        );
        Self {
            settings: params.settings,
            declaration,
            env_backend: LinuxEnvironmentBackend::HostOs,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub(super) fn from_validated_with_test_env(
        params: LinuxPlatformPathsAdapterParams,
        snapshot: LinuxTestEnvironmentSnapshot,
    ) -> Self {
        let declaration = declare_linux_platform_paths_member(
            &LinuxPlatformPathsDeclarationDeps {},
            LinuxPlatformPathsDeclarationParams {},
            LinuxPlatformPathsDeclarationPayload {
                settings: &params.settings,
            },
        );
        let remaining_transient_failures = match snapshot.fault {
            Some(LinuxTestHostFault::TransientFailure {
                remaining_failures, ..
            }) => remaining_failures,
            Some(
                LinuxTestHostFault::UnsupportedPathSyntax { .. }
                | LinuxTestHostFault::UnsupportedHostArchitecture { .. }
                | LinuxTestHostFault::PrincipalPermissionBoundaryViolation { .. }
                | LinuxTestHostFault::CoincidentStoreRoots { .. }
                | LinuxTestHostFault::DelayMillis { .. },
            )
            | None => 0_u8,
        };
        Self {
            settings: params.settings,
            declaration,
            env_backend: LinuxEnvironmentBackend::TestEnv(LinuxTestEnvironmentBackendState {
                variables: snapshot.variables,
                fault: snapshot.fault,
                remaining_transient_failures: AtomicU8::new(remaining_transient_failures),
            }),
        }
    }

    /// Returns [`PlatformPathsIdentifier::Linux`].
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        self.declaration.member()
    }

    /// Returns the admitted [`LinuxPlatformPathsSettings`] governing this adapter.
    #[must_use]
    pub const fn settings(&self) -> &LinuxPlatformPathsSettings {
        &self.settings
    }

    /// Returns the static [`PlatformPathsMemberDeclaration`] projected from [`Self::settings`].
    #[must_use]
    pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration {
        &self.declaration
    }

    /// Wraps this adapter into a dynamically dispatchable `Arc<dyn IPlatformPathsPort>`.
    #[must_use]
    pub fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort> {
        Arc::new(self)
    }

    /// Registers this adapter as a validated [`PlatformPathsRegisteredMember`] for `platform_paths_port::call`.
    #[must_use]
    pub fn into_registered_member(self) -> PlatformPathsRegisteredMember {
        let declaration = self.declaration.clone();
        let port = self.into_port_arc();
        PlatformPathsRegisteredMember::from_validated(
            ValidatedPlatformPathsRegisteredMemberParams { declaration, port },
        )
    }
}

impl fmt::Debug for LinuxPlatformPathsAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxPlatformPathsAdapter")
            .field("declaration", &self.declaration)
            .field("settings", &self.settings)
            .finish()
    }
}

impl IPlatformPathsPort for LinuxPlatformPathsAdapter {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let input_forms = payload.input_forms();
        let span = tracing::info_span!(
            target: LINUX_PLATFORM_PATHS_TELEMETRY_TARGET,
            "platform_paths.discover",
            member = self.declaration.member().name(),
            execution_scope = payload.execution_scope_kind().name(),
            holder_principal_form = input_forms.holder_principal.name(),
            path_syntax = params.plan_parameters.target_path_syntax().name(),
            architecture = params.plan_parameters.target_architecture().name(),
            permission_scope = params.plan_parameters.permission_scope().name(),
            max_path_bytes = params.plan_parameters.max_path_bytes(),
        );
        self.discover_future(params, payload, span)
    }
}
