//! Windows KnownFolders (`LocalAppData`/`ProgramData`) operating-system process-boundary adapter implementing `IPlatformPathsPort` over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], and [`platform_paths_port::call`] (verified in `#[cfg(test)]` against `platform_paths_port::port_substitute` and `telemetry_capture::capture`).
//!
//! This adapter folder owns `WindowsPlatformPathsAdapter`, the dynamically dispatchable `Send`-future `IPlatformPathsPort` implementation for `PlatformPathsIdentifier::Windows`, resolving distinct principal-exclusive Windows directory layouts across all six `ST-02` repointable store roots (`Config`, `PlaintextCas`, `CiphertextStore`, `JobStore`, `LogsAndMetrics`, `Temporary`) with ASCII case-folding non-coincidence and non-overlap enforcement (`SI-03`, `SI-05`, `ST-02`).
//! Every `discover` invocation checks family acceptance ahead of product receipt decoding, enforces the admitted per-call `PlatformPathsCallBounds` deadline and bounded transient retry policy with deterministic jitter without blocking async runtime threads or holding any lock guard across `.await`, confines Win32 directory-resolution failures locally inside `WindowsPlatformPathsError` with zero vendor type leakage (`XA-04`), and emits direct secret-free `tracing` spans and structured outcome/retry/bound/deadline events with zero measured durations or timers (`RO-04`, `RO-05@v2`).
//! Production code imports this package solely from composition roots; `#[cfg(test)]` verification runs `platform_paths_port::call` producer/consumer contract runners, `platform_paths_port::port_substitute` deterministic port-contract runners, and `telemetry_capture::capture` instrumentation assertions without any local `tracing::Subscriber` or capture harness.
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types (zero production `Default` implementations, zero `Arc`/`Rc` leaked on internal state beyond `IPlatformPathsPort` coercion, zero OS/Win32/vendor types on the public surface, and zero measured durations or timers):
//! - Instrumentation target and layout constants:
//!   - `WINDOWS_PLATFORM_PATHS_TRACING_TARGET: &str = "adapter_platform_paths_windows::adapter"` — direct `tracing` span and event target asserted in `#[cfg(test)]` through `telemetry_capture::capture::arm` (`RO-04`, `RO-05@v2`).
//!   - `WINDOWS_PLATFORM_PATHS_DISCOVER_SPAN_NAME: &str = "platform_paths_windows.discover"` — span name carrying `member`, `execution_scope`, `principal_form`, `path_syntax`, `architecture`, `permission_scope`, and `max_path_bytes` without raw paths, environment values, principal payload bytes, or durations.
//!   - `WINDOWS_PLATFORM_PATHS_APP_DIR_NAME: &str = "ChainTorrent"` — Windows application subdirectory placed beneath `LocalAppData` (`HolderUserExclusive`) or `ProgramData` (`ServicePrincipalExclusive`) ahead of the principal-exclusive slug and per-root leaf directories (`config`, `plaintext-cas`, `ciphertext-store`, `job-store`, `logs-metrics`, `temp`).
//!   - `WINDOWS_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325` and `WINDOWS_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3` — deterministic `64`-bit FNV-1a parameters folding `(principal_form.wire_code(), principal_bytes)` via `u64::wrapping_mul` into an `8`-hex-character compact principal tag (`<D>:\w<s><8-hex>\<r>`, `15` bytes) whenever the caller's admitted `StoreRootPathByteLimit` is tighter than the full OS-idiomatic KnownFolders path (down to `MIN_STORE_ROOT_PATH_BYTES = 16`), preserving principal and permission-scope isolation across every admitted ceiling (`SI-05`, `ST-02`).
//! - Constructor parameters and adapter class (`Send + Sync`, zero production `Default`, metadata-only `std::fmt::Debug` rendering `member`, `declaration`, and `call_bounds` without echoing override paths or host environment values):
//!   - `WindowsPlatformPathsAdapterConstructorParams` (`Clone`, `Debug`, `PartialEq`, `Eq`) holding `pub settings: WindowsPlatformPathsSettings` from [`crate::settings`] (already admitted pre-fold with validated `StoreRootPathByteLimit`, `PlatformPathsCallBounds`, and pairwise non-coincident/non-overlapping overrides).
//!   - `WindowsPlatformPathsAdapter` holding private `settings: WindowsPlatformPathsSettings`, private `declaration: PlatformPathsMemberDeclaration` (assembled once at construction via `windows_platform_paths_member_declaration` from [`crate::declaration`]), and a private host KnownFolders lookup backend (`LiveOsKnownFolderEnv` reading `LOCALAPPDATA` / `PROGRAMDATA` via `tokio::task::spawn_blocking` in production; deterministic non-blocking fixture script in `#[cfg(any(test, feature = "test-support"))]`).
//!   - Infallible production constructor `WindowsPlatformPathsAdapter::from_validated(params: WindowsPlatformPathsAdapterConstructorParams) -> WindowsPlatformPathsAdapter` (zero runtime checks, `unwrap`, `expect`, or `panic!`; rationale: `WindowsPlatformPathsSettings` is already validated pre-fold and `windows_platform_paths_member_declaration` is infallible).
//!   - Inspection and registration methods:
//!     - `pub const fn member(&self) -> PlatformPathsIdentifier` (returns `WINDOWS_PLATFORM_PATHS_MEMBER`).
//!     - `pub const fn settings(&self) -> &WindowsPlatformPathsSettings`.
//!     - `pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration`.
//!     - `pub const fn call_bounds(&self) -> &PlatformPathsCallBounds`.
//!     - `pub fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort>` (coercing `Arc::new(self)` without `as` conversions).
//!     - `pub fn into_registered_member(self) -> PlatformPathsRegisteredMember` (wrapping `self.declaration.clone()` and `self.into_port_arc()` via `PlatformPathsRegisteredMember::from_validated` from [`platform_paths_port::call`]).
//!   - `IPlatformPathsPort` implementation (`fn discover<'a>(&'a self, params: PlatformPathsPortParams, payload: PlatformPathsPortPayload) -> PlatformPathsCallFuture<'a>` from [`platform_paths_port::port`]):
//!     - Evaluates `accept_platform_paths` from [`platform_paths_port::acceptance`] ahead of `PlatformPathsDiscoveryInput::decode_receipt` and any OS lookup.
//!     - Runs KnownFolders lookup and retry backoff inside a single cancel-safe `tokio::time::timeout` bounded by `self.settings.call_bounds().deadline_millis()`, computing deterministic jittered exponential backoff from `payload.execution_key` bytes and attempt index with checked/saturating arithmetic (zero wall-clock or CSPRNG dependency; zero measured durations).
//!     - Applies admitted `settings.override_for(store_root)` or Windows KnownFolders default paths across all six `StoreRootKind::ALL` slots, enforces `plan_parameters.max_path_bytes()`, enforces pairwise six-root ASCII case-folding non-coincidence and non-overlap across the combined resolved set, encodes all six `StoreRootDirectoryProduct`s, and assembles `DiscoveredPlatformPaths`.
//! - `#[cfg(any(test, feature = "test-support"))]` builders and deterministic host-lookup fixture surface (zero production `Default`, zero enum builders on enum types):
//!   - `WindowsPlatformPathsAdapterConstructorParamsOverrides` (`#[derive(Default)]`), `build_windows_platform_paths_adapter_constructor_params`, and `build_windows_platform_paths_adapter`.
//!   - Deterministic KnownFolders fixture enum `WindowsKnownFolderLookupOutcome` (`ResolvedPath(String)`, `TransientFailure { transient_class: PlatformPathsTransientFailureClass, win32_error_code: Option<u32> }`, `PermanentFailure(WindowsPlatformPathsError)`, `PendingUntilCancelled`).
//!   - `WindowsPlatformPathsAdapter::from_deterministic_fixture(params: DeterministicWindowsAdapterParams) -> WindowsPlatformPathsAdapter` (paired with `DeterministicWindowsAdapterParamsOverrides` and `build_deterministic_windows_adapter_params`) enabling deterministic testing of healthy Windows `LocalAppData`/`ProgramData` resolution, all six `PlatformPathsOuterRefusalScenario::ALL` port-contract refusal fixtures, `PrincipalScopeDirectoryAccessDenied` ACL refusals, transient retry recovery and exhaustion, deadline expiration, cancellation safety, and `telemetry_capture::capture` span/event assertions across Linux, macOS, and Windows CI hosts without mutating process-global environment variables.
//!
//! Branches (`WindowsPlatformPathsAdapter::from_validated`, accessors `member`, `settings`, `declaration`, `call_bounds`, `into_port_arc`, `into_registered_member`, and metadata-only `Debug`):
//! - `BRANCH-ADAPTER-FROM-VALIDATED-AND-INSPECT`: Condition: `WindowsPlatformPathsAdapter::from_validated` is invoked with any admitted `WindowsPlatformPathsAdapterConstructorParams`, and `member`, `settings`, `declaration`, `call_bounds`, `std::fmt::Debug`, `into_port_arc`, or `into_registered_member` is inspected.
//!   Decision: assembles `declaration` infallibly via `windows_platform_paths_member_declaration` from `params.settings` with zero runtime checks, binds the live Windows KnownFolders environment backend, projects immutable settings/declaration/call-bounds accessors, formats metadata-only secret-free `Debug` output without echoing raw override path strings, and coerces `Arc::new(self)` into `Arc<dyn IPlatformPathsPort>` or `PlatformPathsRegisteredMember::from_validated` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `windows_platform_paths_member_declaration` from [`crate::declaration`], `WINDOWS_PLATFORM_PATHS_MEMBER` from [`crate::declaration`], `PlatformPathsRegisteredMember::from_validated` from [`platform_paths_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `WindowsPlatformPathsAdapter` with `member() == PlatformPathsIdentifier::Windows`, `declaration().max_supported_path_bytes() == settings.path_byte_limit()`, `declaration().has_inner_family_selections() == false`, secret-free `Debug`, and `dyn`-compatible `IPlatformPathsPort` registration.
//!
//! Branches (`IPlatformPathsPort::discover` on `WindowsPlatformPathsAdapter`):
//! - `BRANCH-DISCOVER-PRE-DECODE-INPUT-SLOT-FORM-REFUSAL`: Condition: `accept_platform_paths` over `self.declaration`, `params.plan_parameters`, `payload.execution_scope_kind()`, and `payload.input_forms()` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(expected_slot)` (`PlatformPathsSlot::Input(HolderPrincipal)` or `PlatformPathsSlot::Input(HostTarget)`).
//!   Decision: inside the `platform_paths_windows.discover` `tracing` span (holding zero lock or span guards across `.await`), refuses the unaccepted input-slot form descriptor before decoding any input product or performing any OS lookup, classifies `PlatformPathsFailureContext` exhaustively (`HolderPrincipalScope` / `VerifyHolderPrincipalPermissions` on principal-form or permission-scope mismatches; `AdapterSelectionAndHostDetection` / `SelectSupportedPlatformMember` on path-syntax or architecture mismatches), emits a secret-free structured outcome event naming `disposition`, `refusal_detail`, `expected_slot`, `failed_capability`, and `recovery_action`, and builds `NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()` (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`], `PlatformPathsError::from_pre_effect_refusal_with_recovery` from [`platform_paths_port::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and zero unconsumed single-use wrappers, with one span and one error outcome event recorded.
//! - `BRANCH-DISCOVER-PRE-DECODE-STAGE-ACCEPTANCE-REFUSAL`: Condition: `accept_platform_paths` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (`UnadmittedExecutionScope`, `PlanPathSyntaxMismatch`, `UnsupportedPlanArchitecture`, `UnsupportedPlanPermissionScope`, or `PathByteLimitExceedsMemberMaximum`).
//!   Decision: inside the `platform_paths_windows.discover` `tracing` span, refuses executing under an unadmitted execution scope or incompatible stage plan parameters ahead of input receipt decoding or OS lookup, classifies `PlatformPathsFailureContext` exhaustively by refusal arm, emits a secret-free structured outcome event (plus a reached-bound event naming `max_path_bytes` when `PathByteLimitExceedsMemberMaximum`), and boxes `composition_refusal` intact into `PlatformPathsError::from_pre_effect_member_source_with_recovery` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()` (`SI-03`, `SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`], `PlatformPathsError::from_pre_effect_member_source_with_recovery` from [`platform_paths_port::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&PlatformPathsCompositionRefusal`, and zero unconsumed single-use wrappers, with one span and structured outcome event recorded.
//! - `BRANCH-DISCOVER-INPUT-RECEIPT-DECODE-REFUSAL`: Condition: `accept_platform_paths` returns `Ok(expected_output_forms)` and `payload.input().decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms: payload.input_forms() })` returns `Err(product_error)` (malformed `PrincipalId` or `HostTargetProduct` encoding).
//!   Decision: inside the `platform_paths_windows.discover` `tracing` span, refuses corrupt boundary inputs without performing any OS lookup, emits a secret-free structured outcome event carrying `disposition = "value_refusal"`, `failed_capability`, and `recovery_action`, and converts `product_error` via `PlatformPathsPortProductError::into_platform_paths_error` with `execution_key`, `member = Some(WINDOWS_PLATFORM_PATHS_MEMBER)`, and `principal_form` (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt` and `PlatformPathsPortProductError::into_platform_paths_error` from [`platform_paths_port::port`], `WINDOWS_PLATFORM_PATHS_MEMBER` from [`crate::declaration`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&PlatformPathsPortProductError`, and zero unconsumed single-use wrappers, with one span and error outcome event recorded.
//! - `BRANCH-DISCOVER-DEADLINE-EXCEEDED`: Condition: `accept_platform_paths` and input receipt decoding succeed, and the bounded `tokio::time::timeout` over `self.settings.call_bounds().deadline_millis()` elapses before KnownFolders lookup and any retry backoff complete.
//!   Decision: cancels the pending lookup/backoff work cleanly with zero side effects or custody, emits a structured deadline event naming `setting = "deadline_millis"` and `deadline_millis` plus a secret-free outcome event naming `disposition = "pre_effect_failure"` and `error_kind = "discovery_deadline_exceeded"`, and converts `WindowsPlatformPathsError::DiscoveryDeadlineExceeded { deadline_millis, store_root: None }` via `into_platform_paths_error_with_context` (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::time::timeout`, `WindowsPlatformPathsSettings::call_bounds` from [`crate::settings`], `WindowsPlatformPathsError::into_platform_paths_error_with_context` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `OsDirectoryDiscoveryBoundary` / `RetryDiscoveryOrRunRepair`, opaque member source downcasting to `&WindowsPlatformPathsError::DiscoveryDeadlineExceeded`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-PERMANENT-OS-OR-ACL-FAILURE`: Condition: `accept_platform_paths` and input receipt decoding succeed, and the KnownFolders lookup returns a non-transient host or Win32 failure (`UnsupportedHostArchitecture`, `UnsupportedPathSyntax`, `UnsupportedPermissionScope`, `PrincipalScopeDirectoryAccessDenied`, or `KnownFolderUnavailable`, including missing/unset `LOCALAPPDATA` or `PROGRAMDATA` on the live backend).
//!   Decision: stops immediately without retrying, emits a secret-free structured outcome event carrying `disposition`, `error_kind`, `failed_capability`, `recovery_action`, and optional `known_folder` / `win32_error_code` (never raw OS error text or paths), and converts the `WindowsPlatformPathsError` via `into_platform_paths_error_with_context` preserving `execution_key` and `principal_form` (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsPlatformPathsError::into_platform_paths_error_with_context` from [`crate::error`], `PlatformPathsFailureContext` from [`platform_paths_port::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with the variant's exact `PlatformPathsDisposition` (`ValueRefusal` or `PreEffectFailure`), capability, recovery action, opaque member source downcasting to `&WindowsPlatformPathsError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-TRANSIENT-RETRY-AND-RECOVERY`: Condition: `accept_platform_paths` and input receipt decoding succeed, a KnownFolders lookup attempt fails with a `PlatformPathsTransientFailureClass` present in `self.settings.call_bounds().retryable_transient_failures()`, `attempt < self.settings.call_bounds().max_retry_attempts()`, and a subsequent attempt within `deadline_millis` resolves a valid Windows KnownFolders base root.
//!   Decision: computes deterministic jittered exponential backoff from `retry_base_backoff_millis`, `attempt`, and `payload.execution_key` bytes without blocking the async thread, emits a structured retry event naming `setting = "max_retry_attempts"`, `retry_base_backoff_millis`, `attempt`, and `transient_class`, awaits `tokio::time::sleep(backoff)` inside the overall `deadline_millis` timeout, retries the lookup, and proceeds to six-root resolution and encoding once the base root resolves (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `tokio::time::sleep`, `WindowsPlatformPathsSettings::call_bounds` from [`crate::settings`], `StoreRootDirectoryProduct::try_new` and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], and `tracing`.
//!   Outcome: emits one retry event per retry attempt plus the success outcome event and returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` conforming to `expected_output_forms`.
//! - `BRANCH-DISCOVER-TRANSIENT-RETRY-EXHAUSTED-OR-UNADMITTED`: Condition: `accept_platform_paths` and input receipt decoding succeed, and a KnownFolders lookup attempt fails with a `PlatformPathsTransientFailureClass` that is either absent from `self.settings.call_bounds().retryable_transient_failures()` or still failing after all `self.settings.call_bounds().max_retry_attempts()` retries have been consumed.
//!   Decision: stops retrying, emits a secret-free structured outcome event naming `disposition = "pre_effect_failure"`, `error_kind = "transient_os_discovery_failure"`, `transient_class`, `known_folder`, `failed_capability`, and `recovery_action`, and converts `WindowsPlatformPathsError::TransientOsDiscoveryFailure { transient_class, folder, store_root: None, win32_error_code }` via `into_platform_paths_error_with_context` (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsPlatformPathsSettings::call_bounds` from [`crate::settings`], `WindowsPlatformPathsError::into_platform_paths_error_with_context` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `OsDirectoryDiscoveryBoundary` / `RetryDiscoveryOrRunRepair`, opaque member source downcasting to `&WindowsPlatformPathsError::TransientOsDiscoveryFailure`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-INVALID-RESOLVED-BASE-OR-PATH-BYTE-LIMIT-EXCEEDED`: Condition: the KnownFolders lookup returns a raw base path that violates canonical non-root drive-letter `WindowsAbsolute` syntax (empty, non-drive-letter, bare `C:\`, forward slash, NUL/control, traversal, or reserved DOS segment), or an explicit override or derived store-root path exceeds `params.plan_parameters.max_path_bytes()`.
//!   Decision: fails closed ahead of encoding without echoing the raw filesystem path; emits a reached-bound event naming `setting = "max_path_bytes"` when the byte ceiling is exceeded plus a secret-free outcome event naming `disposition = "value_refusal"`, `error_kind`, `store_root`, `failed_capability = "store_root_directory_layout"`, and `recovery_action = "configure_distinct_bounded_store_roots"`, and converts `WindowsPlatformPathsError::InvalidWindowsAbsolutePath { store_root }` or `WindowsPlatformPathsError::ResolvedPathExceedsByteLimit { store_root, actual_bytes, max_allowed_bytes }` via `into_platform_paths_error_with_context` (`SI-03`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsStoreRootOverridePath` from [`crate::settings`], `WindowsPlatformPathsError::into_platform_paths_error_with_context` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&WindowsPlatformPathsError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-COINCIDENT-OR-OVERLAPPING-STORE-ROOTS`: Condition: all six `StoreRootKind::ALL` paths (combining explicit `settings.override_for(kind)` entries with Windows KnownFolders defaults) are valid canonical Windows paths within `params.plan_parameters.max_path_bytes()`, and at least one pair `(first_root, second_root)` (`first_root < second_root` in `StoreRootKind` `Ord` order) is identical under ASCII case-folding (`eq_ignore_ascii_case`) or nests one directory inside the other under ASCII case-folding (`descendant` starts with `ancestor` ASCII case-insensitively followed immediately by `'\\'`).
//!   Decision: refuses colliding or nested `ST-02` store roots fail-closed ahead of output bundle emission, emits a secret-free structured outcome event naming `disposition = "value_refusal"`, `error_kind = "coincident_store_roots"`, `first_root`, `second_root`, `failed_capability = "store_root_directory_layout"`, and `recovery_action = "configure_distinct_bounded_store_roots"`, and converts `WindowsPlatformPathsError::CoincidentStoreRoots { first_root, second_root }` via `into_platform_paths_error_with_context` (`SI-05`, `ST-02`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `WindowsPlatformPathsError::into_platform_paths_error_with_context` from [`crate::error`], `StoreRootKind` from [`platform_paths_port::declaration`], and `tracing`.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&WindowsPlatformPathsError::CoincidentStoreRoots`, and zero unconsumed single-use wrappers.
//! - `BRANCH-DISCOVER-SIX-STORE-ROOTS-SUCCESS`: Condition: `accept_platform_paths` and input receipt decoding succeed, Windows KnownFolders lookup resolves a valid canonical drive-letter base root for `LocalAppData` (`HolderUserExclusive`) or `ProgramData` (`ServicePrincipalExclusive`) within `deadline_millis`, and all six `StoreRootKind::ALL` paths (full `<base_root>\ChainTorrent\<principal_slug>\<leaf>` layout when all six fit within `plan_parameters.max_path_bytes()`, compact `<D>:\w<s><8-hex>\<r>` layout when `plan_parameters.max_path_bytes()` is tighter, and any explicit `settings.override_for(kind)` overrides) are valid canonical `WindowsAbsolute` paths within `plan_parameters.max_path_bytes()` with zero ASCII case-folding coincidence or nesting.
//!   Decision: encodes all six `StoreRootDirectoryProduct` wrappers via `StoreRootDirectoryProduct::try_new`, constructs the validated bundle via `DiscoveredPlatformPaths::try_new` conforming to `expected_output_forms`, and emits a secret-free structured success outcome event inside the `platform_paths_windows.discover` span naming `outcome = "ok"`, `member = "windows"`, `permission_scope`, `known_folder`, and `store_root_count = 6` with zero raw paths and zero measured durations (`SI-03`, `SI-05`, `ST-02`, `RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt`, `StoreRootDirectoryProduct::try_new`, and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], `WindowsPlatformPathsSettings::override_for` from [`crate::settings`], `WindowsKnownFolderKind` from [`crate::error`], and `tracing`.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` covering all six distinct principal-exclusive non-coincident `ST-02` Windows store-root directory products, with one span and one success outcome event recorded.

mod discover;
mod interface;
mod paths;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_contracts;

#[cfg(test)]
mod test_resolution;

#[cfg(test)]
mod test_retry_and_telemetry;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

#[cfg(any(test, feature = "test-support"))]
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;

use platform_paths_port::call::{
    PlatformPathsRegisteredMember, ValidatedPlatformPathsRegisteredMemberParams,
};
use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsIdentifier, PlatformPathsMemberDeclaration,
};
use platform_paths_port::port::IPlatformPathsPort;

use crate::declaration::{
    WINDOWS_PLATFORM_PATHS_MEMBER, WindowsPlatformPathsDeclarationDeps,
    WindowsPlatformPathsDeclarationParams, WindowsPlatformPathsDeclarationPayload,
    windows_platform_paths_member_declaration,
};
use crate::settings::WindowsPlatformPathsSettings;

impl WindowsPlatformPathsAdapter {
    /// Constructs a production [`WindowsPlatformPathsAdapter`] infallibly from pre-fold validated settings (`SI-03`, `SI-05`, `ST-02`).
    #[must_use]
    pub fn from_validated(params: WindowsPlatformPathsAdapterConstructorParams) -> Self {
        let declaration = windows_platform_paths_member_declaration(
            &WindowsPlatformPathsDeclarationDeps {},
            WindowsPlatformPathsDeclarationParams {},
            WindowsPlatformPathsDeclarationPayload {
                settings: params.settings.clone(),
            },
        );
        Self {
            settings: params.settings,
            declaration,
            backend: WindowsKnownFolderBackend::LiveOsKnownFolderEnv,
        }
    }

    /// Constructs a deterministic [`WindowsPlatformPathsAdapter`] backed by an in-memory KnownFolders script without mutating process-global environment variables.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn from_deterministic_fixture(params: DeterministicWindowsAdapterParams) -> Self {
        let declaration = windows_platform_paths_member_declaration(
            &WindowsPlatformPathsDeclarationDeps {},
            WindowsPlatformPathsDeclarationParams {},
            WindowsPlatformPathsDeclarationPayload {
                settings: params.settings.clone(),
            },
        );
        Self {
            settings: params.settings,
            declaration,
            backend: WindowsKnownFolderBackend::DeterministicFixture(
                DeterministicWindowsKnownFolderBackend {
                    scripted_outcomes: Mutex::new(VecDeque::from(params.scripted_outcomes)),
                    local_app_data_outcome: params.local_app_data_outcome,
                    program_data_outcome: params.program_data_outcome,
                },
            ),
        }
    }

    /// Returns the fixed `platform-paths-port` member identifier (`PlatformPathsIdentifier::Windows`).
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        let _ = self;
        WINDOWS_PLATFORM_PATHS_MEMBER
    }

    /// Returns a shared reference to the admitted [`WindowsPlatformPathsSettings`].
    #[must_use]
    pub const fn settings(&self) -> &WindowsPlatformPathsSettings {
        &self.settings
    }

    /// Returns a shared reference to the static Windows [`PlatformPathsMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration {
        &self.declaration
    }

    /// Returns a shared reference to the admitted [`PlatformPathsCallBounds`].
    #[must_use]
    pub const fn call_bounds(&self) -> &PlatformPathsCallBounds {
        self.settings.call_bounds()
    }

    /// Coerces this adapter into a dynamically dispatchable `Arc<dyn IPlatformPathsPort>` without `as` conversions.
    #[must_use]
    pub fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort> {
        let port: Arc<dyn IPlatformPathsPort> = Arc::new(self);
        port
    }

    /// Registers this adapter and its static declaration into a [`PlatformPathsRegisteredMember`].
    #[must_use]
    pub fn into_registered_member(self) -> PlatformPathsRegisteredMember {
        let declaration = self.declaration.clone();
        PlatformPathsRegisteredMember::from_validated(
            ValidatedPlatformPathsRegisteredMemberParams {
                declaration,
                port: self.into_port_arc(),
            },
        )
    }
}

impl fmt::Debug for WindowsPlatformPathsAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsPlatformPathsAdapter")
            .field("member", &self.member())
            .field("declaration", &self.declaration)
            .field("call_bounds", self.call_bounds())
            .finish_non_exhaustive()
    }
}
