//! Dynamically dispatchable `Send`-future `IPlatformPathsPort` macOS adapter resolving distinct principal-exclusive Application Support, Caches, Logs, and Temporary defaults across all six `ST-02` store roots with direct `tracing` spans/events and zero measured durations over [`crate::settings`], [`crate::declaration`], [`crate::error`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`platform_paths_port::declaration`], [`platform_paths_port::error`], [`platform_paths_port::port`], [`platform_paths_port::acceptance`], and [`platform_paths_port::call`].
//!
//! This adapter folder owns the concrete `MacosPlatformPathsAdapter` boundary class implementing `IPlatformPathsPort` for `PlatformPathsIdentifier::Macos` (`PathSyntaxKind::PosixAbsolute`, `PlatformPathsIrreversibilityMode::NonIrreversibleReadOnly`, `has_inner_family_selections == false`) with zero leaked OS or vendor types, zero production `Default` implementations, zero `unsafe`, zero lock guards held across `.await`, zero measured durations or timers, and composition-root-only production imports:
//! - Upstream cross-reference invariants and rationale:
//!   - Pre-fold validated `MacosPlatformPathsSettings` (carrying `StoreRootPathByteLimit`, `PlatformPathsCallBounds`, and pairwise distinct non-overlapping `MacosStoreRootOverridePath` entries) comes from [`crate::settings`], so post-fold adapter construction validates nothing again and never mutates settings at runtime (`SI-03`, `SI-05`, `ST-02`).
//!   - Static member declaration projection delegates infallibly to `declare_macos_platform_paths_member` (`MACOS_PLATFORM_PATHS_MEMBER`, `MACOS_PLATFORM_PATHS_SYNTAX`) from [`crate::declaration`], keeping adapter capability flags aligned with pre-fold declaration state (`SI-03`, `SI-05`, `ST-02`).
//!   - Private macOS host lookup, permission-scope, path-limit, non-coincidence, transient-retry, and deadline failures confine locally inside `MacosPlatformPathsError` and `MacosDirectorySourceKind` from [`crate::error`], mapping strictly to `PlatformPathsDisposition::ValueRefusal` or `PlatformPathsDisposition::PreEffectFailure` via `MacosPlatformPathsError::into_platform_paths_error` with zero leaked `std::io::Error` or Darwin API types (`XA-04`).
//!   - Pre-decode stage execution-scope and input-slot form validation delegates to `accept_platform_paths` from [`platform_paths_port::acceptance`] ahead of `PlatformPathsDiscoveryInput::decode_receipt` and any macOS host lookup, converting outer input-slot refusals into `PlatformPathsRefusalDetail::ReceiptFormRefusal` and non-slot refusals into opaque `PlatformPathsCompositionRefusal` member sources under [`platform_paths_port::error`] (`SI-03`, `SI-05`, `ST-02`, `XA-04`).
//!   - Holder-principal identity forms (`EvmBytes20`, `ProtocolBytes64`) decode through `PrincipalId` from [`protocol_products::deployment_identity`] to derive principal-exclusive directory slugs (`SI-05`), execution scope and correlation context come from `ExecutionStageIdempotencyKey` and `ExecutionIdempotencyScopeKind` in [`boundary_wrappers::idempotency_primitives`], empty pre-effect single-use recovery comes from [`boundary_wrappers::single_use_wrapper`] via `PlatformPathsDiscoveryInput::empty_single_use_recovery`, and keyed-digest / empty secret-form verification in contract tests uses [`boundary_wrappers::secret_wrapper`].
//!   - Dynamic port trait `IPlatformPathsPort`, `PlatformPathsCallFuture`, `StoreRootDirectoryProduct`, and `DiscoveredPlatformPaths` come from [`platform_paths_port::port`], and composition-root / contract registration (`PlatformPathsRegisteredMember`, `call_platform_paths`, and `test-support` `run_platform_paths_producer_contract` / `run_platform_paths_consumer_contract`) comes from [`platform_paths_port::call`].
//!   - Under `#[cfg(any(test, feature = "test-support"))]`, deterministic port-contract conformance runs through `run_platform_paths_port_contract` from `platform_paths_port::port_substitute` across all six `PlatformPathsOuterRefusalScenario::ALL` fixtures and transient retry recovery; under `#[cfg(test)]`, required instrumentation assertions capture spans and events exclusively through `telemetry_capture::capture` with zero local `tracing::Subscriber`, `set_global_default`, `set_default`, `with_default`, or `rebuild_interest_cache` (`RO-04`, `RO-05@v2`).
//!
//! Requirements:
//! - `SI-03`
//! - `SI-05`
//! - `ST-02`
//! - `XA-04`
//! - `RO-04`
//! - `RO-05@v2`
//!
//! Architectural surface and owned types:
//! - Tracing target and compact principal-slug constants:
//!   - `MACOS_PLATFORM_PATHS_TRACING_TARGET: &str = "adapter_platform_paths_macos::adapter"` — explicit `tracing` target used by every adapter span and structured event so `#[cfg(test)]` assertions filter deterministically via `telemetry_capture::capture` (`RO-04`, `RO-05@v2`).
//!   - `MACOS_COMPACT_SLUG_FNV_OFFSET_BASIS: u64 = 0xCBF2_9CE4_8422_2325` and `MACOS_COMPACT_SLUG_FNV_PRIME: u64 = 0x0000_0100_0000_01B3` — deterministic `64`-bit FNV-1a parameters folding `(principal_form.wire_code(), principal_bytes)` via `u64::wrapping_mul` into an `8`-hex-character compact tag whenever `StoreRootPathByteLimit` is tighter than the full macOS `Library` tree (down to `MIN_STORE_ROOT_PATH_BYTES = 16`, rationale: every admitted `StoreRootPathByteLimit` in `[16, 4_096]` must yield six distinct principal-exclusive canonical POSIX paths without failing accepted producer/consumer contract bounds).
//! - Single boundary adapter class and typed constructor parameter struct (zero production `Default` derives, zero standalone exported functions beside the class):
//!   - `ValidatedMacosPlatformPathsAdapterParams` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding `pub settings: MacosPlatformPathsSettings` from [`crate::settings`].
//!   - `MacosPlatformPathsAdapter` (`Send + Sync`, zero `Default`, metadata-only `std::fmt::Debug` rendering `declaration`, `call_bounds`, and overridden `StoreRootKind` keys without exposing raw filesystem paths or OS environment values, implementing `IPlatformPathsPort` from [`platform_paths_port::port`]):
//!     - Holds private `settings: MacosPlatformPathsSettings`, private `declaration: PlatformPathsMemberDeclaration` (projected infallibly via `declare_macos_platform_paths_member`), and private macOS host-directory probe (live Darwin host environment and directory resolver in production; deterministic fault-injectable probe in `#[cfg(any(test, feature = "test-support"))]`).
//!     - Constructed infallibly from validated post-fold settings via `MacosPlatformPathsAdapter::from_validated(params: ValidatedMacosPlatformPathsAdapterParams) -> MacosPlatformPathsAdapter` (zero runtime checks, zero `unwrap`, `expect`, or `panic!`).
//!     - Exposes infallible accessors and registration helpers: `const fn member(&self) -> PlatformPathsIdentifier`, `const fn settings(&self) -> &MacosPlatformPathsSettings`, `const fn declaration(&self) -> &PlatformPathsMemberDeclaration`, `fn call_bounds(&self) -> &PlatformPathsCallBounds`, `fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort>`, and `fn into_registered_member(self) -> PlatformPathsRegisteredMember`.
//!     - Implements `IPlatformPathsPort::discover<'a>(&'a self, params: PlatformPathsPortParams, payload: PlatformPathsPortPayload) -> PlatformPathsCallFuture<'a>`:
//!       - Resolves all six `ST-02` `StoreRootKind::ALL` roots under `PathSyntaxKind::PosixAbsolute` for `PrincipalPermissionScope::HolderUserExclusive` (`<home>/Library/Application Support/ChainTorrent/<slug>/{config,plaintext-cas,ciphertext,jobs}`, `<home>/Library/Logs/ChainTorrent/<slug>`, and `<tmpdir>/chaintorrent/<slug>/tmp` or `<home>/Library/Caches/ChainTorrent/<slug>/tmp`) and `PrincipalPermissionScope::ServicePrincipalExclusive` (`/Library/Application Support/ChainTorrent/svc/<slug>/{config,plaintext-cas,ciphertext,jobs}`, `/Library/Logs/ChainTorrent/svc/<slug>`, and `/private/tmp/chaintorrent/svc/<slug>/tmp`), applying compact `/m<s><8-hex>/<r>` paths when `StoreRootPathByteLimit` is tighter than the full tree, and honoring explicit `MacosPlatformPathsSettings::override_for(kind)` entries unaltered so over-ceiling or coinciding overrides fail closed (`SI-03`, `SI-05`, `ST-02`).
//!       - Runs every discovery attempt under `tokio::time::timeout` bounded by `call_bounds.deadline_millis()`, retries solely `MacosPlatformPathsError::TransientOsDiscoveryFailure` whose `failure_class` is in `call_bounds.retryable_transient_failures()` up to `call_bounds.max_retry_attempts()` with bounded exponential backoff plus deterministic `execution_key`-derived jitter via `tokio::time::sleep` (rationale: `has_inner_family_selections == false` admits zero `entropy-port` inner dependency, so deterministic key-derived jitter bounds retry spread without ambient RNG or uninjected ports), holds zero lock guards across `.await`, and cancels cleanly with zero side effects on future drop.
//!       - Instruments every `discover` invocation inside a direct `tracing` span (`"platform_paths.discover"` on `MACOS_PLATFORM_PATHS_TRACING_TARGET`) carrying `member`, `execution_scope`, `holder_principal_form`, `path_syntax`, `architecture`, `permission_scope`, and `max_path_bytes`, emitting structured outcome events (`"platform_paths_discover_succeeded"`, `"platform_paths_discover_failed"` with `disposition`, `failed_capability`, `recovery_action`, and closed refusal/descriptor identifiers), retry events naming `max_retry_attempts` and `retry_base_backoff_millis`, deadline-elapsed events naming `deadline_millis`, and bound-reached events naming `max_path_bytes` — with zero measured durations, zero `Instant`, and zero raw paths or secret bytes (`RO-04`, `RO-05@v2`).
//! - `#[cfg(any(test, feature = "test-support"))]` builders and deterministic port-contract fixture wiring (with `#[derive(Default)]` `*Overrides` structs and zero enum builders on enum types):
//!   - `ValidatedMacosPlatformPathsAdapterParamsOverrides` and `build_validated_macos_platform_paths_adapter_params`.
//!   - `build_macos_platform_paths_adapter` constructing a deterministic healthy `MacosPlatformPathsAdapter` runnable on any CI host OS (`Linux`, `macOS`, `Windows`) for `run_platform_paths_producer_contract` and `run_platform_paths_consumer_contract`.
//!   - `build_macos_platform_paths_port_contract_deps` wiring a healthy `MacosPlatformPathsAdapter`, all six deterministic `PlatformPathsOuterRefusalScenario::ALL` adapter fixtures, and a retry-recovering `MacosPlatformPathsAdapter` into `PlatformPathsPortContractDeps` for `run_platform_paths_port_contract` (`CompleteDeterministic`).
//!
//! Branches (`MacosPlatformPathsAdapter::from_validated`, accessors `member`, `settings`, `declaration`, `call_bounds`, conversions `into_port_arc`, `into_registered_member`, and metadata-only `Debug`):
//! - `BRANCH-MACOS-ADAPTER-FROM-VALIDATED-AND-INSPECT`: Condition: `MacosPlatformPathsAdapter::from_validated` is invoked with any `ValidatedMacosPlatformPathsAdapterParams`, and `member`, `settings`, `declaration`, `call_bounds`, `std::fmt::Debug`, `into_port_arc`, or `into_registered_member` is inspected.
//!   Decision: projects `PlatformPathsMemberDeclaration` infallibly via `declare_macos_platform_paths_member`, binds the private live macOS host probe with zero runtime validation, exposes immutable accessors, renders metadata-only secret-free and path-free `std::fmt::Debug`, and coerces `Arc::new(self)` into `Arc<dyn IPlatformPathsPort>` or `PlatformPathsRegisteredMember::from_validated` (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `declare_macos_platform_paths_member` from [`crate::declaration`], `MacosPlatformPathsSettings::call_bounds` from [`crate::settings`], `PlatformPathsRegisteredMember::from_validated` from [`platform_paths_port::call`], and `std::fmt::Formatter::debug_struct`.
//!   Outcome: returns `MacosPlatformPathsAdapter` with `member() == PlatformPathsIdentifier::Macos`, `declaration().path_syntax() == PathSyntaxKind::PosixAbsolute`, path-free `Debug`, and `dyn`-compatible `IPlatformPathsPort` registration.
//!
//! Branches (`IPlatformPathsPort::discover` on `MacosPlatformPathsAdapter`):
//! - `BRANCH-MACOS-DISCOVER-PRE-DECODE-INPUT-SLOT-REFUSAL`: Condition: `accept_platform_paths` over `self.declaration`, `params.plan_parameters`, `payload.execution_scope_kind()`, and `payload.input_forms()` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == Some(expected_slot)` (`HolderPrincipal` or `HostTarget`).
//!   Decision: refuses the unaccepted input-slot form descriptor inside the `"platform_paths.discover"` span ahead of receipt decoding or host lookup (`SI-03`, `SI-05`, `XA-04`), emits `"platform_paths_discover_failed"` naming `disposition`, `failed_capability`, `recovery_action`, and `expected_slot` (`RO-04`, `RO-05@v2`), and builds `NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`.
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`] over [`boundary_wrappers::single_use_wrapper`], `PlatformPathsError::from_pre_effect_refusal_with_recovery` from [`platform_paths_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsRefusalDetail::ReceiptFormRefusal { expected_slot }`, and zero unconsumed single-use wrappers without invoking host discovery.
//! - `BRANCH-MACOS-DISCOVER-PRE-DECODE-STAGE-REFUSAL`: Condition: `accept_platform_paths` returns `Err(composition_refusal)` with `composition_refusal.failed_slot() == None` (`UnadmittedExecutionScope`, `PlanPathSyntaxMismatch`, `UnsupportedPlanArchitecture`, `UnsupportedPlanPermissionScope`, or `PathByteLimitExceedsMemberMaximum`).
//!   Decision: refuses invoking host discovery inside the `"platform_paths.discover"` span (`SI-03`, `SI-05`, `ST-02`, `XA-04`), emits `"platform_paths_discover_bound_reached"` naming `max_path_bytes` when `composition_refusal` is `PathByteLimitExceedsMemberMaximum`, emits `"platform_paths_discover_failed"` (`RO-04`, `RO-05@v2`), and boxes `composition_refusal` intact into `PlatformPathsError::from_pre_effect_member_source_with_recovery` under `PreEffectPlatformPathsDisposition::ValueRefusal` with `PlatformPathsDiscoveryInput::empty_single_use_recovery()`.
//!   Dependency: `accept_platform_paths` and `PlatformPathsCompositionRefusal::failed_slot` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::empty_single_use_recovery` from [`platform_paths_port::port`], `PlatformPathsError::from_pre_effect_member_source_with_recovery` from [`platform_paths_port::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, opaque member source downcasting to `&PlatformPathsCompositionRefusal`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-INPUT-RECEIPT-REFUSAL`: Condition: `accept_platform_paths` returns `Ok(expected_output_forms)` and `payload.input().decode_receipt(PlatformPathsDiscoveryInputReceiptParams { accepted_forms: payload.input_forms() })` returns `Err(product_error)`.
//!   Decision: refuses malformed `PrincipalId` or `HostTargetProduct` encodings ahead of host discovery (`SI-03`, `SI-05`, `XA-04`), wraps `product_error` via `MacosPlatformPathsError::PortProduct(product_error).into_platform_paths_error(...)`, and emits `"platform_paths_discover_failed"` inside the span (`RO-04`, `RO-05@v2`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt` from [`platform_paths_port::port`] over [`protocol_products::deployment_identity`], `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `member == Some(PlatformPathsIdentifier::Macos)`, opaque member source downcasting to `&PlatformPathsPortProductError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-HOST-OR-SCOPE-VALUE-REFUSAL`: Condition: pre-decode acceptance and input receipt decode succeed, and host discovery reports `UnsupportedHostOperatingSystem`, `UnsupportedHostArchitecture`, `UnsupportedPathSyntax`, or `NonExclusivePermissionScope` (non-retryable host or permission-scope value refusals).
//!   Decision: does not retry non-retryable value refusals, converts the `MacosPlatformPathsError` via `into_platform_paths_error`, and emits `"platform_paths_discover_failed"` inside the span without leaking paths or secrets (`SI-03`, `SI-05`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], `tokio::time::timeout`, and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `member == Some(PlatformPathsIdentifier::Macos)`, opaque member source downcasting to `&MacosPlatformPathsError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-MISSING-BASE-DIR-OR-UNRETRYABLE-TRANSIENT`: Condition: host discovery reports `MissingMacosBaseDirectory`, or reports `TransientOsDiscoveryFailure { source, failure_class, attempts_made: 1 }` when `call_bounds.max_retry_attempts() == 0` or `!call_bounds.retryable_transient_failures().contains(&failure_class)`.
//!   Decision: fails closed immediately without retrying unconfigured or non-transient host errors (`SI-03`, `XA-04`), converts the `MacosPlatformPathsError` via `into_platform_paths_error`, and emits `"platform_paths_discover_failed"` inside the span (`RO-04`, `RO-05@v2`).
//!   Dependency: `PlatformPathsCallBounds::max_retry_attempts` and `PlatformPathsCallBounds::retryable_transient_failures` from [`platform_paths_port::declaration`], `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `member == Some(PlatformPathsIdentifier::Macos)`, opaque member source downcasting to `&MacosPlatformPathsError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-DEADLINE-EXCEEDED`: Condition: a host discovery attempt exceeds `call_bounds.deadline_millis()` under `tokio::time::timeout`.
//!   Decision: cancels the pending attempt without holding any lock guard, emits `"platform_paths_discover_deadline_elapsed"` naming `setting = "deadline_millis"` and `source`, emits `"platform_paths_discover_failed"`, and maps `MacosPlatformPathsError::DiscoveryDeadlineExceeded { source, deadline_millis }` via `into_platform_paths_error` (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PlatformPathsCallBounds::deadline_millis` from [`platform_paths_port::declaration`], `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], `tokio::time::timeout`, and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `PlatformPathsFailedCapability::OsDirectoryDiscoveryBoundary`, opaque member source downcasting to `&MacosPlatformPathsError::DiscoveryDeadlineExceeded`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-TRANSIENT-RETRY-EXHAUSTED`: Condition: host discovery repeatedly returns a retryable `TransientOsDiscoveryFailure { source, failure_class, .. }` admitted by `call_bounds.retryable_transient_failures()` across the initial attempt and all `call_bounds.max_retry_attempts()` retries.
//!   Decision: emits `"platform_paths_discover_retry"` naming `max_retry_attempts`, `retry_base_backoff_millis`, `failure_class`, and `attempt` before each bounded backoff-with-jitter `tokio::time::sleep`, stops after `1 + max_retry_attempts` attempts, emits `"platform_paths_discover_failed"`, and maps `MacosPlatformPathsError::TransientOsDiscoveryFailure { source, failure_class, attempts_made }` via `into_platform_paths_error` (`SI-03`, `XA-04`, `RO-04`, `RO-05@v2`).
//!   Dependency: `PlatformPathsCallBounds` from [`platform_paths_port::declaration`], `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], `tokio::time::timeout`, `tokio::time::sleep`, and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::PreEffectFailure`, `attempts_made == 1 + max_retry_attempts`, opaque member source downcasting to `&MacosPlatformPathsError`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-LAYOUT-LIMIT-OR-COINCIDENCE-REFUSAL`: Condition: host discovery returns candidate base directories (or explicit `settings.override_for(kind)` overrides), and assembling the six `StoreRootKind::ALL` paths yields a path exceeding `params.plan_parameters.path_byte_limit()`, a coinciding or nested ancestor/descendant pair across any two `StoreRootKind` roots, or a `StoreRootDirectoryProduct` / `DiscoveredPlatformPaths` encoding or receipt-decode error.
//!   Decision: refuses the layout fail-closed (`SI-03`, `SI-05`, `ST-02`, `XA-04`), emitting `"platform_paths_discover_bound_reached"` naming `setting = "max_path_bytes"` on `StoreRootPathExceedsLimit` and `"platform_paths_discover_failed"` inside the span (`RO-04`, `RO-05@v2`), and maps `MacosPlatformPathsError::StoreRootPathExceedsLimit`, `MacosPlatformPathsError::CoincidingStoreRoots`, or `MacosPlatformPathsError::PortProduct` via `into_platform_paths_error`.
//!   Dependency: `MacosPlatformPathsSettings::override_for` from [`crate::settings`], `StoreRootDirectoryProduct::try_new` and `DiscoveredPlatformPaths::try_new` from [`platform_paths_port::port`], `MacosPlatformPathsError::into_platform_paths_error` from [`crate::error`], and direct `tracing` span/event macros.
//!   Outcome: returns `Err(PlatformPathsError)` inside `PlatformPathsCallFuture` with `PlatformPathsDisposition::ValueRefusal`, `PlatformPathsFailedCapability::StoreRootDirectoryLayout`, `member == Some(PlatformPathsIdentifier::Macos)`, and zero unconsumed single-use wrappers.
//! - `BRANCH-MACOS-DISCOVER-SIX-STORE-ROOTS-SUCCESS`: Condition: pre-decode acceptance and input receipt decode succeed, host discovery succeeds (either on the initial attempt or after one or more bounded transient retries within `call_bounds.max_retry_attempts()`), and all six `StoreRootKind::ALL` macOS POSIX absolute paths (full macOS `Library` layout, compact `/m<s><8-hex>/<r>` layout when `path_byte_limit` is tight, or explicit non-coinciding overrides) satisfy `path_byte_limit`, pairwise non-coincidence, `StoreRootDirectoryProduct::try_new`, `DiscoveredPlatformPaths::try_new`, and `DiscoveredPlatformPaths::decode_receipt` against `expected_output_forms`.
//!   Decision: verifies all six `ST-02` store-root products conform to `expected_output_forms`, emits `"platform_paths_discover_succeeded"` (`outcome = "ok"`, `store_root_count = ST02_STORE_ROOT_COUNT`) inside the `"platform_paths.discover"` span with zero duration fields (`RO-04`, `RO-05@v2`), and returns the six-root bundle (`SI-03`, `SI-05`, `ST-02`).
//!   Dependency: `accept_platform_paths` from [`platform_paths_port::acceptance`], `PlatformPathsDiscoveryInput::decode_receipt`, `StoreRootDirectoryProduct::try_new`, `DiscoveredPlatformPaths::try_new`, and `DiscoveredPlatformPaths::decode_receipt` from [`platform_paths_port::port`], `MacosPlatformPathsSettings::override_for` from [`crate::settings`], `tokio::time::timeout`, `tokio::time::sleep`, and direct `tracing` span/event macros.
//!   Outcome: returns `Ok(DiscoveredPlatformPaths)` inside `PlatformPathsCallFuture` covering all six distinct principal-exclusive macOS `ST-02` store-root directory products.
//!
//! Dependencies:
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
#![cfg_attr(
    any(test, feature = "test-support"),
    doc = "- [`platform_paths_port::port_substitute`]"
)]
#![cfg_attr(test, doc = "- [`telemetry_capture::capture`]")]

mod interface;
mod layout;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod probe;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_contracts_and_telemetry;
#[cfg(test)]
mod test_errors_and_retries;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use platform_paths_port::acceptance::{
    PlatformPathsAcceptanceDeps, PlatformPathsAcceptanceParams, PlatformPathsAcceptancePayload,
    PlatformPathsCompositionRefusal, accept_platform_paths,
};
use platform_paths_port::call::{
    PlatformPathsRegisteredMember, ValidatedPlatformPathsRegisteredMemberParams,
};
use platform_paths_port::declaration::{
    PlatformPathsCallBounds, PlatformPathsIdentifier, PlatformPathsMemberDeclaration,
    ST02_STORE_ROOT_COUNT, StoreRootKind,
};
use platform_paths_port::error::{
    NonReplayPlatformPathsRefusalDetail, PlatformPathsError, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsRecoveryAction, PreEffectMemberSourceRecoveryParams,
    PreEffectPlatformPathsDisposition, PreEffectRefusalRecoveryParams,
};
use platform_paths_port::port::{
    DiscoveredPlatformPaths, IPlatformPathsPort, PlatformPathsCallFuture,
    PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams, PlatformPathsPortParams,
    PlatformPathsPortPayload, ProductErrorToFamilyErrorParams,
};
use tracing::Instrument as _;

use crate::declaration::{
    DeclareMacosPlatformPathsMemberDeps, DeclareMacosPlatformPathsMemberParams,
    DeclareMacosPlatformPathsMemberPayload, declare_macos_platform_paths_member,
};
use crate::error::MacosPlatformPathsError;
use crate::settings::MacosPlatformPathsSettings;

use interface::MacosHostDirectoryProbe;
use layout::{AssembleMacosStoreRootsParams, assemble_six_store_roots};
use probe::{
    compute_retry_backoff_millis, deadline_source_for_probe, probe_macos_base_directories,
};

struct AcceptanceFailureClassification {
    failed_capability: PlatformPathsFailedCapability,
    recovery_action: PlatformPathsRecoveryAction,
}

const fn classify_composition_refusal(
    refusal: &PlatformPathsCompositionRefusal,
) -> AcceptanceFailureClassification {
    match refusal {
        PlatformPathsCompositionRefusal::UnadmittedExecutionScope { .. } => {
            AcceptanceFailureClassification {
                failed_capability: PlatformPathsFailedCapability::ExecutionIdempotencyGuard,
                recovery_action: PlatformPathsRecoveryAction::InspectExecutionStateWithFreshKey,
            }
        }
        PlatformPathsCompositionRefusal::UnsupportedHolderPrincipalForm { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanPermissionScope { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetPermissionScope { .. }
        | PlatformPathsCompositionRefusal::HostTargetPermissionScopeMismatch { .. } => {
            AcceptanceFailureClassification {
                failed_capability: PlatformPathsFailedCapability::HolderPrincipalScope,
                recovery_action: PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions,
            }
        }
        PlatformPathsCompositionRefusal::PlanPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::HostTargetPathSyntaxMismatch { .. }
        | PlatformPathsCompositionRefusal::UnsupportedPlanArchitecture { .. }
        | PlatformPathsCompositionRefusal::UnsupportedHostTargetArchitecture { .. }
        | PlatformPathsCompositionRefusal::HostTargetArchitectureMismatch { .. } => {
            AcceptanceFailureClassification {
                failed_capability: PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
                recovery_action: PlatformPathsRecoveryAction::SelectSupportedPlatformMember,
            }
        }
        PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum { .. } => {
            AcceptanceFailureClassification {
                failed_capability: PlatformPathsFailedCapability::StoreRootDirectoryLayout,
                recovery_action: PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots,
            }
        }
    }
}

fn emit_discover_failed_event(
    error: PlatformPathsError,
    expected_slot: Option<&'static str>,
) -> Box<PlatformPathsError> {
    let context = error.context();
    tracing::warn!(
        target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
        event = "platform_paths_discover_failed",
        disposition = error.disposition().name(),
        failed_capability = context.failed_capability.name(),
        recovery_action = context.recovery_action.name(),
        store_root = context.store_root.map(StoreRootKind::name),
        expected_slot,
        "macOS platform-paths discovery failed"
    );
    Box::new(error)
}

impl MacosPlatformPathsAdapter {
    /// Constructs [`MacosPlatformPathsAdapter`] infallibly from pre-fold validated settings, projecting its static [`PlatformPathsMemberDeclaration`] via [`declare_macos_platform_paths_member`] (`SI-03`, `SI-05`, `ST-02`).
    #[must_use]
    pub fn from_validated(params: ValidatedMacosPlatformPathsAdapterParams) -> Self {
        let declaration = declare_macos_platform_paths_member(
            &DeclareMacosPlatformPathsMemberDeps {},
            DeclareMacosPlatformPathsMemberParams {},
            DeclareMacosPlatformPathsMemberPayload {
                settings: params.settings.clone(),
            },
        );
        Self {
            settings: params.settings,
            declaration,
            probe: MacosHostDirectoryProbe::Live,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    fn from_validated_with_probe(
        params: ValidatedMacosPlatformPathsAdapterParams,
        probe: MacosHostDirectoryProbe,
    ) -> Self {
        let declaration = declare_macos_platform_paths_member(
            &DeclareMacosPlatformPathsMemberDeps {},
            DeclareMacosPlatformPathsMemberParams {},
            DeclareMacosPlatformPathsMemberPayload {
                settings: params.settings.clone(),
            },
        );
        Self {
            settings: params.settings,
            declaration,
            probe,
        }
    }

    /// Returns the closed [`PlatformPathsIdentifier::Macos`] family-member identifier.
    #[must_use]
    pub const fn member(&self) -> PlatformPathsIdentifier {
        self.declaration.member()
    }

    /// Returns a shared reference to the pre-fold validated [`MacosPlatformPathsSettings`].
    #[must_use]
    pub const fn settings(&self) -> &MacosPlatformPathsSettings {
        &self.settings
    }

    /// Returns a shared reference to the projected static [`PlatformPathsMemberDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &PlatformPathsMemberDeclaration {
        &self.declaration
    }

    /// Returns a shared reference to the admitted [`PlatformPathsCallBounds`].
    #[must_use]
    pub fn call_bounds(&self) -> &PlatformPathsCallBounds {
        self.settings.call_bounds()
    }

    /// Wraps this concrete macOS adapter into a dynamically dispatchable [`Arc<dyn IPlatformPathsPort>`].
    #[must_use]
    pub fn into_port_arc(self) -> Arc<dyn IPlatformPathsPort> {
        Arc::new(self)
    }

    /// Converts this adapter into a [`PlatformPathsRegisteredMember`] pairing its projected declaration with its `dyn IPlatformPathsPort` handle.
    #[must_use]
    pub fn into_registered_member(self) -> PlatformPathsRegisteredMember {
        let declaration = self.declaration.clone();
        let port: Arc<dyn IPlatformPathsPort> = Arc::new(self);
        PlatformPathsRegisteredMember::from_validated(
            ValidatedPlatformPathsRegisteredMemberParams { declaration, port },
        )
    }

    async fn discover_inner(
        &self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> Result<DiscoveredPlatformPaths, Box<PlatformPathsError>> {
        let input_forms = payload.input_forms();
        let execution_key = payload.execution_key;
        let holder_principal_form = input_forms.holder_principal;

        let expected_output_forms = match accept_platform_paths(
            &PlatformPathsAcceptanceDeps {},
            PlatformPathsAcceptanceParams {
                declaration: self.declaration.clone(),
                plan_parameters: params.plan_parameters,
            },
            PlatformPathsAcceptancePayload {
                execution_scope: payload.execution_scope_kind(),
                input_forms,
            },
        ) {
            Ok(forms) => forms,
            Err(composition_refusal) => {
                let classification = classify_composition_refusal(&composition_refusal);
                let context = PlatformPathsFailureContext {
                    execution_key: Some(execution_key),
                    member: Some(self.declaration.member()),
                    principal_form: Some(holder_principal_form),
                    store_root: None,
                    failed_capability: classification.failed_capability,
                    recovery_action: classification.recovery_action,
                };
                if let Some(expected_slot) = composition_refusal.failed_slot() {
                    let error = PlatformPathsError::from_pre_effect_refusal_with_recovery(
                        PreEffectRefusalRecoveryParams {
                            disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                            context,
                            detail: NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                                expected_slot,
                            },
                            unconsumed_single_use_inputs:
                                PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                        },
                    );
                    return Err(emit_discover_failed_event(
                        error,
                        Some(expected_slot.name()),
                    ));
                }
                if let PlatformPathsCompositionRefusal::PathByteLimitExceedsMemberMaximum {
                    requested_limit,
                    member_max_limit,
                    ..
                } = composition_refusal
                {
                    tracing::warn!(
                        target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
                        event = "platform_paths_discover_bound_reached",
                        setting = "max_path_bytes",
                        requested_max_path_bytes = requested_limit.as_u16(),
                        member_max_path_bytes = member_max_limit.as_u16(),
                        "plan path_byte_limit exceeds macOS member maximum"
                    );
                }
                let error = PlatformPathsError::from_pre_effect_member_source_with_recovery(
                    PreEffectMemberSourceRecoveryParams {
                        disposition: PreEffectPlatformPathsDisposition::ValueRefusal,
                        context,
                        source: Box::new(composition_refusal),
                        unconsumed_single_use_inputs:
                            PlatformPathsDiscoveryInput::empty_single_use_recovery(),
                    },
                );
                return Err(emit_discover_failed_event(error, None));
            }
        };

        let error_params = ProductErrorToFamilyErrorParams {
            execution_key: Some(execution_key),
            member: Some(self.declaration.member()),
            principal_form: Some(holder_principal_form),
        };

        let decoded_input =
            match payload
                .input()
                .decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
                    accepted_forms: input_forms,
                }) {
                Ok(view) => view,
                Err(product_error) => {
                    let error = MacosPlatformPathsError::PortProduct(product_error)
                        .into_platform_paths_error(error_params);
                    return Err(emit_discover_failed_event(error, None));
                }
            };

        let call_bounds = self.settings.call_bounds();
        let deadline_millis = call_bounds.deadline_millis();
        let max_retry_attempts = call_bounds.max_retry_attempts();
        let retry_base_backoff_millis = call_bounds.retry_base_backoff_millis();
        let retryable_failures = call_bounds.retryable_transient_failures();
        let permission_scope = decoded_input.host_target.permission_scope;
        let requested_architecture = decoded_input.host_target.architecture;

        let mut attempt_index: u8 = 0;
        let base_dirs = loop {
            let probe_result = tokio::time::timeout(
                Duration::from_millis(deadline_millis),
                probe_macos_base_directories(&self.probe, permission_scope, requested_architecture),
            )
            .await;

            match probe_result {
                Err(_elapsed) => {
                    let source = deadline_source_for_probe(&self.probe, permission_scope);
                    tracing::warn!(
                        target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
                        event = "platform_paths_discover_deadline_elapsed",
                        setting = "deadline_millis",
                        deadline_millis,
                        source = source.name(),
                        "macOS platform-paths discovery deadline elapsed"
                    );
                    let error = MacosPlatformPathsError::DiscoveryDeadlineExceeded {
                        source,
                        deadline_millis,
                    }
                    .into_platform_paths_error(error_params);
                    return Err(emit_discover_failed_event(error, None));
                }
                Ok(Ok(dirs)) => break dirs,
                Ok(Err(MacosPlatformPathsError::TransientOsDiscoveryFailure {
                    source,
                    failure_class,
                    ..
                })) => {
                    if attempt_index < max_retry_attempts
                        && retryable_failures.contains(&failure_class)
                    {
                        let backoff_millis = compute_retry_backoff_millis(
                            retry_base_backoff_millis,
                            attempt_index,
                            &execution_key,
                        );
                        let next_attempt = attempt_index.saturating_add(1);
                        tracing::warn!(
                            target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
                            event = "platform_paths_discover_retry",
                            max_retry_attempts,
                            retry_base_backoff_millis,
                            failure_class = failure_class.name(),
                            source = source.name(),
                            attempt = next_attempt,
                            "retrying transient macOS platform-paths discovery failure"
                        );
                        tokio::time::sleep(Duration::from_millis(backoff_millis)).await;
                        attempt_index = next_attempt;
                        continue;
                    }
                    let attempts_made = attempt_index.saturating_add(1);
                    let error = MacosPlatformPathsError::TransientOsDiscoveryFailure {
                        source,
                        failure_class,
                        attempts_made,
                    }
                    .into_platform_paths_error(error_params);
                    return Err(emit_discover_failed_event(error, None));
                }
                Ok(Err(member_error)) => {
                    let error = member_error.into_platform_paths_error(error_params);
                    return Err(emit_discover_failed_event(error, None));
                }
            }
        };

        match assemble_six_store_roots(AssembleMacosStoreRootsParams {
            settings: &self.settings,
            base_dirs: &base_dirs,
            holder_principal: &decoded_input.holder_principal,
            holder_principal_form,
            permission_scope,
            path_byte_limit: params.plan_parameters.path_byte_limit(),
            expected_output_forms,
        }) {
            Ok(discovered) => {
                tracing::info!(
                    target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
                    event = "platform_paths_discover_succeeded",
                    outcome = "ok",
                    store_root_count = ST02_STORE_ROOT_COUNT,
                    "macOS platform-paths discovery succeeded"
                );
                Ok(discovered)
            }
            Err(layout_error) => {
                if let MacosPlatformPathsError::StoreRootPathExceedsLimit {
                    store_root,
                    actual_bytes,
                    max_path_bytes,
                } = &layout_error
                {
                    tracing::warn!(
                        target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
                        event = "platform_paths_discover_bound_reached",
                        setting = "max_path_bytes",
                        store_root = store_root.name(),
                        actual_bytes = *actual_bytes,
                        max_path_bytes = max_path_bytes.as_u16(),
                        "macOS store-root path exceeded admitted max_path_bytes ceiling"
                    );
                }
                let error = layout_error.into_platform_paths_error(error_params);
                Err(emit_discover_failed_event(error, None))
            }
        }
    }
}

impl fmt::Debug for MacosPlatformPathsAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let overridden_store_roots: Vec<StoreRootKind> = self
            .settings
            .store_root_overrides()
            .keys()
            .copied()
            .collect();
        f.debug_struct("MacosPlatformPathsAdapter")
            .field("declaration", &self.declaration)
            .field("call_bounds", self.settings.call_bounds())
            .field("overridden_store_roots", &overridden_store_roots)
            .finish()
    }
}

impl IPlatformPathsPort for MacosPlatformPathsAdapter {
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a> {
        let input_forms = payload.input_forms();
        let span = tracing::info_span!(
            target: MACOS_PLATFORM_PATHS_TRACING_TARGET,
            "platform_paths.discover",
            member = self.declaration.member().name(),
            execution_scope = payload.execution_scope_kind().name(),
            holder_principal_form = input_forms.holder_principal.name(),
            path_syntax = params.plan_parameters.target_path_syntax().name(),
            architecture = params.plan_parameters.target_architecture().name(),
            permission_scope = params.plan_parameters.permission_scope().name(),
            max_path_bytes = params.plan_parameters.path_byte_limit().as_u16(),
        );
        Box::pin(
            async move {
                self.discover_inner(params, payload)
                    .await
                    .map_err(|boxed| *boxed)
            }
            .instrument(span),
        )
    }
}
