//! Uniquely owned thread-safe `NpmPackageHostError` preserving inner hashing, storage, and CAS errors with misrouted single-use wrapper recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`hashing_port::error`], [`storage_port::error`], [`cas_port::error`], [`package_host_port::declaration`], and [`package_host_port::error`].
//!
//! This adapter-error folder sits directly above [`crate::declaration`] inside `adapter-package-host-npm` with zero `tokio` or OS socket-handle exposure and owns the uniquely owned thread-safe member error surface lifted into `PackageHostError` from [`package_host_port::error`] by `adapter-package-host-npm/adapter`.
//! Every `NpmPackageHostError` keeps `PackageHostIdentifier::Npm` attribution (`NPM_PACKAGE_HOST_MEMBER_IDENTIFIER` from [`crate::declaration`]), preserves inner `HashingError` ([`hashing_port::error`]), `StorageError` ([`storage_port::error`]), and `CasError` ([`cas_port::error`]) unchanged for reference downcasting and `std::error::Error::source` chaining, and confines loopback transport and OS I/O failures into a closed handle-free classification (`XA-01`, `PR-01`).
//! It also returns any misrouted `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]) from read-only slots by move without dropping or consuming it (`XA-02`), renders strictly form-descriptor-only secret-free diagnostics over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`] (`XA-04@v2`), and stays pointer-sized via uniquely owned heap storage (`std::mem::size_of::<NpmPackageHostError>() == std::mem::size_of::<usize>()`, strictly below Clippy's `128`-byte `result_large_err` threshold, `XA-04@v2`).
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `XA-04@v2`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Closed in-memory diagnostic and failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and total lowercase snake-case `const fn name(self) -> &'static str` (declaring zero wire codes and zero boundary parsers because member errors are strictly in-memory diagnostic and recovery values, never persisted or reconstructed from outcome records):
//!   - `NpmPackageHostFailureCategory` (`ALL: [Self; 14]`): `LoopbackTransport` (`"loopback_transport"`), `CallDeadlineExceeded` (`"call_deadline_exceeded"`), `ConcurrencyLimitReached` (`"concurrency_limit_reached"`), `PreParseRequestBounds` (`"pre_parse_request_bounds"`), `MalformedHttpRequest` (`"malformed_http_request"`), `LeastAuthorityRefusal` (`"least_authority_refusal"`), `DeclarationRefusal` (`"declaration_refusal"`), `CompetingAliasRoots` (`"competing_alias_roots"`), `UnregisteredAlias` (`"unregistered_alias"`), `VerifiedTarballMismatch` (`"verified_tarball_mismatch"`), `PackumentSynthesis` (`"packument_synthesis"`), `InnerHashing` (`"inner_hashing"`), `InnerStorage` (`"inner_storage"`), and `InnerCas` (`"inner_cas"`).
//!   - `LoopbackTransportFailureKind` (`ALL: [Self; 6]`): `BindAddressInUse` (`"bind_address_in_use"`), `BindPermissionDenied` (`"bind_permission_denied"`), `ListenerClosed` (`"listener_closed"`), `ConnectionReset` (`"connection_reset"`), `UnexpectedEof` (`"unexpected_eof"`), and `IoFailure` (`"io_failure"`), confining `std::io::Error` and loopback socket handles strictly inside `adapter-package-host-npm/adapter` so no OS handle or vendor error type escapes (`XA-01`, `XA-02`, `PR-01`).
//!   - `NpmPackageHostInnerFamily` (`ALL: [Self; 3]`): `Hashing` (`"hashing"`), `Storage` (`"storage"`), and `Cas` (`"cas"`), exposing `const fn into_inner_selection(self) -> PackageHostInnerSelection` mapping onto `PackageHostInnerSelection::{Hashing, Storage, Cas}` from [`package_host_port::declaration`].
//! - Closed adapter-local pre-effect cause `NpmPackageHostLocalCause` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, carrying zero raw secret bytes and zero OS or vendor handles):
//!   - Operational pre-effect transport, deadline, and concurrency failures (`PreEffectPackageHostDisposition::PreEffectFailure`):
//!     - `LoopbackTransport { operation: PackageHostOperationKind, kind: LoopbackTransportFailureKind, bind_port: u16 }` (`PR-01`, `XA-01`).
//!     - `CallDeadlineExceeded { operation: PackageHostOperationKind, deadline_millis: u32 }` (`PR-01`, `XA-01`).
//!     - `ConcurrencyLimitReached { operation: PackageHostOperationKind, max_concurrent_requests: u16 }` (`XA-01`, `XA-02`).
//!   - Read-only request-intake, least-authority, declaration, alias, tarball-verification, and packument-synthesis value refusals (`PreEffectPackageHostDisposition::ValueRefusal`):
//!     - `PreParseRequestBounds { actual_bytes: usize, ceiling: PreParseRequestCeiling }` (`XA-01`, `XA-02`, over `PreParseRequestCeiling` from [`package_host_port::declaration`]).
//!     - `MalformedHttpRequest { operation: PackageHostOperationKind, raw_byte_length: usize }` (`XA-01`, `PR-01`).
//!     - `LeastAuthorityViolation { scope: PackageHostAuthorityScope, violation: PackageHostAuthorityViolation }` (`XA-02`, over `PackageHostAuthorityScope` from [`package_host_port::declaration`] and `PackageHostAuthorityViolation` from [`package_host_port::error`], including `SecretMaterialExposure { secret_form: SecretFormDescriptor }` over [`boundary_wrappers::secret_wrapper`] and `SingleUseInputOnReadOnlySlot { slot, single_use_form }` over [`boundary_wrappers::single_use_wrapper`]).
//!     - `AdapterDeclaration(NpmPackageHostDeclarationError)` (`XA-01`, from [`crate::declaration`], surfaced unchanged via `std::error::Error::source`).
//!     - `PortDeclaration(PackageHostDeclarationError)` (`XA-01`, `PR-01`, `PR-02`, `PR-09`, from [`package_host_port::declaration`], surfaced unchanged via `std::error::Error::source`).
//!     - `CompetingAliasRoots { alias_key: PackageAliasKey, evidence_policy: AliasEvidencePolicy, competing_roots: CompetingAssetRoots }` (`PR-02`, failing closed with deterministic ascending `CompetingAssetRoots` from [`package_host_port::declaration`]).
//!     - `UnregisteredAlias { alias_key: PackageAliasKey }` (`PR-01`, `PR-02`).
//!     - `VerifiedTarballMismatch { alias_key: PackageAliasKey }` (`PR-01`, `PR-02`).
//!     - `PackumentSynthesis { package_name: PackageName, upstream_availability: UpstreamRegistryAvailability, reason: PackumentSynthesisFailureReason }` (`PR-09`, over `PackageName` and `UpstreamRegistryAvailability` from [`package_host_port::declaration`] and `PackumentSynthesisFailureReason` from [`package_host_port::error`]).
//!   - Exposes `const fn category(&self) -> NpmPackageHostFailureCategory`, `const fn pre_effect_disposition(&self) -> PreEffectPackageHostDisposition`, and `const fn competing_roots(&self) -> Option<&CompetingAssetRoots>`.
//! - Closed four-arm owned cause `NpmPackageHostErrorCause` (`!Clone`, `!Copy`, `Debug`, `Display`, `Send + Sync + 'static`, zero `Arc` or `Rc`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) and borrowed view `NpmPackageHostErrorCauseRef<'a>` (`Clone`, `Copy`, `Debug`):
//!   - `Local(NpmPackageHostLocalCause)` / `Local(&'a NpmPackageHostLocalCause)`.
//!   - `Hashing(HashingError)` / `Hashing(&'a HashingError)` preserving `HashingError` from [`hashing_port::error`] unchanged.
//!   - `Storage(StorageError)` / `Storage(&'a StorageError)` preserving `StorageError` from [`storage_port::error`] unchanged.
//!   - `Cas(CasError)` / `Cas(&'a CasError)` preserving `CasError` from [`cas_port::error`] unchanged.
//! - Total inner-family disposition mappers (exhaustive four-arm projections preserving every inner disposition losslessly without collapsing or discarding unexpected post-custody inner errors):
//!   - `map_hashing_disposition(disposition: HashingDisposition) -> PackageHostDisposition` over [`hashing_port::error`] and [`package_host_port::error`].
//!   - `map_storage_disposition(disposition: StorageDisposition) -> PackageHostDisposition` over [`storage_port::error`] and [`package_host_port::error`].
//!   - `map_cas_disposition(disposition: CasDisposition) -> PackageHostDisposition` over [`cas_port::error`] and [`package_host_port::error`].
//! - Typed infallible constructor-params structs, closed constructor sum, recovery split, decomposition record, and pointer-sized thread-safe `NpmPackageHostError`:
//!   - `LocalNpmPackageHostErrorParams { pub cause: NpmPackageHostLocalCause, pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`, bounding `BTreeMap<PackageHostInputSlot, SingleUseWrapper>` to `0..=3` entries in deterministic `PackageHostInputSlot` order over [`package_host_port::declaration`] and [`boundary_wrappers::single_use_wrapper`]).
//!   - `MisroutedSingleUseErrorParams { pub slot: PackageHostInputSlot, pub wrapper: SingleUseWrapper }` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`), typing the `XA-02` least-authority refusal path for a misrouted single-use wrapper on a read-only slot.
//!   - `NpmPackageHostErrorConstructorParams` (`!Clone`, `!Copy`, `Debug`, `Send + Sync + 'static`): `Local(LocalNpmPackageHostErrorParams)`, `MisroutedSingleUse(MisroutedSingleUseErrorParams)`, `Hashing(HashingError)`, `Storage(StorageError)`, and `Cas(CasError)`.
//!   - `NpmPackageHostErrorRecoverySplit { pub error: NpmPackageHostError, pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` and `NpmPackageHostErrorParts { pub cause: NpmPackageHostErrorCause, pub misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }` (`!Clone`, `!Copy`, `Debug`, `Display`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!   - `NpmPackageHostError` (`!Clone`, `!Copy`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`, plus `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`, zero `Arc` or `Rc`, zero raw secret bytes):
//!     Holds uniquely owned `inner: Box<NpmPackageHostErrorInner>` over private `NpmPackageHostErrorInner { cause: NpmPackageHostErrorCause, misrouted_single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper> }`.
//!     Boxing `NpmPackageHostErrorInner` keeps `std::mem::size_of::<NpmPackageHostError>() == std::mem::size_of::<usize>()` (`< 128` bytes) so every direct `Result<_, NpmPackageHostError>` return satisfies `clippy::result_large_err` without lint suppressions or outer `Box` return wrappers (`XA-04@v2`), while built-in `Box` place dereferencing preserves `const fn` inspection, by-value `SingleUseWrapper` move recovery, and drop-time scrubbing.
//!     Because every `NpmPackageHostLocalCause` is strictly pre-effect and inner family calls execute strictly after least-authority gating (initializing `misrouted_single_use_inputs` to `BTreeMap::new()` on `Hashing`, `Storage`, and `Cas` arms), post-custody inner errors carrying misrouted single-use wrappers are unrepresentable at compile time and every constructor is total and infallible:
//!     - Infallible constructors: `from_local(params: LocalNpmPackageHostErrorParams) -> Self`, `from_misrouted_single_use(params: MisroutedSingleUseErrorParams) -> Self`, `from_hashing_error(error: HashingError) -> Self` (`From<HashingError>`), `from_storage_error(error: StorageError) -> Self` (`From<StorageError>`), `from_cas_error(error: CasError) -> Self` (`From<CasError>`), and `new(params: NpmPackageHostErrorConstructorParams) -> Self` (`From<NpmPackageHostErrorConstructorParams>`).
//!     - Non-consuming inspectors: `const fn member_identifier(&self) -> PackageHostIdentifier` (returning `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER`), `fn disposition(&self) -> PackageHostDisposition`, `const fn category(&self) -> NpmPackageHostFailureCategory`, `fn cause(&self) -> NpmPackageHostErrorCauseRef<'_>`, `const fn local_cause(&self) -> Option<&NpmPackageHostLocalCause>`, `const fn inner_family(&self) -> Option<NpmPackageHostInnerFamily>`, `const fn inner_hashing_error(&self) -> Option<&HashingError>`, `const fn inner_storage_error(&self) -> Option<&StorageError>`, `const fn inner_cas_error(&self) -> Option<&CasError>`, and `const fn competing_roots(&self) -> Option<&CompetingAssetRoots>`.
//!     - Misrouted single-use inspection and error chaining: `fn has_misrouted_single_use_inputs(&self) -> bool`, `fn misrouted_single_use_forms(&self) -> BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>`, and `std::error::Error::source(&self) -> Option<&(dyn std::error::Error + 'static)>` (surfacing `Some` on `Hashing`, `Storage`, `Cas`, `Local(AdapterDeclaration(_))`, and `Local(PortDeclaration(_))` via trait upcasting with zero `as` casts, and `None` on other local data causes).
//!     - Consuming recovery and family-error lifting: `fn into_recovery_split(self) -> NpmPackageHostErrorRecoverySplit`, `fn into_misrouted_single_use_inputs(self) -> BTreeMap<PackageHostInputSlot, SingleUseWrapper>`, `fn into_parts(self) -> NpmPackageHostErrorParts`, and `fn into_package_host_error(self) -> PackageHostError` (`From<NpmPackageHostError> for PackageHostError`, transferring `misrouted_single_use_inputs` into `PackageHostError` on pre-effect dispositions and boxing the intact `split.error` as `PackageHostError`'s opaque member source so `PackageHostError::downcast_member_source::<NpmPackageHostError>` recovers `self` and its nested inner family error by reference).
//!     - Test-gated equality rationale: `PartialEq` and `Eq` on `NpmPackageHostErrorCause`, `NpmPackageHostError`, `NpmPackageHostErrorParts`, and `NpmPackageHostErrorRecoverySplit` are gated to `#[cfg(any(test, feature = "test-support"))]` because both `SingleUseWrapper` ([`boundary_wrappers::single_use_wrapper`]) and `CasError` ([`cas_port::error`]) expose constant-time payload and outer equality strictly under `#[cfg(any(test, feature = "test-support"))]` so production builds expose zero unkeyed secret-content comparison oracle.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` (`#[derive(Default)]`) and `build_<type>` builders for every owned struct (`LocalNpmPackageHostErrorParams`, `MisroutedSingleUseErrorParams`, `NpmPackageHostErrorRecoverySplit`, `NpmPackageHostErrorParts`) plus `build_npm_package_host_error`, `build_misrouted_single_use_npm_package_host_error` (composing `build_secret_wrapper` from [`boundary_wrappers::secret_wrapper`] and `build_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`]), `build_hashing_npm_package_host_error`, `build_storage_npm_package_host_error`, and `build_cas_npm_package_host_error` (with zero enum builders on closed sets or sum enums).
//!
//! Branches (`NpmPackageHostFailureCategory`, `LoopbackTransportFailureKind`, and `NpmPackageHostInnerFamily` canonical `Ord`, `ALL`, `name`, and `into_inner_selection`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: `NpmPackageHostFailureCategory::ALL`, `LoopbackTransportFailureKind::ALL`, and `NpmPackageHostInnerFamily::ALL` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every closed identifier set in strictly ascending declaration order matching its `ALL` slice.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically in strictly ascending order.
//! - `BRANCH-CLOSED-IDENTIFIER-SPELLING-AND-INNER-SELECTION`:
//!   Condition: `name(self)` is called on any variant of `NpmPackageHostFailureCategory`, `LoopbackTransportFailureKind`, or `NpmPackageHostInnerFamily`, or `NpmPackageHostInnerFamily::into_inner_selection(self)` is called on `Hashing`, `Storage`, or `Cas`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and projects `NpmPackageHostInnerFamily` onto `PackageHostInnerSelection::{Hashing, Storage, Cas}` from [`package_host_port::declaration`].
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or exact `PackageHostInnerSelection`.
//!
//! Branches (`map_hashing_disposition`, `map_storage_disposition`, and `map_cas_disposition`):
//! - `BRANCH-MAP-INNER-DISPOSITION-PRE-EFFECT`:
//!   Condition: `map_hashing_disposition`, `map_storage_disposition`, or `map_cas_disposition` receives `ValueRefusal` or `PreEffectFailure` from [`hashing_port::error`], [`storage_port::error`], or [`cas_port::error`].
//!   Decision: exhaustive `match` maps `ValueRefusal` to `PackageHostDisposition::ValueRefusal` and `PreEffectFailure` to `PackageHostDisposition::PreEffectFailure` without reclassifying or widening pre-effect inner failures (`XA-04@v2`).
//!   Dependency: none.
//!   Outcome: returns `PackageHostDisposition::ValueRefusal` or `PackageHostDisposition::PreEffectFailure`.
//! - `BRANCH-MAP-INNER-DISPOSITION-POST-CUSTODY`:
//!   Condition: `map_hashing_disposition`, `map_storage_disposition`, or `map_cas_disposition` receives `SettledPostEffectFailure` or `AmbiguousInFlightFailure` from [`hashing_port::error`], [`storage_port::error`], or [`cas_port::error`].
//!   Decision: exhaustive `match` preserves post-custody inner dispositions losslessly as `PackageHostDisposition::SettledPostEffectFailure` or `PackageHostDisposition::AmbiguousInFlightFailure` so unexpected post-custody inner failures are never downgraded to pre-effect refusals (`XA-04@v2`).
//!   Dependency: none.
//!   Outcome: returns `PackageHostDisposition::SettledPostEffectFailure` or `PackageHostDisposition::AmbiguousInFlightFailure`.
//!
//! Branches (`NpmPackageHostLocalCause::category`, `pre_effect_disposition`, and `competing_roots`):
//! - `BRANCH-LOCAL-CAUSE-PRE-EFFECT-OPERATIONAL`:
//!   Condition: `self` is `LoopbackTransport`, `CallDeadlineExceeded`, or `ConcurrencyLimitReached`.
//!   Decision: exhaustive `match` maps each operational failure onto its matching `NpmPackageHostFailureCategory`, `PreEffectPackageHostDisposition::PreEffectFailure`, and `None` for `competing_roots` (`XA-01`, `PR-01`).
//!   Dependency: none.
//!   Outcome: returns `LoopbackTransport` / `CallDeadlineExceeded` / `ConcurrencyLimitReached`, `PreEffectPackageHostDisposition::PreEffectFailure`, or `None`.
//! - `BRANCH-LOCAL-CAUSE-VALUE-REFUSAL-AND-COMPETING-ROOTS`:
//!   Condition: `self` is `PreParseRequestBounds`, `MalformedHttpRequest`, `LeastAuthorityViolation`, `AdapterDeclaration`, `PortDeclaration`, `CompetingAliasRoots`, `UnregisteredAlias`, `VerifiedTarballMismatch`, or `PackumentSynthesis`.
//!   Decision: exhaustive `match` maps each refusal variant onto its matching `NpmPackageHostFailureCategory` and `PreEffectPackageHostDisposition::ValueRefusal`, returning `Some(competing_roots)` exclusively on `CompetingAliasRoots` (`PR-02`) and `None` on all other value-refusal variants (`XA-01`, `XA-02`, `PR-01`, `PR-09`).
//!   Dependency: none.
//!   Outcome: returns the variant's `NpmPackageHostFailureCategory`, `PreEffectPackageHostDisposition::ValueRefusal`, or `Option<&CompetingAssetRoots>`.
//!
//! Branches (`NpmPackageHostError::from_local`, `from_misrouted_single_use`, `from_hashing_error`, `from_storage_error`, `from_cas_error`, and `new`):
//! - `BRANCH-CONSTRUCT-LOCAL-ERROR`:
//!   Condition: `NpmPackageHostError::from_local(params)` or `NpmPackageHostError::new(NpmPackageHostErrorConstructorParams::Local(params))` is invoked with `LocalNpmPackageHostErrorParams`.
//!   Decision: boxes `(NpmPackageHostErrorCause::Local(params.cause), params.misrouted_single_use_inputs)` inside uniquely owned `Box<NpmPackageHostErrorInner>` without copying or touching wrapped single-use bytes (`XA-02`, `XA-04@v2`).
//!   Dependency: none.
//!   Outcome: returns pointer-sized `NpmPackageHostError` (`size_of::<NpmPackageHostError>() == size_of::<usize>()`) holding the local cause and moved `misrouted_single_use_inputs`.
//! - `BRANCH-CONSTRUCT-MISROUTED-SINGLE-USE-ERROR`:
//!   Condition: `NpmPackageHostError::from_misrouted_single_use(params)` or `NpmPackageHostError::new(NpmPackageHostErrorConstructorParams::MisroutedSingleUse(params))` is invoked with `MisroutedSingleUseErrorParams { slot, wrapper }`.
//!   Decision: inspects `single_use_form = params.wrapper.form_descriptor()` non-consumingly without reading raw bytes, constructs `NpmPackageHostLocalCause::LeastAuthorityViolation { scope: NPM_PACKAGE_HOST_AUTHORITY_SCOPE, violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot { slot: params.slot, single_use_form } }`, inserts `(params.slot, params.wrapper)` by move into `misrouted_single_use_inputs`, and boxes the pair inside `Box<NpmPackageHostErrorInner>` (`XA-02`, `XA-04@v2`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`], `NPM_PACKAGE_HOST_AUTHORITY_SCOPE` from [`crate::declaration`].
//!   Outcome: returns pointer-sized `NpmPackageHostError` with `ValueRefusal` disposition, `LeastAuthorityRefusal` category, and `params.wrapper` preserved unconsumed under `params.slot`.
//! - `BRANCH-CONSTRUCT-INNER-FAMILY-ERROR`:
//!   Condition: `from_hashing_error(error)` (`From<HashingError>`), `from_storage_error(error)` (`From<StorageError>`), `from_cas_error(error)` (`From<CasError>`), or `NpmPackageHostError::new` with `Hashing`, `Storage`, or `Cas` is invoked.
//!   Decision: moves the inner `HashingError`, `StorageError`, or `CasError` unchanged into `NpmPackageHostErrorCause::{Hashing, Storage, Cas}` paired with `misrouted_single_use_inputs: BTreeMap::new()` inside uniquely owned `Box<NpmPackageHostErrorInner>` (`XA-04@v2`).
//!   Dependency: none.
//!   Outcome: returns pointer-sized `NpmPackageHostError` preserving the exact inner family error unchanged with zero misrouted single-use wrappers.
//!
//! Branches (`NpmPackageHostError` non-consuming inspectors and `std::error::Error::source`):
//! - `BRANCH-INSPECT-LOCAL-CAUSE-AND-SOURCE`:
//!   Condition: `member_identifier`, `disposition`, `category`, `cause`, `local_cause`, `inner_family`, `inner_hashing_error`, `inner_storage_error`, `inner_cas_error`, `competing_roots`, or `std::error::Error::source` is called on an `NpmPackageHostError` holding `NpmPackageHostErrorCause::Local(local)`.
//!   Decision: returns `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER`, `local.pre_effect_disposition().into_disposition()`, `local.category()`, `NpmPackageHostErrorCauseRef::Local(local)`, `Some(local)`, `None` for `inner_family` and all three inner-error accessors, `local.competing_roots()`, and `Some(err)` from `std::error::Error::source` on `AdapterDeclaration(err)` and `PortDeclaration(err)` (with `None` on all other local data causes) via trait upcasting with zero `as` casts.
//!   Dependency: `NpmPackageHostLocalCause::pre_effect_disposition`, `PreEffectPackageHostDisposition::into_disposition` from [`package_host_port::error`], `NpmPackageHostLocalCause::category`, `NpmPackageHostLocalCause::competing_roots`.
//!   Outcome: exposes exact local cause metadata, competing roots on `PR-02` refusals, and declaration error sources without cloning or consuming `self`.
//! - `BRANCH-INSPECT-INNER-FAMILY-CAUSE-AND-SOURCE`:
//!   Condition: `member_identifier`, `disposition`, `category`, `cause`, `local_cause`, `inner_family`, `inner_hashing_error`, `inner_storage_error`, `inner_cas_error`, `competing_roots`, or `std::error::Error::source` is called on an `NpmPackageHostError` holding `Hashing(err)`, `Storage(err)`, or `Cas(err)`.
//!   Decision: returns `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER`, maps the inner error's disposition via `map_hashing_disposition` / `map_storage_disposition` / `map_cas_disposition`, returns `InnerHashing` / `InnerStorage` / `InnerCas`, `NpmPackageHostErrorCauseRef::{Hashing, Storage, Cas}(err)`, `None` for `local_cause` and `competing_roots`, `Some(NpmPackageHostInnerFamily::{Hashing, Storage, Cas})`, `Some(err)` on the matching `inner_*_error` accessor (`None` on the other two), and `Some(err)` from `std::error::Error::source` via trait upcasting with zero `as` casts (`XA-04@v2`).
//!   Dependency: `HashingError::disposition` from [`hashing_port::error`], `StorageError::disposition` from [`storage_port::error`], `CasError::disposition` from [`cas_port::error`], `map_hashing_disposition`, `map_storage_disposition`, `map_cas_disposition`.
//!   Outcome: exposes the intact borrowed inner family error reference and mapped `PackageHostDisposition` without altering or erasing the inner error's runtime type.
//! - `BRANCH-INSPECT-MISROUTED-SINGLE-USE-FORMS`:
//!   Condition: `has_misrouted_single_use_inputs(&self)` or `misrouted_single_use_forms(&self)` is called on `&NpmPackageHostError`.
//!   Decision: checks `!self.inner.misrouted_single_use_inputs.is_empty()` and projects each `(slot, wrapper)` entry in deterministic `BTreeMap` slot order to `(*slot, wrapper.form_descriptor())` without reading or copying wrapped payload bytes (`XA-02`, `XA-04@v2`).
//!   Dependency: `SingleUseWrapper::form_descriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `bool` or the slot-ordered `BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>`.
//!
//! Branches (`NpmPackageHostError::into_recovery_split`, `into_misrouted_single_use_inputs`, `into_parts`, `into_package_host_error`, `From<NpmPackageHostError> for PackageHostError`, and drop scrubbing):
//! - `BRANCH-EXTRACT-RECOVERY-SPLIT-AND-PARTS`:
//!   Condition: caller consumes `NpmPackageHostError` via `into_recovery_split(self)`, `into_misrouted_single_use_inputs(self)`, or `into_parts(self)`.
//!   Decision: unboxes `*self.inner` by value, moving `misrouted_single_use_inputs` out intact without cloning or dropping; `into_recovery_split` reconstructs `split.error` with the exact `cause` and `BTreeMap::new()` so `split.error` retains full `Error::source` and inner-error inspection alongside moved `SingleUseWrapper` recovery, while dropping an unrecovered `NpmPackageHostError`, `NpmPackageHostErrorRecoverySplit`, or `NpmPackageHostErrorParts` invokes `SingleUseWrapper::drop` across all carried wrappers (`XA-02`, `XA-04@v2`).
//!   Dependency: `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `NpmPackageHostErrorRecoverySplit`, `BTreeMap<PackageHostInputSlot, SingleUseWrapper>`, or `NpmPackageHostErrorParts`, or scrubs carried `SingleUseWrapper` bytes in place on drop.
//! - `BRANCH-LIFT-PRE-EFFECT-INTO-PACKAGE-HOST-ERROR`:
//!   Condition: `into_package_host_error(self)` (`From<NpmPackageHostError> for PackageHostError`) is called when `self.disposition().into_narrowing()` is `PackageHostDispositionNarrowing::PreEffect(pre_effect)`.
//!   Decision: splits `self` via `into_recovery_split` and constructs `PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams { member: NPM_PACKAGE_HOST_MEMBER_IDENTIFIER, disposition: pre_effect, source: Box::new(split.error), unconsumed_single_use_inputs: split.misrouted_single_use_inputs })` (`XA-02`, `XA-04@v2`).
//!   Dependency: `NpmPackageHostError::disposition`, `PackageHostDisposition::into_narrowing`, `NpmPackageHostError::into_recovery_split`, `PackageHostError::from_pre_effect_member` from [`package_host_port::error`], `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER` from [`crate::declaration`].
//!   Outcome: returns `PackageHostError` holding `PackageHostIdentifier::Npm`, `pre_effect.into_disposition()`, moved `misrouted_single_use_inputs`, and `Box<NpmPackageHostError>` recoverable via `PackageHostError::downcast_member_source::<NpmPackageHostError>`.
//! - `BRANCH-LIFT-POST-CUSTODY-INTO-PACKAGE-HOST-ERROR`:
//!   Condition: `into_package_host_error(self)` (`From<NpmPackageHostError> for PackageHostError`) is called when `self.disposition().into_narrowing()` is `PackageHostDispositionNarrowing::PostCustody(post_custody)` (arising solely from a post-custody inner `HashingError`, `StorageError`, or `CasError`).
//!   Decision: splits `self` via `into_recovery_split` (whose `misrouted_single_use_inputs` is guaranteed empty by construction) and constructs `PackageHostError::from_post_custody_member(PostCustodyMemberErrorParams { member: NPM_PACKAGE_HOST_MEMBER_IDENTIFIER, disposition: post_custody, source: Box::new(split.error) })` (`XA-04@v2`).
//!   Dependency: `NpmPackageHostError::disposition`, `PackageHostDisposition::into_narrowing`, `NpmPackageHostError::into_recovery_split`, `PackageHostError::from_post_custody_member` from [`package_host_port::error`], `NPM_PACKAGE_HOST_MEMBER_IDENTIFIER` from [`crate::declaration`].
//!   Outcome: returns `PackageHostError` holding `PackageHostIdentifier::Npm`, `post_custody.into_disposition()`, zero unconsumed single-use inputs, and `Box<NpmPackageHostError>` preserving the inner family error unchanged.
//!
//! Branches (`std::fmt::Debug` and `std::fmt::Display` across `NpmPackageHostLocalCause`, `NpmPackageHostErrorCause`, `NpmPackageHostError`, `NpmPackageHostErrorParts`, and `NpmPackageHostErrorRecoverySplit`):
//! - `BRANCH-DIAGNOSTICS-DEBUG-AND-DISPLAY-SECRET-FREE`:
//!   Condition: `NpmPackageHostLocalCause`, `NpmPackageHostErrorCause`, `NpmPackageHostError`, `NpmPackageHostErrorParts`, or `NpmPackageHostErrorRecoverySplit` (with or without secret-backed `SingleUseWrapper` entries or `SecretFormDescriptor` authority violations) is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`PackageHostIdentifier::name`, `NpmPackageHostFailureCategory::name`, `PackageHostDisposition::name`, `PackageHostOperationKind::name`, `LoopbackTransportFailureKind::name`, `PackageHostAuthorityScope::name`, `PackageHostAuthorityViolation::kind_name`, `AliasEvidencePolicy::name`, `UpstreamRegistryAvailability::name`, `PackumentSynthesisFailureReason::kind_name`, `PackageHostInputSlot::name`), formats `CompetingAliasRoots` deterministically through `PreEffectPackageHostRefusalDetail::CompetingAliasRoots` `Display` (`PR-02`), delegates inner `HashingError`, `StorageError`, `CasError`, `NpmPackageHostDeclarationError`, and `PackageHostDeclarationError` diagnostics unchanged, and renders every carried `SingleUseWrapper` solely via `(slot.name(), wrapper.form_descriptor())`, never reading or emitting raw secret bytes or suggesting insecure bypasses (`XA-02`, `XA-04@v2`).
//!   Dependency: `PackageHostIdentifier::name`, `NpmPackageHostFailureCategory::name`, `PackageHostDisposition::name`, `PackageHostInputSlot::name`, `SingleUseWrapper::form_descriptor`, `PreEffectPackageHostRefusalDetail::fmt`, `HashingError::fmt`, `StorageError::fmt`, `CasError::fmt`, `NpmPackageHostDeclarationError::fmt`, `PackageHostDeclarationError::fmt`, `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output safe for direct workspace instrumentation and returns `std::fmt::Result`.
//!
//! Branches (`PartialEq::eq` on `NpmPackageHostErrorCause`, `NpmPackageHostError`, `NpmPackageHostErrorParts`, and `NpmPackageHostErrorRecoverySplit`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-OUTER-EQ-MATCH-AND-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `NpmPackageHostErrorCause`, `NpmPackageHostError`, `NpmPackageHostErrorParts`, or `NpmPackageHostErrorRecoverySplit` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive `match` compares same-arm `Local`, `Hashing`, `Storage`, and `Cas` causes (returning `false` on cross-arm pairs) and compares `misrouted_single_use_inputs` via `BTreeMap` equality delegating to constant-time `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Dependency: `NpmPackageHostLocalCause::eq`, `HashingError::eq` from [`hashing_port::error`], `StorageError::eq` from [`storage_port::error`], `CasError::eq` from [`cas_port::error`], `SingleUseWrapper::eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `true` when cause and constant-time misrouted single-use inputs match and `false` on any cause or single-use input difference.

mod error_fmt;
mod identifiers;
mod interface;
mod local_cause;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod npm_error;
#[cfg(test)]
mod test_error_construction_and_inspection;
#[cfg(test)]
mod test_identifiers_and_local_cause;
#[cfg(test)]
mod test_recovery_lifting_fmt_and_equality;

pub use identifiers::{map_cas_disposition, map_hashing_disposition, map_storage_disposition};
pub use interface::{
    LocalNpmPackageHostErrorParams, LoopbackTransportFailureKind, MisroutedSingleUseErrorParams,
    NpmPackageHostError, NpmPackageHostErrorCause, NpmPackageHostErrorCauseRef,
    NpmPackageHostErrorConstructorParams, NpmPackageHostErrorParts,
    NpmPackageHostErrorRecoverySplit, NpmPackageHostFailureCategory, NpmPackageHostInnerFamily,
    NpmPackageHostLocalCause,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    LocalNpmPackageHostErrorParamsOverrides, MisroutedSingleUseErrorParamsOverrides,
    NpmPackageHostErrorPartsOverrides, NpmPackageHostErrorRecoverySplitOverrides,
    build_cas_npm_package_host_error, build_hashing_npm_package_host_error,
    build_local_npm_package_host_error_params, build_misrouted_single_use_error_params,
    build_misrouted_single_use_npm_package_host_error, build_npm_package_host_error,
    build_npm_package_host_error_parts, build_npm_package_host_error_recovery_split,
    build_storage_npm_package_host_error,
};
