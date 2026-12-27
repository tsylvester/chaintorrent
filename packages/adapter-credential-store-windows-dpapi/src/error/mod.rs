//! Thread-safe uniquely owned `WindowsDpapiError` confining Windows DPAPI handles and Win32 error details locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use wrapping keys by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`credential_store_port::declaration`], and [`credential_store_port::error`].
//!
//! This adapter-error folder owns the concrete member error surface for the Windows DPAPI native keystore adapter, keeping all Win32 DPAPI handles, `DATA_BLOB` structures, and protected ciphertext bytes private while converting into `CredentialStoreError` from [`credential_store_port::error`] bound to `WINDOWS_DPAPI_IDENTIFIER` from [`crate::declaration`].
//! Production code in this folder derives zero `Default`, holds zero `Arc` or `Rc` handles, emits zero `tracing` calls (adapter instrumentation lives exclusively in `crate::adapter`), and forbids `unsafe` (`#![forbid(unsafe_code)]`).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types:
//! - Closed-set failure classifications (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn tag(self) -> u8` (`1_u8..=N_u8` so zero-initialized memory never aliases a valid discriminant):
//!   - `WindowsDpapiErrorCauseKind` (`DpapiBackend`, `IdempotencyStore`; `ALL: [Self; 2]`; spellings `"dpapi_backend"`, `"idempotency_store"`; tags `1_u8`, `2_u8`) partitioning local Windows DPAPI backend failures from propagated inner `IdempotencyStoreError` failures.
//!   - `WindowsDpapiBackendFailureKind` (`ProtectDataFailed`, `UnprotectDataFailed`, `SlotNotFound`, `SlotAlreadyExists`, `SlotStateConflict`, `HolderPrincipalUnauthorized`, `SlotRecordCorrupted`, `DeadlineExceeded`, `BackendUnavailable`, `StorageIoFailed`, `PostEffectVerificationFailed`; `ALL: [Self; 11]`; canonical snake-case spellings `"protect_data_failed"` through `"post_effect_verification_failed"`; tags `1_u8..=11_u8`).
//!     Rationale: enumerating local DPAPI backend failure modes as a closed set keeps Win32 handle types, OS buffer pointers, and vendor structures confined inside the adapter while giving callers structured, secret-free failure classification (`IW-04`, `CR-07`, `XA-04@v2`).
//! - Secret-free local backend failure context `WindowsDpapiBackendDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`; zero `Default`, zero secret bytes):
//!   - Carries `pub failure_kind: WindowsDpapiBackendFailureKind`, `pub slot_id: Option<WrappingKeySlotId>` and `pub expected_width: Option<WrappingKeyWidthClass>` from [`credential_store_port::declaration`], `pub fencing_token: Option<FencingToken>` from [`boundary_wrappers::idempotency_primitives`], and `pub win32_error_code: Option<u32>` (non-secret Win32 `GetLastError` / `HRESULT` diagnostic code).
//! - Cause input and borrowed inspection sums:
//!   - Move-only boundary constructor sum `WindowsDpapiCauseInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`) enumerating `DpapiBackend(WindowsDpapiBackendDetail)` and `IdempotencyStore(IdempotencyStoreError)` over `IdempotencyStoreError` from [`idempotency_store_port::error`].
//!   - Borrowed inspection sum `WindowsDpapiCauseView<'a>` (`Clone`, `Copy`, `Debug`) enumerating `DpapiBackend(&'a WindowsDpapiBackendDetail)` and `IdempotencyStore(&'a IdempotencyStoreError)`.
//! - Uniquely owned thread-safe member error `WindowsDpapiError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `std::mem::size_of::<WindowsDpapiError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!   - Seals private closed-sum `WindowsDpapiErrorState` behind uniquely owned `Box<WindowsDpapiErrorState>` across four arms: `PreEffectBackend`, `PostCustodyBackend`, `PreEffectIdempotencyStore`, and `PostCustodyIdempotencyStore`, storing `CredentialStoreUnconsumedInputs` from [`credential_store_port::error`] solely on pre-effect arms so post-custody arms cannot hold unconsumed wrappers in memory.
//!     Rationale: heap-allocating `WindowsDpapiErrorState` behind uniquely owned `Box` keeps `WindowsDpapiError` pointer-sized (`< 128` bytes) so direct `Result<_, WindowsDpapiError>` returns satisfy `clippy::result_large_err` without lint suppressions or reference sharing (`XA-04@v2`).
//!   - Infallible total constructors from typed state (zero runtime checks, zero panics):
//!     - `WindowsDpapiError::new_pre_effect_backend(params: PreEffectBackendErrorParams) -> Self` (`PreEffectBackendErrorParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub detail: WindowsDpapiBackendDetail, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `WindowsDpapiError::new_post_custody_backend(params: PostCustodyBackendErrorParams) -> Self` (`PostCustodyBackendErrorParams { pub disposition: PostCustodyCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub detail: WindowsDpapiBackendDetail }`).
//!     - `WindowsDpapiError::new_idempotency_store(params: IdempotencyStoreErrorParams) -> Self` (`IdempotencyStoreErrorParams { pub operation_kind: CredentialStoreOperationKind, pub source: IdempotencyStoreError }`) exhaustively deriving `PreEffectIdempotencyStore` (with `CredentialStoreUnconsumedInputs::empty()`) or `PostCustodyIdempotencyStore` from `params.source.disposition()` so outer and inner dispositions agree by construction.
//!   - Fallible boundary and propagation constructors returning `WindowsDpapiErrorReturn = Result<WindowsDpapiError, WindowsDpapiErrorValidationError>`:
//!     - `WindowsDpapiError::from_idempotency_store_error(params: FromIdempotencyStoreErrorParams) -> WindowsDpapiErrorReturn` (`FromIdempotencyStoreErrorParams { pub operation_kind: CredentialStoreOperationKind, pub source: IdempotencyStoreError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`) deriving `CredentialStoreDisposition` from `IdempotencyStoreError::disposition` and preserving `source` unchanged.
//!     - `WindowsDpapiError::try_new(params: WindowsDpapiErrorConstructorParams) -> WindowsDpapiErrorReturn` (`WindowsDpapiErrorConstructorParams { pub disposition: CredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: WindowsDpapiCauseInput, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!   - Non-consuming inspectors:
//!     - `const fn member_identifier(&self) -> CredentialStoreIdentifier` (always returning `WINDOWS_DPAPI_IDENTIFIER` from [`crate::declaration`]), `const fn disposition(&self) -> CredentialStoreDisposition`, `const fn operation_kind(&self) -> CredentialStoreOperationKind`, `const fn cause_kind(&self) -> WindowsDpapiErrorCauseKind`, `cause(&self) -> WindowsDpapiCauseView<'_>`, `const fn backend_detail(&self) -> Option<&WindowsDpapiBackendDetail>`, `const fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError>`, `idempotency_store_operation(&self) -> Option<IdempotencyStoreOperationKind>` over [`idempotency_store_port::declaration`], `const fn has_unconsumed_inputs(&self) -> bool`, `unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>` over [`boundary_wrappers::single_use_wrapper`], and `unconsumed_secret_form(&self) -> Option<SecretFormDescriptor>` over [`boundary_wrappers::secret_wrapper`].
//!   - Consuming recovery and family-error conversion methods:
//!     - `into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs` returning unconsumed single-use wrapping keys and secret wrappers by move on pre-effect arms or `CredentialStoreUnconsumedInputs::empty()` on post-custody arms.
//!     - `split_unconsumed_inputs(self) -> WindowsDpapiErrorSplit` (`WindowsDpapiErrorSplit { pub error_without_inputs: WindowsDpapiError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`) detaching unconsumed wrappers while preserving `WindowsDpapiError` and any inner `IdempotencyStoreError` unchanged.
//!     - `into_credential_store_error(self) -> CredentialStoreError` moving unconsumed wrappers into `CredentialStoreError` and boxing `WindowsDpapiError` as its opaque `OpaqueCredentialStoreMemberError` source bound to `WINDOWS_DPAPI_IDENTIFIER` (`IW-04`, `CR-07`, `XA-04@v2`).
//!   - Implements form-descriptor-only `std::fmt::Debug`, actionable secret-free `std::fmt::Display`, `std::error::Error` (`source` returning `Some(inner)` on `IdempotencyStore` arms and `None` on `DpapiBackend` arms with zero `as` casts), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq` over `disposition`, `operation_kind`, cause (`WindowsDpapiBackendDetail` or `IdempotencyStoreError`), and constant-time `CredentialStoreUnconsumedInputs` (gated to test configurations because `SecretWrapper` and `SingleUseWrapper` restrict constant-time equality to test builds so production code never exposes secret-bearing wrappers to equality predicates).
//! - Secret-free uniquely owned boundary validation error `WindowsDpapiErrorValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`, zero secret bytes):
//!   - `UnconsumedInputsOnPostCustodyDisposition { disposition: CredentialStoreDisposition }`
//!   - `IdempotencyDispositionMismatch { declared: CredentialStoreDisposition, inner: IdempotencyStoreDisposition }`
//! - Test-support builders behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - `#[derive(Default)]` `*Overrides` structs and `build_*` builders for `WindowsDpapiBackendDetail`, `PreEffectBackendErrorParams`, `PostCustodyBackendErrorParams`, `IdempotencyStoreErrorParams`, `FromIdempotencyStoreErrorParams`, `WindowsDpapiErrorConstructorParams`, `WindowsDpapiErrorSplit`, and `WindowsDpapiError` (`build_pre_effect_backend_windows_dpapi_error`, `build_post_custody_backend_windows_dpapi_error`, `build_pre_effect_idempotency_store_windows_dpapi_error`, `build_post_custody_idempotency_store_windows_dpapi_error`, and `build_windows_dpapi_error`).
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, and `tag` mappings):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `WindowsDpapiErrorCauseKind` and `WindowsDpapiBackendFailureKind`, plus `WindowsDpapiBackendDetail` values, are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `tag` order (`1_u8..=N_u8`) and orders `WindowsDpapiBackendDetail` deterministically by field order.
//!   Dependency: `Ord::cmp`, `WindowsDpapiErrorCauseKind::tag`, and `WindowsDpapiBackendFailureKind::tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero tags.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: any closed variant of `WindowsDpapiErrorCauseKind` or `WindowsDpapiBackendFailureKind` is queried via `name(self)` or `tag(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` tag.
//!
//! Branches (`WindowsDpapiError` infallible constructors `new_pre_effect_backend`, `new_post_custody_backend`, and `new_idempotency_store`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-BACKEND`: Condition: `PreEffectBackendErrorParams` supplied to `new_pre_effect_backend`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.detail`, and `params.unconsumed_inputs` inside uniquely owned `Box<WindowsDpapiErrorState>` (`PreEffectBackend` arm, pointer-sized `< 128` bytes) with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `WindowsDpapiError` preserving `unconsumed_inputs` for pre-effect move recovery.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-BACKEND`: Condition: `PostCustodyBackendErrorParams` supplied to `new_post_custody_backend`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, and `params.detail` inside uniquely owned `Box<WindowsDpapiErrorState>` (`PostCustodyBackend` arm, pointer-sized `< 128` bytes) carrying zero unconsumed-input storage.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `WindowsDpapiError` with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-NEW-IDEMPOTENCY-STORE-PRE-EFFECT`: Condition: `IdempotencyStoreErrorParams` supplied to `new_idempotency_store` with `params.source.disposition()` equal to `IdempotencyStoreDisposition::ValueRefusal` or `IdempotencyStoreDisposition::PreEffectFailure`.
//!   Decision: exhaustively maps `params.source.disposition()` onto `PreEffectCredentialStoreDisposition` and boxes `params.operation_kind`, unchanged inner `params.source`, and `CredentialStoreUnconsumedInputs::empty()` inside uniquely owned `Box<WindowsDpapiErrorState>` (`PreEffectIdempotencyStore` arm, pointer-sized `< 128` bytes) with zero runtime checks (`XA-04@v2`).
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`] and `CredentialStoreUnconsumedInputs::empty`.
//!   Outcome: returns pointer-sized `WindowsDpapiError` preserving inner `IdempotencyStoreError` unchanged with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-NEW-IDEMPOTENCY-STORE-POST-CUSTODY`: Condition: `IdempotencyStoreErrorParams` supplied to `new_idempotency_store` with `params.source.disposition()` equal to `IdempotencyStoreDisposition::SettledPostEffectFailure` or `IdempotencyStoreDisposition::AmbiguousInFlightFailure`.
//!   Decision: exhaustively maps `params.source.disposition()` onto `PostCustodyCredentialStoreDisposition` and boxes `params.operation_kind` and unchanged inner `params.source` inside uniquely owned `Box<WindowsDpapiErrorState>` (`PostCustodyIdempotencyStore` arm, pointer-sized `< 128` bytes) carrying zero unconsumed-input storage (`XA-04@v2`).
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`].
//!   Outcome: returns pointer-sized `WindowsDpapiError` preserving inner `IdempotencyStoreError` unchanged with `has_unconsumed_inputs() == false`.
//!
//! Branches (`WindowsDpapiError::from_idempotency_store_error` and `WindowsDpapiError::try_new`):
//! - `BRANCH-ERROR-FROM-IDEMPOTENCY-PRE-EFFECT`: Condition: `params.source.disposition()` is `IdempotencyStoreDisposition::ValueRefusal` or `IdempotencyStoreDisposition::PreEffectFailure`.
//!   Decision: maps `ValueRefusal` to `PreEffectCredentialStoreDisposition::ValueRefusal` and `PreEffectFailure` to `PreEffectCredentialStoreDisposition::PreEffectFailure` via exhaustive `match` and boxes `PreEffectIdempotencyStore` preserving `params.source` unchanged and moving `params.unconsumed_inputs` (`IW-04`, `CR-07`, `XA-04@v2`).
//!   Dependency: `IdempotencyStoreError::disposition` from [`idempotency_store_port::error`].
//!   Outcome: returns `Ok(WindowsDpapiError)` in `PreEffectIdempotencyStore` carrying `params.source` unchanged and `params.unconsumed_inputs`.
//! - `BRANCH-ERROR-FROM-IDEMPOTENCY-POST-CUSTODY-VALID`: Condition: `params.source.disposition()` is `IdempotencyStoreDisposition::SettledPostEffectFailure` or `IdempotencyStoreDisposition::AmbiguousInFlightFailure` and `params.unconsumed_inputs.is_empty()`.
//!   Decision: delegates to `new_idempotency_store` preserving `params.source` unchanged inside `PostCustodyIdempotencyStore` (`XA-04@v2`).
//!   Dependency: `IdempotencyStoreError::disposition`, `CredentialStoreUnconsumedInputs::is_empty`, and `WindowsDpapiError::new_idempotency_store`.
//!   Outcome: returns `Ok(WindowsDpapiError)` in `PostCustodyIdempotencyStore` carrying `params.source` unchanged.
//! - `BRANCH-ERROR-FROM-IDEMPOTENCY-POST-CUSTODY-WITH-UNCONSUMED-REFUSED`: Condition: `params.source.disposition()` is `SettledPostEffectFailure` or `AmbiguousInFlightFailure` and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses unconsumed wrappers on a post-custody disposition and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place prior to error return (`CR-07`).
//!   Dependency: `IdempotencyStoreError::disposition`, `CredentialStoreUnconsumedInputs::is_empty`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`.
//!   Outcome: scrubs `params.unconsumed_inputs` and returns `Err(WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition { disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED`: Condition: `params.disposition.into_narrowing()` is `PostCustody(_)` and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses unconsumed wrappers on a post-custody disposition and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place prior to error return (`CR-07`).
//!   Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreUnconsumedInputs::is_empty`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`.
//!   Outcome: scrubs `params.unconsumed_inputs` and returns `Err(WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition { disposition: params.disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-IDEMPOTENCY-DISPOSITION-MISMATCH`: Condition: `params.cause` is `WindowsDpapiCauseInput::IdempotencyStore(source)` whose mapped `CredentialStoreDisposition` disagrees with `params.disposition` (after passing the post-custody unconsumed-inputs check).
//!   Decision: refuses contradictory outer and inner failure dispositions and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place (`CR-07`, `XA-04@v2`).
//!   Dependency: `IdempotencyStoreError::disposition`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`.
//!   Outcome: scrubs `params.unconsumed_inputs` and returns `Err(WindowsDpapiErrorValidationError::IdempotencyDispositionMismatch { declared: params.disposition, inner: source.disposition() })`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params` satisfies both post-custody empty-inputs and idempotency-disposition alignment invariants.
//!   Decision: delegates backend arms to `new_pre_effect_backend` or `new_post_custody_backend`, post-custody idempotency arms to `new_idempotency_store`, and pre-effect idempotency arms directly to boxed `PreEffectIdempotencyStore`.
//!   Dependency: `CredentialStoreDisposition::into_narrowing`, `IdempotencyStoreError::disposition`, `WindowsDpapiError::new_pre_effect_backend`, `WindowsDpapiError::new_post_custody_backend`, and `WindowsDpapiError::new_idempotency_store`.
//!   Outcome: returns `Ok(WindowsDpapiError)` with pointer-sized stack footprint (`std::mem::size_of::<WindowsDpapiError>() == std::mem::size_of::<usize>()`).
//!
//! Branches (`WindowsDpapiError` inspection, consuming move recovery `into_unconsumed_inputs` / `split_unconsumed_inputs`, and `into_credential_store_error`):
//! - `BRANCH-ERROR-INSPECT-METADATA-AND-CAUSE`: Condition: `WindowsDpapiError` borrowed by shared reference across every boxed state arm.
//!   Decision: borrows `&*self.state` and projects `member_identifier` (`WINDOWS_DPAPI_IDENTIFIER`), `disposition` via `into_disposition`, `operation_kind`, `cause_kind`, `cause` (`WindowsDpapiCauseView`), `backend_detail`, `idempotency_store_error`, `idempotency_store_operation` (via `IdempotencyStoreError::operation_kind`), `has_unconsumed_inputs`, `unconsumed_single_use_form`, and `unconsumed_secret_form` without cloning or exposing secret bytes.
//!   Dependency: `PreEffectCredentialStoreDisposition::into_disposition`, `PostCustodyCredentialStoreDisposition::into_disposition`, `IdempotencyStoreError::operation_kind`, and `CredentialStoreUnconsumedInputs` accessors.
//!   Outcome: returns the exact non-secret metadata and borrowed cause view.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT`: Condition: `WindowsDpapiError` holding `PreEffectBackend` or `PreEffectIdempotencyStore` is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes `*self.state` and moves `unconsumed_inputs` out intact without copying or exposing raw secret bytes (`IW-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `CredentialStoreUnconsumedInputs` carrying the unconsumed single-use wrapping key and secret wrapper by move.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY`: Condition: `WindowsDpapiError` holding `PostCustodyBackend` or `PostCustodyIdempotencyStore` is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes and drops `*self.state` and returns `CredentialStoreUnconsumedInputs::empty()`.
//!   Dependency: `CredentialStoreUnconsumedInputs::empty`.
//!   Outcome: returns empty `CredentialStoreUnconsumedInputs`.
//! - `BRANCH-ERROR-SPLIT-UNCONSUMED-INPUTS`: Condition: `WindowsDpapiError` across any state arm is consumed via `split_unconsumed_inputs(self)`.
//!   Decision: on pre-effect arms moves `unconsumed_inputs` into `WindowsDpapiErrorSplit::unconsumed_inputs` and reconstructs `error_without_inputs` with `CredentialStoreUnconsumedInputs::empty()` preserving `detail` or inner `IdempotencyStoreError` unchanged; on post-custody arms returns `self` unchanged alongside `CredentialStoreUnconsumedInputs::empty()`.
//!   Dependency: `CredentialStoreUnconsumedInputs::empty`, `WindowsDpapiError::new_pre_effect_backend`, and `WindowsDpapiError::new_idempotency_store`.
//!   Outcome: returns `WindowsDpapiErrorSplit` with `error_without_inputs.has_unconsumed_inputs() == false` and intact `unconsumed_inputs`.
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT`: Condition: `WindowsDpapiError` holding `PreEffectBackend` or `PreEffectIdempotencyStore` is consumed via `into_credential_store_error(self)`.
//!   Decision: splits out `unconsumed_inputs`, boxes `error_without_inputs` as `OpaqueCredentialStoreMemberError`, and constructs `CredentialStoreError::new_pre_effect_member_source` bound to `WINDOWS_DPAPI_IDENTIFIER` (`IW-04`, `CR-07`, `XA-04@v2`).
//!   Dependency: `WindowsDpapiError::split_unconsumed_inputs` and `CredentialStoreError::new_pre_effect_member_source` from [`credential_store_port::error`].
//!   Outcome: returns `CredentialStoreError` whose `member_source_as::<WindowsDpapiError>()` recovers `&WindowsDpapiError`, whose nested `source()` recovers any inner `&IdempotencyStoreError`, and whose `into_unconsumed_inputs()` returns the unconsumed wrappers by move.
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-POST-CUSTODY`: Condition: `WindowsDpapiError` holding `PostCustodyBackend` or `PostCustodyIdempotencyStore` is consumed via `into_credential_store_error(self)`.
//!   Decision: boxes `self` as `OpaqueCredentialStoreMemberError` and constructs `CredentialStoreError::new_post_custody_member_source` bound to `WINDOWS_DPAPI_IDENTIFIER` (`XA-04@v2`).
//!   Dependency: `CredentialStoreError::new_post_custody_member_source` from [`credential_store_port::error`].
//!   Outcome: returns `CredentialStoreError` with `has_unconsumed_inputs() == false`, recovering `&WindowsDpapiError` via `member_source_as::<WindowsDpapiError>()` and any inner `&IdempotencyStoreError` via `Error::source()`.
//!
//! Branches (`WindowsDpapiError`, `WindowsDpapiBackendDetail`, `WindowsDpapiCauseInput`, and `WindowsDpapiErrorValidationError` diagnostics, `std::error::Error::source`, zeroizing drop, and `#[cfg(any(test, feature = "test-support"))]` equality):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `WindowsDpapiBackendDetail`, `WindowsDpapiCauseInput`, `WindowsDpapiError`, or `WindowsDpapiErrorValidationError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: exhaustive `match` renders closed identifier spellings (`WINDOWS_DPAPI_IDENTIFIER.name()`, `operation_kind.name()`, `disposition.name()`, `failure_kind.name()`), optional `WrappingKeySlotId` / `WrappingKeyWidthClass` / `FencingToken` / `win32_error_code`, inner `IdempotencyStoreError` secret-free `Display`, and `CredentialStoreUnconsumedInputs` form-descriptor-only summaries with zero raw secret bytes or OS handle addresses (`CR-07`, `XA-04@v2`).
//!   Dependency: `CredentialStoreIdentifier::name`, `CredentialStoreOperationKind::name`, `CredentialStoreDisposition::name`, `WindowsDpapiBackendFailureKind::name`, `IdempotencyStoreError::fmt`, `CredentialStoreUnconsumedInputs::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes actionable secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-CHAIN`: Condition: `std::error::Error::source(&self)` is queried on `WindowsDpapiError` or `WindowsDpapiErrorValidationError`.
//!   Decision: returns `Some(inner)` referencing the unchanged `IdempotencyStoreError` on `PreEffectIdempotencyStore` and `PostCustodyIdempotencyStore` arms with zero `as` casts, and returns `None` on `PreEffectBackend`, `PostCustodyBackend`, and `WindowsDpapiErrorValidationError` (`XA-04@v2`).
//!   Dependency: none.
//!   Outcome: preserves typed `IdempotencyStoreError` recovery across the standard `std::error::Error::source` chain.
//! - `BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED`: Condition: an unextracted `WindowsDpapiError` carrying pre-effect `CredentialStoreUnconsumedInputs` drops at scope exit or error unwind.
//!   Decision: automatic `Box<WindowsDpapiErrorState>` drop invokes `SingleUseWrapper::drop` and `SecretWrapper::drop`, overwriting private secret buffers in place with `0_u8` prior to heap deallocation (`CR-07`).
//!   Dependency: `SingleUseWrapper::drop` and `SecretWrapper::drop`.
//!   Outcome: leaves zero residual secret bytes in dropped wrapper buffers.
//! - `BRANCH-ERROR-TEST-EQ-MATCH-AND-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `WindowsDpapiError` or `WindowsDpapiErrorSplit` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition()`, `operation_kind()`, cause (`WindowsDpapiBackendDetail::eq` or `IdempotencyStoreError::eq`), and constant-time `CredentialStoreUnconsumedInputs::eq` (treating post-custody arms as empty).
//!   Dependency: `WindowsDpapiBackendDetail::eq`, `IdempotencyStoreError::eq`, and `CredentialStoreUnconsumedInputs::eq`.
//!   Outcome: returns `true` iff disposition, operation kind, cause, and constant-time unconsumed-wrapper state all match, and `false` otherwise.

mod error_traits;
mod identifiers;
mod interface;

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(test)]
mod test;

#[cfg(test)]
mod test_recovery_and_traits;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing, CredentialStoreError,
    CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PostCustodyMemberErrorParams, PreEffectCredentialStoreDisposition, PreEffectMemberErrorParams,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};

use crate::declaration::WINDOWS_DPAPI_IDENTIFIER;

use identifiers::map_idempotency_disposition;
use interface::WindowsDpapiErrorState;

pub use interface::{
    FromIdempotencyStoreErrorParams, IdempotencyStoreErrorParams, PostCustodyBackendErrorParams,
    PreEffectBackendErrorParams, WindowsDpapiBackendDetail, WindowsDpapiBackendFailureKind,
    WindowsDpapiCauseInput, WindowsDpapiCauseView, WindowsDpapiError, WindowsDpapiErrorCauseKind,
    WindowsDpapiErrorConstructorParams, WindowsDpapiErrorReturn, WindowsDpapiErrorSplit,
    WindowsDpapiErrorValidationError,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    FromIdempotencyStoreErrorParamsOverrides, IdempotencyStoreErrorParamsOverrides,
    PostCustodyBackendErrorParamsOverrides, PreEffectBackendErrorParamsOverrides,
    WindowsDpapiBackendDetailOverrides, WindowsDpapiErrorConstructorParamsOverrides,
    WindowsDpapiErrorSplitOverrides, build_from_idempotency_store_error_params,
    build_idempotency_store_error_params, build_post_custody_backend_error_params,
    build_post_custody_backend_windows_dpapi_error,
    build_post_custody_idempotency_store_windows_dpapi_error,
    build_pre_effect_backend_error_params, build_pre_effect_backend_windows_dpapi_error,
    build_pre_effect_idempotency_store_windows_dpapi_error, build_windows_dpapi_backend_detail,
    build_windows_dpapi_error, build_windows_dpapi_error_constructor_params,
    build_windows_dpapi_error_split,
};

impl WindowsDpapiError {
    /// Infallibly boxes a pre-effect local Windows DPAPI backend error alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_backend(params: PreEffectBackendErrorParams) -> Self {
        Self {
            state: Box::new(WindowsDpapiErrorState::PreEffectBackend {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: params.detail,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly boxes a post-custody or unsettled in-flight local Windows DPAPI backend error carrying zero unconsumed-wrapper storage.
    #[must_use]
    pub fn new_post_custody_backend(params: PostCustodyBackendErrorParams) -> Self {
        Self {
            state: Box::new(WindowsDpapiErrorState::PostCustodyBackend {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: params.detail,
            }),
        }
    }

    /// Infallibly derives the outer pre-effect or post-custody arm from `params.source.disposition()` while preserving the inner [`IdempotencyStoreError`] unchanged.
    #[must_use]
    pub fn new_idempotency_store(params: IdempotencyStoreErrorParams) -> Self {
        let state = match params.source.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => {
                WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: params.operation_kind,
                    source: params.source,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }
            }
            IdempotencyStoreDisposition::PreEffectFailure => {
                WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: params.operation_kind,
                    source: params.source,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                WindowsDpapiErrorState::PostCustodyIdempotencyStore {
                    disposition: PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                    operation_kind: params.operation_kind,
                    source: params.source,
                }
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                WindowsDpapiErrorState::PostCustodyIdempotencyStore {
                    disposition: PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                    operation_kind: params.operation_kind,
                    source: params.source,
                }
            }
        };
        Self {
            state: Box::new(state),
        }
    }

    /// Propagates an inner [`IdempotencyStoreError`] unchanged, deriving the outer [`CredentialStoreDisposition`] and enforcing empty unconsumed inputs on post-custody dispositions.
    pub fn from_idempotency_store_error(
        params: FromIdempotencyStoreErrorParams,
    ) -> WindowsDpapiErrorReturn {
        match params.source.disposition() {
            IdempotencyStoreDisposition::ValueRefusal => Ok(Self {
                state: Box::new(WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: params.operation_kind,
                    source: params.source,
                    unconsumed_inputs: params.unconsumed_inputs,
                }),
            }),
            IdempotencyStoreDisposition::PreEffectFailure => Ok(Self {
                state: Box::new(WindowsDpapiErrorState::PreEffectIdempotencyStore {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: params.operation_kind,
                    source: params.source,
                    unconsumed_inputs: params.unconsumed_inputs,
                }),
            }),
            IdempotencyStoreDisposition::SettledPostEffectFailure
            | IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                if !params.unconsumed_inputs.is_empty() {
                    let disposition = map_idempotency_disposition(params.source.disposition());
                    drop(params.unconsumed_inputs);
                    return Err(
                        WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                            disposition,
                        },
                    );
                }
                Ok(Self::new_idempotency_store(IdempotencyStoreErrorParams {
                    operation_kind: params.operation_kind,
                    source: params.source,
                }))
            }
        }
    }

    /// Validates post-custody empty-inputs and idempotency-disposition alignment invariants before constructing a pointer-sized [`WindowsDpapiError`].
    pub fn try_new(params: WindowsDpapiErrorConstructorParams) -> WindowsDpapiErrorReturn {
        let narrowing = params.disposition.into_narrowing();
        if matches!(
            narrowing,
            CredentialStoreDispositionNarrowing::PostCustody(_)
        ) && !params.unconsumed_inputs.is_empty()
        {
            drop(params.unconsumed_inputs);
            return Err(
                WindowsDpapiErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                    disposition: params.disposition,
                },
            );
        }

        match params.cause {
            WindowsDpapiCauseInput::DpapiBackend(detail) => match narrowing {
                CredentialStoreDispositionNarrowing::PreEffect(disposition) => {
                    Ok(Self::new_pre_effect_backend(PreEffectBackendErrorParams {
                        disposition,
                        operation_kind: params.operation_kind,
                        detail,
                        unconsumed_inputs: params.unconsumed_inputs,
                    }))
                }
                CredentialStoreDispositionNarrowing::PostCustody(disposition) => Ok(
                    Self::new_post_custody_backend(PostCustodyBackendErrorParams {
                        disposition,
                        operation_kind: params.operation_kind,
                        detail,
                    }),
                ),
            },
            WindowsDpapiCauseInput::IdempotencyStore(source) => {
                let inner_disposition = source.disposition();
                if map_idempotency_disposition(inner_disposition) != params.disposition {
                    drop(params.unconsumed_inputs);
                    return Err(
                        WindowsDpapiErrorValidationError::IdempotencyDispositionMismatch {
                            declared: params.disposition,
                            inner: inner_disposition,
                        },
                    );
                }
                match narrowing {
                    CredentialStoreDispositionNarrowing::PreEffect(disposition) => Ok(Self {
                        state: Box::new(WindowsDpapiErrorState::PreEffectIdempotencyStore {
                            disposition,
                            operation_kind: params.operation_kind,
                            source,
                            unconsumed_inputs: params.unconsumed_inputs,
                        }),
                    }),
                    CredentialStoreDispositionNarrowing::PostCustody(_) => {
                        Ok(Self::new_idempotency_store(IdempotencyStoreErrorParams {
                            operation_kind: params.operation_kind,
                            source,
                        }))
                    }
                }
            }
        }
    }

    /// Returns the fixed [`WINDOWS_DPAPI_IDENTIFIER`] member identifier.
    #[must_use]
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        WINDOWS_DPAPI_IDENTIFIER
    }

    /// Returns the concrete-independent [`CredentialStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CredentialStoreDisposition {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend { disposition, .. }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore { disposition, .. } => {
                disposition.into_disposition()
            }
            WindowsDpapiErrorState::PostCustodyBackend { disposition, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Returns the [`CredentialStoreOperationKind`] on which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend { operation_kind, .. }
            | WindowsDpapiErrorState::PostCustodyBackend { operation_kind, .. }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore { operation_kind, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { operation_kind, .. } => {
                *operation_kind
            }
        }
    }

    /// Returns the closed [`WindowsDpapiErrorCauseKind`] partitioning backend from idempotency-store failures.
    #[must_use]
    pub const fn cause_kind(&self) -> WindowsDpapiErrorCauseKind {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend { .. }
            | WindowsDpapiErrorState::PostCustodyBackend { .. } => {
                WindowsDpapiErrorCauseKind::DpapiBackend
            }
            WindowsDpapiErrorState::PreEffectIdempotencyStore { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => {
                WindowsDpapiErrorCauseKind::IdempotencyStore
            }
        }
    }

    /// Borrows the structured [`WindowsDpapiCauseView`] without cloning or exposing secrets.
    #[must_use]
    pub fn cause(&self) -> WindowsDpapiCauseView<'_> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend { detail, .. }
            | WindowsDpapiErrorState::PostCustodyBackend { detail, .. } => {
                WindowsDpapiCauseView::DpapiBackend(detail)
            }
            WindowsDpapiErrorState::PreEffectIdempotencyStore { source, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => {
                WindowsDpapiCauseView::IdempotencyStore(source)
            }
        }
    }

    /// Borrows the local [`WindowsDpapiBackendDetail`] when `cause_kind() == DpapiBackend`.
    #[must_use]
    pub const fn backend_detail(&self) -> Option<&WindowsDpapiBackendDetail> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend { detail, .. }
            | WindowsDpapiErrorState::PostCustodyBackend { detail, .. } => Some(detail),
            WindowsDpapiErrorState::PreEffectIdempotencyStore { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => None,
        }
    }

    /// Borrows the unchanged inner [`IdempotencyStoreError`] when `cause_kind() == IdempotencyStore`.
    #[must_use]
    pub const fn idempotency_store_error(&self) -> Option<&IdempotencyStoreError> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectIdempotencyStore { source, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => Some(source),
            WindowsDpapiErrorState::PreEffectBackend { .. }
            | WindowsDpapiErrorState::PostCustodyBackend { .. } => None,
        }
    }

    /// Projects the inner [`IdempotencyStoreOperationKind`] when `cause_kind() == IdempotencyStore`.
    #[must_use]
    pub const fn idempotency_store_operation(&self) -> Option<IdempotencyStoreOperationKind> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectIdempotencyStore { source, .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { source, .. } => {
                Some(source.operation_kind())
            }
            WindowsDpapiErrorState::PreEffectBackend { .. }
            | WindowsDpapiErrorState::PostCustodyBackend { .. } => None,
        }
    }

    /// Reports whether this error carries at least one unconsumed single-use or secret wrapper.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                unconsumed_inputs, ..
            }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore {
                unconsumed_inputs, ..
            } => !unconsumed_inputs.is_empty(),
            WindowsDpapiErrorState::PostCustodyBackend { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => false,
        }
    }

    /// Projects the non-secret [`SingleUseFormDescriptor`] of any unconsumed single-use wrapping key.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                unconsumed_inputs, ..
            }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore {
                unconsumed_inputs, ..
            } => unconsumed_inputs.single_use_form_descriptor(),
            WindowsDpapiErrorState::PostCustodyBackend { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => None,
        }
    }

    /// Projects the non-secret [`SecretFormDescriptor`] of any unconsumed secret wrapper.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        match &*self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                unconsumed_inputs, ..
            }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore {
                unconsumed_inputs, ..
            } => unconsumed_inputs.secret_form_descriptor(),
            WindowsDpapiErrorState::PostCustodyBackend { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => None,
        }
    }

    /// Consumes this error and returns unconsumed single-use and secret wrappers by move on pre-effect arms or empty on post-custody arms.
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match *self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                unconsumed_inputs, ..
            }
            | WindowsDpapiErrorState::PreEffectIdempotencyStore {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            WindowsDpapiErrorState::PostCustodyBackend { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => {
                CredentialStoreUnconsumedInputs::empty()
            }
        }
    }

    /// Detaches unconsumed wrappers by move while preserving this [`WindowsDpapiError`] and any inner [`IdempotencyStoreError`] unchanged.
    #[must_use]
    pub fn split_unconsumed_inputs(self) -> WindowsDpapiErrorSplit {
        match *self.state {
            WindowsDpapiErrorState::PreEffectBackend {
                disposition,
                operation_kind,
                detail,
                unconsumed_inputs,
            } => WindowsDpapiErrorSplit {
                error_without_inputs: Self::new_pre_effect_backend(PreEffectBackendErrorParams {
                    disposition,
                    operation_kind,
                    detail,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
                unconsumed_inputs,
            },
            WindowsDpapiErrorState::PreEffectIdempotencyStore {
                operation_kind,
                source,
                unconsumed_inputs,
                ..
            } => WindowsDpapiErrorSplit {
                error_without_inputs: Self::new_idempotency_store(IdempotencyStoreErrorParams {
                    operation_kind,
                    source,
                }),
                unconsumed_inputs,
            },
            WindowsDpapiErrorState::PostCustodyBackend { .. }
            | WindowsDpapiErrorState::PostCustodyIdempotencyStore { .. } => {
                WindowsDpapiErrorSplit {
                    error_without_inputs: self,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }
            }
        }
    }

    /// Converts this adapter error into a family [`CredentialStoreError`] bound to [`WINDOWS_DPAPI_IDENTIFIER`], moving any unconsumed wrappers intact and boxing the error as its opaque member source.
    #[must_use]
    pub fn into_credential_store_error(self) -> CredentialStoreError {
        let operation_kind = self.operation_kind();
        match self.disposition().into_narrowing() {
            CredentialStoreDispositionNarrowing::PreEffect(disposition) => {
                let split = self.split_unconsumed_inputs();
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition,
                    operation_kind,
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                    source: Box::new(split.error_without_inputs),
                    unconsumed_inputs: split.unconsumed_inputs,
                })
            }
            CredentialStoreDispositionNarrowing::PostCustody(disposition) => {
                CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                    disposition,
                    operation_kind,
                    member_identifier: WINDOWS_DPAPI_IDENTIFIER,
                    source: Box::new(self),
                })
            }
        }
    }
}
