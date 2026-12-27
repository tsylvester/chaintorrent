//! Uniquely owned thread-safe `LinuxSecretServiceError` confining Linux Secret Service D-Bus and kernel keyring handles and errors locally, preserving inner `IdempotencyStoreError` unchanged, and recovering unconsumed single-use wrapping keys by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`credential_store_port::declaration`], and [`credential_store_port::error`].
//!
//! This adapter-error folder sits directly above [`crate::declaration`] with zero D-Bus, keyring, or sibling-adapter vendor dependencies. It owns the concrete member error surface boxed as `OpaqueCredentialStoreMemberError` inside `CredentialStoreError` from [`credential_store_port::error`], classifies local D-Bus and kernel keyring failures without leaking vendor types or raw secret bytes (`CR-07`), preserves inner `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged for `std::error::Error::source` and typed inspection, and carries unconsumed `SingleUseWrapper` and `SecretWrapper` inputs by move on pre-effect failures for zero-copy transfer into `CredentialStoreError` (`IW-04`, `XA-04@v2`).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types:
//! - Closed error-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each unit closed set exposing `ALL` in strictly ascending `Ord` and `tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn tag(self) -> u8` (`1_u8..=N_u8` so zero-initialized bytes never alias a valid discriminant):
//!   - `LinuxSecretServiceErrorKind` (`HolderPrincipalUnauthorized`, `WrappingKeyWidthRejected`, `SlotLifecycleViolation`, `BackendFailure`, `InnerIdempotencyStore`; `ALL: [Self; 5]`; spellings `"holder_principal_unauthorized"`, `"wrapping_key_width_rejected"`, `"slot_lifecycle_violation"`, `"backend_failure"`, `"inner_idempotency_store"`; tags `1_u8..=5_u8`).
//!   - `LinuxSecretServiceBackendFailureKind` (`SessionBusUnavailable`, `CollectionLocked`, `PermissionDenied`, `SlotNotFound`, `SlotStateConflict`, `CorruptedStoredMaterial`, `DeadlineExceeded`, `ProtocolTransportError`; `ALL: [Self; 8]`; spellings `"session_bus_unavailable"`, `"collection_locked"`, `"permission_denied"`, `"slot_not_found"`, `"slot_state_conflict"`, `"corrupted_stored_material"`, `"deadline_exceeded"`, `"protocol_transport_error"`; tags `1_u8..=8_u8`), confining all Linux Secret Service D-Bus and kernel keyring errors locally without leaking vendor error types (`XA-04@v2`).
//! - Secret-free closed cause and backend-detail types (holding zero `String`, `Arc`, `Rc`, vendor handles, raw principal bytes, or raw secret bytes, `CR-07`):
//!   - `LinuxSecretServicePreEffectCause` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) enumerating pre-effect adapter refusals:
//!     - `HolderPrincipalUnauthorized` (holder principal outside `CredentialStoreHolderScope`, omitting raw principal bytes from diagnostics, `IW-04`).
//!     - `WrappingKeyWidthRejected { width_class: Option<WrappingKeyWidthClass> }` over `WrappingKeyWidthClass` from [`credential_store_port::declaration`] (`IW-04`, `CR-07`).
//!     - `SlotLifecycleViolation { slot_id: WrappingKeySlotId, expected_state: Option<WrappingKeySlotLifecycleState>, observed_state: Option<WrappingKeySlotLifecycleState>, fencing_token: Option<FencingToken> }` over `WrappingKeySlotId` and `WrappingKeySlotLifecycleState` from [`credential_store_port::declaration`] and `FencingToken` from [`boundary_wrappers::idempotency_primitives`] (`IW-04`).
//!     - Exposes `const fn error_kind(self) -> LinuxSecretServiceErrorKind` and secret-free `std::fmt::Display`.
//!   - `LinuxSecretServiceBackendFailureDetail` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`) holding `pub failure_kind: LinuxSecretServiceBackendFailureKind`, `pub slot_id: Option<WrappingKeySlotId>`, and `pub fencing_token: Option<FencingToken>`.
//!   - Move-only boundary cause input `LinuxSecretServiceCauseInput` (`!Clone`, `!Copy`, `Send + Sync + 'static`, secret-free `Debug`, `PartialEq`, `Eq`) enumerating `PreEffect(LinuxSecretServicePreEffectCause)`, `Backend(LinuxSecretServiceBackendFailureDetail)`, and `InnerIdempotencyStore(Box<IdempotencyStoreError>)` over `IdempotencyStoreError` from [`idempotency_store_port::error`], exposing `const fn error_kind(&self) -> LinuxSecretServiceErrorKind`.
//!   - Borrowed inspection sum `LinuxSecretServiceCauseView<'a>` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`) enumerating `PreEffect(LinuxSecretServicePreEffectCause)`, `Backend(LinuxSecretServiceBackendFailureDetail)`, and `InnerIdempotencyStore(&'a IdempotencyStoreError)`.
//! - Uniquely owned thread-safe member error `LinuxSecretServiceError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `std::mem::size_of::<LinuxSecretServiceError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, holding zero `Arc`/`Rc` handles, zero vendor types, and zero raw secret bytes):
//!   - Seals its private closed-sum `LinuxSecretServiceErrorState` behind uniquely owned `Box<LinuxSecretServiceErrorState>` partitioning pre-effect cause, pre-effect backend failure, post-custody backend failure, pre-effect inner idempotency-store error, and post-custody inner idempotency-store error arms so post-custody arms carry zero unconsumed-input storage and `Result<_, LinuxSecretServiceError>` satisfies `clippy::result_large_err` without lint suppressions (`XA-04@v2`).
//!   - Constructed infallibly in production from typed state with zero runtime checks, zero field backfilling, and zero panics:
//!     - `LinuxSecretServiceError::new_pre_effect_cause(params: PreEffectCauseErrorParams) -> Self` (`PreEffectCauseErrorParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: LinuxSecretServicePreEffectCause, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `LinuxSecretServiceError::new_pre_effect_backend_failure(params: PreEffectBackendFailureParams) -> Self` (`PreEffectBackendFailureParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub detail: LinuxSecretServiceBackendFailureDetail, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `LinuxSecretServiceError::new_post_custody_backend_failure(params: PostCustodyBackendFailureParams) -> Self` (`PostCustodyBackendFailureParams { pub disposition: PostCustodyCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub detail: LinuxSecretServiceBackendFailureDetail }`).
//!     - `LinuxSecretServiceError::new_pre_effect_inner_idempotency(params: PreEffectInnerIdempotencyParams) -> Self` (`PreEffectInnerIdempotencyParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub source: IdempotencyStoreError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `LinuxSecretServiceError::new_post_custody_inner_idempotency(params: PostCustodyInnerIdempotencyParams) -> Self` (`PostCustodyInnerIdempotencyParams { pub disposition: PostCustodyCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub source: IdempotencyStoreError }`).
//!   - Constructed fallibly at an unvalidated boundary via `LinuxSecretServiceError::try_new(params: LinuxSecretServiceErrorConstructorParams) -> LinuxSecretServiceErrorReturn` (`LinuxSecretServiceErrorConstructorParams { pub disposition: CredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: LinuxSecretServiceCauseInput, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `LinuxSecretServiceErrorReturn = Result<LinuxSecretServiceError, LinuxSecretServiceErrorValidationError>`).
//!   - Exposes `const fn map_idempotency_disposition(disposition: IdempotencyStoreDisposition) -> CredentialStoreDisposition`, `const fn disposition(&self) -> CredentialStoreDisposition`, `const fn operation_kind(&self) -> CredentialStoreOperationKind`, `const fn error_kind(&self) -> LinuxSecretServiceErrorKind`, `cause(&self) -> LinuxSecretServiceCauseView<'_>`, `const fn backend_failure_detail(&self) -> Option<LinuxSecretServiceBackendFailureDetail>`, `inner_idempotency_error(&self) -> Option<&IdempotencyStoreError>`, `inner_idempotency_operation(&self) -> Option<IdempotencyStoreOperationKind>` (over `IdempotencyStoreOperationKind` from [`idempotency_store_port::declaration`]), `const fn has_unconsumed_inputs(&self) -> bool`, `unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>` (from [`boundary_wrappers::single_use_wrapper`]), and `unconsumed_secret_form(&self) -> Option<SecretFormDescriptor>` (from [`boundary_wrappers::secret_wrapper`]).
//!   - Exposes consuming recovery and family-error conversion methods:
//!     - `into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs` (returns unconsumed `SingleUseWrapper` and `SecretWrapper` by move on pre-effect arms and `CredentialStoreUnconsumedInputs::empty()` on post-custody arms, `IW-04`, `CR-07`).
//!     - `split_unconsumed_inputs(self) -> LinuxSecretServiceErrorSplit` (`LinuxSecretServiceErrorSplit { pub error_without_inputs: LinuxSecretServiceError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `PartialEq`, `Eq`), separating unconsumed wrappers from the member error without losing any inner `IdempotencyStoreError`.
//!     - `into_credential_store_error(self) -> CredentialStoreError` (splits unconsumed wrappers out of pre-effect arms into `CredentialStoreError::new_pre_effect_member_source` and boxes post-custody arms into `CredentialStoreError::new_post_custody_member_source` under `crate::declaration::MEMBER_IDENTIFIER` from [`crate::declaration`], `XA-04@v2`).
//!   - Implements form-descriptor-only `std::fmt::Debug`, secret-free `std::fmt::Display`, `std::error::Error` (`source` returning `Some(inner)` on `InnerIdempotencyStore` arms and `None` otherwise), and `PartialEq` and `Eq` across all feature configurations (comparing `disposition`, `operation_kind`, `cause` including `IdempotencyStoreError::eq`, and constant-time `CredentialStoreUnconsumedInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` or form-descriptor pairs `(unconsumed_single_use_form(), unconsumed_secret_form())` under `#[cfg(not(any(test, feature = "test-support")))]` so production builds never compare raw secret bytes, `CR-07`).
//! - Secret-free uniquely owned boundary validation error `LinuxSecretServiceErrorValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc` or secret bytes) enumerating `UnconsumedInputsOnPostCustodyDisposition { disposition: CredentialStoreDisposition }` and `PostCustodyDispositionOnPreEffectCause { disposition: CredentialStoreDisposition, error_kind: LinuxSecretServiceErrorKind }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned struct and constructor-params struct (`LinuxSecretServiceBackendFailureDetail`, `PreEffectCauseErrorParams`, `PreEffectBackendFailureParams`, `PostCustodyBackendFailureParams`, `PreEffectInnerIdempotencyParams`, `PostCustodyInnerIdempotencyParams`, `LinuxSecretServiceErrorConstructorParams`, and `LinuxSecretServiceError` per arm).
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, and `tag` mappings):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` on `LinuxSecretServiceErrorKind` and `LinuxSecretServiceBackendFailureKind`, plus parameterized `LinuxSecretServicePreEffectCause` and `LinuxSecretServiceBackendFailureDetail`, are compared across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `tag` order (`1_u8..=N_u8`) and orders parameterized closed types deterministically by declared variant and field order.
//!   Dependency: `Ord::cmp` and each unit closed set's `tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: any closed variant of `LinuxSecretServiceErrorKind` or `LinuxSecretServiceBackendFailureKind` is queried via `name(self)` or `tag(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`).
//!   Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` tag.
//!
//! Branches (`LinuxSecretServicePreEffectCause::error_kind`, `LinuxSecretServiceCauseInput::error_kind`, and `LinuxSecretServiceError::map_idempotency_disposition`):
//! - `BRANCH-PRE-EFFECT-CAUSE-ERROR-KIND`: Condition: any `LinuxSecretServicePreEffectCause` variant is queried via `error_kind(self)`, or any `LinuxSecretServiceCauseInput` variant is queried via `error_kind(&self)`.
//!   Decision: exhaustive `match` maps `HolderPrincipalUnauthorized`, `WrappingKeyWidthRejected`, and `SlotLifecycleViolation` to their matching `LinuxSecretServiceErrorKind` variants, `Backend(_)` to `BackendFailure`, and `InnerIdempotencyStore(_)` to `InnerIdempotencyStore`.
//!   Dependency: none.
//!   Outcome: returns the matching closed `LinuxSecretServiceErrorKind`.
//! - `BRANCH-MAP-IDEMPOTENCY-DISPOSITION`: Condition: any `IdempotencyStoreDisposition` variant from [`idempotency_store_port::error`] is passed to `LinuxSecretServiceError::map_idempotency_disposition`.
//!   Decision: exhaustive `match` maps `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure` onto their exact `CredentialStoreDisposition` counterparts in [`credential_store_port::error`].
//!   Dependency: none.
//!   Outcome: returns the matching `CredentialStoreDisposition` preserving pre-effect versus post-custody semantics.
//!
//! Branches (`LinuxSecretServiceError` infallible constructors and `try_new`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-CAUSE`: Condition: `PreEffectCauseErrorParams` supplied to `new_pre_effect_cause`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.cause`, and `params.unconsumed_inputs` inside uniquely owned `Box<LinuxSecretServiceErrorState>` with zero runtime checks (`std::mem::size_of::<LinuxSecretServiceError>() == std::mem::size_of::<usize>()`).
//!   Dependency: none.
//!   Outcome: returns pointer-sized `LinuxSecretServiceError` preserving `unconsumed_inputs` for pre-effect move recovery (`IW-04`, `CR-07`, `XA-04@v2`).
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-BACKEND`: Condition: `PreEffectBackendFailureParams` supplied to `new_pre_effect_backend_failure`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.detail`, and `params.unconsumed_inputs` inside uniquely owned `Box<LinuxSecretServiceErrorState>` with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `LinuxSecretServiceError` confining the Linux Secret Service failure and preserving `unconsumed_inputs`.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-BACKEND`: Condition: `PostCustodyBackendFailureParams` supplied to `new_post_custody_backend_failure`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, and `params.detail` inside uniquely owned `Box<LinuxSecretServiceErrorState>` carrying zero unconsumed-input storage.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `LinuxSecretServiceError` with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-INNER-IDEMPOTENCY`: Condition: `PreEffectInnerIdempotencyParams` supplied to `new_pre_effect_inner_idempotency`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, unchanged `params.source` (`IdempotencyStoreError`), and `params.unconsumed_inputs` inside uniquely owned `Box<LinuxSecretServiceErrorState>` with zero runtime checks.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `LinuxSecretServiceError` preserving `IdempotencyStoreError` unchanged alongside `unconsumed_inputs`.
//! - `BRANCH-ERROR-NEW-POST-CUSTODY-INNER-IDEMPOTENCY`: Condition: `PostCustodyInnerIdempotencyParams` supplied to `new_post_custody_inner_idempotency`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, and unchanged `params.source` (`IdempotencyStoreError`) inside uniquely owned `Box<LinuxSecretServiceErrorState>` carrying zero unconsumed-input storage.
//!   Dependency: none.
//!   Outcome: returns pointer-sized `LinuxSecretServiceError` preserving `IdempotencyStoreError` unchanged with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED`: Condition: `params.disposition.into_narrowing()` is `PostCustody(_)` and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses unconsumed wrappers on a post-custody disposition and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place prior to error return (`CR-07`).
//!   Dependency: `CredentialStoreDisposition::into_narrowing` and `CredentialStoreUnconsumedInputs::is_empty` from [`credential_store_port::error`], `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`], and `SecretWrapper::drop` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: scrubs `params.unconsumed_inputs` and returns `Err(LinuxSecretServiceErrorValidationError::UnconsumedInputsOnPostCustodyDisposition { disposition: params.disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-PRE-EFFECT-CAUSE-POST-CUSTODY-REFUSED`: Condition: `params.disposition.into_narrowing()` is `PostCustody(_)`, `params.unconsumed_inputs.is_empty()`, and `params.cause` is `LinuxSecretServiceCauseInput::PreEffect(cause)`.
//!   Decision: refuses pairing a pre-effect-only adapter cause with a post-custody disposition.
//!   Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreUnconsumedInputs::is_empty`, and `LinuxSecretServicePreEffectCause::error_kind`.
//!   Outcome: returns `Err(LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause { disposition: params.disposition, error_kind: cause.error_kind() })`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: `params` satisfies all disposition, cause, and unconsumed-input invariants across pre-effect cause, pre-effect or post-custody backend failure, and pre-effect or post-custody inner `IdempotencyStoreError`.
//!   Decision: delegates construction directly to the matching infallible `new_*` constructor.
//!   Dependency: `CredentialStoreDisposition::into_narrowing` from [`credential_store_port::error`] and `LinuxSecretServiceError::new_*`.
//!   Outcome: returns `Ok(LinuxSecretServiceError)` with pointer-sized stack footprint (`XA-04@v2`).
//!
//! Branches (`LinuxSecretServiceError` inspection, `std::error::Error::source`, `into_unconsumed_inputs`, `split_unconsumed_inputs`, and `into_credential_store_error`):
//! - `BRANCH-ERROR-INSPECT-CONTEXT-AND-CAUSE`: Condition: `LinuxSecretServiceError` borrowed by shared reference across every boxed private state arm.
//!   Decision: borrows `&*self.state` and projects `disposition`, `operation_kind`, `error_kind`, `cause`, `backend_failure_detail` (`Some(detail)` on backend arms, `None` otherwise), `inner_idempotency_error` (`Some(source)` on inner-idempotency arms, `None` otherwise), `inner_idempotency_operation` (delegating to `IdempotencyStoreError::operation_kind`), `has_unconsumed_inputs`, `unconsumed_single_use_form`, and `unconsumed_secret_form` without cloning or exposing raw secret bytes.
//!   Dependency: `PreEffectCredentialStoreDisposition::into_disposition`, `PostCustodyCredentialStoreDisposition::into_disposition`, `CredentialStoreUnconsumedInputs` accessors from [`credential_store_port::error`], and `IdempotencyStoreError::operation_kind` from [`idempotency_store_port::error`].
//!   Outcome: returns exact non-secret metadata and borrowed cause view.
//! - `BRANCH-ERROR-SOURCE-INNER-IDEMPOTENCY`: Condition: `LinuxSecretServiceError` holds a pre-effect or post-custody inner `IdempotencyStoreError` arm queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` exposes `&IdempotencyStoreError` as `Some(source)` preserving full inner-error and opaque-source chain fidelity (`XA-04@v2`).
//!   Dependency: none.
//!   Outcome: returns `Some(source)` downcasting to `&IdempotencyStoreError`.
//! - `BRANCH-ERROR-SOURCE-NONE-ON-LOCAL-CAUSE`: Condition: `LinuxSecretServiceError` holds a pre-effect cause or backend-failure arm queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` reports zero lower error source because Linux Secret Service D-Bus and keyring errors are confined locally.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT`: Condition: `LinuxSecretServiceError` holding a pre-effect arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes `*self.state` and moves `unconsumed_inputs` out intact without copying or exposing raw secret bytes (`IW-04`, `CR-07`).
//!   Dependency: none.
//!   Outcome: returns `CredentialStoreUnconsumedInputs` carrying unconsumed `Option<SingleUseWrapper>` and `Option<SecretWrapper>` by move.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-EMPTY-ON-POST-CUSTODY`: Condition: `LinuxSecretServiceError` holding a post-custody arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes and drops `*self.state` and returns `CredentialStoreUnconsumedInputs::empty()`.
//!   Dependency: `CredentialStoreUnconsumedInputs::empty` from [`credential_store_port::error`].
//!   Outcome: returns empty `CredentialStoreUnconsumedInputs`.
//! - `BRANCH-ERROR-SPLIT-UNCONSUMED-INPUTS`: Condition: `LinuxSecretServiceError` across any pre-effect or post-custody arm is consumed via `split_unconsumed_inputs(self)`.
//!   Decision: on pre-effect arms, moves `unconsumed_inputs` out and rebuilds `error_without_inputs` carrying `CredentialStoreUnconsumedInputs::empty()` alongside the exact same disposition, operation, and cause (preserving inner `IdempotencyStoreError` unchanged); on post-custody arms, returns `self` unchanged with `CredentialStoreUnconsumedInputs::empty()`.
//!   Dependency: `CredentialStoreUnconsumedInputs::empty` from [`credential_store_port::error`].
//!   Outcome: returns `LinuxSecretServiceErrorSplit { error_without_inputs, unconsumed_inputs }`.
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-PRE-EFFECT`: Condition: `LinuxSecretServiceError` holding a pre-effect arm is consumed via `into_credential_store_error(self)`.
//!   Decision: extracts `unconsumed_inputs` via `split_unconsumed_inputs`, boxes `error_without_inputs` as `OpaqueCredentialStoreMemberError`, and constructs `CredentialStoreError::new_pre_effect_member_source` bound to `crate::declaration::MEMBER_IDENTIFIER` (`CredentialStoreIdentifier::LinuxSecretService`).
//!   Dependency: `crate::declaration::MEMBER_IDENTIFIER` from [`crate::declaration`], `LinuxSecretServiceError::split_unconsumed_inputs`, and `CredentialStoreError::new_pre_effect_member_source` from [`credential_store_port::error`].
//!   Outcome: returns pointer-sized `CredentialStoreError` carrying `&LinuxSecretServiceError` as opaque member source and `unconsumed_inputs` for caller move recovery (`IW-04`, `CR-07`, `XA-04@v2`).
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-POST-CUSTODY`: Condition: `LinuxSecretServiceError` holding a post-custody arm is consumed via `into_credential_store_error(self)`.
//!   Decision: boxes `self` as `OpaqueCredentialStoreMemberError` and constructs `CredentialStoreError::new_post_custody_member_source` bound to `crate::declaration::MEMBER_IDENTIFIER` with zero unconsumed-input storage.
//!   Dependency: `crate::declaration::MEMBER_IDENTIFIER` from [`crate::declaration`] and `CredentialStoreError::new_post_custody_member_source` from [`credential_store_port::error`].
//!   Outcome: returns pointer-sized `CredentialStoreError` carrying `&LinuxSecretServiceError` as opaque member source with `has_unconsumed_inputs() == false` (`XA-04@v2`).
//!
//! Branches (`LinuxSecretServiceError`, cause types, and `LinuxSecretServiceErrorValidationError` secret-free diagnostics, zeroizing drop, and `PartialEq`/`Eq`):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `LinuxSecretServicePreEffectCause`, `LinuxSecretServiceBackendFailureDetail`, `LinuxSecretServiceCauseInput`, `LinuxSecretServiceError`, or `LinuxSecretServiceErrorValidationError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats only closed identifier spellings (`CredentialStoreIdentifier::name`, `CredentialStoreOperationKind::name`, `CredentialStoreDisposition::name`, `LinuxSecretServiceErrorKind::name`, `LinuxSecretServiceBackendFailureKind::name`, `WrappingKeyWidthClass::name`, `WrappingKeySlotLifecycleState::name`), `FencingToken::fmt`, inner `IdempotencyStoreError::fmt`, and form-descriptor-only `CredentialStoreUnconsumedInputs::fmt`, emitting zero raw secret bytes or vendor handles (`CR-07`, `XA-04@v2`).
//!   Dependency: closed-set `name` accessors, `FencingToken::fmt`, `IdempotencyStoreError::fmt`, `CredentialStoreUnconsumedInputs::fmt`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED`: Condition: an unextracted `LinuxSecretServiceError` holding `CredentialStoreUnconsumedInputs` drops at scope exit or error unwind.
//!   Decision: automatic `Box<LinuxSecretServiceErrorState>` drop invokes `SingleUseWrapper::drop` and `SecretWrapper::drop`, overwriting private secret buffers in place with `0_u8` prior to heap deallocation (`CR-07`).
//!   Dependency: `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`] and `SecretWrapper::drop` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: leaves zero residual secret bytes in dropped wrapper buffers.
//! - `BRANCH-ERROR-EQ-MATCH-AND-MISMATCH`: Condition: two `LinuxSecretServiceError` (or `LinuxSecretServiceErrorSplit`) values are compared via `PartialEq::eq` under either `#[cfg(any(test, feature = "test-support"))]` or `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Decision: compares `disposition`, `operation_kind`, and `cause` (including `IdempotencyStoreError::eq`), and compares unconsumed wrappers via constant-time `CredentialStoreUnconsumedInputs::eq` under `#[cfg(any(test, feature = "test-support"))]` or via `(unconsumed_single_use_form(), unconsumed_secret_form())` under `#[cfg(not(any(test, feature = "test-support")))]`.
//!   Dependency: `IdempotencyStoreError::eq` from [`idempotency_store_port::error`] and `CredentialStoreUnconsumedInputs::eq` / form accessors from [`credential_store_port::error`].
//!   Outcome: returns `true` iff all compared fields match and `false` otherwise without ever comparing raw secret bytes in production builds (`CR-07`).
//! - `BRANCH-VALIDATION-ERROR-SOURCE-NONE`: Condition: any `LinuxSecretServiceErrorValidationError` variant is inspected via `std::error::Error::source`.
//!   Decision: returns `None` because boundary validation errors originate directly in this folder.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_ops;
mod error_traits;
mod identifiers;
mod interface;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use credential_store_port::declaration::CredentialStoreOperationKind;
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::{IdempotencyStoreDisposition, IdempotencyStoreError};

use self::interface::LinuxSecretServiceErrorState;

pub use self::interface::{
    LinuxSecretServiceBackendFailureDetail, LinuxSecretServiceBackendFailureKind,
    LinuxSecretServiceCauseInput, LinuxSecretServiceCauseView, LinuxSecretServiceError,
    LinuxSecretServiceErrorConstructorParams, LinuxSecretServiceErrorKind,
    LinuxSecretServiceErrorReturn, LinuxSecretServiceErrorSplit,
    LinuxSecretServiceErrorValidationError, LinuxSecretServicePreEffectCause,
    PostCustodyBackendFailureParams, PostCustodyInnerIdempotencyParams,
    PreEffectBackendFailureParams, PreEffectCauseErrorParams, PreEffectInnerIdempotencyParams,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    LinuxSecretServiceBackendFailureDetailOverrides,
    LinuxSecretServiceErrorConstructorParamsOverrides, PostCustodyBackendFailureParamsOverrides,
    PostCustodyInnerIdempotencyParamsOverrides, PreEffectBackendFailureParamsOverrides,
    PreEffectCauseErrorParamsOverrides, PreEffectInnerIdempotencyParamsOverrides,
    build_linux_secret_service_backend_failure_detail,
    build_linux_secret_service_error_constructor_params,
    build_post_custody_backend_failure_linux_secret_service_error,
    build_post_custody_backend_failure_params,
    build_post_custody_inner_idempotency_linux_secret_service_error,
    build_post_custody_inner_idempotency_params,
    build_pre_effect_backend_failure_linux_secret_service_error,
    build_pre_effect_backend_failure_params, build_pre_effect_cause_error_params,
    build_pre_effect_cause_linux_secret_service_error,
    build_pre_effect_inner_idempotency_linux_secret_service_error,
    build_pre_effect_inner_idempotency_params,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error_ops;

impl LinuxSecretServiceError {
    /// Maps an inner [`IdempotencyStoreDisposition`] onto its exact [`CredentialStoreDisposition`] counterpart.
    #[must_use]
    pub const fn map_idempotency_disposition(
        disposition: IdempotencyStoreDisposition,
    ) -> CredentialStoreDisposition {
        match disposition {
            IdempotencyStoreDisposition::ValueRefusal => CredentialStoreDisposition::ValueRefusal,
            IdempotencyStoreDisposition::PreEffectFailure => {
                CredentialStoreDisposition::PreEffectFailure
            }
            IdempotencyStoreDisposition::SettledPostEffectFailure => {
                CredentialStoreDisposition::SettledPostEffectFailure
            }
            IdempotencyStoreDisposition::AmbiguousInFlightFailure => {
                CredentialStoreDisposition::AmbiguousInFlightFailure
            }
        }
    }

    /// Infallibly seals a pre-effect adapter refusal alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_cause(params: PreEffectCauseErrorParams) -> Self {
        Self {
            state: Box::new(LinuxSecretServiceErrorState::PreEffectCause {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                cause: params.cause,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a pre-effect Linux Secret Service backend failure alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_backend_failure(params: PreEffectBackendFailureParams) -> Self {
        Self {
            state: Box::new(LinuxSecretServiceErrorState::PreEffectBackendFailure {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: params.detail,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a post-custody Linux Secret Service backend failure carrying zero unconsumed-input storage.
    #[must_use]
    pub fn new_post_custody_backend_failure(params: PostCustodyBackendFailureParams) -> Self {
        Self {
            state: Box::new(LinuxSecretServiceErrorState::PostCustodyBackendFailure {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                detail: params.detail,
            }),
        }
    }

    /// Infallibly seals a pre-effect inner [`IdempotencyStoreError`] alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect_inner_idempotency(params: PreEffectInnerIdempotencyParams) -> Self {
        Self {
            state: Box::new(LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                source: params.source,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a post-custody inner [`IdempotencyStoreError`] carrying zero unconsumed-input storage.
    #[must_use]
    pub fn new_post_custody_inner_idempotency(params: PostCustodyInnerIdempotencyParams) -> Self {
        Self {
            state: Box::new(LinuxSecretServiceErrorState::PostCustodyInnerIdempotency {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                source: params.source,
            }),
        }
    }

    /// Validates disposition, cause, and unconsumed-wrapper invariants at an unvalidated boundary before constructing [`LinuxSecretServiceError`].
    pub fn try_new(
        params: LinuxSecretServiceErrorConstructorParams,
    ) -> LinuxSecretServiceErrorReturn {
        let LinuxSecretServiceErrorConstructorParams {
            disposition,
            operation_kind,
            cause,
            unconsumed_inputs,
        } = params;

        let narrowed = disposition.into_narrowing();
        if matches!(
            narrowed,
            CredentialStoreDispositionNarrowing::PostCustody(_)
        ) && !unconsumed_inputs.is_empty()
        {
            drop(unconsumed_inputs);
            return Err(
                LinuxSecretServiceErrorValidationError::UnconsumedInputsOnPostCustodyDisposition {
                    disposition,
                },
            );
        }

        match (narrowed, cause) {
            (
                CredentialStoreDispositionNarrowing::PreEffect(pre_disposition),
                LinuxSecretServiceCauseInput::PreEffect(pre_cause),
            ) => Ok(Self::new_pre_effect_cause(PreEffectCauseErrorParams {
                disposition: pre_disposition,
                operation_kind,
                cause: pre_cause,
                unconsumed_inputs,
            })),
            (
                CredentialStoreDispositionNarrowing::PostCustody(_),
                LinuxSecretServiceCauseInput::PreEffect(pre_cause),
            ) => Err(
                LinuxSecretServiceErrorValidationError::PostCustodyDispositionOnPreEffectCause {
                    disposition,
                    error_kind: pre_cause.error_kind(),
                },
            ),
            (
                CredentialStoreDispositionNarrowing::PreEffect(pre_disposition),
                LinuxSecretServiceCauseInput::Backend(detail),
            ) => Ok(Self::new_pre_effect_backend_failure(
                PreEffectBackendFailureParams {
                    disposition: pre_disposition,
                    operation_kind,
                    detail,
                    unconsumed_inputs,
                },
            )),
            (
                CredentialStoreDispositionNarrowing::PostCustody(post_disposition),
                LinuxSecretServiceCauseInput::Backend(detail),
            ) => Ok(Self::new_post_custody_backend_failure(
                PostCustodyBackendFailureParams {
                    disposition: post_disposition,
                    operation_kind,
                    detail,
                },
            )),
            (
                CredentialStoreDispositionNarrowing::PreEffect(pre_disposition),
                LinuxSecretServiceCauseInput::InnerIdempotencyStore(source),
            ) => Ok(Self::new_pre_effect_inner_idempotency(
                PreEffectInnerIdempotencyParams {
                    disposition: pre_disposition,
                    operation_kind,
                    source: *source,
                    unconsumed_inputs,
                },
            )),
            (
                CredentialStoreDispositionNarrowing::PostCustody(post_disposition),
                LinuxSecretServiceCauseInput::InnerIdempotencyStore(source),
            ) => Ok(Self::new_post_custody_inner_idempotency(
                PostCustodyInnerIdempotencyParams {
                    disposition: post_disposition,
                    operation_kind,
                    source: *source,
                },
            )),
        }
    }

    /// Returns this error's widened concrete-independent [`CredentialStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CredentialStoreDisposition {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause { disposition, .. }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure { disposition, .. }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency { disposition, .. } => {
                disposition.into_disposition()
            }
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { disposition, .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Returns the [`CredentialStoreOperationKind`] during which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause { operation_kind, .. }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure { operation_kind, .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { operation_kind, .. }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency { operation_kind, .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency {
                operation_kind, ..
            } => *operation_kind,
        }
    }

    /// Returns the closed [`LinuxSecretServiceErrorKind`] classifying this error.
    #[must_use]
    pub const fn error_kind(&self) -> LinuxSecretServiceErrorKind {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause { cause, .. } => cause.error_kind(),
            LinuxSecretServiceErrorState::PreEffectBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. } => {
                LinuxSecretServiceErrorKind::BackendFailure
            }
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => {
                LinuxSecretServiceErrorKind::InnerIdempotencyStore
            }
        }
    }

    /// Borrows this error's closed cause as a [`LinuxSecretServiceCauseView`].
    #[must_use]
    pub fn cause(&self) -> LinuxSecretServiceCauseView<'_> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause { cause, .. } => {
                LinuxSecretServiceCauseView::PreEffect(*cause)
            }
            LinuxSecretServiceErrorState::PreEffectBackendFailure { detail, .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { detail, .. } => {
                LinuxSecretServiceCauseView::Backend(*detail)
            }
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency { source, .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { source, .. } => {
                LinuxSecretServiceCauseView::InnerIdempotencyStore(source)
            }
        }
    }

    /// Returns `Some(detail)` on backend-failure arms, or `None` otherwise.
    #[must_use]
    pub const fn backend_failure_detail(&self) -> Option<LinuxSecretServiceBackendFailureDetail> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectBackendFailure { detail, .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { detail, .. } => {
                Some(*detail)
            }
            LinuxSecretServiceErrorState::PreEffectCause { .. }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => None,
        }
    }

    /// Borrows the preserved inner [`IdempotencyStoreError`] on inner-idempotency arms, or returns `None`.
    #[must_use]
    pub const fn inner_idempotency_error(&self) -> Option<&IdempotencyStoreError> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectInnerIdempotency { source, .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { source, .. } => {
                Some(source)
            }
            LinuxSecretServiceErrorState::PreEffectCause { .. }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. } => None,
        }
    }

    /// Returns the inner [`IdempotencyStoreOperationKind`] on inner-idempotency arms, or `None`.
    #[must_use]
    pub fn inner_idempotency_operation(&self) -> Option<IdempotencyStoreOperationKind> {
        self.inner_idempotency_error()
            .map(IdempotencyStoreError::operation_kind)
    }

    /// Reports whether this error holds at least one unconsumed secret or single-use wrapper.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                unconsumed_inputs, ..
            } => !unconsumed_inputs.is_empty(),
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => false,
        }
    }

    /// Projects the closed [`SingleUseFormDescriptor`] of any returned single-use wrapping key without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                unconsumed_inputs, ..
            } => unconsumed_inputs.single_use_form_descriptor(),
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => None,
        }
    }

    /// Projects the closed [`SecretFormDescriptor`] of any returned secret material without consuming `self`.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        match &*self.state {
            LinuxSecretServiceErrorState::PreEffectCause {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectBackendFailure {
                unconsumed_inputs, ..
            }
            | LinuxSecretServiceErrorState::PreEffectInnerIdempotency {
                unconsumed_inputs, ..
            } => unconsumed_inputs.secret_form_descriptor(),
            LinuxSecretServiceErrorState::PostCustodyBackendFailure { .. }
            | LinuxSecretServiceErrorState::PostCustodyInnerIdempotency { .. } => None,
        }
    }
}
