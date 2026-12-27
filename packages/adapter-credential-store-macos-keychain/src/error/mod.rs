//! Uniquely owned thread-safe `MacosKeychainError` confining macOS Keychain (`Security.framework`) handles and status codes locally, preserving inner `IdempotencyStoreError`, `IdempotencyPrimitiveError`, `SecretWrapperError`, and `SingleUseWrapperError` unchanged, and recovering unconsumed single-use wrapping keys by move over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`idempotency_store_port::declaration`], [`idempotency_store_port::error`], [`credential_store_port::declaration`], and [`credential_store_port::error`].
//!
//! This folder sits directly above [`crate::declaration`] in `adapter-credential-store-macos-keychain` with zero process-boundary, sibling-adapter, or `Security.framework` public dependencies.
//! It owns the closed macOS Keychain failure classifications, closed cause and post-custody cause sums, pointer-sized uniquely owned `MacosKeychainError`, by-move unconsumed-wrapper recovery and `CredentialStoreError` lifting (`into_unconsumed_inputs`, `split_unconsumed_inputs`, `into_credential_store_error`), boundary validation error `MacosKeychainErrorValidationError`, and `test-support` builders.
//!
//! Rationale: confining `Security.framework` `OSStatus` failures to a closed `MacosKeychainOsFailureKind` with optional non-secret `i32` status code keeps vendor and platform handles private to the adapter crate.
//! Boxing `MacosKeychainErrorState` behind uniquely owned `Box<MacosKeychainErrorState>` keeps `MacosKeychainError` pointer-sized (`< 128` bytes, zero `Arc`/`Rc`) so direct two-arm `Result<_, MacosKeychainError>` returns satisfy `clippy::result_large_err` without outer `Box` wrapping or lint suppressions (`XA-04@v2`).
//! Restricting post-custody construction to `PostCustodyMacosKeychainCause` makes local pre-effect causes unrepresentable after durable custody transfer, and `split_unconsumed_inputs` lets `into_credential_store_error` hoist move-only single-use wrapping keys into `CredentialStoreError` while keeping `!Clone` inner `IdempotencyStoreError` intact as an opaque member error source (`IW-04`, `CR-07`).
//!
//! Requirements:
//! - `IW-04`
//! - `CR-07`
//! - `XA-04@v2`
//!
//! Architectural surface and owned types:
//! - Closed failure-classification identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `tag` order, total lowercase snake-case `const fn name(self) -> &'static str`, and distinct nonzero `const fn tag(self) -> u8` (`1_u8..=N_u8` so zeroed memory never aliases a valid discriminant):
//!   - `MacosKeychainOsFailureKind` (`KeychainLocked`, `AccessDenied`, `SlotNotFound`, `DuplicateSlot`, `CorruptItem`, `DeadlineExceeded`, `BackendUnavailable`, `SystemCallFailed`; `ALL: [Self; 8]`; spellings `"keychain_locked"`, `"access_denied"`, `"slot_not_found"`, `"duplicate_slot"`, `"corrupt_item"`, `"deadline_exceeded"`, `"backend_unavailable"`, `"system_call_failed"`; tags `1_u8..=8_u8`).
//!   - `MacosKeychainSlotPreconditionKind` (`UnexpectedSlotState`, `MissingPriorActiveSlot`, `MissingActiveReplacementSlot`, `WrappingKeyWidthMismatch`, `MissingSingleUseWrappingKey`, `UnexpectedSingleUseWrappingKey`; `ALL: [Self; 6]`; spellings `"unexpected_slot_state"`, `"missing_prior_active_slot"`, `"missing_active_replacement_slot"`, `"wrapping_key_width_mismatch"`, `"missing_single_use_wrapping_key"`, `"unexpected_single_use_wrapping_key"`; tags `1_u8..=6_u8`).
//!   - `MacosKeychainCauseKind` (`OsKeychain`, `HolderScopeRefused`, `SlotPrecondition`, `IdempotencyStore`, `IdempotencyPrimitive`, `SecretBoundary`, `SingleUseBoundary`; `ALL: [Self; 7]`; spellings `"os_keychain"`, `"holder_scope_refused"`, `"slot_precondition"`, `"idempotency_store"`, `"idempotency_primitive"`, `"secret_boundary"`, `"single_use_boundary"`; tags `1_u8..=7_u8`).
//! - Closed cause sums (omitting `Clone` and `Copy`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles, with form-descriptor-only `Debug` and secret-free `Display`, and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`):
//!   - `MacosKeychainCause`:
//!     - `OsKeychain { kind: MacosKeychainOsFailureKind, os_status_code: Option<i32>, target_slot_id: Option<WrappingKeySlotId> }` (over `WrappingKeySlotId` from [`credential_store_port::declaration`], carrying zero raw secret bytes or `Security.framework` handles).
//!     - `HolderScopeRefused` (holder principal outside `CredentialStoreHolderScope` under `IW-04`).
//!     - `SlotPrecondition { kind: MacosKeychainSlotPreconditionKind, target_slot_id: WrappingKeySlotId }`.
//!     - `IdempotencyStore(Box<IdempotencyStoreError>)` (preserves inner `IdempotencyStoreError` from [`idempotency_store_port::error`] unchanged).
//!     - `IdempotencyPrimitive(IdempotencyPrimitiveError)` (preserves `IdempotencyPrimitiveError` from [`boundary_wrappers::idempotency_primitives`] unchanged).
//!     - `SecretBoundary(SecretWrapperError)` (preserves `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`] unchanged).
//!     - `SingleUseBoundary(SingleUseWrapperError)` (preserves `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`] unchanged).
//!     - Exposes `const fn cause_kind(&self) -> MacosKeychainCauseKind`, `const fn is_admitted_post_custody(&self) -> bool` (`true` on `OsKeychain` and `IdempotencyStore`; `false` on local pre-effect arms), `const fn os_failure_kind(&self) -> Option<MacosKeychainOsFailureKind>`, `const fn os_status_code(&self) -> Option<i32>`, `const fn target_slot_id(&self) -> Option<WrappingKeySlotId>`, `const fn idempotency_source(&self) -> Option<&IdempotencyStoreError>`, `const fn idempotency_primitive_source(&self) -> Option<&IdempotencyPrimitiveError>`, `const fn secret_boundary_source(&self) -> Option<&SecretWrapperError>`, and `const fn single_use_boundary_source(&self) -> Option<&SingleUseWrapperError>`.
//!   - `PostCustodyMacosKeychainCause` (`OsKeychain { kind: MacosKeychainOsFailureKind, os_status_code: Option<i32>, target_slot_id: Option<WrappingKeySlotId> }`, `IdempotencyStore(Box<IdempotencyStoreError>)`) exposing total infallible widening `fn into_cause(self) -> MacosKeychainCause`.
//! - Uniquely owned thread-safe member error `MacosKeychainError` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, `std::mem::size_of::<MacosKeychainError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, holding zero `Arc` or `Rc` handles and zero raw secret bytes):
//!   - Seals its private closed-sum `MacosKeychainErrorState` (`PreEffect` holding `PreEffectCredentialStoreDisposition`, `CredentialStoreOperationKind`, `MacosKeychainCause`, and `CredentialStoreUnconsumedInputs`; `PostCustody` holding `PostCustodyCredentialStoreDisposition`, `CredentialStoreOperationKind`, and `MacosKeychainCause` with zero unconsumed-input storage) behind uniquely owned `Box<MacosKeychainErrorState>`.
//!   - Constructed infallibly from typed state with zero runtime checks and zero panics:
//!     - `MacosKeychainError::new_pre_effect(params: PreEffectMacosKeychainErrorParams) -> Self` (`PreEffectMacosKeychainErrorParams { pub disposition: PreEffectCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: MacosKeychainCause, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`).
//!     - `MacosKeychainError::new_post_custody(params: PostCustodyMacosKeychainErrorParams) -> Self` (`PostCustodyMacosKeychainErrorParams { pub disposition: PostCustodyCredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: PostCustodyMacosKeychainCause }`).
//!   - Constructed fallibly at an unvalidated boundary via `MacosKeychainError::try_new(params: MacosKeychainErrorConstructorParams) -> MacosKeychainErrorReturn` (`MacosKeychainErrorConstructorParams { pub disposition: CredentialStoreDisposition, pub operation_kind: CredentialStoreOperationKind, pub cause: MacosKeychainCause, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `MacosKeychainErrorReturn = Result<MacosKeychainError, MacosKeychainErrorValidationError>`).
//!   - Non-consuming inspectors:
//!     - Context and cause classification: `const fn disposition(&self) -> CredentialStoreDisposition`, `const fn operation_kind(&self) -> CredentialStoreOperationKind`, `const fn member_identifier(&self) -> CredentialStoreIdentifier` (returning `CredentialStoreIdentifier::MacosKeychain` from [`credential_store_port::declaration`]), `const fn cause(&self) -> &MacosKeychainCause`, `const fn cause_kind(&self) -> MacosKeychainCauseKind`, `const fn os_failure_kind(&self) -> Option<MacosKeychainOsFailureKind>`, `const fn os_status_code(&self) -> Option<i32>`, and `const fn recovery_action(&self) -> CredentialStoreRecoveryAction`.
//!     - Inner error and unconsumed-form projections: `const fn idempotency_source(&self) -> Option<&IdempotencyStoreError>`, `const fn idempotency_operation_kind(&self) -> Option<IdempotencyStoreOperationKind>` (over [`idempotency_store_port::declaration`]), `const fn idempotency_primitive_source(&self) -> Option<&IdempotencyPrimitiveError>`, `const fn secret_boundary_source(&self) -> Option<&SecretWrapperError>`, `const fn single_use_boundary_source(&self) -> Option<&SingleUseWrapperError>`, `const fn has_unconsumed_inputs(&self) -> bool`, `fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor>`, and `fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor>`.
//!   - Consuming recovery and family-error lifting:
//!     - `fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs`.
//!     - `fn split_unconsumed_inputs(self) -> MacosKeychainErrorSplit` (`MacosKeychainErrorSplit { pub error_without_inputs: MacosKeychainError, pub unconsumed_inputs: CredentialStoreUnconsumedInputs }`, `!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug`, `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`).
//!     - `fn into_credential_store_error(self) -> CredentialStoreError` (converting into `CredentialStoreError` from [`credential_store_port::error`] bound to `CredentialStoreIdentifier::MacosKeychain`).
//!   - Implements form-descriptor-only `std::fmt::Debug`, actionable secret-free `std::fmt::Display` (`XA-04`, `CR-07`), `std::error::Error` (`source` exposing inner `IdempotencyStoreError`, `IdempotencyPrimitiveError`, `SecretWrapperError`, or `SingleUseWrapperError` unchanged by reference and `None` on adapter-local variants), and `#[cfg(any(test, feature = "test-support"))]` `PartialEq` and `Eq`.
//! - Secret-free uniquely owned boundary validation error `MacosKeychainErrorValidationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc` or `Rc`):
//!   - `UnconsumedInputsOnPostCustody { disposition: CredentialStoreDisposition }`
//!   - `PostCustodyDispositionOnLocalPrecondition { disposition: CredentialStoreDisposition, cause_kind: MacosKeychainCauseKind }`
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `#[derive(Default)]` `*Overrides` structs and `build_*` builders for every owned struct and constructor-params struct:
//!   - `PreEffectMacosKeychainErrorParamsOverrides`, `build_pre_effect_macos_keychain_error_params`, `build_pre_effect_macos_keychain_error`.
//!   - `PostCustodyMacosKeychainErrorParamsOverrides`, `build_post_custody_macos_keychain_error_params`, `build_post_custody_macos_keychain_error`.
//!   - `MacosKeychainErrorConstructorParamsOverrides`, `build_macos_keychain_error_constructor_params`, `build_macos_keychain_error`.
//!   - `MacosKeychainErrorSplitOverrides`, `build_macos_keychain_error_split`.
//!
//! Branches (closed-set canonical `Ord`, `ALL`, `name`, and `tag` mappings):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `ALL` across `MacosKeychainOsFailureKind`, `MacosKeychainSlotPreconditionKind`, and `MacosKeychainCauseKind` are inspected across adjacent pairs and `BTreeSet` insertion.
//!   Decision: derived `Ord` ranks every unit closed-set variant in strictly ascending `ALL` and `tag` order (`1_u8..=N_u8`). Dependency: `Ord::cmp` and each closed set's `tag`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending tags.
//! - `BRANCH-IDENTIFIER-SPELLING-AND-TAG`: Condition: any closed variant of `MacosKeychainOsFailureKind`, `MacosKeychainSlotPreconditionKind`, or `MacosKeychainCauseKind` is queried via `name(self)` and `tag(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` tag (`1_u8..=N_u8`). Dependency: none.
//!   Outcome: returns the variant's distinct canonical `&'static str` spelling or nonzero `u8` tag.
//!
//! Branches (`MacosKeychainCause` projections and `PostCustodyMacosKeychainCause::into_cause`):
//! - `BRANCH-CAUSE-PROJECTIONS`: Condition: any `MacosKeychainCause` arm is inspected via `cause_kind`, `is_admitted_post_custody`, `os_failure_kind`, `os_status_code`, `target_slot_id`, `idempotency_source`, `idempotency_primitive_source`, `secret_boundary_source`, and `single_use_boundary_source`.
//!   Decision: exhaustive `match` maps each arm to its exact `MacosKeychainCauseKind`, returns `true` from `is_admitted_post_custody` solely on `OsKeychain` and `IdempotencyStore` (and `false` on `HolderScopeRefused`, `SlotPrecondition`, `IdempotencyPrimitive`, `SecretBoundary`, and `SingleUseBoundary`), and projects the arm's optional OS failure kind, status code, target slot identifier, or inner error reference without copying or exposing secret bytes. Dependency: none.
//!   Outcome: returns the exact non-secret cause classification or borrowed inner error reference.
//! - `BRANCH-POST-CUSTODY-CAUSE-WIDENING`: Condition: `PostCustodyMacosKeychainCause::OsKeychain` or `PostCustodyMacosKeychainCause::IdempotencyStore` is widened via `into_cause(self)`.
//!   Decision: exhaustive `match` maps each post-custody cause arm directly onto its matching `MacosKeychainCause` arm with zero runtime checks. Dependency: none.
//!   Outcome: returns `MacosKeychainCause` satisfying `is_admitted_post_custody() == true`.
//!
//! Branches (`MacosKeychainError::new_pre_effect`, `new_post_custody`, and `try_new`):
//! - `BRANCH-ERROR-NEW-PRE-EFFECT`: Condition: `PreEffectMacosKeychainErrorParams` supplied to `new_pre_effect`.
//!   Decision: boxes `params.disposition`, `params.operation_kind`, `params.cause`, and `params.unconsumed_inputs` inside uniquely owned `Box<MacosKeychainErrorState>` in the private `PreEffect` arm (`std::mem::size_of::<MacosKeychainError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes) with zero runtime checks (`XA-04@v2`). Dependency: none.
//!   Outcome: returns pointer-sized `MacosKeychainError` preserving `unconsumed_inputs` for pre-effect move recovery (`IW-04`, `CR-07`).
//! - `BRANCH-ERROR-NEW-POST-CUSTODY`: Condition: `PostCustodyMacosKeychainErrorParams` supplied to `new_post_custody`.
//!   Decision: widens `params.cause` via `PostCustodyMacosKeychainCause::into_cause` and boxes `params.disposition`, `params.operation_kind`, and widened cause inside uniquely owned `Box<MacosKeychainErrorState>` in the private `PostCustody` arm carrying zero unconsumed-input storage (`XA-04@v2`). Dependency: `PostCustodyMacosKeychainCause::into_cause`.
//!   Outcome: returns pointer-sized `MacosKeychainError` with `has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-REFUSED`: Condition: `params.disposition.into_narrowing()` is `CredentialStoreDispositionNarrowing::PostCustody(_)` and `!params.unconsumed_inputs.is_empty()`.
//!   Decision: refuses unconsumed wrappers on post-custody or ambiguous in-flight dispositions and drops `params.unconsumed_inputs` so wrapped secret buffers zeroize in place prior to error return (`CR-07`, `IW-04`). Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreUnconsumedInputs::is_empty`, `SingleUseWrapper::drop`, and `SecretWrapper::drop`.
//!   Outcome: scrubs `params.unconsumed_inputs` and returns `Err(MacosKeychainErrorValidationError::UnconsumedInputsOnPostCustody { disposition: params.disposition })`.
//! - `BRANCH-ERROR-TRY-NEW-POST-CUSTODY-LOCAL-PRECONDITION-REFUSED`: Condition: `params.disposition.into_narrowing()` is `CredentialStoreDispositionNarrowing::PostCustody(_)`, `params.unconsumed_inputs.is_empty()`, and `!params.cause.is_admitted_post_custody()`.
//!   Decision: refuses pairing a post-custody disposition with a local pre-effect cause (`HolderScopeRefused`, `SlotPrecondition`, `IdempotencyPrimitive`, `SecretBoundary`, or `SingleUseBoundary`). Dependency: `CredentialStoreDisposition::into_narrowing`, `CredentialStoreUnconsumedInputs::is_empty`, `MacosKeychainCause::is_admitted_post_custody`, and `MacosKeychainCause::cause_kind`.
//!   Outcome: returns `Err(MacosKeychainErrorValidationError::PostCustodyDispositionOnLocalPrecondition { disposition: params.disposition, cause_kind: params.cause.cause_kind() })`.
//! - `BRANCH-ERROR-TRY-NEW-VALID`: Condition: either `params.disposition.into_narrowing()` is `PreEffect(_)`, or `params.disposition.into_narrowing()` is `PostCustody(_)` with `params.unconsumed_inputs.is_empty()` and `params.cause.is_admitted_post_custody()`.
//!   Decision: delegates directly to `MacosKeychainError::new_pre_effect` or `MacosKeychainError::new_post_custody`, boxing `MacosKeychainErrorState` behind uniquely owned `Box<MacosKeychainErrorState>` (`XA-04@v2`). Dependency: `CredentialStoreDisposition::into_narrowing`, `MacosKeychainError::new_pre_effect`, and `MacosKeychainError::new_post_custody`.
//!   Outcome: returns `Ok(MacosKeychainError)` with pointer-sized stack footprint.
//!
//! Branches (`MacosKeychainError` inspection, `recovery_action`, `std::error::Error::source`, and zeroizing drop):
//! - `BRANCH-ERROR-INSPECT-AND-IDEMPOTENCY-PROJECTION`: Condition: `MacosKeychainError` borrowed by shared reference across `PreEffect` and `PostCustody` arms.
//!   Decision: borrows `&*self.state` and projects `disposition` (via `into_disposition`), `operation_kind`, `member_identifier` (`CredentialStoreIdentifier::MacosKeychain`), `cause`, `cause_kind`, `os_failure_kind`, `os_status_code`, `idempotency_source`, `idempotency_operation_kind` (via `IdempotencyStoreError::operation_kind`), `idempotency_primitive_source`, `secret_boundary_source`, `single_use_boundary_source`, `has_unconsumed_inputs`, `unconsumed_single_use_form`, and `unconsumed_secret_form` without cloning or exposing raw secret bytes.
//!   Dependency: `PreEffectCredentialStoreDisposition::into_disposition`, `PostCustodyCredentialStoreDisposition::into_disposition`, `MacosKeychainCause` inspectors, `IdempotencyStoreError::operation_kind`, and `CredentialStoreUnconsumedInputs` inspectors.
//!   Outcome: returns the exact non-secret metadata, form descriptors, and borrowed inner error references.
//! - `BRANCH-ERROR-RECOVERY-ACTION-MAPPING`: Condition: `MacosKeychainError::recovery_action(&self)` evaluated across every disposition arm.
//!   Decision: exhaustive `match` maps `PostCustody` `AmbiguousInFlightFailure` to `CredentialStoreRecoveryAction::ReconcileLapsedLease`, `PostCustody` `SettledPostEffectFailure` to `CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga`, `PreEffect` `PreEffectFailure` to `CredentialStoreRecoveryAction::VerifyKeystoreAvailability`, and `PreEffect` `ValueRefusal` to `CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect`, matching `CredentialStoreError::recovery_action` identically with zero insecure bypasses (`XA-04`). Dependency: none.
//!   Outcome: returns the deterministic closed `CredentialStoreRecoveryAction`.
//! - `BRANCH-ERROR-SOURCE-CHAIN`: Condition: `MacosKeychainError::source(&self)` queried via `std::error::Error`.
//!   Decision: exhaustive `match` on `self.cause()` returns `Some(inner)` preserving `IdempotencyStoreError`, `IdempotencyPrimitiveError`, `SecretWrapperError`, or `SingleUseWrapperError` by reference for downcasting, and returns `None` on `OsKeychain`, `HolderScopeRefused`, and `SlotPrecondition` (`XA-04`). Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` on wrapped inner-error arms and `None` on adapter-local arms.
//! - `BRANCH-ERROR-DROP-ZEROIZES-UNCONSUMED`: Condition: an unextracted `MacosKeychainError` carrying `CredentialStoreUnconsumedInputs` drops at scope exit or error unwind.
//!   Decision: dropping `Box<MacosKeychainErrorState>` drops `CredentialStoreUnconsumedInputs`, triggering `SingleUseWrapper::drop` and `SecretWrapper::drop` to overwrite private secret buffers in place with `0_u8` prior to heap deallocation (`CR-07`). Dependency: `SingleUseWrapper::drop` and `SecretWrapper::drop`.
//!   Outcome: leaves zero residual secret bytes in dropped wrapper buffers.
//!
//! Branches (`MacosKeychainError::into_unconsumed_inputs`, `split_unconsumed_inputs`, and `into_credential_store_error`):
//! - `BRANCH-ERROR-INTO-UNCONSUMED-PRE-EFFECT`: Condition: `MacosKeychainError` in the `PreEffect` arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes `*self.state` and moves `unconsumed_inputs` out intact without cloning or exposing secret bytes (`IW-04`, `CR-07`). Dependency: none.
//!   Outcome: returns `CredentialStoreUnconsumedInputs` carrying the caller's unconsumed `Option<SingleUseWrapper>` and `Option<SecretWrapper>` by move.
//! - `BRANCH-ERROR-INTO-UNCONSUMED-POST-CUSTODY-EMPTY`: Condition: `MacosKeychainError` in the `PostCustody` arm is consumed via `into_unconsumed_inputs(self)`.
//!   Decision: unboxes and drops `*self.state` and returns `CredentialStoreUnconsumedInputs::empty()`. Dependency: `CredentialStoreUnconsumedInputs::empty`.
//!   Outcome: returns `CredentialStoreUnconsumedInputs { single_use_wrapping_key: None, secret_material: None }`.
//! - `BRANCH-ERROR-SPLIT-UNCONSUMED-PRE-EFFECT`: Condition: `MacosKeychainError` in the `PreEffect` arm is consumed via `split_unconsumed_inputs(self)`.
//!   Decision: unboxes `*self.state`, extracts `unconsumed_inputs` by move, and re-boxes `PreEffect` with `CredentialStoreUnconsumedInputs::empty()` while preserving `disposition`, `operation_kind`, and `!Clone` `cause` (including any inner `IdempotencyStoreError`) unchanged (`IW-04`, `CR-07`). Dependency: `CredentialStoreUnconsumedInputs::empty`.
//!   Outcome: returns `MacosKeychainErrorSplit { error_without_inputs, unconsumed_inputs }` with `error_without_inputs.has_unconsumed_inputs() == false`.
//! - `BRANCH-ERROR-SPLIT-UNCONSUMED-POST-CUSTODY`: Condition: `MacosKeychainError` in the `PostCustody` arm is consumed via `split_unconsumed_inputs(self)`.
//!   Decision: returns `self` unchanged as `error_without_inputs` paired with `CredentialStoreUnconsumedInputs::empty()`. Dependency: `CredentialStoreUnconsumedInputs::empty`.
//!   Outcome: returns `MacosKeychainErrorSplit { error_without_inputs: self, unconsumed_inputs: CredentialStoreUnconsumedInputs::empty() }`.
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-ERROR-PRE-EFFECT`: Condition: `MacosKeychainError` in the `PreEffect` arm is consumed via `into_credential_store_error(self)`.
//!   Decision: splits `unconsumed_inputs` via `split_unconsumed_inputs(self)`, boxes `error_without_inputs` as `OpaqueCredentialStoreMemberError`, and constructs `CredentialStoreError::new_pre_effect_member_source` bound to `CredentialStoreIdentifier::MacosKeychain` so callers recover both unconsumed single-use wrapping keys by move and `&MacosKeychainError` (with inner `IdempotencyStoreError` intact) via `member_source_as::<MacosKeychainError>()` (`IW-04`, `CR-07`, `XA-04@v2`). Dependency: `MacosKeychainError::split_unconsumed_inputs` and `CredentialStoreError::new_pre_effect_member_source`.
//!   Outcome: returns pointer-sized `CredentialStoreError` carrying `disposition`, `operation_kind`, `CredentialStoreIdentifier::MacosKeychain`, opaque `MacosKeychainError` source, and moved `unconsumed_inputs`.
//! - `BRANCH-ERROR-INTO-CREDENTIAL-STORE-ERROR-POST-CUSTODY`: Condition: `MacosKeychainError` in the `PostCustody` arm is consumed via `into_credential_store_error(self)`.
//!   Decision: reads `disposition` and `operation_kind`, boxes `self` as `OpaqueCredentialStoreMemberError`, and constructs `CredentialStoreError::new_post_custody_member_source` bound to `CredentialStoreIdentifier::MacosKeychain` (`XA-04@v2`). Dependency: `CredentialStoreError::new_post_custody_member_source`.
//!   Outcome: returns pointer-sized `CredentialStoreError` carrying `disposition`, `operation_kind`, `CredentialStoreIdentifier::MacosKeychain`, opaque `MacosKeychainError` source, and `has_unconsumed_inputs() == false`.
//!
//! Branches (`MacosKeychainCause`, `PostCustodyMacosKeychainCause`, `MacosKeychainError`, `MacosKeychainErrorSplit`, and `MacosKeychainErrorValidationError` secret-free diagnostics and `#[cfg(any(test, feature = "test-support"))]` equality):
//! - `BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE`: Condition: `MacosKeychainCause`, `PostCustodyMacosKeychainCause`, `MacosKeychainError`, or `MacosKeychainErrorSplit` is formatted via `std::fmt::Debug`, or `MacosKeychainCause`, `PostCustodyMacosKeychainCause`, or `MacosKeychainError` is formatted via `std::fmt::Display`.
//!   Decision: formats `"adapter_credential_store_macos_keychain"`, `operation_kind.name()`, `disposition.name()`, `cause_kind.name()`, closed failure/precondition names, optional `os_status_code`, delegated secret-free inner error `Display`, `recovery_action().name()`, and `CredentialStoreUnconsumedInputs` form-descriptor-only summaries without reading or emitting raw secret bytes (`CR-07`, `XA-04`).
//!   Dependency: `CredentialStoreOperationKind::name`, `CredentialStoreDisposition::name`, `CredentialStoreRecoveryAction::name`, `MacosKeychainCauseKind::name`, `MacosKeychainOsFailureKind::name`, `MacosKeychainSlotPreconditionKind::name`, `CredentialStoreUnconsumedInputs::fmt`, inner error `Display` implementations, and `std::fmt::Formatter`.
//!   Outcome: writes actionable secret-free diagnostic output and returns `std::fmt::Result`.
//! - `BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `MacosKeychainErrorValidationError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats a secret-free invariant-refusal message using `CredentialStoreDisposition::name` and `MacosKeychainCauseKind::name` and returns `None` from `Error::source`. Dependency: `CredentialStoreDisposition::name`, `MacosKeychainCauseKind::name`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free validation error message and returns `None` from `Error::source`.
//! - `BRANCH-ERROR-TEST-EQ-MATCH-AND-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two `MacosKeychainCause`, `PostCustodyMacosKeychainCause`, `MacosKeychainError`, or `MacosKeychainErrorSplit` values are compared via `PartialEq::eq`.
//!   Decision: compares `disposition()`, `operation_kind()`, `cause()` (delegating to `IdempotencyStoreError::eq`, `IdempotencyPrimitiveError::eq`, `SecretWrapperError::eq`, `SingleUseWrapperError::eq`, and closed-set fields), and constant-time `CredentialStoreUnconsumedInputs::eq` (treating `PostCustody` unconsumed inputs as empty). Dependency: `IdempotencyStoreError::eq` and `CredentialStoreUnconsumedInputs::eq`.
//!   Outcome: returns `true` iff all compared metadata, causes, and unconsumed wrapper contents match, and `false` on any mismatch.

mod error_traits;
mod identifiers;
mod interface;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use credential_store_port::declaration::{CredentialStoreIdentifier, CredentialStoreOperationKind};
use credential_store_port::error::{
    CredentialStoreDisposition, CredentialStoreDispositionNarrowing, CredentialStoreError,
    CredentialStoreRecoveryAction, CredentialStoreUnconsumedInputs,
    PostCustodyCredentialStoreDisposition, PostCustodyMemberErrorParams,
    PreEffectCredentialStoreDisposition, PreEffectMemberErrorParams,
};
use idempotency_store_port::declaration::IdempotencyStoreOperationKind;
use idempotency_store_port::error::IdempotencyStoreError;

use self::interface::MacosKeychainErrorState;

pub use self::interface::{
    MacosKeychainCause, MacosKeychainCauseKind, MacosKeychainError,
    MacosKeychainErrorConstructorParams, MacosKeychainErrorReturn, MacosKeychainErrorSplit,
    MacosKeychainErrorValidationError, MacosKeychainOsFailureKind,
    MacosKeychainSlotPreconditionKind, PostCustodyMacosKeychainCause,
    PostCustodyMacosKeychainErrorParams, PreEffectMacosKeychainErrorParams,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    MacosKeychainErrorConstructorParamsOverrides, MacosKeychainErrorSplitOverrides,
    PostCustodyMacosKeychainErrorParamsOverrides, PreEffectMacosKeychainErrorParamsOverrides,
    build_macos_keychain_error, build_macos_keychain_error_constructor_params,
    build_macos_keychain_error_split, build_post_custody_macos_keychain_error,
    build_post_custody_macos_keychain_error_params, build_pre_effect_macos_keychain_error,
    build_pre_effect_macos_keychain_error_params,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_diagnostics_and_eq;
#[cfg(test)]
mod test_recovery_and_traits;

impl MacosKeychainError {
    /// Infallibly seals a pre-effect macOS Keychain error alongside unconsumed wrappers for move recovery.
    #[must_use]
    pub fn new_pre_effect(params: PreEffectMacosKeychainErrorParams) -> Self {
        Self {
            state: Box::new(MacosKeychainErrorState::PreEffect {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                cause: params.cause,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Infallibly seals a post-custody or unsettled in-flight macOS Keychain error carrying zero unconsumed-input storage.
    #[must_use]
    pub fn new_post_custody(params: PostCustodyMacosKeychainErrorParams) -> Self {
        Self {
            state: Box::new(MacosKeychainErrorState::PostCustody {
                disposition: params.disposition,
                operation_kind: params.operation_kind,
                cause: params.cause.into_cause(),
            }),
        }
    }

    /// Validates disposition, cause, and unconsumed-input invariants at an unvalidated boundary and returns a pointer-sized [`MacosKeychainError`].
    pub fn try_new(params: MacosKeychainErrorConstructorParams) -> MacosKeychainErrorReturn {
        match params.disposition.into_narrowing() {
            CredentialStoreDispositionNarrowing::PreEffect(disposition) => {
                Ok(Self::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition,
                    operation_kind: params.operation_kind,
                    cause: params.cause,
                    unconsumed_inputs: params.unconsumed_inputs,
                }))
            }
            CredentialStoreDispositionNarrowing::PostCustody(disposition) => {
                if !params.unconsumed_inputs.is_empty() {
                    drop(params.unconsumed_inputs);
                    return Err(
                        MacosKeychainErrorValidationError::UnconsumedInputsOnPostCustody {
                            disposition: params.disposition,
                        },
                    );
                }
                match params.cause {
                    MacosKeychainCause::OsKeychain {
                        kind,
                        os_status_code,
                        target_slot_id,
                    } => Ok(Self::new_post_custody(PostCustodyMacosKeychainErrorParams {
                        disposition,
                        operation_kind: params.operation_kind,
                        cause: PostCustodyMacosKeychainCause::OsKeychain {
                            kind,
                            os_status_code,
                            target_slot_id,
                        },
                    })),
                    MacosKeychainCause::IdempotencyStore(inner) => {
                        Ok(Self::new_post_custody(PostCustodyMacosKeychainErrorParams {
                            disposition,
                            operation_kind: params.operation_kind,
                            cause: PostCustodyMacosKeychainCause::IdempotencyStore(inner),
                        }))
                    }
                    MacosKeychainCause::HolderScopeRefused
                    | MacosKeychainCause::SlotPrecondition { .. }
                    | MacosKeychainCause::IdempotencyPrimitive(_)
                    | MacosKeychainCause::SecretBoundary(_)
                    | MacosKeychainCause::SingleUseBoundary(_) => Err(
                        MacosKeychainErrorValidationError::PostCustodyDispositionOnLocalPrecondition {
                            disposition: params.disposition,
                            cause_kind: params.cause.cause_kind(),
                        },
                    ),
                }
            }
        }
    }

    /// Returns the concrete-independent [`CredentialStoreDisposition`].
    #[must_use]
    pub const fn disposition(&self) -> CredentialStoreDisposition {
        match &*self.state {
            MacosKeychainErrorState::PreEffect { disposition, .. } => {
                disposition.into_disposition()
            }
            MacosKeychainErrorState::PostCustody { disposition, .. } => {
                disposition.into_disposition()
            }
        }
    }

    /// Returns the [`CredentialStoreOperationKind`] on which this error occurred.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        match &*self.state {
            MacosKeychainErrorState::PreEffect { operation_kind, .. }
            | MacosKeychainErrorState::PostCustody { operation_kind, .. } => *operation_kind,
        }
    }

    /// Returns the closed member identifier (`CredentialStoreIdentifier::MacosKeychain`).
    #[must_use]
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        CredentialStoreIdentifier::MacosKeychain
    }

    /// Borrows the closed [`MacosKeychainCause`].
    #[must_use]
    pub const fn cause(&self) -> &MacosKeychainCause {
        match &*self.state {
            MacosKeychainErrorState::PreEffect { cause, .. }
            | MacosKeychainErrorState::PostCustody { cause, .. } => cause,
        }
    }

    /// Returns the closed [`MacosKeychainCauseKind`] classifying this error's cause.
    #[must_use]
    pub const fn cause_kind(&self) -> MacosKeychainCauseKind {
        self.cause().cause_kind()
    }

    /// Projects the closed [`MacosKeychainOsFailureKind`] when the cause is [`MacosKeychainCause::OsKeychain`].
    #[must_use]
    pub const fn os_failure_kind(&self) -> Option<MacosKeychainOsFailureKind> {
        self.cause().os_failure_kind()
    }

    /// Projects the optional non-secret `OSStatus` code when the cause is [`MacosKeychainCause::OsKeychain`].
    #[must_use]
    pub const fn os_status_code(&self) -> Option<i32> {
        self.cause().os_status_code()
    }

    /// Returns the deterministic safe [`CredentialStoreRecoveryAction`] matching [`CredentialStoreError::recovery_action`].
    #[must_use]
    pub const fn recovery_action(&self) -> CredentialStoreRecoveryAction {
        match &*self.state {
            MacosKeychainErrorState::PostCustody { disposition, .. } => match disposition {
                PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure => {
                    CredentialStoreRecoveryAction::ReconcileLapsedLease
                }
                PostCustodyCredentialStoreDisposition::SettledPostEffectFailure => {
                    CredentialStoreRecoveryAction::InspectSettlementOrCompensateSaga
                }
            },
            MacosKeychainErrorState::PreEffect { disposition, .. } => match disposition {
                PreEffectCredentialStoreDisposition::PreEffectFailure => {
                    CredentialStoreRecoveryAction::VerifyKeystoreAvailability
                }
                PreEffectCredentialStoreDisposition::ValueRefusal => {
                    CredentialStoreRecoveryAction::InspectInputsWithoutSideEffect
                }
            },
        }
    }

    /// Borrows the inner [`IdempotencyStoreError`] when the cause is [`MacosKeychainCause::IdempotencyStore`].
    #[must_use]
    pub const fn idempotency_source(&self) -> Option<&IdempotencyStoreError> {
        self.cause().idempotency_source()
    }

    /// Projects the inner [`IdempotencyStoreOperationKind`] when the cause is [`MacosKeychainCause::IdempotencyStore`].
    #[must_use]
    pub const fn idempotency_operation_kind(&self) -> Option<IdempotencyStoreOperationKind> {
        match self.cause().idempotency_source() {
            Some(inner) => Some(inner.operation_kind()),
            None => None,
        }
    }

    /// Borrows the inner [`IdempotencyPrimitiveError`] when the cause is [`MacosKeychainCause::IdempotencyPrimitive`].
    #[must_use]
    pub const fn idempotency_primitive_source(&self) -> Option<&IdempotencyPrimitiveError> {
        self.cause().idempotency_primitive_source()
    }

    /// Borrows the inner [`SecretWrapperError`] when the cause is [`MacosKeychainCause::SecretBoundary`].
    #[must_use]
    pub const fn secret_boundary_source(&self) -> Option<&SecretWrapperError> {
        self.cause().secret_boundary_source()
    }

    /// Borrows the inner [`SingleUseWrapperError`] when the cause is [`MacosKeychainCause::SingleUseBoundary`].
    #[must_use]
    pub const fn single_use_boundary_source(&self) -> Option<&SingleUseWrapperError> {
        self.cause().single_use_boundary_source()
    }

    /// Reports whether this error currently holds any unconsumed single-use or secret wrappers.
    #[must_use]
    pub const fn has_unconsumed_inputs(&self) -> bool {
        match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => !unconsumed_inputs.is_empty(),
            MacosKeychainErrorState::PostCustody { .. } => false,
        }
    }

    /// Projects the unconsumed [`SingleUseFormDescriptor`] without consuming `self`.
    #[must_use]
    pub fn unconsumed_single_use_form(&self) -> Option<SingleUseFormDescriptor> {
        match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs.single_use_form_descriptor(),
            MacosKeychainErrorState::PostCustody { .. } => None,
        }
    }

    /// Projects the unconsumed [`SecretFormDescriptor`] without consuming `self`.
    #[must_use]
    pub fn unconsumed_secret_form(&self) -> Option<SecretFormDescriptor> {
        match &*self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs.secret_form_descriptor(),
            MacosKeychainErrorState::PostCustody { .. } => None,
        }
    }

    /// Consumes `self` and moves out any unconsumed single-use and secret wrappers (or returns [`CredentialStoreUnconsumedInputs::empty`] on post-custody errors).
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> CredentialStoreUnconsumedInputs {
        match *self.state {
            MacosKeychainErrorState::PreEffect {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
            MacosKeychainErrorState::PostCustody { .. } => CredentialStoreUnconsumedInputs::empty(),
        }
    }

    /// Consumes `self`, extracting any unconsumed wrappers by move while preserving `disposition`, `operation_kind`, and `!Clone` `cause` unchanged.
    #[must_use]
    pub fn split_unconsumed_inputs(self) -> MacosKeychainErrorSplit {
        match *self.state {
            MacosKeychainErrorState::PreEffect {
                disposition,
                operation_kind,
                cause,
                unconsumed_inputs,
            } => MacosKeychainErrorSplit {
                error_without_inputs: Self::new_pre_effect(PreEffectMacosKeychainErrorParams {
                    disposition,
                    operation_kind,
                    cause,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
                unconsumed_inputs,
            },
            state @ MacosKeychainErrorState::PostCustody { .. } => MacosKeychainErrorSplit {
                error_without_inputs: Self {
                    state: Box::new(state),
                },
                unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
            },
        }
    }

    /// Lifts `self` into a pointer-sized [`CredentialStoreError`] bound to `CredentialStoreIdentifier::MacosKeychain`, hoisting unconsumed wrappers by move and preserving `self` as an opaque member error source.
    #[must_use]
    pub fn into_credential_store_error(self) -> CredentialStoreError {
        match *self.state {
            MacosKeychainErrorState::PreEffect {
                disposition,
                operation_kind,
                cause,
                unconsumed_inputs,
            } => {
                let error_without_inputs =
                    Self::new_pre_effect(PreEffectMacosKeychainErrorParams {
                        disposition,
                        operation_kind,
                        cause,
                        unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                    });
                CredentialStoreError::new_pre_effect_member_source(PreEffectMemberErrorParams {
                    disposition,
                    operation_kind,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(error_without_inputs),
                    unconsumed_inputs,
                })
            }
            MacosKeychainErrorState::PostCustody {
                disposition,
                operation_kind,
                cause,
            } => {
                let preserved = Self {
                    state: Box::new(MacosKeychainErrorState::PostCustody {
                        disposition,
                        operation_kind,
                        cause,
                    }),
                };
                CredentialStoreError::new_post_custody_member_source(PostCustodyMemberErrorParams {
                    disposition,
                    operation_kind,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(preserved),
                })
            }
        }
    }
}
