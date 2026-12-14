//! Uniquely owned thread-safe operating-system entropy adapter error confining `getrandom` failures over [`crate::declaration`], [`entropy_port::declaration`], and [`entropy_port::error`].
//!
//! This folder of `adapter-entropy-os` depends exclusively on [`crate::declaration`], [`entropy_port::declaration`], and [`entropy_port::error`] and owns the uniquely owned, thread-safe member error surface for `EntropyIdentifier::Os` confining operating-system CSPRNG failures, malformed request-receipt decodes, declaration-scope refusals, and post-draw output-product framing failures with zero public vendor type leakage and secret-free diagnostics:
//! - Confined operating-system CSPRNG failure record `OsCsprngFailure` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc` sharing and zero raw secret bytes) holding private `requested_byte_length: usize` and private `vendor_error: getrandom::Error`, constructed within `adapter-entropy-os` via `pub(crate)` `OsCsprngFailure::from_getrandom_error(params: OsCsprngFailureParams) -> Self` over `pub(crate) struct OsCsprngFailureParams { pub(crate) requested_byte_length: usize, pub(crate) vendor_error: getrandom::Error }` and inspected publicly via `OsCsprngFailure::requested_byte_length(&self) -> usize`;
//!   rationale: keeping `vendor_error: getrandom::Error` private inside `OsCsprngFailure` and restricting `OsCsprngFailureParams` to `pub(crate)` visibility confines the third-party `getrandom` type inside `adapter-entropy-os` with zero public vendor type leakage while retaining the live vendor error value unchanged for `PartialEq`, `Eq`, and secret-free `Display` diagnostics without lossy string or integer-code coercion.
//! - Uniquely owned thread-safe member error `OsEntropyError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, with zero `Arc` or `Rc` sharing, zero single-use or secret wrappers, zero bare integer arithmetic operators, zero `as` casts, and noun-only closed variants sharing zero prefix or suffix):
//!   - `KernelCsprng(OsCsprngFailure)` confining an operating-system CSPRNG draw failure;
//!   - `RequestReceipt(EntropyDeclarationError)` carrying `EntropyDeclarationError` from [`entropy_port::declaration`] unchanged when `EntropyRequestProduct::decode_receipt` rejects a malformed request receipt;
//!   - `DeclarationScope(OsEntropyDeclarationError)` carrying `OsEntropyDeclarationError` from [`crate::declaration`] unchanged when holder-scoped declaration bounds or form projection refuses a requested draw width;
//!   - `OutputProduct(EntropyDeclarationError)` carrying `EntropyDeclarationError` from [`entropy_port::declaration`] unchanged when post-draw secret wrapping or `EntropyDrawProduct::encode` refuses an output frame;
//!     rationale: distinguishing `RequestReceipt(EntropyDeclarationError)` from `OutputProduct(EntropyDeclarationError)` by boundary-role noun preserves the inner `EntropyDeclarationError` unchanged in both arms while separating caller request-receipt `EntropyDisposition::ValueRefusal` outcomes from adapter-internal post-draw `EntropyDisposition::PreEffectFailure` outcomes.
//! - Named reference-recovery return alias `RecoveredOsEntropyError<'a> = Option<&'a OsEntropyError>`, classification and inspection methods `OsEntropyError::identifier(&self) -> EntropyIdentifier` (`EntropyIdentifier::Os` from [`entropy_port::declaration`]), `OsEntropyError::kind_name(&self) -> &'static str` (`"kernel_csprng"`, `"request_receipt"`, `"declaration_scope"`, `"output_product"`), and `OsEntropyError::disposition(&self) -> EntropyDisposition` (`EntropyDisposition::PreEffectFailure` or `EntropyDisposition::ValueRefusal` from [`entropy_port::error`]),
//!   packaging conversions `OsEntropyError::into_entropy_error(self) -> EntropyError` (paired with `From<OsEntropyError> for EntropyError`), `pub(crate)` `OsEntropyError::kernel_csprng_from_getrandom(params: OsCsprngFailureParams) -> Self`, `pub(crate)` `OsEntropyError::package_getrandom_failure(params: OsCsprngFailureParams) -> EntropyError`, `OsEntropyError::package_kernel_csprng_failure(failure: OsCsprngFailure) -> EntropyError`, `OsEntropyError::package_request_receipt_error(error: EntropyDeclarationError) -> EntropyError`, `OsEntropyError::package_declaration_scope_error(error: OsEntropyDeclarationError) -> EntropyError`, and `OsEntropyError::package_output_product_error(error: EntropyDeclarationError) -> EntropyError` delegating to `EntropyError::from_member_source` in [`entropy_port::error`],
//!   and typed opaque-source reference recovery `OsEntropyError::recover_from_entropy_error(error: &EntropyError) -> RecoveredOsEntropyError<'_>` delegating to `EntropyError::downcast_member_source` in [`entropy_port::error`] (every parameter and return type named in `interface.rs` with zero per-function return wrappers around `EntropyError`).
//! - `#[cfg(any(test, feature = "test-support"))]` owned-struct builder surface (`DEFAULT_ERROR_DRAW_BYTE_LENGTH: usize = 32`, `DEFAULT_CSPRNG_CUSTOM_ERROR_CODE: u16 = 1`, `OsCsprngFailureOverrides { pub requested_byte_length: Option<usize>, pub custom_error_code: Option<u16> }` deriving `Clone`, `Copy`, `Debug`, `Default`, `PartialEq`, `Eq`, and `build_os_csprng_failure(overrides: OsCsprngFailureOverrides) -> OsCsprngFailure`);
//!   rationale: accepting an optional `u16` custom code mapped internally through `getrandom::Error::new_custom` alongside an interior `32`-byte default draw width constructs distinct real `getrandom::Error`-backed `OsCsprngFailure` values for equality and packaging tests without adding mock variants to production types or exposing `getrandom::Error` in the public `test-support` signature.
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`OsCsprngFailure::from_getrandom_error` and `OsCsprngFailure::requested_byte_length`):
//! - `BRANCH-CSPRNG-FAILURE-CAPTURE`: Condition: `params: OsCsprngFailureParams` passed by value within `adapter-entropy-os` carrying `requested_byte_length: usize` and `vendor_error: getrandom::Error`.
//!   Decision: stores `params.requested_byte_length` and `params.vendor_error` unchanged inside private `OsCsprngFailure` fields without lossy string or integer-code coercion.
//!   Dependency: none. Outcome: returns `OsCsprngFailure` confining `vendor_error` alongside `requested_byte_length`.
//! - `BRANCH-CSPRNG-FAILURE-INSPECT-WIDTH`: Condition: `OsCsprngFailure` borrowed by shared reference via `OsCsprngFailure::requested_byte_length`.
//!   Decision: reads private `requested_byte_length` by copy without exposing `vendor_error`.
//!   Dependency: none. Outcome: returns `requested_byte_length: usize`.
//!
//! Branches (`OsCsprngFailure::fmt` for `std::fmt::Debug` and `std::fmt::Display`):
//! - `BRANCH-CSPRNG-FAILURE-DEBUG-SECRET-FREE`: Condition: `OsCsprngFailure` formatted via `std::fmt::Debug`.
//!   Decision: emits struct `"OsCsprngFailure"` with `requested_byte_length` and a secret-free `diagnostic` field formatted through `self.vendor_error`'s `Display` implementation via `std::fmt::Formatter::debug_struct`, omitting raw buffer bytes and internal vendor field layouts.
//!   Dependency: `getrandom::Error::fmt` and `std::fmt::Formatter::debug_struct`. Outcome: writes secret-free structured `Debug` output and returns `std::fmt::Result`.
//! - `BRANCH-CSPRNG-FAILURE-DISPLAY-SECRET-FREE`: Condition: `OsCsprngFailure` formatted via `std::fmt::Display`.
//!   Decision: writes a secret-free diagnostic message naming `self.requested_byte_length` and `self.vendor_error`'s `Display` output via `std::fmt::Formatter::write_fmt`.
//!   Dependency: `getrandom::Error::fmt` and `std::fmt::Formatter::write_fmt`. Outcome: writes secret-free CSPRNG failure diagnostic output and returns `std::fmt::Result`.
//!
//! Branches (`OsEntropyError::identifier` and `OsEntropyError::kind_name`):
//! - `BRANCH-OS-ERROR-IDENTIFIER`: Condition: any `OsEntropyError` borrowed by shared reference via `OsEntropyError::identifier`.
//!   Decision: returns the closed member identifier for the operating-system entropy adapter from [`entropy_port::declaration`].
//!   Dependency: none. Outcome: returns `EntropyIdentifier::Os`.
//! - `BRANCH-OS-ERROR-KIND-SPELLING`: Condition: `self` is any closed `OsEntropyError` variant (`KernelCsprng`, `RequestReceipt`, `DeclarationScope`, or `OutputProduct`).
//!   Decision: exhaustive `match` with no wildcard arm maps `KernelCsprng` to `"kernel_csprng"`, `RequestReceipt` to `"request_receipt"`, `DeclarationScope` to `"declaration_scope"`, and `OutputProduct` to `"output_product"`.
//!   Dependency: none. Outcome: returns the variant's canonical `&'static str` snake-case kind spelling.
//!
//! Branches (`OsEntropyError::disposition`):
//! - `BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT`: Condition: `self` matches `OsEntropyError::KernelCsprng(_)` or `OsEntropyError::OutputProduct(_)`.
//!   Decision: exhaustive `match` with no wildcard arm classifies operating-system CSPRNG draw failures and post-draw output-product encoding failures as pre-effect failures; rationale: `EntropyIdentifier::Os` declares `EntropyEffectProfile::NoIrreversibleEffect` and `EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt` in [`crate::declaration`], so neither kernel entropy draws nor output framing ever leaves an in-flight or settled irreversible domain effect.
//!   Dependency: none. Outcome: returns `EntropyDisposition::PreEffectFailure`.
//! - `BRANCH-OS-ERROR-DISPOSITION-VALUE-REFUSAL`: Condition: `self` matches `OsEntropyError::RequestReceipt(_)` or `OsEntropyError::DeclarationScope(_)`.
//!   Decision: exhaustive `match` with no wildcard arm classifies malformed request-receipt decodes and holder declaration-scope or draw-bound violations as runtime value refusals with zero effect performed.
//!   Dependency: none. Outcome: returns `EntropyDisposition::ValueRefusal`.
//!
//! Branches (`OsEntropyError::kernel_csprng_from_getrandom`, `OsEntropyError::into_entropy_error`, and `From<OsEntropyError>` for `EntropyError`):
//! - `BRANCH-OS-ERROR-FROM-GETRANDOM`: Condition: `params: OsCsprngFailureParams` passed by value within `adapter-entropy-os` to `OsEntropyError::kernel_csprng_from_getrandom`.
//!   Decision: confines `params` inside `OsCsprngFailure::from_getrandom_error` and wraps the resulting `OsCsprngFailure` in `OsEntropyError::KernelCsprng`.
//!   Dependency: `OsCsprngFailure::from_getrandom_error`. Outcome: returns `OsEntropyError::KernelCsprng(failure)`.
//! - `BRANCH-OS-ERROR-INTO-ENTROPY-ERROR`: Condition: any `OsEntropyError` value passed by move to `OsEntropyError::into_entropy_error` or `EntropyError::from`.
//!   Decision: resolves `disposition` via `self.disposition()` and packages `self` unchanged as the uniquely owned thread-safe opaque member source via `EntropyError::from_member_source(EntropyMemberSourceParams { disposition, source: self })` from [`entropy_port::error`] with zero `Arc` or `Rc` sharing.
//!   Dependency: `OsEntropyError::disposition` and `EntropyError::from_member_source`. Outcome: returns `EntropyError` pairing `disposition` (`EntropyDisposition::PreEffectFailure` or `EntropyDisposition::ValueRefusal`) with `EntropyCauseKind::MemberSource` owning `OsEntropyError`.
//!
//! Branches (`OsEntropyError::package_getrandom_failure`, `OsEntropyError::package_kernel_csprng_failure`, `OsEntropyError::package_request_receipt_error`, `OsEntropyError::package_declaration_scope_error`, and `OsEntropyError::package_output_product_error`):
//! - `BRANCH-PACKAGE-GETRANDOM-FAILURE`: Condition: `params: OsCsprngFailureParams` passed by value within `adapter-entropy-os` to `OsEntropyError::package_getrandom_failure`.
//!   Decision: constructs `OsEntropyError::kernel_csprng_from_getrandom(params)` and converts it via `OsEntropyError::into_entropy_error`.
//!   Dependency: `OsEntropyError::kernel_csprng_from_getrandom` and `OsEntropyError::into_entropy_error`. Outcome: returns `EntropyError` carrying `EntropyDisposition::PreEffectFailure` and opaque member source `OsEntropyError::KernelCsprng(failure)`.
//! - `BRANCH-PACKAGE-KERNEL-CSPRNG-FAILURE`: Condition: `failure: OsCsprngFailure` passed by value to `OsEntropyError::package_kernel_csprng_failure`.
//!   Decision: wraps `failure` unchanged in `OsEntropyError::KernelCsprng(failure)` and converts it via `OsEntropyError::into_entropy_error`.
//!   Dependency: `OsEntropyError::into_entropy_error`. Outcome: returns `EntropyError` carrying `EntropyDisposition::PreEffectFailure` and opaque member source `OsEntropyError::KernelCsprng(failure)`.
//! - `BRANCH-PACKAGE-REQUEST-RECEIPT-ERROR`: Condition: `error: EntropyDeclarationError` from `EntropyRequestProduct::decode_receipt` in [`entropy_port::declaration`] passed by value to `OsEntropyError::package_request_receipt_error`.
//!   Decision: wraps `error` unchanged in `OsEntropyError::RequestReceipt(error)` and converts it via `OsEntropyError::into_entropy_error`.
//!   Dependency: `OsEntropyError::into_entropy_error`. Outcome: returns `EntropyError` carrying `EntropyDisposition::ValueRefusal` and opaque member source `OsEntropyError::RequestReceipt(error)`.
//! - `BRANCH-PACKAGE-DECLARATION-SCOPE-ERROR`: Condition: `error: OsEntropyDeclarationError` from [`crate::declaration`] passed by value to `OsEntropyError::package_declaration_scope_error`.
//!   Decision: wraps `error` unchanged in `OsEntropyError::DeclarationScope(error)` and converts it via `OsEntropyError::into_entropy_error`.
//!   Dependency: `OsEntropyError::into_entropy_error`. Outcome: returns `EntropyError` carrying `EntropyDisposition::ValueRefusal` and opaque member source `OsEntropyError::DeclarationScope(error)`.
//! - `BRANCH-PACKAGE-OUTPUT-PRODUCT-ERROR`: Condition: `error: EntropyDeclarationError` from post-draw secret wrapping or `EntropyDrawProduct::encode` in [`entropy_port::declaration`] passed by value to `OsEntropyError::package_output_product_error`.
//!   Decision: wraps `error` unchanged in `OsEntropyError::OutputProduct(error)` and converts it via `OsEntropyError::into_entropy_error`.
//!   Dependency: `OsEntropyError::into_entropy_error`. Outcome: returns `EntropyError` carrying `EntropyDisposition::PreEffectFailure` and opaque member source `OsEntropyError::OutputProduct(error)`.
//!
//! Branches (`OsEntropyError::recover_from_entropy_error`):
//! - `BRANCH-RECOVER-OS-ERROR-MATCH`: Condition: `error: &EntropyError` carries `EntropyCauseKind::MemberSource` whose boxed runtime error type equals `OsEntropyError`.
//!   Decision: delegates typed reference recovery to `EntropyError::downcast_member_source::<OsEntropyError>(error)`.
//!   Dependency: `EntropyError::downcast_member_source`. Outcome: returns `Some(&OsEntropyError)` (`RecoveredOsEntropyError<'_>`).
//! - `BRANCH-RECOVER-OS-ERROR-NONE`: Condition: `error: &EntropyError` carries `EntropyCauseKind::RefusalDetail` or an opaque member source whose boxed runtime error type differs from `OsEntropyError`.
//!   Decision: delegates typed reference recovery to `EntropyError::downcast_member_source::<OsEntropyError>(error)` without altering `error`.
//!   Dependency: `EntropyError::downcast_member_source`. Outcome: returns `None` (`RecoveredOsEntropyError<'_>`).
//!
//! Branches (`OsEntropyError::fmt` for `std::fmt::Display` and `OsEntropyError::source` for `std::error::Error`):
//! - `BRANCH-OS-ERROR-DISPLAY-SECRET-FREE`: Condition: any `OsEntropyError` variant (`KernelCsprng`, `RequestReceipt`, `DeclarationScope`, or `OutputProduct`) formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` with no wildcard arm writes a secret-free diagnostic prefix for the active variant and delegates inner formatting to `OsCsprngFailure::fmt`, `EntropyDeclarationError::fmt`, or `OsEntropyDeclarationError::fmt` without raw secret bytes.
//!   Dependency: `OsCsprngFailure::fmt`, `EntropyDeclarationError::fmt`, `OsEntropyDeclarationError::fmt`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-OS-ERROR-SOURCE-CONFINED-CSPRNG`: Condition: `std::error::Error::source` called on `OsEntropyError::KernelCsprng(_)`.
//!   Decision: exhaustive `match` with no wildcard arm withholds the confined `getrandom::Error` from public error-chain traversal; rationale: returning `None` prevents external callers from downcasting `std::error::Error::source` to third-party `getrandom::Error` across the adapter boundary while `OsCsprngFailure` preserves secret-free diagnostic facts.
//!   Dependency: none. Outcome: returns `None`.
//! - `BRANCH-OS-ERROR-SOURCE-PORT-DECLARATION`: Condition: `std::error::Error::source` called on `OsEntropyError::RequestReceipt(inner)` or `OsEntropyError::OutputProduct(inner)`.
//!   Decision: exhaustive `match` with no wildcard arm borrows `inner` (`&EntropyDeclarationError`) as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none. Outcome: returns `Some(inner)` as `&(dyn std::error::Error + 'static)`.
//! - `BRANCH-OS-ERROR-SOURCE-ADAPTER-DECLARATION`: Condition: `std::error::Error::source` called on `OsEntropyError::DeclarationScope(inner)`.
//!   Decision: exhaustive `match` with no wildcard arm borrows `inner` (`&OsEntropyDeclarationError`) as `&(dyn std::error::Error + 'static)` via implicit unsized coercion without `as` casts.
//!   Dependency: none. Outcome: returns `Some(inner)` as `&(dyn std::error::Error + 'static)`.
