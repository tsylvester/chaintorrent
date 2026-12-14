//! Confined operating-system CSPRNG failure record, crate-internal `getrandom` failure constructor parameters, closed [`OsEntropyError`] member error enum, and typed reference-recovery return alias for [`super`].

use entropy_port::declaration::EntropyDeclarationError;
#[cfg(doc)]
use entropy_port::declaration::{EntropyDrawProduct, EntropyIdentifier, EntropyRequestProduct};
#[cfg(doc)]
use entropy_port::error::{EntropyDisposition, EntropyError};

use crate::declaration::OsEntropyDeclarationError;

/// Crate-internal constructor input confining a third-party `getrandom::Error` alongside the requested draw byte width for [`OsCsprngFailure::from_getrandom_error`], [`OsEntropyError::kernel_csprng_from_getrandom`], and [`OsEntropyError::package_getrandom_failure`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OsCsprngFailureParams {
    /// Requested entropy draw byte width that failed at the operating-system CSPRNG boundary.
    pub(crate) requested_byte_length: usize,
    /// Confined live `getrandom::Error` value retained without public vendor type leakage.
    pub(crate) vendor_error: getrandom::Error,
}

/// Uniquely owned, thread-safe operating-system CSPRNG failure record confining a private `getrandom::Error` alongside the requested draw byte width.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OsCsprngFailure {
    pub(super) requested_byte_length: usize,
    pub(super) vendor_error: getrandom::Error,
}

/// Uniquely owned, thread-safe operating-system entropy adapter member error for [`EntropyIdentifier::Os`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-OS-ERROR-IDENTIFIER, BRANCH-OS-ERROR-KIND-SPELLING, BRANCH-OS-ERROR-DISPOSITION-VALUE-REFUSAL, BRANCH-OS-ERROR-DISPOSITION-PRE-EFFECT, BRANCH-OS-ERROR-DISPLAY-SECRET-FREE, BRANCH-OS-ERROR-SOURCE-PORT-DECLARATION, BRANCH-OS-ERROR-SOURCE-ADAPTER-DECLARATION
/// // Contract: OsEntropyError maps every variant to EntropyIdentifier::Os, canonical snake-case kind_name spellings, ValueRefusal or PreEffectFailure dispositions, secret-free Display diagnostics, and typed std::error::Error::source references.
/// // Arrange: RequestReceipt(ZeroDrawByteLength), DeclarationScope(ZeroRequestedDrawWidth), and OutputProduct(UnknownIdentifierSpelling) member errors.
/// // Act: inspect identifier(), kind_name(), disposition(), Display formatting, and std::error::Error::source downcasting across all three variants.
/// // Assert: identifier is EntropyIdentifier::Os, kind spellings are "request_receipt", "declaration_scope", and "output_product", dispositions separate ValueRefusal from PreEffectFailure, Display includes inner diagnostics, and Error::source downcasts to each carried inner error.
/// use std::error::Error;
/// use adapter_entropy_os::declaration::OsEntropyDeclarationError;
/// use adapter_entropy_os::error::OsEntropyError;
/// use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
/// use entropy_port::error::EntropyDisposition;
///
/// // Arrange
/// let receipt_error = OsEntropyError::RequestReceipt(EntropyDeclarationError::ZeroDrawByteLength);
/// let scope_error = OsEntropyError::DeclarationScope(OsEntropyDeclarationError::ZeroRequestedDrawWidth);
/// let output_error = OsEntropyError::OutputProduct(EntropyDeclarationError::UnknownIdentifierSpelling);
///
/// // Act
/// let receipt_source = receipt_error
///     .source()
///     .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
///     .copied();
/// let scope_source = scope_error
///     .source()
///     .and_then(|source| source.downcast_ref::<OsEntropyDeclarationError>())
///     .copied();
/// let output_source = output_error
///     .source()
///     .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
///     .copied();
/// let receipt_display = format!("{receipt_error}");
/// let scope_display = format!("{scope_error}");
/// let output_display = format!("{output_error}");
///
/// // Assert
/// assert_eq!(receipt_error.identifier(), EntropyIdentifier::Os);
/// assert_eq!(scope_error.identifier(), EntropyIdentifier::Os);
/// assert_eq!(output_error.identifier(), EntropyIdentifier::Os);
/// assert_eq!(receipt_error.kind_name(), "request_receipt");
/// assert_eq!(scope_error.kind_name(), "declaration_scope");
/// assert_eq!(output_error.kind_name(), "output_product");
/// assert_eq!(receipt_error.disposition(), EntropyDisposition::ValueRefusal);
/// assert_eq!(scope_error.disposition(), EntropyDisposition::ValueRefusal);
/// assert_eq!(output_error.disposition(), EntropyDisposition::PreEffectFailure);
/// assert!(receipt_display.contains(&EntropyDeclarationError::ZeroDrawByteLength.to_string()));
/// assert!(scope_display.contains(&OsEntropyDeclarationError::ZeroRequestedDrawWidth.to_string()));
/// assert!(output_display.contains(&EntropyDeclarationError::UnknownIdentifierSpelling.to_string()));
/// assert_eq!(receipt_source, Some(EntropyDeclarationError::ZeroDrawByteLength));
/// assert_eq!(scope_source, Some(OsEntropyDeclarationError::ZeroRequestedDrawWidth));
/// assert_eq!(output_source, Some(EntropyDeclarationError::UnknownIdentifierSpelling));
/// ```
///
/// ```
/// // Covers: CR-05, BRANCH-OS-ERROR-INTO-ENTROPY-ERROR, BRANCH-PACKAGE-REQUEST-RECEIPT-ERROR, BRANCH-PACKAGE-DECLARATION-SCOPE-ERROR, BRANCH-PACKAGE-OUTPUT-PRODUCT-ERROR, BRANCH-RECOVER-OS-ERROR-MATCH, BRANCH-RECOVER-OS-ERROR-NONE
/// // Contract: OsEntropyError converts and packages request-receipt, declaration-scope, and output-product failures into EntropyError opaque member sources recoverable via recover_from_entropy_error while returning None on family refusal details.
/// // Arrange: inner EntropyDeclarationError and OsEntropyDeclarationError values alongside a family-level LiveLeaseConflict EntropyError.
/// // Act: convert and package each OsEntropyError into EntropyError and attempt recover_from_entropy_error across packaged member errors and the family refusal error.
/// // Assert: request-receipt and declaration-scope errors carry ValueRefusal, output-product errors carry PreEffectFailure, recover_from_entropy_error yields Some(&OsEntropyError) for each packaged error, and family refusal yields None.
/// use adapter_entropy_os::declaration::OsEntropyDeclarationError;
/// use adapter_entropy_os::error::{OsEntropyError, RecoveredOsEntropyError};
/// use entropy_port::declaration::EntropyDeclarationError;
/// use entropy_port::error::{
///     EntropyCauseKind, EntropyDisposition, EntropyError, EntropyRefusalDetail,
///     EntropyRefusalParams,
/// };
///
/// // Arrange
/// let converted_from: EntropyError =
///     OsEntropyError::RequestReceipt(EntropyDeclarationError::ZeroDrawByteLength).into();
/// let packaged_receipt =
///     OsEntropyError::package_request_receipt_error(EntropyDeclarationError::ZeroDrawByteLength);
/// let packaged_scope = OsEntropyError::package_declaration_scope_error(
///     OsEntropyDeclarationError::ZeroRequestedDrawWidth,
/// );
/// let packaged_output = OsEntropyError::package_output_product_error(
///     EntropyDeclarationError::UnknownIdentifierSpelling,
/// );
/// let refusal_error = EntropyError::from_refusal_detail(EntropyRefusalParams {
///     disposition: EntropyDisposition::ValueRefusal,
///     detail: EntropyRefusalDetail::LiveLeaseConflict,
/// });
///
/// // Act
/// let recovered_receipt: RecoveredOsEntropyError<'_> =
///     OsEntropyError::recover_from_entropy_error(&packaged_receipt);
/// let recovered_scope = OsEntropyError::recover_from_entropy_error(&packaged_scope);
/// let recovered_output = OsEntropyError::recover_from_entropy_error(&packaged_output);
/// let recovered_refusal = OsEntropyError::recover_from_entropy_error(&refusal_error);
///
/// // Assert
/// assert_eq!(converted_from, packaged_receipt);
/// assert_eq!(packaged_receipt.disposition(), EntropyDisposition::ValueRefusal);
/// assert_eq!(packaged_receipt.cause_kind(), EntropyCauseKind::MemberSource);
/// assert_eq!(packaged_scope.disposition(), EntropyDisposition::ValueRefusal);
/// assert_eq!(packaged_output.disposition(), EntropyDisposition::PreEffectFailure);
/// assert_eq!(
///     recovered_receipt,
///     Some(&OsEntropyError::RequestReceipt(EntropyDeclarationError::ZeroDrawByteLength))
/// );
/// assert_eq!(
///     recovered_scope,
///     Some(&OsEntropyError::DeclarationScope(
///         OsEntropyDeclarationError::ZeroRequestedDrawWidth
///     ))
/// );
/// assert_eq!(
///     recovered_output,
///     Some(&OsEntropyError::OutputProduct(
///         EntropyDeclarationError::UnknownIdentifierSpelling
///     ))
/// );
/// assert_eq!(recovered_refusal, None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsEntropyError {
    /// Confined operating-system CSPRNG draw failure classified under [`EntropyDisposition::PreEffectFailure`].
    KernelCsprng(OsCsprngFailure),
    /// Malformed caller request receipt rejected by [`EntropyRequestProduct::decode_receipt`] under [`EntropyDisposition::ValueRefusal`].
    RequestReceipt(EntropyDeclarationError),
    /// Holder declaration-scope or draw-bound refusal from [`crate::declaration`] classified under [`EntropyDisposition::ValueRefusal`].
    DeclarationScope(OsEntropyDeclarationError),
    /// Post-draw secret-wrapping or [`EntropyDrawProduct::encode`] framing failure classified under [`EntropyDisposition::PreEffectFailure`].
    OutputProduct(EntropyDeclarationError),
}

/// Named reference-recovery return alias produced by [`OsEntropyError::recover_from_entropy_error`].
pub type RecoveredOsEntropyError<'a> = Option<&'a OsEntropyError>;
