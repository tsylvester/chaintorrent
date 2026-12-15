//! Public member identifier, draw-width bounds, holder handle scopes, bounded form descriptors, versioned product wrappers, slot envelopes, and member declarations for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;

pub use super::interface_error::{
    EntropyDeclarationError, EntropyDeclarationReturn, EntropyDrawBoundsReturn,
    EntropyDrawDigestReturn, EntropyDrawProductReturn, EntropyDrawViewReturn,
    EntropyHandleScopeReturn, EntropyIdentifierReturn, EntropyRequestProductReturn,
    EntropyRequestViewReturn,
};

/// Minimum declared and actual entropy draw byte width (`1`).
pub const MIN_ENTROPY_DRAW_BYTE_LENGTH: usize = 1;

/// Maximum declared and actual entropy draw byte width (`4096`, 4 KiB).
pub const MAX_ENTROPY_DRAW_BYTE_LENGTH: usize = 4096;

/// Fixed canonical frame byte length of an [`EntropyRequestProduct`] (`6`).
pub const ENTROPY_REQUEST_ENCODING_BYTE_LENGTH: usize = 6;

/// Domain-separating leading tag byte for [`EntropyRequestProduct`] frames (`0xE0`).
pub const ENTROPY_REQUEST_ENCODING_TAG: u8 = 0xE0_u8;

/// Fixed canonical header byte length of an [`EntropyDrawProduct`] secret frame (`6`).
pub const ENTROPY_DRAW_HEADER_BYTE_LENGTH: usize = 6;

/// Domain-separating leading tag byte for [`EntropyDrawProduct`] secret frames (`0xE1`).
pub const ENTROPY_DRAW_ENCODING_TAG: u8 = 0xE1_u8;

/// Canonical additive-versioned frame version `1` shared by [`EntropyRequestProduct`] and [`EntropyDrawProduct`].
pub const ENTROPY_ENCODING_VERSION_V1: u8 = 1_u8;

/// Canonical input slot name for [`EntropyInput::request`] (`"request"`).
pub const REQUEST_SLOT_NAME: &str = "request";

/// Canonical output slot name for [`EntropyOutput::random_bytes`] (`"random_bytes"`).
pub const RANDOM_BYTES_SLOT_NAME: &str = "random_bytes";

/// Closed member identifier for the operating-system entropy family.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-SPELLING, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-SPELLING
/// // Contract: EntropyIdentifier::name returns "os", try_from_name admits "os", and unmapped spellings return UnknownIdentifierSpelling.
/// // Arrange: canonical spelling "os" and unmapped spelling "substitute".
/// // Act: inspect EntropyIdentifier::Os.name() and evaluate try_from_name on both boundary texts.
/// // Assert: "os" maps to Ok(EntropyIdentifier::Os) and "substitute" maps to Err(UnknownIdentifierSpelling).
/// use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
///
/// // Arrange
/// let valid_text = "os";
/// let invalid_text = "substitute";
///
/// // Act
/// let spelling = EntropyIdentifier::Os.name();
/// let admitted = EntropyIdentifier::try_from_name(valid_text);
/// let refused = EntropyIdentifier::try_from_name(invalid_text);
///
/// // Assert
/// assert_eq!(spelling, "os");
/// assert_eq!(admitted, Ok(EntropyIdentifier::Os));
/// assert_eq!(refused, Err(EntropyDeclarationError::UnknownIdentifierSpelling));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyIdentifier {
    /// Operating-system cryptographic random number generator adapter member (`"os"`).
    Os,
}

/// Constructor input declaring an inclusive `[min_draw_byte_length, max_draw_byte_length]` interval for [`EntropyDrawBounds::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyDrawBoundsConstructorParams {
    /// Inclusive lower draw byte length bound (`>= MIN_ENTROPY_DRAW_BYTE_LENGTH`).
    pub min_draw_byte_length: usize,
    /// Inclusive upper draw byte length bound (`<= MAX_ENTROPY_DRAW_BYTE_LENGTH`).
    pub max_draw_byte_length: usize,
}

/// Validated inclusive draw-width interval `[min_draw_byte_length, max_draw_byte_length]` within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyDrawBounds {
    pub(super) min_draw_byte_length: usize,
    pub(super) max_draw_byte_length: usize,
}

/// Constructor input scoping a holder's [`EntropyHandleScope`] strictly within `member_draw_bounds`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyHandleScopeConstructorParams {
    /// Member-admitted outer draw-width bounds enclosing the holder's interval.
    pub member_draw_bounds: EntropyDrawBounds,
    /// Holder-scoped least-authority draw-width bounds.
    pub holder_draw_bounds: EntropyDrawBounds,
}

/// Holder-scoped least-authority draw-width scope that can be narrowed without widening.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-HANDLE-SCOPE-VALID, BRANCH-HANDLE-SCOPE-NARROW-WIDENING-REFUSED
/// // Contract: EntropyHandleScope::try_new admits sub-intervals of member bounds and try_narrow refuses widening.
/// // Arrange: member bounds [1, 4096], holder bounds [16, 64], and widening candidate [8, 64].
/// // Act: construct EntropyHandleScope for [16, 64] and attempt try_narrow with [8, 64].
/// // Assert: scope admits 32, rejects 8, and refuses widening with HandleScopeExceedsBounds.
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     EntropyHandleScope, EntropyHandleScopeConstructorParams,
/// };
///
/// // Arrange
/// let member = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
/// })?;
/// let holder = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
/// })?;
/// let wider = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 8,
///     max_draw_byte_length: 64,
/// })?;
///
/// // Act
/// let scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
///     member_draw_bounds: member,
///     holder_draw_bounds: holder,
/// })?;
/// let widening = scope.try_narrow(wider);
///
/// // Assert
/// assert!(scope.admits_draw_byte_length(32));
/// assert!(!scope.admits_draw_byte_length(8));
/// assert_eq!(
///     widening,
///     Err(EntropyDeclarationError::HandleScopeExceedsBounds {
///         allowed_bounds: holder,
///         requested_bounds: wider,
///     })
/// );
/// Ok::<(), EntropyDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyHandleScope {
    pub(super) allowed_draw_bounds: EntropyDrawBounds,
}

/// Stage plan parameters fixing the requested entropy draw byte width prior to execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyPlanParams {
    /// Planned draw byte length bounded to the selected member's [`EntropyDrawBounds`].
    pub draw_byte_length: usize,
}

/// Closed bounded form descriptor for [`EntropyRequestProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyRequestFormDescriptor {
    /// Request for a fresh cryptographic random byte draw of `draw_byte_length` bytes.
    FreshDraw {
        /// Declared draw byte length bounded to `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`.
        draw_byte_length: usize,
    },
}

/// Closed bounded form descriptor for [`EntropyDrawProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyDrawFormDescriptor {
    /// Memory-only secret-wrapped random byte draw of `draw_byte_length` bytes.
    SecretRandomBytes {
        /// Declared draw byte length bounded to `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`.
        draw_byte_length: usize,
    },
}

/// Typed producer and consumer view over an [`EntropyRequestProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyRequestView {
    /// Requested random draw byte width.
    pub draw_byte_length: usize,
}

/// Encoder parameters pairing an [`EntropyRequestFormDescriptor`] with its [`EntropyRequestView`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodeEntropyRequestParams {
    /// Declared request form descriptor.
    pub form_descriptor: EntropyRequestFormDescriptor,
    /// Typed request view whose `draw_byte_length` matches `form_descriptor`.
    pub view: EntropyRequestView,
}

/// Request slot boundary product wrapper carrying a closed [`EntropyRequestFormDescriptor`] and private versioned canonical encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ENCODE-REQUEST-VALID, BRANCH-DECODE-REQUEST-VALID
/// // Contract: EntropyRequestProduct::encode frames valid request views and decode_receipt recovers EntropyRequestView.
/// // Arrange: FreshDraw descriptor and EntropyRequestView for 32 bytes.
/// // Act: encode EntropyRequestProduct and decode_receipt against the accepted 32-byte descriptor.
/// // Assert: form_descriptor matches FreshDraw(32) and decoded view draw_byte_length equals 32.
/// use entropy_port::declaration::{
///     EncodeEntropyRequestParams, EntropyDeclarationError, EntropyRequestFormDescriptor,
///     EntropyRequestProduct, EntropyRequestView,
/// };
///
/// // Arrange
/// let descriptor = EntropyRequestFormDescriptor::FreshDraw {
///     draw_byte_length: 32,
/// };
///
/// // Act
/// let product = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///     form_descriptor: descriptor,
///     view: EntropyRequestView {
///         draw_byte_length: 32,
///     },
/// })?;
/// let view = product.decode_receipt(descriptor)?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), descriptor);
/// assert_eq!(view.draw_byte_length, 32);
/// Ok::<(), EntropyDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropyRequestProduct {
    pub(super) form_descriptor: EntropyRequestFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Typed producer and consumer view over an [`EntropyDrawProduct`] holding memory-only secret random bytes.
#[derive(Clone, Debug)]
pub struct EntropyDrawView {
    /// Zeroize-on-drop [`SecretWrapper`] under `SecretFormDescriptor::EntropyDraw`.
    pub random_bytes: SecretWrapper,
}

/// Encoder parameters pairing an [`EntropyDrawFormDescriptor`] with its [`EntropyDrawView`].
#[derive(Clone, Debug)]
pub struct EncodeEntropyDrawParams {
    /// Declared secret draw form descriptor.
    pub form_descriptor: EntropyDrawFormDescriptor,
    /// Typed secret draw view moved into framed zeroize-on-drop custody.
    pub view: EntropyDrawView,
}

/// Secret random-byte output product wrapper carrying a closed [`EntropyDrawFormDescriptor`] and private [`SecretWrapper`] canonical encoding.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ENCODE-DRAW-VALID, BRANCH-DECODE-DRAW-VALID, BRANCH-DRAW-PRODUCT-DEBUG-DESCRIPTOR-ONLY
/// // Contract: EntropyDrawProduct::encode wraps memory-only random bytes, decode_receipt recovers them, and Debug emits only form_descriptor.
/// // Arrange: 16-byte SecretFormDescriptor::EntropyDraw payload b"SECRET_RANDOM_16".
/// // Act: encode EntropyDrawProduct, format with Debug, and decode_receipt for 16 bytes.
/// // Assert: Debug omits secret bytes and decoded SecretWrapper exposes the exact 16-byte payload.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use entropy_port::declaration::{
///     EncodeEntropyDrawParams, EntropyDeclarationError, EntropyDrawFormDescriptor,
///     EntropyDrawProduct, EntropyDrawView,
/// };
///
/// // Arrange
/// let descriptor = EntropyDrawFormDescriptor::SecretRandomBytes {
///     draw_byte_length: 16,
/// };
/// let random_bytes = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::EntropyDraw {
///         declared_byte_length: 16,
///     },
///     secret_bytes: b"SECRET_RANDOM_16".to_vec(),
/// })
/// .map_err(EntropyDeclarationError::SecretWrapper)?;
///
/// // Act
/// let product = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
///     form_descriptor: descriptor,
///     view: EntropyDrawView { random_bytes },
/// })?;
/// let debug_text = format!("{product:?}");
/// let decoded = product.decode_receipt(descriptor)?;
///
/// // Assert
/// assert_eq!(
///     debug_text,
///     "EntropyDrawProduct { form_descriptor: SecretRandomBytes { draw_byte_length: 16 } }"
/// );
/// assert!(!debug_text.contains("SECRET_RANDOM"));
/// assert_eq!(decoded.random_bytes.expose_secret_bytes(), b"SECRET_RANDOM_16");
/// Ok::<(), EntropyDeclarationError>(())
/// ```
#[derive(Clone)]
pub struct EntropyDrawProduct {
    pub(super) form_descriptor: EntropyDrawFormDescriptor,
    pub(super) encoding: SecretWrapper,
}

/// Input slot envelope consumed by the `entropy-port` family.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropyInput {
    /// Request slot product (`"request"`).
    pub request: EntropyRequestProduct,
}

/// Projected input slot form descriptors for pre-decode acceptance validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyInputForms {
    /// Request slot form descriptor.
    pub request: EntropyRequestFormDescriptor,
}

/// Output slot envelope emitted by the `entropy-port` family.
#[derive(Clone, Debug)]
pub struct EntropyOutput {
    /// Secret random-byte draw product (`"random_bytes"`).
    pub random_bytes: EntropyDrawProduct,
}

/// Projected output slot form descriptors computed or inspected without accessing secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyOutputForms {
    /// Secret random-byte draw slot form descriptor.
    pub random_bytes: EntropyDrawFormDescriptor,
}

/// Closed cross-slot and plan-parameter relation declared by an entropy member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropySlotRelation {
    /// `request` slot `draw_byte_length` equals [`EntropyPlanParams::draw_byte_length`].
    RequestWidthMatchesPlanDrawWidth,
}

/// Closed output form inheritance rule declared by an entropy member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyOutputInheritance {
    /// `random_bytes` output `draw_byte_length` inherits the reconciled request and plan draw width.
    DrawWidthFromRequestAndPlanParams,
}

/// Closed inner family selection profile declared by an entropy member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyInnerSelections {
    /// Leaf operating-system boundary family with zero inner family calls.
    None,
}

/// Closed side-effect profile declared by an entropy member for DAG fold admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyEffectProfile {
    /// Drawing operating-system randomness performs no externally irreversible domain side effect.
    NoIrreversibleEffect,
}

/// Closed post-admission failure capability declared by an entropy member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyPostAdmissionFailureCapability {
    /// Member may fail pre-effect on OS RNG unavailability or refuse a malformed receipt after plan admission.
    MayFailPreEffectOrRefuseReceipt,
}

/// Closed declaration origin classification for an entropy member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EntropyDeclarationOrigin {
    /// Static compile-time member declaration independent of external service probing.
    Static,
}

/// Constructor input assembling a validated [`EntropyDeclaration`] via [`EntropyDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyDeclarationConstructorParams {
    /// Closed member identifier.
    pub identifier: EntropyIdentifier,
    /// Inclusive lower draw byte length bound (`>= MIN_ENTROPY_DRAW_BYTE_LENGTH`).
    pub min_draw_byte_length: usize,
    /// Inclusive upper draw byte length bound (`<= MAX_ENTROPY_DRAW_BYTE_LENGTH`).
    pub max_draw_byte_length: usize,
    /// Cross-slot and plan-parameter relation rule.
    pub slot_relation: EntropySlotRelation,
    /// Output form inheritance rule.
    pub output_inheritance: EntropyOutputInheritance,
    /// Inner family selection profile.
    pub inner_selections: EntropyInnerSelections,
    /// Irreversible side-effect profile.
    pub effect_profile: EntropyEffectProfile,
    /// Post-admission failure capability.
    pub post_admission_failure: EntropyPostAdmissionFailureCapability,
    /// Declaration origin classification.
    pub origin: EntropyDeclarationOrigin,
}

/// Validated entropy member declaration consumed by acceptance checking and DAG fold admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DECLARATION-VALID, BRANCH-DECLARATION-WITH-HANDLE-SCOPE-VALID
/// // Contract: EntropyDeclaration::try_new validates member draw bounds and try_with_handle_scope narrows draw_bounds to a holder's admitted scope.
/// // Arrange: static Os declaration over [1, 4096] and holder EntropyHandleScope over [32, 64].
/// // Act: construct EntropyDeclaration and narrow it via try_with_handle_scope.
/// // Assert: narrowed declaration preserves identifier and predicates while narrowing draw_bounds to [32, 64].
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationError,
///     EntropyDeclarationOrigin, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     EntropyEffectProfile, EntropyHandleScope, EntropyHandleScopeConstructorParams,
///     EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
///     EntropyPostAdmissionFailureCapability, EntropySlotRelation,
/// };
///
/// // Arrange
/// let declaration = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 1,
///     max_draw_byte_length: 4096,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })?;
/// let holder_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 64,
/// })?;
/// let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
///     member_draw_bounds: declaration.draw_bounds(),
///     holder_draw_bounds: holder_bounds,
/// })?;
///
/// // Act
/// let scoped = declaration.try_with_handle_scope(handle_scope)?;
///
/// // Assert
/// assert_eq!(scoped.identifier(), EntropyIdentifier::Os);
/// assert_eq!(scoped.draw_bounds(), holder_bounds);
/// assert!(!scoped.performs_irreversible_effect());
/// assert!(scoped.can_fail_after_admission());
/// Ok::<(), EntropyDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntropyDeclaration {
    pub(super) identifier: EntropyIdentifier,
    pub(super) draw_bounds: EntropyDrawBounds,
    pub(super) slot_relation: EntropySlotRelation,
    pub(super) output_inheritance: EntropyOutputInheritance,
    pub(super) inner_selections: EntropyInnerSelections,
    pub(super) effect_profile: EntropyEffectProfile,
    pub(super) post_admission_failure: EntropyPostAdmissionFailureCapability,
    pub(super) origin: EntropyDeclarationOrigin,
}

/// Deterministic byte seed corpus replaying persisted regression fixtures and malformed wire frames into `fuzz/fuzz_targets/declaration.rs`.
#[cfg(any(test, feature = "test-support"))]
pub type DeclarationFuzzSeedCorpus = Vec<Vec<u8>>;
