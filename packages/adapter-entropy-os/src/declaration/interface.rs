//! Static operating-system entropy declaration metadata constants, closed scope-selection enum, secret-free declaration error, pre-validated draw-form projection record, holder-scoped declaration value object, and four-slot declaration signature types for [`super`].

#[cfg(doc)]
use boundary_wrappers::secret_wrapper::{MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
#[cfg(doc)]
use entropy_port::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationError,
    EntropyDeclarationOrigin, EntropyDrawBounds, EntropyDrawFormDescriptor, EntropyEffectProfile,
    EntropyHandleScope, EntropyIdentifier, EntropyInnerSelections, EntropyOutputInheritance,
    EntropyPlanParams, EntropyPostAdmissionFailureCapability, EntropyRequestFormDescriptor,
    EntropySlotRelation,
};

use crate::settings::{
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OsEntropySettings,
};

/// Canonical secret material classification emitted by operating-system entropy draws ([`SecretMaterialKind::EntropyDraw`]).
pub const OS_ENTROPY_EMITTED_MATERIAL_KIND: SecretMaterialKind = SecretMaterialKind::EntropyDraw;

/// Canonical memory-only persistence custody classification governing operating-system entropy draws ([`SecretCustodyClass::MemoryOnly`]).
pub const OS_ENTROPY_EMITTED_CUSTODY_CLASS: SecretCustodyClass = SecretCustodyClass::MemoryOnly;

/// Canonical static [`EntropyDeclarationConstructorParams`] for [`EntropyIdentifier::Os`] spanning `1..=4096` bytes.
pub const OS_ENTROPY_DECLARATION_PARAMS: EntropyDeclarationConstructorParams =
    EntropyDeclarationConstructorParams {
        identifier: EntropyIdentifier::Os,
        min_draw_byte_length: OS_ENTROPY_MIN_DRAW_BYTE_LENGTH,
        max_draw_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
        slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
        output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
        inner_selections: EntropyInnerSelections::None,
        effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
        post_admission_failure:
            EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
        origin: EntropyDeclarationOrigin::Static,
    };

/// Closed scope-selection input governing [`OsEntropyDeclaration::try_new`] and [`super::declare_os_entropy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OsEntropyDeclarationScope {
    /// Full static operating-system adapter draw domain (`1..=4096` bytes).
    FullMemberDomain,
    /// Holder-scoped draw-width interval inherited from admitted [`OsEntropySettings`].
    AdmittedSettings {
        /// Validated zero-setting holder-scoped settings value object.
        settings: OsEntropySettings,
    },
    /// Explicit inclusive `[min_draw_byte_length, max_draw_byte_length]` sub-interval candidate.
    ExplicitDrawBounds {
        /// Candidate inclusive lower draw byte length bound.
        min_draw_byte_length: usize,
        /// Candidate inclusive upper draw byte length bound.
        max_draw_byte_length: usize,
    },
}

/// Secret-free typed error returned by [`OsEntropyDeclaration`] construction, monotonic handle-scope narrowing, draw-form projection, and [`super::declare_os_entropy`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE, BRANCH-DECLARATION-ERROR-SOURCE-PORT, BRANCH-DECLARATION-ERROR-SOURCE-LOCAL
/// // Contract: OsEntropyDeclarationError formats secret-free diagnostics, returns None from Error::source on local variants, and downcasts PortDeclaration via Error::source.
/// // Arrange: local ZeroRequestedDrawWidth error and PortDeclaration(ZeroMinDrawByteLength) error.
/// // Act: format both errors via Display and query std::error::Error::source.
/// // Assert: local error has source() == None and mentions "0"; PortDeclaration error downcasts source() to Some(EntropyDeclarationError::ZeroMinDrawByteLength).
/// use std::error::Error;
/// use adapter_entropy_os::declaration::OsEntropyDeclarationError;
/// use entropy_port::declaration::EntropyDeclarationError;
///
/// // Arrange
/// let local_error = OsEntropyDeclarationError::ZeroRequestedDrawWidth;
/// let port_error =
///     OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::ZeroMinDrawByteLength);
///
/// // Act
/// let local_text = format!("{local_error}");
/// let local_source_is_none = local_error.source().is_none();
/// let recovered_port_error = port_error
///     .source()
///     .and_then(|source| source.downcast_ref::<EntropyDeclarationError>())
///     .copied();
///
/// // Assert
/// assert!(local_text.contains('0'));
/// assert!(local_source_is_none);
/// assert_eq!(
///     recovered_port_error,
///     Some(EntropyDeclarationError::ZeroMinDrawByteLength)
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsEntropyDeclarationError {
    /// Underlying [`entropy_port::declaration`] member declaration, draw-bound, or handle-scope validation refused its input.
    PortDeclaration(EntropyDeclarationError),
    /// Requested draw byte length was `0`, below [`OS_ENTROPY_MIN_DRAW_BYTE_LENGTH`] and [`MIN_SECRET_BYTE_LENGTH`].
    ZeroRequestedDrawWidth,
    /// Requested draw byte length exceeded [`OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`] (`4096`) or [`MAX_SECRET_BYTE_LENGTH`] after `6`-byte draw-header framing.
    DrawByteLengthExceedsCeiling {
        /// Rejected draw byte length.
        draw_byte_length: usize,
        /// Operating-system adapter per-call draw byte length ceiling ([`OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`]).
        ceiling_byte_length: usize,
    },
    /// Requested draw byte length lay inside `1..=4096` but outside this declaration's holder-scoped [`EntropyHandleScope`].
    DrawByteLengthOutsideHandleScope {
        /// Rejected draw byte length.
        draw_byte_length: usize,
        /// Active holder-scoped draw-width interval that refused `draw_byte_length`.
        allowed_bounds: EntropyDrawBounds,
    },
}

/// Pre-validated stage plan parameters, request/draw slot form descriptors, memory-only secret-wrapper descriptors, and canonical frame lengths projected by [`OsEntropyDeclaration::resolve_draw_forms`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-RESOLVE-FORMS-ZERO-WIDTH, BRANCH-RESOLVE-FORMS-EXCEEDS-CEILING, BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE, BRANCH-RESOLVE-FORMS-VALID
/// // Contract: OsEntropyDeclaration::resolve_draw_forms projects slot and memory-only secret forms for admitted widths and refuses 0, >4096, and out-of-scope widths.
/// // Arrange: OsEntropyDeclaration scoped to ExplicitDrawBounds 16..=64.
/// // Act: evaluate resolve_draw_forms on admitted width 32, zero width 0, ceiling breach 4097, and out-of-scope width 8.
/// // Assert: 32 projects FreshDraw(32), SecretRandomBytes(32), payload EntropyDraw(32), framed EntropyDraw(38), request length 6, and draw length 38; 0, 4097, and 8 return their distinct refusals.
/// use adapter_entropy_os::declaration::{
///     OsEntropyDeclaration, OsEntropyDeclarationConstructorParams, OsEntropyDeclarationError,
///     OsEntropyDeclarationScope,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use entropy_port::declaration::{
///     EntropyDrawFormDescriptor, EntropyPlanParams, EntropyRequestFormDescriptor,
/// };
///
/// // Arrange
/// let declaration = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::ExplicitDrawBounds {
///         min_draw_byte_length: 16,
///         max_draw_byte_length: 64,
///     },
/// })?;
///
/// // Act
/// let resolved = declaration.resolve_draw_forms(32)?;
/// let zero_refusal = declaration.resolve_draw_forms(0);
/// let ceiling_refusal = declaration.resolve_draw_forms(4097);
/// let scope_refusal = declaration.resolve_draw_forms(8);
///
/// // Assert
/// assert_eq!(resolved.plan_params, EntropyPlanParams { draw_byte_length: 32 });
/// assert_eq!(
///     resolved.request_form,
///     EntropyRequestFormDescriptor::FreshDraw { draw_byte_length: 32 }
/// );
/// assert_eq!(
///     resolved.draw_form,
///     EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: 32 }
/// );
/// assert_eq!(
///     resolved.payload_secret_form,
///     SecretFormDescriptor::EntropyDraw {
///         declared_byte_length: 32,
///     }
/// );
/// assert_eq!(
///     resolved.framed_encoding_secret_form,
///     SecretFormDescriptor::EntropyDraw {
///         declared_byte_length: 38,
///     }
/// );
/// assert_eq!(resolved.request_encoding_byte_length, 6);
/// assert_eq!(resolved.framed_draw_encoding_byte_length, 38);
/// assert_eq!(zero_refusal, Err(OsEntropyDeclarationError::ZeroRequestedDrawWidth));
/// assert_eq!(
///     ceiling_refusal,
///     Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
///         draw_byte_length: 4097,
///         ceiling_byte_length: 4096,
///     })
/// );
/// assert_eq!(
///     scope_refusal,
///     Err(OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
///         draw_byte_length: 8,
///         allowed_bounds: declaration.allowed_draw_bounds(),
///     })
/// );
/// Ok::<(), OsEntropyDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropyResolvedForms {
    /// Stage plan parameters binding `draw_byte_length`.
    pub plan_params: EntropyPlanParams,
    /// Request slot form descriptor (`FreshDraw { draw_byte_length }`).
    pub request_form: EntropyRequestFormDescriptor,
    /// Draw slot form descriptor (`SecretRandomBytes { draw_byte_length }`).
    pub draw_form: EntropyDrawFormDescriptor,
    /// Raw payload secret-wrapper form descriptor (`SecretFormDescriptor::EntropyDraw { declared_byte_length: draw_byte_length }`).
    pub payload_secret_form: SecretFormDescriptor,
    /// Framed draw-product secret-wrapper form descriptor (`SecretFormDescriptor::EntropyDraw { declared_byte_length: framed_draw_encoding_byte_length }`).
    pub framed_encoding_secret_form: SecretFormDescriptor,
    /// Canonical request product frame byte length ([`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`], `6`).
    pub request_encoding_byte_length: usize,
    /// Canonical draw product frame byte length (`ENTROPY_DRAW_HEADER_BYTE_LENGTH + draw_byte_length` via checked addition).
    pub framed_draw_encoding_byte_length: usize,
}

/// Constructor input selecting the initial draw-width scope for [`OsEntropyDeclaration::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropyDeclarationConstructorParams {
    /// Closed scope selection governing `scoped_declaration` and `handle_scope`.
    pub scope: OsEntropyDeclarationScope,
}

/// Static operating-system member declaration (`1..=4096`) paired with a monotonically narrowable holder-scoped [`EntropyDeclaration`] and [`EntropyHandleScope`].
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DECLARATION-NEW-FULL-DOMAIN, BRANCH-DECLARATION-NEW-ADMITTED-SETTINGS, BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID, BRANCH-DECLARATION-INSPECT-IDENTIFIER, BRANCH-DECLARATION-INSPECT-BOUNDS-AND-SCOPE, BRANCH-DECLARATION-INSPECT-EMITTED-CUSTODY, BRANCH-DECLARATION-ADMITS-DRAW-WIDTH, BRANCH-DECLARATION-REJECTS-DRAW-WIDTH, BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED, BRANCH-DECLARATION-NARROW-BOUNDS-VALID
/// // Contract: OsEntropyDeclaration::try_new binds full-domain, settings-scoped, or explicit draw bounds inside 1..=4096, exposes memory-only EntropyDraw custody, and narrows monotonically without widening.
/// // Arrange: FullMemberDomain, AdmittedSettings (16..=64), ExplicitDrawBounds (24..=48), narrower sub-interval 32..=40, and widening candidate 16..=48.
/// // Act: construct declarations across all three scopes, narrow 24..=48 to 32..=40, and attempt widening 24..=48 to 16..=48.
/// // Assert: full-domain spans 1..=4096, settings-scoped spans 16..=64, narrowed admits 36 and rejects 24 while preserving 1..=4096 member_draw_bounds, custody is MemoryOnly EntropyDraw, and widening returns PortDeclaration(HandleScopeExceedsBounds).
/// use adapter_entropy_os::declaration::{
///     OsEntropyDeclaration, OsEntropyDeclarationConstructorParams, OsEntropyDeclarationError,
///     OsEntropyDeclarationScope,
/// };
/// use adapter_entropy_os::settings::{OsEntropySettings, OsEntropySettingsConstructorParams};
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     EntropyIdentifier,
/// };
///
/// // Arrange
/// let settings = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
/// })
/// .expect("16..=64 settings bounds are valid");
/// let narrower_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 40,
/// })
/// .map_err(OsEntropyDeclarationError::PortDeclaration)?;
/// let wider_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 48,
/// })
/// .map_err(OsEntropyDeclarationError::PortDeclaration)?;
///
/// // Act
/// let full_domain = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::FullMemberDomain,
/// })?;
/// let from_settings = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::AdmittedSettings { settings },
/// })?;
/// let explicit = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::ExplicitDrawBounds {
///         min_draw_byte_length: 24,
///         max_draw_byte_length: 48,
///     },
/// })?;
/// let narrowed = explicit.try_narrow_draw_bounds(narrower_bounds)?;
/// let widening = explicit.try_narrow_draw_bounds(wider_bounds);
///
/// // Assert
/// assert_eq!(full_domain.identifier(), EntropyIdentifier::Os);
/// assert_eq!(full_domain.allowed_draw_bounds(), full_domain.member_draw_bounds());
/// assert_eq!(from_settings.allowed_draw_bounds(), settings.allowed_draw_bounds());
/// assert_eq!(narrowed.member_draw_bounds(), full_domain.member_draw_bounds());
/// assert_eq!(narrowed.allowed_draw_bounds(), narrower_bounds);
/// assert!(narrowed.admits_draw_byte_length(36));
/// assert!(!narrowed.admits_draw_byte_length(24));
/// assert_eq!(narrowed.emitted_material_kind(), SecretMaterialKind::EntropyDraw);
/// assert_eq!(narrowed.emitted_custody_class(), SecretCustodyClass::MemoryOnly);
/// assert_eq!(
///     widening,
///     Err(OsEntropyDeclarationError::PortDeclaration(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: explicit.allowed_draw_bounds(),
///             requested_bounds: wider_bounds,
///         }
///     ))
/// );
/// Ok::<(), OsEntropyDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropyDeclaration {
    pub(super) member_declaration: EntropyDeclaration,
    pub(super) scoped_declaration: EntropyDeclaration,
    pub(super) handle_scope: EntropyHandleScope,
}

/// Collaborator dependency slot for [`super::declare_os_entropy`] (fieldless because [`EntropyIdentifier::Os`] carries [`EntropyDeclarationOrigin::Static`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyDeps {}

/// Trusted scope-selection parameters for [`super::declare_os_entropy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyParams {
    /// Closed scope selection governing `scoped_declaration` and `handle_scope`.
    pub scope: OsEntropyDeclarationScope,
}

/// Trusted payload slot for [`super::declare_os_entropy`] (fieldless because static member declaration computes forms without reading runtime payload bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyPayload {}

/// Validated declaration outcome returned on the `Ok` arm of [`super::declare_os_entropy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropySuccessReturn {
    /// Validated static and holder-scoped [`OsEntropyDeclaration`].
    pub declaration: OsEntropyDeclaration,
}

/// Two-arm outcome returned by [`OsEntropyDeclaration::try_new`], [`OsEntropyDeclaration::try_narrow_to_settings`], and [`OsEntropyDeclaration::try_narrow_draw_bounds`].
pub type OsEntropyDeclarationReturn = Result<OsEntropyDeclaration, OsEntropyDeclarationError>;

/// Two-arm outcome returned by [`OsEntropyDeclaration::resolve_draw_forms`].
pub type OsEntropyResolvedFormsReturn = Result<OsEntropyResolvedForms, OsEntropyDeclarationError>;

/// Two-arm outcome returned by [`super::declare_os_entropy`].
pub type DeclareOsEntropyReturn = Result<DeclareOsEntropySuccessReturn, OsEntropyDeclarationError>;

/// Named four-slot trusted function signature for [`super::declare_os_entropy`].
pub type DeclareOsEntropyFn = fn(
    &DeclareOsEntropyDeps,
    DeclareOsEntropyParams,
    DeclareOsEntropyPayload,
) -> DeclareOsEntropyReturn;
