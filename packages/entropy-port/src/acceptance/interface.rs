//! Public collaborator, stage-parameter, and input-form payload slots, composition refusal enum, and acceptance signature aliases for [`super`].

use crate::declaration::{
    EntropyDeclaration, EntropyDrawBounds, EntropyIdentifier, EntropyInputForms,
    EntropyOutputForms, EntropyPlanParams, EntropyRequestFormDescriptor, EntropySlotRelation,
};

/// Fieldless collaborator slot preserving the standalone four-slot acceptance signature with zero runtime port handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyAcceptanceDeps;

/// Stage parameter slot pairing a validated member [`EntropyDeclaration`] with planned [`EntropyPlanParams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyAcceptanceParams {
    /// Member declaration supplying identifier, draw bounds, slot relation, and output inheritance.
    pub declaration: EntropyDeclaration,
    /// Stage plan parameters fixing the requested draw byte width.
    pub plan_params: EntropyPlanParams,
}

/// Input-descriptor payload slot carrying projected [`EntropyInputForms`] for pre-decode acceptance checking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntropyAcceptancePayload {
    /// Projected request slot form descriptors evaluated without reading wire or secret bytes.
    pub input_forms: EntropyInputForms,
}

/// Secret-free pre-run fold admission and pre-decode receipt refusal for the `entropy-port` family.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: EntropyCompositionRefusal formats non-secret member identifier spelling, slot name, request form descriptor, and draw-width bounds via Display with no inner error source.
/// // Arrange: RequestWidthMismatchesPlanDrawWidth refusal for EntropyIdentifier::Os with plan width 64 and FreshDraw(32) request form.
/// // Act: format the refusal through std::fmt::Display and inspect std::error::Error::source.
/// // Assert: Display emits the exact secret-free diagnostic text and Error::source returns None.
/// use std::error::Error;
///
/// use entropy_port::acceptance::EntropyCompositionRefusal;
/// use entropy_port::declaration::{
///     EntropyIdentifier, EntropyRequestFormDescriptor, EntropySlotRelation,
/// };
///
/// // Arrange
/// let refusal = EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth {
///     identifier: EntropyIdentifier::Os,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     plan_draw_byte_length: 64,
///     request_form: EntropyRequestFormDescriptor::FreshDraw {
///         draw_byte_length: 32,
///     },
/// };
///
/// // Act
/// let diagnostic = format!("{refusal}");
/// let inner_source = refusal.source();
///
/// // Assert
/// assert_eq!(
///     diagnostic,
///     "entropy member 'os' slot 'request' form entropy_request:fresh_draw:32B mismatches stage plan draw byte length 64 under request_width_matches_plan_draw_width"
/// );
/// assert!(inner_source.is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntropyCompositionRefusal {
    /// Stage plan `draw_byte_length` is zero (below [`crate::declaration::MIN_ENTROPY_DRAW_BYTE_LENGTH`] and [`boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH`]).
    ZeroPlanDrawByteLength {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
    },
    /// Stage plan `draw_byte_length` exceeds [`crate::declaration::MAX_ENTROPY_DRAW_BYTE_LENGTH`].
    PlanDrawByteLengthExceedsFamilyCeiling {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
        /// Rejected planned draw byte length.
        plan_draw_byte_length: usize,
        /// Family draw-width ceiling (`4096`).
        ceiling_byte_length: usize,
    },
    /// Stage plan `draw_byte_length` lies within family bounds `[1, 4096]` but outside `declared_bounds`.
    PlanDrawByteLengthOutsideDeclaredBounds {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
        /// Rejected planned draw byte length.
        plan_draw_byte_length: usize,
        /// Member or handle-scoped inclusive draw bounds.
        declared_bounds: EntropyDrawBounds,
    },
    /// Request slot `draw_byte_length` is zero (below [`crate::declaration::MIN_ENTROPY_DRAW_BYTE_LENGTH`] and [`boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH`]).
    ZeroRequestDrawByteLength {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
    },
    /// Request slot `draw_byte_length` exceeds [`crate::declaration::MAX_ENTROPY_DRAW_BYTE_LENGTH`].
    RequestDrawByteLengthExceedsFamilyCeiling {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
        /// Rejected request form draw byte length.
        request_draw_byte_length: usize,
        /// Family draw-width ceiling (`4096`).
        ceiling_byte_length: usize,
    },
    /// Request slot `draw_byte_length` lies within family bounds `[1, 4096]` but outside `declared_bounds`.
    RequestDrawByteLengthOutsideDeclaredBounds {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
        /// Rejected request slot form descriptor.
        request_form: EntropyRequestFormDescriptor,
        /// Member or handle-scoped inclusive draw bounds.
        declared_bounds: EntropyDrawBounds,
    },
    /// Admitted request slot width disagrees with admitted stage plan `draw_byte_length` under `slot_relation`.
    RequestWidthMismatchesPlanDrawWidth {
        /// Selected entropy member identifier.
        identifier: EntropyIdentifier,
        /// Violated cross-slot relation declared by the member.
        slot_relation: EntropySlotRelation,
        /// Admitted stage plan draw byte length.
        plan_draw_byte_length: usize,
        /// Admitted but mismatched request slot form descriptor.
        request_form: EntropyRequestFormDescriptor,
    },
}

/// Direct two-arm outcome of [`super::accept_entropy`] returning computed [`EntropyOutputForms`] or [`EntropyCompositionRefusal`].
pub type EntropyAcceptanceReturn = Result<EntropyOutputForms, EntropyCompositionRefusal>;

/// Standalone four-slot acceptance function pointer signature for the `entropy-port` family.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS, BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS
/// // Contract: accept_entropy satisfies EntropyAcceptanceFn, computes SecretRandomBytes output forms for admitted widths, and refuses plan widths outside narrowed member bounds.
/// // Arrange: Os declaration over [16, 64], admitted 48-byte plan and request forms, and out-of-bounds 8-byte plan.
/// // Act: invoke accept_entropy via an EntropyAcceptanceFn binding on both stage configurations.
/// // Assert: 48-byte stage returns SecretRandomBytes(48) mapping to MemoryOnly SecretFormDescriptor::EntropyDraw(48); 8-byte stage returns PlanDrawByteLengthOutsideDeclaredBounds.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use entropy_port::acceptance::{
///     EntropyAcceptanceDeps, EntropyAcceptanceFn, EntropyAcceptanceParams,
///     EntropyAcceptancePayload, EntropyCompositionRefusal, accept_entropy,
/// };
/// use entropy_port::declaration::{
///     EntropyDeclaration, EntropyDeclarationConstructorParams, EntropyDeclarationError,
///     EntropyDeclarationOrigin, EntropyDrawFormDescriptor, EntropyEffectProfile,
///     EntropyIdentifier, EntropyInnerSelections, EntropyInputForms, EntropyOutputForms,
///     EntropyOutputInheritance, EntropyPlanParams, EntropyPostAdmissionFailureCapability,
///     EntropyRequestFormDescriptor, EntropySlotRelation,
/// };
///
/// // Arrange
/// let declaration = EntropyDeclaration::try_new(EntropyDeclarationConstructorParams {
///     identifier: EntropyIdentifier::Os,
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
///     slot_relation: EntropySlotRelation::RequestWidthMatchesPlanDrawWidth,
///     output_inheritance: EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams,
///     inner_selections: EntropyInnerSelections::None,
///     effect_profile: EntropyEffectProfile::NoIrreversibleEffect,
///     post_admission_failure: EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt,
///     origin: EntropyDeclarationOrigin::Static,
/// })?;
/// let accept_fn: EntropyAcceptanceFn = accept_entropy;
/// let deps = EntropyAcceptanceDeps;
/// let payload = EntropyAcceptancePayload {
///     input_forms: EntropyInputForms {
///         request: EntropyRequestFormDescriptor::FreshDraw {
///             draw_byte_length: 48,
///         },
///     },
/// };
///
/// // Act
/// let accepted = accept_fn(
///     &deps,
///     EntropyAcceptanceParams {
///         declaration,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 48,
///         },
///     },
///     payload,
/// );
/// let refused = accept_fn(
///     &deps,
///     EntropyAcceptanceParams {
///         declaration,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 8,
///         },
///     },
///     payload,
/// );
///
/// // Assert
/// assert_eq!(
///     accepted,
///     Ok(EntropyOutputForms {
///         random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes {
///             draw_byte_length: 48,
///         },
///     })
/// );
/// let secret_form = EntropyDrawFormDescriptor::SecretRandomBytes {
///     draw_byte_length: 48,
/// }
/// .secret_form_descriptor();
/// assert_eq!(secret_form.material_kind(), SecretMaterialKind::EntropyDraw);
/// assert_eq!(secret_form.custody_class(), SecretCustodyClass::MemoryOnly);
/// assert_eq!(secret_form.declared_byte_length(), 48);
/// assert_eq!(
///     refused,
///     Err(EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
///         identifier: EntropyIdentifier::Os,
///         plan_draw_byte_length: 8,
///         declared_bounds: declaration.draw_bounds(),
///     })
/// );
/// Ok::<(), EntropyDeclarationError>(())
/// ```
pub type EntropyAcceptanceFn = fn(
    &EntropyAcceptanceDeps,
    EntropyAcceptanceParams,
    EntropyAcceptancePayload,
) -> EntropyAcceptanceReturn;
