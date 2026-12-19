//! Four-slot trusted acceptance inputs, direct return aliases, and distinct composition refusal types for [`super`].

use crate::declaration::{
    AtRestCipherDeclaration, AtRestCipherDeclarationError, AtRestCipherIdentifier,
    AtRestCipherOperation, AtRestCipherPlanParams, AtRestComputedOutputForms,
    AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestErasureReason, AtRestInputSlotForms,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, DeviceCustodyRole,
};

/// Fieldless collaborator struct for [`super::accept_at_rest_cipher_forms`], carrying zero port handles and zero production `Default` implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptanceDeps;

/// Plan-fixed member declaration and stage plan parameters evaluated by [`super::accept_at_rest_cipher_forms`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptanceParams {
    /// Validated member declaration from [`crate::declaration`].
    pub declaration: AtRestCipherDeclaration,
    /// Stage plan parameters governing operation, purpose, suite, key-binding mode, and device role.
    pub plan_params: AtRestCipherPlanParams,
}

/// Closed `Seal`, `Open`, or `Erase` input-slot descriptor envelope evaluated by [`super::accept_at_rest_cipher_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtRestCipherAcceptancePayload {
    /// Input slot form descriptors for the candidate `Seal`, `Open`, or `Erase` stage invocation.
    pub input_slot_forms: AtRestInputSlotForms,
}

/// Uniquely owned thread-safe secret-free pre-run fold and pre-decode composition refusal for `at-rest-cipher-port` (`CR-07@v2`, `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-DELEGATION
/// // Contract: AtRestCipherCompositionRefusal formats secret-free canonical identifiers and delegates Error::source solely on Declaration.
/// // Arrange: a Declaration refusal wrapping MissingPairwiseSessionKeyForm and a local ContextDeviceRoleMismatch refusal.
/// // Act: format the local refusal and query std::error::Error::source on both variants.
/// // Assert: the local refusal formats canonical role/context names with source() == None while Declaration recovers AtRestCipherDeclarationError.
/// use std::error::Error;
/// use at_rest_cipher_port::acceptance::AtRestCipherCompositionRefusal;
/// use at_rest_cipher_port::declaration::{
///     AtRestCipherDeclarationError, AtRestContextFormDescriptor, DeviceCustodyRole,
/// };
///
/// // Arrange
/// let decl_refusal = AtRestCipherCompositionRefusal::Declaration(
///     AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm,
/// );
/// let role_refusal = AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
///     plan_device_role: Some(DeviceCustodyRole::Reader),
///     context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
/// };
///
/// // Act
/// let rendered_role = role_refusal.to_string();
/// let decl_source = decl_refusal
///     .source()
///     .and_then(|source| source.downcast_ref::<AtRestCipherDeclarationError>());
///
/// // Assert
/// assert!(rendered_role.contains("holder_keyring_root_evm"));
/// assert!(rendered_role.contains("reader"));
/// assert!(role_refusal.source().is_none());
/// assert_eq!(
///     decl_source,
///     Some(&AtRestCipherDeclarationError::MissingPairwiseSessionKeyForm)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRestCipherCompositionRefusal {
    /// Underlying [`AtRestCipherDeclarationError`] from [`crate::declaration`] carried unchanged.
    Declaration(AtRestCipherDeclarationError),
    /// Input-slot envelope operation disagreed with `plan_params.operation`.
    OperationSlotMismatch {
        /// Operation configured in stage plan parameters.
        plan_operation: AtRestCipherOperation,
        /// Operation projected by the supplied `AtRestInputSlotForms` envelope.
        slot_operation: AtRestCipherOperation,
    },
    /// Associated-data context descriptor's custody purpose disagreed with `plan_params.purpose`.
    ContextPurposeMismatch {
        /// Custody purpose configured in stage plan parameters.
        plan_purpose: AtRestCustodyPurpose,
        /// Associated-data context form descriptor whose purpose disagreed.
        context_form: AtRestContextFormDescriptor,
    },
    /// Associated-data context descriptor's device custody role disagreed with `plan_params.device_role`.
    ContextDeviceRoleMismatch {
        /// Optional device custody role configured in stage plan parameters.
        plan_device_role: Option<DeviceCustodyRole>,
        /// Associated-data context form descriptor whose device role disagreed.
        context_form: AtRestContextFormDescriptor,
    },
    /// Associated-data context descriptor lies outside the member declaration's `accepted_context_forms` set.
    UnacceptedContextForm {
        /// Member identifier refusing the context form.
        member: AtRestCipherIdentifier,
        /// Context form descriptor absent from `accepted_context_forms`.
        context_form: AtRestContextFormDescriptor,
    },
    /// Ciphertext form descriptor's bound context form disagreed with the stage's `context_form` slot.
    CiphertextContextMismatch {
        /// Associated-data context form bound inside `ciphertext_form`.
        ciphertext_context_form: AtRestContextFormDescriptor,
        /// Associated-data context form supplied in the stage's `context_form` slot.
        context_slot_form: AtRestContextFormDescriptor,
    },
    /// Custody plaintext target kind lies outside the member declaration's `accepted_plaintext_target_kinds` set.
    UnacceptedPlaintextTarget {
        /// Member identifier refusing the plaintext target kind.
        member: AtRestCipherIdentifier,
        /// Plaintext target kind absent from `accepted_plaintext_target_kinds`.
        target_kind: AtRestPlaintextTargetKind,
    },
    /// Custody plaintext form's worst-case declared byte length exceeded `declaration.max_plaintext_bytes()`.
    PlaintextExceedsDeclaredCeiling {
        /// Maximum custody plaintext byte ceiling declared by the member.
        declared_max_bytes: usize,
        /// Worst-case declared byte length of `plaintext_form`.
        form_max_bytes: usize,
        /// Plaintext form descriptor exceeding `declared_max_bytes`.
        plaintext_form: AtRestPlaintextFormDescriptor,
    },
    /// Lifecycle erasure reason is not admitted for `plan_params.purpose`.
    IncompatibleErasureReason {
        /// Custody purpose configured in stage plan parameters.
        purpose: AtRestCustodyPurpose,
        /// Lifecycle erasure reason rejected for `purpose`.
        erasure_reason: AtRestErasureReason,
    },
}

/// Direct two-arm acceptance return alias yielding [`AtRestComputedOutputForms`] or [`AtRestCipherCompositionRefusal`] with zero per-function return wrapper.
pub type AtRestCipherAcceptanceReturn =
    Result<AtRestComputedOutputForms, AtRestCipherCompositionRefusal>;

/// Four-slot trusted acceptance function signature for [`super::accept_at_rest_cipher_forms`].
pub type AtRestCipherAcceptanceFn = fn(
    &AtRestCipherAcceptanceDeps,
    AtRestCipherAcceptanceParams,
    AtRestCipherAcceptancePayload,
) -> AtRestCipherAcceptanceReturn;
