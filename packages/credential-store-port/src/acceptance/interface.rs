//! Four-slot acceptance input bundles, direct acceptance signature aliases, and [`CredentialStoreCompositionRefusal`] definitions for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclaration,
    CredentialStoreDeclarationError, CredentialStoreFinalityMode, CredentialStoreIdentifier,
    CredentialStoreInputSlotForms, CredentialStoreOperationKind, CredentialStoreOutputSlotForms,
    CredentialStoreSlotRelation, CredentialStoreStagePlanParams, WrappingKeyWidthClass,
};

/// Empty braced dependency bundle for [`super::accept_credential_store`] holding zero port handles because acceptance performs pure deterministic form and declaration checks (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptanceDeps {}

/// Static member declaration and stage plan parameters evaluated by [`super::accept_credential_store`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptanceParams {
    /// Selected operating-system native keystore adapter member's validated [`CredentialStoreDeclaration`].
    pub declaration: CredentialStoreDeclaration,
    /// Stage's validated [`CredentialStoreStagePlanParams`].
    pub plan_params: CredentialStoreStagePlanParams,
}

/// Upstream or received [`CredentialStoreInputSlotForms`] bundle evaluated by [`super::accept_credential_store`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreAcceptancePayload {
    /// Closed input-slot form descriptors for `holder_principal` and optional `single_use_wrapping_key`.
    pub input_forms: CredentialStoreInputSlotForms,
}

/// Direct two-arm acceptance return alias yielding [`CredentialStoreOutputSlotForms`] or [`CredentialStoreCompositionRefusal`].
pub type CredentialStoreAcceptanceReturn =
    Result<CredentialStoreOutputSlotForms, CredentialStoreCompositionRefusal>;

/// Four-slot standalone acceptance function pointer signature implemented by [`super::accept_credential_store`].
pub type CredentialStoreAcceptanceFn = fn(
    &CredentialStoreAcceptanceDeps,
    CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload,
) -> CredentialStoreAcceptanceReturn;

/// Secret-free uniquely owned pre-run fold and pre-decode receipt composition refusal for [`super`] (`IC-05`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, IW-04, CR-07, BRANCH-REFUSAL-IDENTIFIER, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-SOURCE-DECLARATION, BRANCH-REFUSAL-SOURCE-NONE
/// // Contract: CredentialStoreCompositionRefusal exposes identifier(), formats canonical secret-free Display text, returns Some(source) on Declaration, and returns None on local variants.
/// // Arrange: one Declaration refusal wrapping PublicSingleUseMaterial and one UnsupportedOperation refusal.
/// // Act: query identifier(), format Display text, and inspect std::error::Error::source on both refusals.
/// // Assert: identifier() returns each refusing member, Display contains canonical snake-case names without Debug spellings, Declaration exposes CredentialStoreDeclarationError, and UnsupportedOperation has no source.
/// use std::error::Error;
///
/// use credential_store_port::acceptance::CredentialStoreCompositionRefusal;
/// use credential_store_port::declaration::{
///     CredentialStoreDeclarationError, CredentialStoreIdentifier, CredentialStoreOperationKind,
/// };
///
/// // Arrange
/// let declaration_refusal = CredentialStoreCompositionRefusal::Declaration {
///     identifier: CredentialStoreIdentifier::MacosKeychain,
///     source: CredentialStoreDeclarationError::PublicSingleUseMaterial,
/// };
/// let local_refusal = CredentialStoreCompositionRefusal::UnsupportedOperation {
///     identifier: CredentialStoreIdentifier::WindowsDpapi,
///     operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
/// };
///
/// // Act
/// let declaration_id = declaration_refusal.identifier();
/// let local_id = local_refusal.identifier();
/// let declaration_text = declaration_refusal.to_string();
/// let local_text = local_refusal.to_string();
/// let declaration_source = declaration_refusal
///     .source()
///     .and_then(|err| err.downcast_ref::<CredentialStoreDeclarationError>());
/// let local_source = local_refusal.source();
///
/// // Assert
/// assert_eq!(declaration_id, CredentialStoreIdentifier::MacosKeychain);
/// assert_eq!(local_id, CredentialStoreIdentifier::WindowsDpapi);
/// assert!(declaration_text.contains("macos_keychain"));
/// assert!(declaration_text.contains(&CredentialStoreDeclarationError::PublicSingleUseMaterial.to_string()));
/// assert!(!declaration_text.contains("MacosKeychain"));
/// assert!(local_text.contains("windows_dpapi"));
/// assert!(local_text.contains("rotate_wrapping_key"));
/// assert!(!local_text.contains("WindowsDpapi"));
/// assert!(!local_text.contains("RotateWrappingKey"));
/// assert_eq!(
///     declaration_source,
///     Some(&CredentialStoreDeclarationError::PublicSingleUseMaterial)
/// );
/// assert!(local_source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialStoreCompositionRefusal {
    /// Stage plan selected an operation absent from the member's declared `supported_operations`.
    UnsupportedOperation {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Unsupported credential-store operation kind.
        operation_kind: CredentialStoreOperationKind,
    },
    /// Member declaration omitted a cross-slot relation governing the stage's operation.
    MissingRequiredSlotRelation {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Planned credential-store operation kind.
        operation_kind: CredentialStoreOperationKind,
        /// Earliest canonical required slot relation omitted by the member declaration.
        missing_relation: CredentialStoreSlotRelation,
    },
    /// Stage plan paired an operation with an incompatible saga execution scope.
    IncompatibleExecutionScope {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Planned credential-store operation kind.
        operation_kind: CredentialStoreOperationKind,
        /// Incompatible execution idempotency scope kind.
        execution_scope: ExecutionIdempotencyScopeKind,
    },
    /// Provisional `Compensable` wrapping-key write or rotation lacked saga finalizer and compensation wiring.
    MissingCompensableSagaWiring {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Planned compensable operation kind.
        operation_kind: CredentialStoreOperationKind,
        /// Finality mode requiring saga wiring (`Compensable`).
        finality_mode: CredentialStoreFinalityMode,
    },
    /// Irreversible operation on a `MayRepeatAfterCrash` member lacked plan crash-repetition admission.
    UnadmittedCrashRepetition {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Planned irreversible operation kind.
        operation_kind: CredentialStoreOperationKind,
        /// Declared crash-repetition policy requiring plan admission (`MayRepeatAfterCrash`).
        crash_repetition_policy: CredentialStoreCrashRepetitionPolicy,
    },
    /// `HolderPrincipal` input slot form descriptor was absent from every principal in the member's declared holder scope.
    UnacceptedHolderPrincipalForm {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Unaccepted holder-principal form descriptor.
        holder_principal_form: PrincipalIdFormDescriptor,
    },
    /// Stage plan targeted a holder `PrincipalId` outside the member's least-authority `authorized_principals` allowlist.
    UnauthorizedHolderPrincipal {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Unauthorized holder principal from stage plan parameters.
        holder_principal: PrincipalId,
    },
    /// `HolderPrincipal` input slot form descriptor disagreed with the stage plan's `holder_principal.form_descriptor()`.
    HolderPrincipalFormMismatch {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Form descriptor of `plan_params.holder_principal()`.
        expected_form: PrincipalIdFormDescriptor,
        /// Form descriptor received on `input_forms.holder_principal_form`.
        received_form: PrincipalIdFormDescriptor,
    },
    /// Stage plan requested a `WrappingKeyWidthClass` absent from the member's `accepted_wrapping_key_widths`.
    UnsupportedWrappingKeyWidth {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Unsupported wrapping-key width class requested by the stage plan.
        expected_width: WrappingKeyWidthClass,
    },
    /// Key-consuming operation omitted the required `SingleUseWrappingKey` input slot form descriptor.
    MissingSingleUseWrappingKeySlot {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Key-consuming operation kind (`StoreWrappingKey` or `RotateWrappingKey`).
        operation_kind: CredentialStoreOperationKind,
    },
    /// Non-key-consuming operation carried an unexpected `SingleUseWrappingKey` input slot form descriptor.
    UnexpectedSingleUseWrappingKeySlot {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Non-key-consuming operation kind.
        operation_kind: CredentialStoreOperationKind,
        /// Unexpected single-use form descriptor supplied on the input slot.
        unexpected_form: SingleUseFormDescriptor,
    },
    /// `SingleUseWrappingKey` input slot form descriptor failed [`WrappingKeyWidthClass::admit_single_use_form`].
    Declaration {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Underlying declaration validation error surfaced unchanged.
        source: CredentialStoreDeclarationError,
    },
    /// Admitted `SingleUseWrappingKey` input slot width disagreed with the stage plan's `expected_width`.
    WrappingKeyWidthMismatch {
        /// Refusing operating-system keystore member identifier.
        identifier: CredentialStoreIdentifier,
        /// Expected wrapping-key width class from stage plan parameters.
        expected_width: WrappingKeyWidthClass,
        /// Admitted wrapping-key width class from the `SingleUseWrappingKey` input slot.
        received_width: WrappingKeyWidthClass,
    },
}
