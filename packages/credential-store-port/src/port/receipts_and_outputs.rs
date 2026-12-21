//! Constructors, accessors, output-form conformance checks, secret-safe formatting, and `test-support` constant-time equality for [`CredentialStoreSlotReceipt`] and [`CredentialStoreOutput`] in [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{FencingToken, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
};

use super::interface::{
    CredentialStoreOutput, CredentialStoreOutputConstructorParams,
    CredentialStoreOutputFormsCheckReturn, CredentialStoreOutputParts, CredentialStoreOutputReturn,
    CredentialStorePortValidationError, CredentialStoreSlotReceipt,
    CredentialStoreSlotReceiptConstructorParams, CredentialStoreSlotReceiptReturn,
    CredentialStoreSlotSubject, LoadWrappingKeyReceiptParams, LoadedWrappingKeyOutputParams,
    SingleSlotIrreversibleReceiptParams, SlotTransitionOperationKind, SlotTransitionReceiptParams,
    VerifyOutputSlotFormsParams,
};

struct OptionalDisplay<T>(Option<T>);

impl<T: Display> Display for OptionalDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(value) => Display::fmt(value, f),
            None => f.write_str("none"),
        }
    }
}

struct SlotIdHex(WrappingKeySlotId);

impl Display for SlotIdHex {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("0x")?;
        for byte in self.0.as_bytes() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl CredentialStoreSlotReceipt {
    /// Infallibly constructs a self-consistent slot receipt for a single-slot irreversible operation.
    #[must_use]
    pub fn new_single_slot_irreversible(params: SingleSlotIrreversibleReceiptParams) -> Self {
        let operation_kind = params.operation.into_operation_kind();
        Self {
            member_identifier: params.member_identifier,
            holder_principal: params.holder_principal,
            operation_kind,
            slot_subject: CredentialStoreSlotSubject::SingleSlot {
                target_slot_id: params.target_slot_id,
            },
            wrapping_key_width: params.wrapping_key_width,
            resulting_slot_state: operation_kind.resulting_slot_state(),
            outcome_custody_mode: operation_kind.output_custody_mode(),
            settled_fencing_token: Some(params.settled_fencing_token),
        }
    }

    /// Infallibly constructs a self-consistent slot receipt for a non-irreversible read-only `LoadWrappingKey`.
    #[must_use]
    pub fn new_load(params: LoadWrappingKeyReceiptParams) -> Self {
        let operation_kind = CredentialStoreOperationKind::LoadWrappingKey;
        Self {
            member_identifier: params.member_identifier,
            holder_principal: params.holder_principal,
            operation_kind,
            slot_subject: CredentialStoreSlotSubject::SingleSlot {
                target_slot_id: params.target_slot_id,
            },
            wrapping_key_width: params.wrapping_key_width,
            resulting_slot_state: operation_kind.resulting_slot_state(),
            outcome_custody_mode: operation_kind.output_custody_mode(),
            settled_fencing_token: None,
        }
    }

    /// Infallibly constructs a self-consistent slot receipt for a distinct-pair rotation or retirement transition.
    #[must_use]
    pub fn new_slot_transition(params: SlotTransitionReceiptParams) -> Self {
        let operation_kind = params.operation.into_operation_kind();
        let slot_subject = match params.operation {
            SlotTransitionOperationKind::RotateWrappingKey => {
                CredentialStoreSlotSubject::Rotation {
                    slot_pair: params.slot_pair,
                }
            }
            SlotTransitionOperationKind::RetireWrappingKey => {
                CredentialStoreSlotSubject::Retirement {
                    slot_pair: params.slot_pair,
                }
            }
        };
        Self {
            member_identifier: params.member_identifier,
            holder_principal: params.holder_principal,
            operation_kind,
            slot_subject,
            wrapping_key_width: params.wrapping_key_width,
            resulting_slot_state: operation_kind.resulting_slot_state(),
            outcome_custody_mode: operation_kind.output_custody_mode(),
            settled_fencing_token: Some(params.settled_fencing_token),
        }
    }

    /// Validates slot-subject, resulting-state, custody-mode, and fencing-token invariants at an unvalidated boundary.
    pub fn try_new(
        params: CredentialStoreSlotReceiptConstructorParams,
    ) -> CredentialStoreSlotReceiptReturn {
        if !params
            .slot_subject
            .admits_operation_kind(params.operation_kind)
        {
            return Err(
                CredentialStorePortValidationError::SlotSubjectOperationMismatch {
                    operation_kind: params.operation_kind,
                    subject_kind: params.slot_subject.kind(),
                },
            );
        }

        let expected_state = params.operation_kind.resulting_slot_state();
        if params.resulting_slot_state != expected_state {
            return Err(
                CredentialStorePortValidationError::ResultingSlotStateMismatch {
                    operation_kind: params.operation_kind,
                    expected_state,
                    actual_state: params.resulting_slot_state,
                },
            );
        }

        let expected_custody_mode = params.operation_kind.output_custody_mode();
        if params.outcome_custody_mode != expected_custody_mode {
            return Err(
                CredentialStorePortValidationError::ReceiptCustodyModeMismatch {
                    operation_kind: params.operation_kind,
                    expected_custody_mode,
                    actual_custody_mode: params.outcome_custody_mode,
                },
            );
        }

        if params.operation_kind.performs_irreversible_effect() {
            if params.settled_fencing_token.is_none() {
                return Err(
                    CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
                        operation_kind: params.operation_kind,
                    },
                );
            }
        } else if let Some(fencing_token) = params.settled_fencing_token {
            return Err(
                CredentialStorePortValidationError::UnexpectedFencingTokenOnReadOperation {
                    fencing_token,
                },
            );
        }

        Ok(Self {
            member_identifier: params.member_identifier,
            holder_principal: params.holder_principal,
            operation_kind: params.operation_kind,
            slot_subject: params.slot_subject,
            wrapping_key_width: params.wrapping_key_width,
            resulting_slot_state: params.resulting_slot_state,
            outcome_custody_mode: params.outcome_custody_mode,
            settled_fencing_token: params.settled_fencing_token,
        })
    }

    /// Returns the operating-system keystore adapter member identifier that produced this receipt.
    #[must_use]
    pub const fn member_identifier(&self) -> CredentialStoreIdentifier {
        self.member_identifier
    }

    /// Borrows the authorized holder principal for this receipt.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    /// Returns the [`CredentialStoreOperationKind`] executed to produce this receipt.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        self.operation_kind
    }

    /// Returns the closed [`CredentialStoreSlotSubject`] identifying the affected slot(s).
    #[must_use]
    pub const fn slot_subject(&self) -> CredentialStoreSlotSubject {
        self.slot_subject
    }

    /// Projects the primary target [`WrappingKeySlotId`] from [`Self::slot_subject`].
    #[must_use]
    pub const fn primary_target_slot_id(&self) -> WrappingKeySlotId {
        self.slot_subject.primary_target_slot_id()
    }

    /// Projects the optional related [`WrappingKeySlotId`] from [`Self::slot_subject`].
    #[must_use]
    pub const fn related_slot_id(&self) -> Option<WrappingKeySlotId> {
        self.slot_subject.related_slot_id()
    }

    /// Returns the symmetric [`WrappingKeyWidthClass`] of the affected slot.
    #[must_use]
    pub const fn wrapping_key_width(&self) -> WrappingKeyWidthClass {
        self.wrapping_key_width
    }

    /// Returns the resulting [`WrappingKeySlotLifecycleState`] sealed on this receipt.
    #[must_use]
    pub const fn resulting_slot_state(&self) -> WrappingKeySlotLifecycleState {
        self.resulting_slot_state
    }

    /// Returns the [`OutputSlotCustodyMode`] sealed on this receipt.
    #[must_use]
    pub const fn outcome_custody_mode(&self) -> OutputSlotCustodyMode {
        self.outcome_custody_mode
    }

    /// Returns the optional settled [`FencingToken`] (`Some` on irreversible operations, `None` on read-only load).
    #[must_use]
    pub const fn settled_fencing_token(&self) -> Option<FencingToken> {
        self.settled_fencing_token
    }
}

impl Display for CredentialStoreSlotReceipt {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "member={}, holder_principal_form={}, operation={}, subject={}, primary_slot={}, related_slot={}, width={}, state={}, custody={}, fencing_token={}",
            self.member_identifier.name(),
            self.holder_principal.form_descriptor().name(),
            self.operation_kind.name(),
            self.slot_subject.kind().name(),
            SlotIdHex(self.primary_target_slot_id()),
            OptionalDisplay(self.related_slot_id().map(SlotIdHex)),
            self.wrapping_key_width.name(),
            self.resulting_slot_state.name(),
            self.outcome_custody_mode.name(),
            OptionalDisplay(self.settled_fencing_token)
        )
    }
}

impl CredentialStoreOutput {
    /// Infallibly constructs a non-key-emitting output for a single-slot irreversible operation.
    #[must_use]
    pub fn new_single_slot_irreversible(params: SingleSlotIrreversibleReceiptParams) -> Self {
        Self {
            slot_receipt: CredentialStoreSlotReceipt::new_single_slot_irreversible(params),
            loaded_wrapping_key: None,
        }
    }

    /// Infallibly constructs a non-key-emitting output for a distinct-pair rotation or retirement transition.
    #[must_use]
    pub fn new_slot_transition(params: SlotTransitionReceiptParams) -> Self {
        Self {
            slot_receipt: CredentialStoreSlotReceipt::new_slot_transition(params),
            loaded_wrapping_key: None,
        }
    }

    /// Validates that `params.loaded_wrapping_key` matches `params.receipt_params.wrapping_key_width.secret_form_descriptor()`, dropping and zeroizing any rejected secret in place prior to error return.
    pub fn try_new_load(params: LoadedWrappingKeyOutputParams) -> CredentialStoreOutputReturn {
        let LoadedWrappingKeyOutputParams {
            receipt_params,
            loaded_wrapping_key,
        } = params;
        let expected_form = receipt_params.wrapping_key_width.secret_form_descriptor();
        let received_form = loaded_wrapping_key.form_descriptor();
        if received_form != expected_form {
            drop(loaded_wrapping_key);
            return Err(
                CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                    expected_form: Some(expected_form),
                    received_form: Some(received_form),
                },
            );
        }
        Ok(Self {
            slot_receipt: CredentialStoreSlotReceipt::new_load(receipt_params),
            loaded_wrapping_key: Some(loaded_wrapping_key),
        })
    }

    /// Validates output secret presence and form against `params.slot_receipt`, dropping and zeroizing any rejected secret in place prior to error return.
    pub fn try_new(params: CredentialStoreOutputConstructorParams) -> CredentialStoreOutputReturn {
        let CredentialStoreOutputConstructorParams {
            slot_receipt,
            loaded_wrapping_key,
        } = params;
        let expected_form = match slot_receipt.operation_kind() {
            CredentialStoreOperationKind::LoadWrappingKey => {
                Some(slot_receipt.wrapping_key_width().secret_form_descriptor())
            }
            CredentialStoreOperationKind::StoreWrappingKey
            | CredentialStoreOperationKind::RotateWrappingKey
            | CredentialStoreOperationKind::FinalizeWrappingKey
            | CredentialStoreOperationKind::CompensateWrappingKey
            | CredentialStoreOperationKind::RetireWrappingKey => None,
        };
        let received_form = loaded_wrapping_key
            .as_ref()
            .map(SecretWrapper::form_descriptor);
        if received_form != expected_form {
            drop(loaded_wrapping_key);
            return Err(
                CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                    expected_form,
                    received_form,
                },
            );
        }
        Ok(Self {
            slot_receipt,
            loaded_wrapping_key,
        })
    }

    /// Borrows the validated non-secret [`CredentialStoreSlotReceipt`].
    #[must_use]
    pub const fn slot_receipt(&self) -> &CredentialStoreSlotReceipt {
        &self.slot_receipt
    }

    /// Borrows the optional loaded active wrapping-key [`SecretWrapper`].
    #[must_use]
    pub const fn loaded_wrapping_key(&self) -> Option<&SecretWrapper> {
        self.loaded_wrapping_key.as_ref()
    }

    /// Projects the optional loaded wrapping-key [`SecretFormDescriptor`].
    #[must_use]
    pub fn loaded_wrapping_key_form(&self) -> Option<SecretFormDescriptor> {
        self.loaded_wrapping_key
            .as_ref()
            .map(SecretWrapper::form_descriptor)
    }

    /// Consumes this output and returns its decomposed [`CredentialStoreOutputParts`].
    #[must_use]
    pub fn into_parts(self) -> CredentialStoreOutputParts {
        CredentialStoreOutputParts {
            slot_receipt: self.slot_receipt,
            loaded_wrapping_key: self.loaded_wrapping_key,
        }
    }

    /// Verifies conformance of this output against `params.expected_forms` across holder principal form, custody mode, loaded key form, wrapping-key width, and resulting slot state.
    pub fn verify_output_slot_forms(
        &self,
        params: VerifyOutputSlotFormsParams,
    ) -> CredentialStoreOutputFormsCheckReturn {
        let received_principal_form = self.slot_receipt.holder_principal().form_descriptor();
        if received_principal_form != params.expected_forms.holder_principal_form {
            return Err(
                CredentialStorePortValidationError::OutputHolderPrincipalFormMismatch {
                    expected_form: params.expected_forms.holder_principal_form,
                    received_form: received_principal_form,
                },
            );
        }

        let received_custody_mode = self.slot_receipt.outcome_custody_mode();
        if received_custody_mode != params.expected_forms.outcome_custody_mode {
            return Err(
                CredentialStorePortValidationError::OutputSlotReceiptCustodyModeMismatch {
                    expected_custody_mode: params.expected_forms.outcome_custody_mode,
                    received_custody_mode,
                },
            );
        }

        let received_loaded_key_form = self.loaded_wrapping_key_form();
        if received_loaded_key_form != params.expected_forms.loaded_wrapping_key_secret_form {
            return Err(
                CredentialStorePortValidationError::LoadedWrappingKeyFormMismatch {
                    expected_form: params.expected_forms.loaded_wrapping_key_secret_form,
                    received_form: received_loaded_key_form,
                },
            );
        }

        let actual_width = self.slot_receipt.wrapping_key_width();
        if actual_width != params.expected_forms.wrapping_key_width {
            return Err(
                CredentialStorePortValidationError::OutputWrappingKeyWidthMismatch {
                    expected_width: params.expected_forms.wrapping_key_width,
                    actual_width,
                },
            );
        }

        let actual_state = self.slot_receipt.resulting_slot_state();
        if actual_state != params.expected_forms.resulting_slot_state {
            return Err(
                CredentialStorePortValidationError::OutputResultingSlotStateMismatch {
                    expected_state: params.expected_forms.resulting_slot_state,
                    actual_state,
                },
            );
        }

        Ok(params.expected_forms)
    }
}

impl Debug for LoadedWrappingKeyOutputParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedWrappingKeyOutputParams")
            .field("receipt_params", &self.receipt_params)
            .field("loaded_wrapping_key", &self.loaded_wrapping_key)
            .finish()
    }
}

impl Debug for CredentialStoreOutputConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreOutputConstructorParams")
            .field("slot_receipt", &self.slot_receipt)
            .field("loaded_wrapping_key", &self.loaded_wrapping_key)
            .finish()
    }
}

impl Debug for CredentialStoreOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreOutputParts")
            .field("slot_receipt", &self.slot_receipt)
            .field("loaded_wrapping_key", &self.loaded_wrapping_key)
            .finish()
    }
}

impl Display for CredentialStoreOutputParts {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "slot_receipt=[{}], loaded_wrapping_key={}",
            self.slot_receipt,
            OptionalDisplay(self.loaded_wrapping_key.as_ref())
        )
    }
}

impl Debug for CredentialStoreOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialStoreOutput")
            .field("slot_receipt", &self.slot_receipt)
            .field("loaded_wrapping_key", &self.loaded_wrapping_key)
            .finish()
    }
}

impl Display for CredentialStoreOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "slot_receipt=[{}], loaded_wrapping_key={}",
            self.slot_receipt,
            OptionalDisplay(self.loaded_wrapping_key.as_ref())
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for LoadedWrappingKeyOutputParams {
    fn eq(&self, other: &Self) -> bool {
        self.receipt_params == other.receipt_params
            && self.loaded_wrapping_key == other.loaded_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for LoadedWrappingKeyOutputParams {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreOutputConstructorParams {
    fn eq(&self, other: &Self) -> bool {
        self.slot_receipt == other.slot_receipt
            && self.loaded_wrapping_key == other.loaded_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreOutputConstructorParams {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreOutputParts {
    fn eq(&self, other: &Self) -> bool {
        self.slot_receipt == other.slot_receipt
            && self.loaded_wrapping_key == other.loaded_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreOutputParts {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for CredentialStoreOutput {
    fn eq(&self, other: &Self) -> bool {
        self.slot_receipt == other.slot_receipt
            && self.loaded_wrapping_key == other.loaded_wrapping_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for CredentialStoreOutput {}
