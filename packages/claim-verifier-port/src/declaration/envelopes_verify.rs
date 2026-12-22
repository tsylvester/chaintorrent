//! Constructors, read accessors, move recovery, projections, and secret-free `Debug`/`Display`/`Error` for [`ClaimVoucherVerificationInput`] and [`ClaimVerifierPayload`].

use std::error::Error;
use std::fmt;

use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::envelopes::validate_verification_key_forms;
use super::interface::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind, VerifierKeyFormDescriptor,
    VoucherVerificationInputForm,
};
use super::interface_envelopes::{
    ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputConstructorParams, ClaimVoucherVerificationInputError,
    ClaimVoucherVerificationInputReturn,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::{CalldataVerifierPublicKey, VerifierKeySet};
use super::records::check_voucher_form_coherence;

impl ClaimVoucherVerificationInputError {
    /// Returns the secret-free validation error explaining why [`ClaimVoucherVerificationInput::try_new`] refused the input.
    #[must_use]
    pub fn reason(&self) -> &ClaimVerifierDeclarationError {
        &self.reason
    }

    /// Consumes this refusal error and returns the intact unconsumed [`ClaimVoucherProduct`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> ClaimVoucherProduct {
        *self.unconsumed
    }
}

impl fmt::Debug for ClaimVoucherVerificationInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVoucherVerificationInputError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl fmt::Display for ClaimVoucherVerificationInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "claim voucher verification input refused ({}; unconsumed_form={})",
            self.reason,
            self.unconsumed.form_descriptor().name()
        )
    }
}

impl Error for ClaimVoucherVerificationInputError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

fn validate_voucher_verification_input(
    params: &ClaimVoucherVerificationInputConstructorParams,
) -> InternalCheckReturn {
    check_voucher_form_coherence(
        params.input_form.voucher_form,
        params.input_form.caip2_namespace,
        params.input_form.principal_form,
    )?;
    validate_verification_key_forms(
        params.input_form.voucher_form,
        params.input_form.pq_verifier_key_form,
        params.input_form.classical_verifier_key_form,
    )?;
    if params.voucher.form_descriptor() != params.input_form.voucher_form {
        return Err(ClaimVerifierDeclarationError::VoucherFormMismatch {
            expected_form: params.input_form.voucher_form,
            actual_form: params.voucher.form_descriptor(),
        });
    }
    if params.pq_calldata_public_key.scheme_id() != SignatureSchemeId::MlDsa87 {
        return Err(ClaimVerifierDeclarationError::NonMlDsa87PqCalldataKey {
            actual_scheme: params.pq_calldata_public_key.scheme_id(),
        });
    }
    match params.input_form.voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => match &params.classical_calldata_public_key {
            None => Err(ClaimVerifierDeclarationError::MissingClassicalCalldataPublicKey),
            Some(classical) => {
                if !VerifierKeyFormDescriptor::BaseDualClassical
                    .admits_scheme(classical.scheme_id())
                {
                    return Err(ClaimVerifierDeclarationError::NonClassicalDualCalldataKey {
                        actual_scheme: classical.scheme_id(),
                    });
                }
                if classical.verifier_key_id() == params.pq_calldata_public_key.verifier_key_id() {
                    return Err(ClaimVerifierDeclarationError::DuplicateDualCalldataKeyId);
                }
                Ok(())
            }
        },
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => match &params.classical_calldata_public_key {
            Some(_) => Err(ClaimVerifierDeclarationError::UnexpectedClassicalCalldataPublicKey),
            None => Ok(()),
        },
    }
}

impl ClaimVoucherVerificationInput {
    /// Validates verification input coherence without consuming `voucher`, returning [`ClaimVoucherVerificationInputError`] on refusal (`PC-03`, `PC-07`).
    pub fn try_new(
        params: ClaimVoucherVerificationInputConstructorParams,
    ) -> ClaimVoucherVerificationInputReturn {
        if let Err(reason) = validate_voucher_verification_input(&params) {
            return Err(ClaimVoucherVerificationInputError {
                reason,
                unconsumed: Box::new(params.voucher),
            });
        }
        Ok(Self {
            input_form: params.input_form,
            voucher: params.voucher,
            registered_keys: params.registered_keys,
            pq_calldata_public_key: params.pq_calldata_public_key,
            classical_calldata_public_key: params.classical_calldata_public_key,
        })
    }

    /// Returns the closed voucher-verification input form descriptor.
    #[must_use]
    pub const fn input_form(&self) -> VoucherVerificationInputForm {
        self.input_form
    }

    /// Borrows the move-only single-use claim-voucher product.
    #[must_use]
    pub fn voucher(&self) -> &ClaimVoucherProduct {
        &self.voucher
    }

    /// Returns the registered revocable verifier key set.
    #[must_use]
    pub fn registered_keys(&self) -> &VerifierKeySet {
        &self.registered_keys
    }

    /// Returns the post-quantum `ML-DSA-87` calldata verifier public key.
    #[must_use]
    pub fn pq_calldata_public_key(&self) -> &CalldataVerifierPublicKey {
        &self.pq_calldata_public_key
    }

    /// Returns the optional classical dual calldata verifier public key.
    #[must_use]
    pub const fn classical_calldata_public_key(&self) -> Option<&CalldataVerifierPublicKey> {
        self.classical_calldata_public_key.as_ref()
    }

    /// Consumes this validated verification input and returns its owned fields, transferring single-use `voucher` custody by move.
    #[must_use]
    pub fn into_parts(self) -> ClaimVoucherVerificationInputConstructorParams {
        ClaimVoucherVerificationInputConstructorParams {
            input_form: self.input_form,
            voucher: self.voucher,
            registered_keys: self.registered_keys,
            pq_calldata_public_key: self.pq_calldata_public_key,
            classical_calldata_public_key: self.classical_calldata_public_key,
        }
    }
}

impl fmt::Debug for ClaimVoucherVerificationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVoucherVerificationInput")
            .field("input_form", &self.input_form)
            .field("voucher", &self.voucher)
            .field("registered_key_count", &self.registered_keys.len())
            .finish()
    }
}

impl fmt::Display for ClaimVoucherVerificationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimVoucherVerificationInput(voucher_form={}, registered_keys={})",
            self.input_form.voucher_form.name(),
            self.registered_keys.len()
        )
    }
}

impl ClaimVerifierPayloadBody {
    /// Projects the closed [`ClaimVerifierInputFormDescriptor`] of the active payload variant.
    #[must_use]
    pub const fn input_form_descriptor(&self) -> ClaimVerifierInputFormDescriptor {
        match self {
            Self::VoucherRequest(req) => {
                ClaimVerifierInputFormDescriptor::VoucherRequest(req.input_form)
            }
            Self::KeyQuery(query) => ClaimVerifierInputFormDescriptor::KeyQuery(query.input_form),
            Self::VoucherVerification(verify) => {
                ClaimVerifierInputFormDescriptor::VoucherVerification(verify.input_form)
            }
        }
    }

    /// Projects the [`ClaimVerifierOperationKind`] of the active payload variant.
    #[must_use]
    pub const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        self.input_form_descriptor().operation_kind()
    }
}

impl fmt::Debug for ClaimVerifierPayloadBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VoucherRequest(req) => f.debug_tuple("VoucherRequest").field(req).finish(),
            Self::KeyQuery(query) => f
                .debug_tuple("KeyQuery")
                .field(&query.input_form())
                .finish(),
            Self::VoucherVerification(verify) => {
                f.debug_tuple("VoucherVerification").field(verify).finish()
            }
        }
    }
}

impl ClaimVerifierPayload {
    /// Projects the closed [`ClaimVerifierInputFormDescriptor`] of the payload body.
    #[must_use]
    pub const fn input_form_descriptor(&self) -> ClaimVerifierInputFormDescriptor {
        self.body.input_form_descriptor()
    }

    /// Projects the [`ClaimVerifierOperationKind`] of the payload body.
    #[must_use]
    pub const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        self.body.operation_kind()
    }
}

impl fmt::Debug for ClaimVerifierPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVerifierPayload")
            .field("context", &self.context)
            .field("body", &self.body)
            .finish()
    }
}

impl fmt::Display for ClaimVerifierPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimVerifierPayload(operation={}, timestamp={})",
            self.operation_kind().name(),
            self.context.call_timestamp_unix_seconds()
        )
    }
}
