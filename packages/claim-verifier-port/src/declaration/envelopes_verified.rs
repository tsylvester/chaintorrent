//! Constructors, read accessors, move recovery, projections, and secret-free `Debug`/`Display`/`Error` for [`VerifiedClaimVoucherOutput`] and [`ClaimVerifierOutput`].

use std::error::Error;
use std::fmt;

use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::envelopes::validate_verification_key_forms;
use super::interface::{
    ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor, VerifiedVoucherOutputForm,
    VerifierKeyFormDescriptor, VerifierKeyStatus,
};
use super::interface_envelopes::{
    ClaimVerifierOutput, ClaimVerifierOutputBody, VerifiedClaimVoucherOutput,
    VerifiedClaimVoucherOutputConstructorParams, VerifiedClaimVoucherOutputError,
    VerifiedClaimVoucherOutputReturn,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::{VerifierKeyRecord, VoucherDeduplicationIdentity};
use super::records::check_voucher_form_coherence;

impl VerifiedClaimVoucherOutputError {
    /// Returns the secret-free validation error explaining why [`VerifiedClaimVoucherOutput::try_new`] refused the output.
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

impl fmt::Debug for VerifiedClaimVoucherOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedClaimVoucherOutputError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl fmt::Display for VerifiedClaimVoucherOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "verified claim voucher output refused ({}; unconsumed_form={})",
            self.reason,
            self.unconsumed.form_descriptor().name()
        )
    }
}

impl Error for VerifiedClaimVoucherOutputError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

fn validate_verified_output(
    params: &VerifiedClaimVoucherOutputConstructorParams,
) -> InternalCheckReturn {
    check_voucher_form_coherence(
        params.output_form.voucher_form,
        params.output_form.caip2_namespace,
        params.output_form.principal_form,
    )?;
    validate_verification_key_forms(
        params.output_form.voucher_form,
        params.output_form.pq_verifier_key_form,
        params.output_form.classical_verifier_key_form,
    )?;
    if params.voucher.form_descriptor() != params.output_form.voucher_form {
        return Err(ClaimVerifierDeclarationError::VoucherFormMismatch {
            expected_form: params.output_form.voucher_form,
            actual_form: params.voucher.form_descriptor(),
        });
    }
    if params.deduplication_identity.chain_id().namespace() != params.output_form.caip2_namespace {
        return Err(ClaimVerifierDeclarationError::Caip2NamespaceMismatch {
            expected_namespace: params.output_form.caip2_namespace,
            actual_namespace: params.deduplication_identity.chain_id().namespace(),
        });
    }
    if params
        .deduplication_identity
        .registry_contract()
        .form_descriptor()
        != params.output_form.principal_form
    {
        return Err(ClaimVerifierDeclarationError::PrincipalFormMismatch {
            expected_form: params.output_form.principal_form,
            actual_form: params
                .deduplication_identity
                .registry_contract()
                .form_descriptor(),
        });
    }
    if params.deduplication_identity.verifier_key_id() != params.verified_pq_key.verifier_key_id() {
        return Err(ClaimVerifierDeclarationError::DeduplicationVerifierKeyIdMismatch);
    }
    if params.verified_pq_key.key_form() != VerifierKeyFormDescriptor::MlDsa87Primary {
        return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
            expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
            actual_form: params.verified_pq_key.key_form(),
        });
    }
    if params.verified_pq_key.status() == VerifierKeyStatus::Revoked {
        return Err(ClaimVerifierDeclarationError::VerifiedKeyRevoked);
    }
    match params.output_form.voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => match params.verified_classical_key {
            None => Err(ClaimVerifierDeclarationError::MissingDualVerifierKeyRecord),
            Some(classical) => {
                if classical.key_form() != VerifierKeyFormDescriptor::BaseDualClassical {
                    return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                        expected_form: VerifierKeyFormDescriptor::BaseDualClassical,
                        actual_form: classical.key_form(),
                    });
                }
                if classical.status() == VerifierKeyStatus::Revoked {
                    return Err(ClaimVerifierDeclarationError::VerifiedKeyRevoked);
                }
                if classical.verifier_key_id() == params.verified_pq_key.verifier_key_id() {
                    return Err(ClaimVerifierDeclarationError::DuplicateVerifierKeyId);
                }
                Ok(())
            }
        },
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => match params.verified_classical_key {
            Some(_) => Err(ClaimVerifierDeclarationError::UnexpectedDualVerifierKeyRecord),
            None => Ok(()),
        },
    }
}

impl VerifiedClaimVoucherOutput {
    /// Validates non-revoked verified keys, deduplication identity, and voucher form coherence (`PC-03`, `PC-07`, `X33`).
    pub fn try_new(
        params: VerifiedClaimVoucherOutputConstructorParams,
    ) -> VerifiedClaimVoucherOutputReturn {
        if let Err(reason) = validate_verified_output(&params) {
            return Err(VerifiedClaimVoucherOutputError {
                reason,
                unconsumed: Box::new(params.voucher),
            });
        }
        Ok(Self {
            output_form: params.output_form,
            voucher: params.voucher,
            deduplication_identity: params.deduplication_identity,
            proof_class: params.proof_class,
            claim_set_root: params.claim_set_root,
            verified_pq_key: params.verified_pq_key,
            verified_classical_key: params.verified_classical_key,
        })
    }

    /// Returns the closed verified-voucher output form descriptor.
    #[must_use]
    pub const fn output_form(&self) -> VerifiedVoucherOutputForm {
        self.output_form
    }

    /// Borrows the verified successor move-only single-use claim-voucher product.
    #[must_use]
    pub fn voucher(&self) -> &ClaimVoucherProduct {
        &self.voucher
    }

    /// Returns the signature-byte-independent `VoucherDeduplicationIdentity` (`X33`).
    #[must_use]
    pub fn deduplication_identity(&self) -> &VoucherDeduplicationIdentity {
        &self.deduplication_identity
    }

    /// Returns the verified publisher proof class identifier.
    #[must_use]
    pub const fn proof_class(&self) -> ClaimProofClassIdentifier {
        self.proof_class
    }

    /// Returns the narrowed `CT-MERKLE-512-4K-V1` claim-set commitment root.
    #[must_use]
    pub const fn claim_set_root(&self) -> CtMerkle512Root {
        self.claim_set_root
    }

    /// Returns the non-revoked post-quantum verified key record.
    #[must_use]
    pub const fn verified_pq_key(&self) -> VerifierKeyRecord {
        self.verified_pq_key
    }

    /// Returns the optional non-revoked classical dual verified key record.
    #[must_use]
    pub const fn verified_classical_key(&self) -> Option<VerifierKeyRecord> {
        self.verified_classical_key
    }

    /// Consumes this validated verification output and returns its owned fields, transferring single-use `voucher` custody by move.
    #[must_use]
    pub fn into_parts(self) -> VerifiedClaimVoucherOutputConstructorParams {
        VerifiedClaimVoucherOutputConstructorParams {
            output_form: self.output_form,
            voucher: self.voucher,
            deduplication_identity: self.deduplication_identity,
            proof_class: self.proof_class,
            claim_set_root: self.claim_set_root,
            verified_pq_key: self.verified_pq_key,
            verified_classical_key: self.verified_classical_key,
        }
    }
}

impl fmt::Debug for VerifiedClaimVoucherOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedClaimVoucherOutput")
            .field("output_form", &self.output_form)
            .field("voucher", &self.voucher)
            .field("proof_class", &self.proof_class)
            .finish()
    }
}

impl fmt::Display for VerifiedClaimVoucherOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VerifiedClaimVoucherOutput(voucher_form={}, proof_class={})",
            self.output_form.voucher_form.name(),
            self.proof_class.name()
        )
    }
}

impl ClaimVerifierOutputBody {
    /// Projects the closed [`ClaimVerifierOutputFormDescriptor`] of the active output variant.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimVerifierOutputFormDescriptor {
        match self {
            Self::IssuedVoucher(issued) => {
                ClaimVerifierOutputFormDescriptor::IssuedVoucher(issued.output_form)
            }
            Self::QueriedKeys(keys) => {
                ClaimVerifierOutputFormDescriptor::QueriedKeys(keys.output_form)
            }
            Self::VerifiedVoucher(verified) => {
                ClaimVerifierOutputFormDescriptor::VerifiedVoucher(verified.output_form)
            }
        }
    }

    /// Projects the [`ClaimVerifierOperationKind`] of the active output variant.
    #[must_use]
    pub const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        self.output_form_descriptor().operation_kind()
    }
}

impl fmt::Debug for ClaimVerifierOutputBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IssuedVoucher(issued) => f.debug_tuple("IssuedVoucher").field(issued).finish(),
            Self::QueriedKeys(keys) => f
                .debug_tuple("QueriedKeys")
                .field(&keys.output_form())
                .finish(),
            Self::VerifiedVoucher(verified) => {
                f.debug_tuple("VerifiedVoucher").field(verified).finish()
            }
        }
    }
}

impl ClaimVerifierOutput {
    /// Projects the closed [`ClaimVerifierOutputFormDescriptor`] of the output body.
    #[must_use]
    pub const fn output_form_descriptor(&self) -> ClaimVerifierOutputFormDescriptor {
        self.body.output_form_descriptor()
    }

    /// Projects the [`ClaimVerifierOperationKind`] of the output body.
    #[must_use]
    pub const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        self.body.operation_kind()
    }
}

impl fmt::Debug for ClaimVerifierOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimVerifierOutput")
            .field("body", &self.body)
            .finish()
    }
}

impl fmt::Display for ClaimVerifierOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ClaimVerifierOutput(operation={})",
            self.operation_kind().name()
        )
    }
}
