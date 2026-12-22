//! Constructors, read accessors, move recovery, and secret-free `Debug`/`Display`/`Error` for [`IssuedClaimVoucherOutput`] and [`VerifierKeyQueryOutput`].

use std::error::Error;
use std::fmt;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitReceipt};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct,
};
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    IssuedVoucherOutputForm, MAX_COVERED_ESCROW_RECORDS, MAX_PROOF_MATERIAL_BYTES,
    MAX_VERIFIER_KEYS_PER_QUERY, MIN_COVERED_ESCROW_RECORDS, MIN_VERIFIER_KEYS_PER_QUERY,
    QueriedVerifierKeysOutputForm, VerifierKeyFormDescriptor,
};
use super::interface_envelopes::{
    IssuedClaimVoucherOutput, IssuedClaimVoucherOutputConstructorParams,
    IssuedClaimVoucherOutputError, IssuedClaimVoucherOutputReturn, VerifierKeyQueryOutput,
    VerifierKeyQueryOutputConstructorParams, VerifierKeyQueryOutputReturn,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::{VerifierKeyRecord, VerifierKeySet, VoucherDeduplicationIdentity};
use super::records::{
    check_namespace_principal_coherence, check_voucher_form_coherence, validate_proof_material_form,
};

impl IssuedClaimVoucherOutputError {
    /// Returns the secret-free validation error explaining why [`IssuedClaimVoucherOutput::try_new`] refused the output.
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

impl fmt::Debug for IssuedClaimVoucherOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedClaimVoucherOutputError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl fmt::Display for IssuedClaimVoucherOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "issued claim voucher output refused ({}; unconsumed_form={})",
            self.reason,
            self.unconsumed.form_descriptor().name()
        )
    }
}

impl Error for IssuedClaimVoucherOutputError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

fn validate_issued_output(
    params: &IssuedClaimVoucherOutputConstructorParams,
) -> InternalCheckReturn {
    if params.output_form.exposes_raw_proof_material {
        return Err(ClaimVerifierDeclarationError::RawProofExposureDisallowed);
    }
    check_voucher_form_coherence(
        params.output_form.voucher_form,
        params.output_form.caip2_namespace,
        params.output_form.principal_form,
    )?;
    if !(MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS)
        .contains(&params.output_form.max_covered_records)
    {
        return Err(
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: params.output_form.max_covered_records,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: MAX_COVERED_ESCROW_RECORDS,
            },
        );
    }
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
    if params.deduplication_identity.verifier_key_id() != params.signing_pq_key.verifier_key_id() {
        return Err(ClaimVerifierDeclarationError::DeduplicationVerifierKeyIdMismatch);
    }
    if !(MIN_COVERED_ESCROW_RECORDS..=params.output_form.max_covered_records)
        .contains(&params.covered_record_count)
    {
        return Err(
            ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                actual_count: params.covered_record_count,
                min_count: MIN_COVERED_ESCROW_RECORDS,
                max_count: params.output_form.max_covered_records,
            },
        );
    }
    if params.proof_material_commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission {
        return Err(
            ClaimVerifierDeclarationError::InvalidProofMaterialCommitMode {
                actual_mode: params.proof_material_commit_receipt.commit_mode,
            },
        );
    }
    validate_proof_material_form(
        params.proof_material_commit_receipt.form_descriptor,
        MAX_PROOF_MATERIAL_BYTES,
    )?;
    if params.signing_pq_key.key_form() != VerifierKeyFormDescriptor::MlDsa87Primary {
        return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
            expected_form: VerifierKeyFormDescriptor::MlDsa87Primary,
            actual_form: params.signing_pq_key.key_form(),
        });
    }
    if !params.signing_pq_key.status().admits_issuance() {
        return Err(ClaimVerifierDeclarationError::SigningKeyNotActive {
            status: params.signing_pq_key.status(),
        });
    }
    match params.output_form.voucher_form {
        ClaimVoucherFormDescriptor::BaseDualSigned => match params.signing_classical_key {
            None => Err(ClaimVerifierDeclarationError::MissingDualVerifierKeyRecord),
            Some(classical) => {
                if classical.key_form() != VerifierKeyFormDescriptor::BaseDualClassical {
                    return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                        expected_form: VerifierKeyFormDescriptor::BaseDualClassical,
                        actual_form: classical.key_form(),
                    });
                }
                if !classical.status().admits_issuance() {
                    return Err(ClaimVerifierDeclarationError::SigningKeyNotActive {
                        status: classical.status(),
                    });
                }
                if classical.verifier_key_id() == params.signing_pq_key.verifier_key_id() {
                    return Err(ClaimVerifierDeclarationError::DuplicateVerifierKeyId);
                }
                Ok(())
            }
        },
        ClaimVoucherFormDescriptor::PqPureMlDsa87 => match params.signing_classical_key {
            Some(_) => Err(ClaimVerifierDeclarationError::UnexpectedDualVerifierKeyRecord),
            None => Ok(()),
        },
    }
}

impl IssuedClaimVoucherOutput {
    /// Validates zero-raw-proof custody, active signing keys, commit receipt, and deduplication identity (`PC-03`, `PC-06`, `PC-07`, `X33`).
    pub fn try_new(
        params: IssuedClaimVoucherOutputConstructorParams,
    ) -> IssuedClaimVoucherOutputReturn {
        if let Err(reason) = validate_issued_output(&params) {
            return Err(IssuedClaimVoucherOutputError {
                reason,
                unconsumed: Box::new(params.voucher),
            });
        }
        Ok(Self {
            output_form: params.output_form,
            voucher: params.voucher,
            deduplication_identity: params.deduplication_identity,
            claim_set_root: params.claim_set_root,
            covered_record_count: params.covered_record_count,
            signing_pq_key: params.signing_pq_key,
            signing_classical_key: params.signing_classical_key,
            proof_material_commit_receipt: params.proof_material_commit_receipt,
        })
    }

    /// Returns the closed issued-voucher output form descriptor.
    #[must_use]
    pub const fn output_form(&self) -> IssuedVoucherOutputForm {
        self.output_form
    }

    /// Borrows the move-only single-use claim-voucher product.
    #[must_use]
    pub fn voucher(&self) -> &ClaimVoucherProduct {
        &self.voucher
    }

    /// Returns the signature-byte-independent `VoucherDeduplicationIdentity` (`X33`).
    #[must_use]
    pub fn deduplication_identity(&self) -> &VoucherDeduplicationIdentity {
        &self.deduplication_identity
    }

    /// Returns the narrowed `CT-MERKLE-512-4K-V1` claim-set commitment root.
    #[must_use]
    pub const fn claim_set_root(&self) -> CtMerkle512Root {
        self.claim_set_root
    }

    /// Returns the covered escrow record count.
    #[must_use]
    pub const fn covered_record_count(&self) -> u32 {
        self.covered_record_count
    }

    /// Returns the active post-quantum signing verifier key record.
    #[must_use]
    pub const fn signing_pq_key(&self) -> VerifierKeyRecord {
        self.signing_pq_key
    }

    /// Returns the optional active classical dual signing verifier key record.
    #[must_use]
    pub const fn signing_classical_key(&self) -> Option<VerifierKeyRecord> {
        self.signing_classical_key
    }

    /// Returns the secret-free `OutputEmission` proof-material consumption receipt (`PC-06`).
    #[must_use]
    pub const fn proof_material_commit_receipt(&self) -> SingleUseCommitReceipt {
        self.proof_material_commit_receipt
    }

    /// Consumes this validated issuance output and returns its owned fields, transferring single-use `voucher` custody by move.
    #[must_use]
    pub fn into_parts(self) -> IssuedClaimVoucherOutputConstructorParams {
        IssuedClaimVoucherOutputConstructorParams {
            output_form: self.output_form,
            voucher: self.voucher,
            deduplication_identity: self.deduplication_identity,
            claim_set_root: self.claim_set_root,
            covered_record_count: self.covered_record_count,
            signing_pq_key: self.signing_pq_key,
            signing_classical_key: self.signing_classical_key,
            proof_material_commit_receipt: self.proof_material_commit_receipt,
        }
    }
}

impl fmt::Debug for IssuedClaimVoucherOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedClaimVoucherOutput")
            .field("output_form", &self.output_form)
            .field("voucher", &self.voucher)
            .field("covered_record_count", &self.covered_record_count)
            .finish()
    }
}

impl fmt::Display for IssuedClaimVoucherOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IssuedClaimVoucherOutput(voucher_form={}, covered_records={})",
            self.output_form.voucher_form.name(),
            self.covered_record_count
        )
    }
}

impl VerifierKeyQueryOutput {
    /// Validates query output form coherence, bounded key count, and per-record key form (`PC-07`).
    pub fn try_new(
        params: VerifierKeyQueryOutputConstructorParams,
    ) -> VerifierKeyQueryOutputReturn {
        check_namespace_principal_coherence(
            params.output_form.caip2_namespace,
            params.output_form.principal_form,
        )?;
        if !(MIN_VERIFIER_KEYS_PER_QUERY..=MAX_VERIFIER_KEYS_PER_QUERY)
            .contains(&params.output_form.max_keys_returned)
        {
            return Err(
                ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                    actual_limit: params.output_form.max_keys_returned,
                    min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                    max_limit: MAX_VERIFIER_KEYS_PER_QUERY,
                },
            );
        }
        let max_count = usize::from(params.output_form.max_keys_returned);
        if params.keys.len() > max_count {
            return Err(
                ClaimVerifierDeclarationError::QueriedKeyCountExceedsFormLimit {
                    actual_count: params.keys.len(),
                    max_count,
                },
            );
        }
        for record in params.keys.records().values() {
            if record.key_form() != params.output_form.verifier_key_form {
                return Err(ClaimVerifierDeclarationError::VerifierKeyFormMismatch {
                    expected_form: params.output_form.verifier_key_form,
                    actual_form: record.key_form(),
                });
            }
        }
        Ok(Self {
            output_form: params.output_form,
            keys: params.keys,
        })
    }

    /// Returns the closed queried-keys output form descriptor.
    #[must_use]
    pub const fn output_form(&self) -> QueriedVerifierKeysOutputForm {
        self.output_form
    }

    /// Returns the validated verifier key set.
    #[must_use]
    pub fn keys(&self) -> &VerifierKeySet {
        &self.keys
    }
}
