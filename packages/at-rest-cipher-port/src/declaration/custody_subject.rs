//! Move-only [`super::AtRestCustodySubject`] and [`super::AtRestCustodySubjectCommitError`] staging, single-use commit/recovery, reconstruction, and secret-free formatting.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};

use super::custody_framing::{
    reconstruct_allocated_deployment_id, reconstruct_envelope_secret_key,
    reconstruct_issuance_secret, stage_allocated_deployment_id, stage_envelope_secret_key,
    stage_issuance_secret, wrap_staged_secret,
};
use super::custody_framing_intents::{
    reconstruct_claim_voucher, reconstruct_signed_intent, stage_claim_voucher, stage_signed_intent,
};
use super::interface::{
    AtRestCipherDeclarationError, AtRestCustodySubject, AtRestCustodySubjectCommitError,
    AtRestPlaintextFormDescriptor, CustodySubjectCommitReturn, ReconstructCustodySubjectParams,
    ReconstructCustodySubjectReturn, StageCustodyPlaintextParams, StageCustodyPlaintextReturn,
};

impl AtRestCustodySubject {
    /// Projects the carried wrapper's descriptor onto [`AtRestPlaintextFormDescriptor`] without touching payload bytes.
    #[must_use]
    pub fn form_descriptor(&self) -> AtRestPlaintextFormDescriptor {
        match self {
            Self::SecretBuffer(w) => AtRestPlaintextFormDescriptor::SecretBuffer {
                secret_form: w.form_descriptor(),
            },
            Self::SingleUseBuffer(w) => AtRestPlaintextFormDescriptor::SingleUseBuffer {
                single_use_form: w.form_descriptor(),
            },
            Self::EnvelopeSecretKey(w) => AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
                key_form: w.form_descriptor(),
            },
            Self::IssuanceSecret(w) => AtRestPlaintextFormDescriptor::IssuanceSecret {
                issuance_form: w.form_descriptor(),
            },
            Self::AllocatedDeploymentId(w) => {
                AtRestPlaintextFormDescriptor::AllocatedDeploymentId {
                    deployment_form: w.form_descriptor(),
                }
            }
            Self::SignedIntent(w) => AtRestPlaintextFormDescriptor::SignedIntent {
                intent_form: w.form_descriptor(),
            },
            Self::ClaimVoucher(w) => AtRestPlaintextFormDescriptor::ClaimVoucher {
                voucher_form: w.form_descriptor(),
            },
            Self::DecryptedCredential(w) => AtRestPlaintextFormDescriptor::DecryptedCredential {
                credential_form: w.form_descriptor(),
                single_use: false,
            },
            Self::SingleUseDecryptedCredential(w) => {
                AtRestPlaintextFormDescriptor::DecryptedCredential {
                    credential_form: w.form_descriptor(),
                    single_use: true,
                }
            }
            Self::ReissueWitness(w) => AtRestPlaintextFormDescriptor::ReissueWitness {
                witness_form: w.form_descriptor(),
            },
            Self::EncapsulatedKey(w) => AtRestPlaintextFormDescriptor::EncapsulatedKey {
                encapsulated_key_form: w.form_descriptor(),
                single_use: false,
            },
            Self::SingleUseEncapsulatedKey(w) => AtRestPlaintextFormDescriptor::EncapsulatedKey {
                encapsulated_key_form: w.form_descriptor(),
                single_use: true,
            },
            Self::PieceGroupKey(w) => AtRestPlaintextFormDescriptor::PieceGroupKey {
                piece_group_key_form: w.form_descriptor(),
                single_use: false,
            },
            Self::SingleUsePieceGroupKey(w) => AtRestPlaintextFormDescriptor::PieceGroupKey {
                piece_group_key_form: w.form_descriptor(),
                single_use: true,
            },
            Self::WrapCoins(w) => AtRestPlaintextFormDescriptor::WrapCoins {
                wrap_coins_form: w.form_descriptor(),
            },
        }
    }

    /// Non-consuming borrow-staging validating `(expected_plaintext_form, context_form)` and inner wrapper custody/receipt checks (`CR-07`, `IW-05`).
    pub fn stage_custody_plaintext(
        &self,
        params: StageCustodyPlaintextParams,
    ) -> StageCustodyPlaintextReturn {
        let actual_form = self.form_descriptor();
        if actual_form != params.expected_plaintext_form {
            return Err(AtRestCipherDeclarationError::PlaintextFormMismatch {
                expected_form: params.expected_plaintext_form,
                actual_form,
            });
        }
        let _ = params
            .expected_plaintext_form
            .validate_for_context_form(params.context_form)?;

        match self {
            Self::SecretBuffer(wrapper) => {
                let bytes = wrapper
                    .expose_for_custody()
                    .map_err(AtRestCipherDeclarationError::SecretWrapper)?;
                wrap_staged_secret(wrapper.form_descriptor(), bytes.to_vec())
            }
            Self::SingleUseBuffer(wrapper) => {
                let single_use_form = wrapper.form_descriptor();
                let _ = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams {
                        accepted_form: single_use_form,
                    })
                    .map_err(AtRestCipherDeclarationError::SingleUseWrapper)?;
                let bytes = wrapper
                    .expose_for_custody()
                    .map_err(AtRestCipherDeclarationError::SingleUseWrapper)?;
                let staged_form =
                    single_use_form
                        .secret_form()
                        .unwrap_or(SecretFormDescriptor::WrappingKey {
                            declared_byte_length: bytes.len(),
                        });
                wrap_staged_secret(staged_form, bytes.to_vec())
            }
            Self::EnvelopeSecretKey(product) => {
                stage_envelope_secret_key(product, product.form_descriptor())
            }
            Self::IssuanceSecret(product) => {
                stage_issuance_secret(product, product.form_descriptor())
            }
            Self::AllocatedDeploymentId(product) => {
                stage_allocated_deployment_id(product, product.form_descriptor())
            }
            Self::SignedIntent(product) => stage_signed_intent(product, product.form_descriptor()),
            Self::ClaimVoucher(product) => stage_claim_voucher(product, product.form_descriptor()),
            Self::DecryptedCredential(_)
            | Self::SingleUseDecryptedCredential(_)
            | Self::ReissueWitness(_)
            | Self::EncapsulatedKey(_)
            | Self::SingleUseEncapsulatedKey(_)
            | Self::PieceGroupKey(_)
            | Self::SingleUsePieceGroupKey(_)
            | Self::WrapCoins(_) => Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind: actual_form.target_kind(),
                    material_kind: actual_form.secret_material_kind(),
                },
            ),
        }
    }

    /// Consumes multi-use or single-use custody subjects after `Seal` succeeds, preserving unconsumed subjects on refusal.
    pub fn commit_after_seal(self, params: SingleUseCommitParams) -> CustodySubjectCommitReturn {
        match self {
            Self::SecretBuffer(wrapper) => {
                if let Err(err) = wrapper.expose_for_custody() {
                    return Err(AtRestCustodySubjectCommitError {
                        reason: AtRestCipherDeclarationError::SecretWrapper(err),
                        unconsumed: Box::new(Self::SecretBuffer(wrapper)),
                    });
                }
                drop(wrapper);
                Ok(None)
            }
            Self::EnvelopeSecretKey(product) => {
                if let Err(err) = product.expose_for_custody() {
                    return Err(AtRestCustodySubjectCommitError {
                        reason: AtRestCipherDeclarationError::EnvelopeForms(err),
                        unconsumed: Box::new(Self::EnvelopeSecretKey(product)),
                    });
                }
                drop(product);
                Ok(None)
            }
            Self::SingleUseBuffer(wrapper) => match wrapper.commit(params) {
                Ok(receipt) => Ok(Some(receipt)),
                Err(err) => Err(AtRestCustodySubjectCommitError {
                    reason: AtRestCipherDeclarationError::SingleUseWrapper(err.reason),
                    unconsumed: Box::new(Self::SingleUseBuffer(err.into_unconsumed())),
                }),
            },
            Self::IssuanceSecret(product) => match product.commit(params) {
                Ok(receipt) => Ok(Some(receipt)),
                Err(err) => {
                    let reason =
                        AtRestCipherDeclarationError::CredentialForms(err.reason().clone());
                    Err(AtRestCustodySubjectCommitError {
                        reason,
                        unconsumed: Box::new(Self::IssuanceSecret(err.into_unconsumed())),
                    })
                }
            },
            Self::AllocatedDeploymentId(product) => match product.commit(params) {
                Ok(outcome) => Ok(Some(outcome.commit_receipt)),
                Err(err) => {
                    let reason =
                        AtRestCipherDeclarationError::DeploymentIdentity(err.reason().clone());
                    Err(AtRestCustodySubjectCommitError {
                        reason,
                        unconsumed: Box::new(Self::AllocatedDeploymentId(err.into_unconsumed())),
                    })
                }
            },
            Self::SignedIntent(product) => match product.commit(params) {
                Ok(receipt) => Ok(Some(receipt)),
                Err(err) => {
                    let reason =
                        AtRestCipherDeclarationError::IntentAndVoucherForms(err.reason().clone());
                    Err(AtRestCustodySubjectCommitError {
                        reason,
                        unconsumed: Box::new(Self::SignedIntent(err.into_unconsumed())),
                    })
                }
            },
            Self::ClaimVoucher(product) => match product.commit(params) {
                Ok(receipt) => Ok(Some(receipt)),
                Err(err) => {
                    let reason =
                        AtRestCipherDeclarationError::IntentAndVoucherForms(err.reason().clone());
                    Err(AtRestCustodySubjectCommitError {
                        reason,
                        unconsumed: Box::new(Self::ClaimVoucher(err.into_unconsumed())),
                    })
                }
            },
            Self::DecryptedCredential(_)
            | Self::SingleUseDecryptedCredential(_)
            | Self::ReissueWitness(_)
            | Self::EncapsulatedKey(_)
            | Self::SingleUseEncapsulatedKey(_)
            | Self::PieceGroupKey(_)
            | Self::SingleUsePieceGroupKey(_)
            | Self::WrapCoins(_) => {
                let form = self.form_descriptor();
                Err(AtRestCustodySubjectCommitError {
                    reason: AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                        target_kind: form.target_kind(),
                        material_kind: form.secret_material_kind(),
                    },
                    unconsumed: Box::new(self),
                })
            }
        }
    }

    /// Reconstructs the exact [`AtRestCustodySubject`] variant from decrypted custody bytes exclusively through upstream `try_new` constructors.
    pub fn reconstruct_from_decrypted(
        params: ReconstructCustodySubjectParams,
    ) -> ReconstructCustodySubjectReturn {
        let ReconstructCustodySubjectParams {
            plaintext_form,
            context_form,
            decrypted_plaintext,
        } = params;
        let _ = plaintext_form.validate_for_context_form(context_form)?;
        let bounds = plaintext_form.declared_plaintext_byte_bounds()?;
        let raw_slice = decrypted_plaintext.expose_secret_bytes();
        if raw_slice.len() < bounds.min_bytes {
            return Err(AtRestCipherDeclarationError::TruncatedEncoding {
                expected_min_bytes: bounds.min_bytes,
                actual_bytes: raw_slice.len(),
            });
        }
        if raw_slice.len() > bounds.max_bytes {
            return Err(AtRestCipherDeclarationError::TrailingEncodingBytes {
                expected_bytes: bounds.max_bytes,
                actual_bytes: raw_slice.len(),
            });
        }

        let outcome = match plaintext_form {
            AtRestPlaintextFormDescriptor::SecretBuffer { secret_form } => {
                wrap_staged_secret(secret_form, raw_slice.to_vec()).map(Self::SecretBuffer)
            }
            AtRestPlaintextFormDescriptor::SingleUseBuffer { single_use_form } => {
                let material = match single_use_form {
                    SingleUseFormDescriptor::Unscoped { secret_form }
                    | SingleUseFormDescriptor::AssetScoped { secret_form }
                    | SingleUseFormDescriptor::EntitlementScoped { secret_form } => {
                        SingleUseMaterial::Secret(wrap_staged_secret(
                            secret_form,
                            raw_slice.to_vec(),
                        )?)
                    }
                    SingleUseFormDescriptor::PublicUnscoped { .. } => {
                        SingleUseMaterial::Public(raw_slice.to_vec())
                    }
                };
                SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                    form_descriptor: single_use_form,
                    material,
                })
                .map(Self::SingleUseBuffer)
                .map_err(AtRestCipherDeclarationError::SingleUseWrapper)
            }
            AtRestPlaintextFormDescriptor::EnvelopeSecretKey { key_form } => {
                reconstruct_envelope_secret_key(key_form, raw_slice)
            }
            AtRestPlaintextFormDescriptor::IssuanceSecret { issuance_form } => {
                reconstruct_issuance_secret(issuance_form, raw_slice)
            }
            AtRestPlaintextFormDescriptor::AllocatedDeploymentId { deployment_form } => {
                reconstruct_allocated_deployment_id(deployment_form, raw_slice)
            }
            AtRestPlaintextFormDescriptor::SignedIntent { intent_form } => {
                reconstruct_signed_intent(intent_form, raw_slice)
            }
            AtRestPlaintextFormDescriptor::ClaimVoucher { voucher_form } => {
                reconstruct_claim_voucher(voucher_form, raw_slice)
            }
            AtRestPlaintextFormDescriptor::DecryptedCredential { .. }
            | AtRestPlaintextFormDescriptor::ReissueWitness { .. }
            | AtRestPlaintextFormDescriptor::EncapsulatedKey { .. }
            | AtRestPlaintextFormDescriptor::PieceGroupKey { .. }
            | AtRestPlaintextFormDescriptor::WrapCoins { .. } => Err(
                AtRestCipherDeclarationError::MemoryOnlyPlaintextPersistenceRefused {
                    target_kind: plaintext_form.target_kind(),
                    material_kind: plaintext_form.secret_material_kind(),
                },
            ),
        };
        drop(decrypted_plaintext);
        outcome
    }
}

impl AtRestCustodySubjectCommitError {
    /// Borrows the secret-free [`AtRestCipherDeclarationError`] explaining why `commit_after_seal` refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &AtRestCipherDeclarationError {
        &self.reason
    }

    /// Consumes this error by value and extracts the unconsumed [`AtRestCustodySubject`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> AtRestCustodySubject {
        *self.unconsumed
    }
}

impl Error for AtRestCustodySubjectCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

impl Debug for AtRestCustodySubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCustodySubject")
            .field("form_descriptor", &self.form_descriptor())
            .finish()
    }
}

impl Display for AtRestCustodySubject {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let form = self.form_descriptor();
        write!(
            f,
            "AtRestCustodySubject(target={}, single_use={})",
            form.target_kind().name(),
            form.is_single_use()
        )
    }
}

impl Debug for AtRestCustodySubjectCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtRestCustodySubjectCommitError")
            .field("reason", &self.reason)
            .field("unconsumed_form", &self.unconsumed.form_descriptor())
            .finish()
    }
}

impl Display for AtRestCustodySubjectCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "custody-subject commit refused for {}: {}",
            self.unconsumed.form_descriptor().target_kind().name(),
            self.reason
        )
    }
}

impl Debug for ReconstructCustodySubjectParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconstructCustodySubjectParams")
            .field("plaintext_form", &self.plaintext_form)
            .field("context_form", &self.context_form)
            .field("decrypted_plaintext", &self.decrypted_plaintext)
            .finish()
    }
}
