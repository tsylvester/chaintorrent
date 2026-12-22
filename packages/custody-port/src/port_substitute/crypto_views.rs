//! Binary encode/decode helpers for `IssuanceSecretView` and `EnvelopeSecretKeyView` reconstructed through each owning product's `try_new` for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    AlternativeDIssuanceSecretMaterialView, BonehBoyenIssuanceSecretMaterialView,
    C12MpIssuanceSecretMaterialView, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParams, IssuanceSecretView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
};
use protocol_products::envelope_and_pop_forms::{
    AlternativeDSecretKeyView, ElGamalRecipientSecretKeyView, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams, EnvelopeSecretKeyView,
    MlweEnvelopeSecretKeyView,
};

use crate::declaration::CustodyRecordKind;

use super::interface::CustodySubstituteMemberError;
use super::interface_contract::InternalCryptoReturn;

struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    record_kind: CustodyRecordKind,
}

impl<'a> ByteCursor<'a> {
    const fn new(bytes: &'a [u8], record_kind: CustodyRecordKind) -> Self {
        Self {
            bytes,
            offset: 0,
            record_kind,
        }
    }

    const fn err(&self) -> CustodySubstituteMemberError {
        CustodySubstituteMemberError::CipherIntegrityCorrupted {
            record_kind: self.record_kind,
        }
    }

    fn take_slice(&mut self, len: usize) -> InternalCryptoReturn<&'a [u8]> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(self.err());
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(self.err());
        };
        self.offset = end;
        Ok(slice)
    }

    fn take_fixed<const N: usize>(&mut self) -> InternalCryptoReturn<[u8; N]> {
        let slice = self.take_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_vec(&mut self) -> InternalCryptoReturn<Vec<u8>> {
        let len_bytes = self.take_fixed::<4>()?;
        let Ok(len) = usize::try_from(u32::from_le_bytes(len_bytes)) else {
            return Err(self.err());
        };
        Ok(self.take_slice(len)?.to_vec())
    }

    const fn finish(&self) -> InternalCryptoReturn<()> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(self.err())
        }
    }
}

fn push_len_prefixed(
    buf: &mut Vec<u8>,
    bytes: &[u8],
    record_kind: CustodyRecordKind,
) -> InternalCryptoReturn<()> {
    let Ok(len_u32) = u32::try_from(bytes.len()) else {
        return Err(CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind });
    };
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn encode_issuance_view(view: &IssuanceSecretView) -> InternalCryptoReturn<Vec<u8>> {
    let record_kind = CustodyRecordKind::ErasedRzIssuanceSecret;
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let mut out = Vec::new();
    let param_bytes = |d: &ParameterSetDigest| -> InternalCryptoReturn<[u8; 64]> {
        d.decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|v| v.bytes)
        .map_err(|_| err())
    };
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), record_kind)?;
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                record_kind,
            )?;
        }
        IssuanceSecretView::AlternativeDDualEntitlement(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), record_kind)?;
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                record_kind,
            )?;
        }
    }
    Ok(out)
}

pub(super) fn decode_issuance_product(
    form: IssuanceSecretFormDescriptor,
    bytes: &[u8],
) -> InternalCryptoReturn<IssuanceSecretProduct> {
    let record_kind = CustodyRecordKind::ErasedRzIssuanceSecret;
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let mut cursor = ByteCursor::new(bytes, record_kind);
    let digest_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_bytes,
        },
    })
    .map_err(|_| err())?;
    let wrap = |secret_bytes: Vec<u8>| -> InternalCryptoReturn<SecretWrapper> {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: secret_bytes.len(),
            },
            secret_bytes,
        })
        .map_err(|_| err())
    };
    let view = match form {
        IssuanceSecretFormDescriptor::C12MpCat5Asset => {
            IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest,
                trapdoor_t0: wrap(cursor.take_vec()?)?,
            })
        }
        IssuanceSecretFormDescriptor::C12MpCat3Asset => {
            IssuanceSecretView::C12MpCat3Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest,
                trapdoor_t0: wrap(cursor.take_vec()?)?,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
            IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha: wrap(cursor.take_vec()?)?,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
            IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                BonehBoyenIssuanceSecretMaterialView {
                    parameter_set_digest,
                    master_scalar_alpha: wrap(cursor.take_vec()?)?,
                },
            )
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
            IssuanceSecretView::BonehBoyenBn254Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha: wrap(cursor.take_vec()?)?,
            })
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
            IssuanceSecretView::BonehBoyenBn254Entitlement(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest,
                master_scalar_alpha: wrap(cursor.take_vec()?)?,
            })
        }
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement => {
            IssuanceSecretView::AlternativeDDualEntitlement(
                AlternativeDIssuanceSecretMaterialView {
                    parameter_set_digest,
                    trapdoor_t0: wrap(cursor.take_vec()?)?,
                    master_scalar_alpha: wrap(cursor.take_vec()?)?,
                },
            )
        }
    };
    cursor.finish()?;
    IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| err())
}

pub(super) fn encode_envelope_secret_view(
    view: &EnvelopeSecretKeyView,
) -> InternalCryptoReturn<(CompatibilitySuiteId, Vec<u8>)> {
    let record_kind = CustodyRecordKind::RecipientEnvelopeSecret;
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let mut out = Vec::new();
    let suite_bytes = |s: &CompatibilitySuiteId| -> InternalCryptoReturn<[u8; 64]> {
        s.decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|v| v.bytes)
        .map_err(|_| err())
    };
    match view {
        EnvelopeSecretKeyView::ModuleLweCat5Recipient(m)
        | EnvelopeSecretKeyView::ModuleLweCat3Recipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(
                &mut out,
                m.short_secret_s_b.expose_secret_bytes(),
                record_kind,
            )?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(m)
        | EnvelopeSecretKeyView::ElGamalBn254Recipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(&mut out, m.scalar_x.expose_secret_bytes(), record_kind)?;
            push_len_prefixed(&mut out, m.scalar_y.expose_secret_bytes(), record_kind)?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::AlternativeDDualRecipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(
                &mut out,
                m.short_secret_s_b.expose_secret_bytes(),
                record_kind,
            )?;
            push_len_prefixed(&mut out, m.scalar_x.expose_secret_bytes(), record_kind)?;
            push_len_prefixed(&mut out, m.scalar_y.expose_secret_bytes(), record_kind)?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(_) => Err(err()),
    }
}

pub(super) fn decode_envelope_secret_product(
    form: EnvelopeSecretKeyFormDescriptor,
    bytes: &[u8],
) -> InternalCryptoReturn<EnvelopeSecretKeyProduct> {
    let record_kind = CustodyRecordKind::RecipientEnvelopeSecret;
    let err = || CustodySubstituteMemberError::CipherIntegrityCorrupted { record_kind };
    let mut cursor = ByteCursor::new(bytes, record_kind);
    let suite_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .map_err(|_| err())?;
    let wrap = |secret_bytes: Vec<u8>| -> InternalCryptoReturn<SecretWrapper> {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: secret_bytes.len(),
            },
            secret_bytes,
        })
        .map_err(|_| err())
    };
    let view = match form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(MlweEnvelopeSecretKeyView {
                suite_id,
                short_secret_s_b: wrap(cursor.take_vec()?)?,
            })
        }
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(MlweEnvelopeSecretKeyView {
                suite_id,
                short_secret_s_b: wrap(cursor.take_vec()?)?,
            })
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(ElGamalRecipientSecretKeyView {
                suite_id,
                scalar_x: wrap(cursor.take_vec()?)?,
                scalar_y: wrap(cursor.take_vec()?)?,
            })
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(ElGamalRecipientSecretKeyView {
                suite_id,
                scalar_x: wrap(cursor.take_vec()?)?,
                scalar_y: wrap(cursor.take_vec()?)?,
            })
        }
        EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
            EnvelopeSecretKeyView::AlternativeDDualRecipient(AlternativeDSecretKeyView {
                suite_id,
                short_secret_s_b: wrap(cursor.take_vec()?)?,
                scalar_x: wrap(cursor.take_vec()?)?,
                scalar_y: wrap(cursor.take_vec()?)?,
            })
        }
        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => return Err(err()),
    };
    cursor.finish()?;
    EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| err())
}
