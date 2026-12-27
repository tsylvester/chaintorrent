//! Canonical Ring 1 product view encoding and decoding helpers for [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use custody_port::declaration::{CustodyOperationKind, CustodyRecordKind};
use custody_port::error::{
    CustodyError, CustodyFailedCapability, CustodyRecoveryAction, PreCustodyDisposition,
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

use crate::error::{KeyringBlobFramingReason, KeyringCustodyCause, KeyringCustodyErrorOutcome};

use super::inner_calls::{empty_unconsumed, wrap_keyring_error};

pub(super) use super::key_derivation::{
    derive_pq_commitment_from_bytes, derive_recipient_public_key,
    synthesize_recovered_envelope_keypair,
};

pub(super) fn corrupt_err(
    op: CustodyOperationKind,
    record_kind: CustodyRecordKind,
) -> CustodyError {
    wrap_keyring_error(
        op,
        CustodyFailedCapability::SlotFormAcceptance,
        CustodyRecoveryAction::RecoverFromHolderSeedOrChainHistory,
        None,
        KeyringCustodyCause::BlobFraming {
            reason: KeyringBlobFramingReason::CorruptPayloadEncoding,
            blob_version: None,
            record_kind: Some(record_kind),
        },
        KeyringCustodyErrorOutcome::Recoverable {
            disposition: PreCustodyDisposition::ValueRefusal,
            unconsumed_inputs: empty_unconsumed(),
        },
    )
}

pub(super) fn wrap_secret(
    op: CustodyOperationKind,
    rk: CustodyRecordKind,
    form_descriptor: SecretFormDescriptor,
    secret_bytes: Vec<u8>,
) -> Result<SecretWrapper, CustodyError> {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    })
    .map_err(|_| corrupt_err(op, rk))
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    op: CustodyOperationKind,
    record_kind: CustodyRecordKind,
}

impl<'a> ByteCursor<'a> {
    const fn new(
        bytes: &'a [u8],
        op: CustodyOperationKind,
        record_kind: CustodyRecordKind,
    ) -> Self {
        Self {
            bytes,
            offset: 0,
            op,
            record_kind,
        }
    }

    fn take_slice(&mut self, len: usize) -> Result<&'a [u8], CustodyError> {
        let Some(end) = self.offset.checked_add(len) else {
            return Err(corrupt_err(self.op, self.record_kind));
        };
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(corrupt_err(self.op, self.record_kind));
        };
        self.offset = end;
        Ok(slice)
    }

    fn take_fixed<const N: usize>(&mut self) -> Result<[u8; N], CustodyError> {
        let slice = self.take_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn take_vec(&mut self) -> Result<Vec<u8>, CustodyError> {
        let len_bytes = self.take_fixed::<4>()?;
        let Ok(len) = usize::try_from(u32::from_le_bytes(len_bytes)) else {
            return Err(corrupt_err(self.op, self.record_kind));
        };
        Ok(self.take_slice(len)?.to_vec())
    }

    fn finish(&self) -> Result<(), CustodyError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(corrupt_err(self.op, self.record_kind))
        }
    }
}

fn push_len_prefixed(
    buf: &mut Vec<u8>,
    bytes: &[u8],
    op: CustodyOperationKind,
    record_kind: CustodyRecordKind,
) -> Result<(), CustodyError> {
    let Ok(len_u32) = u32::try_from(bytes.len()) else {
        return Err(corrupt_err(op, record_kind));
    };
    buf.extend_from_slice(&len_u32.to_le_bytes());
    buf.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn issuance_view_parameter_set_digest(view: &IssuanceSecretView) -> &ParameterSetDigest {
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            &m.parameter_set_digest
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => &m.parameter_set_digest,
        IssuanceSecretView::AlternativeDDualEntitlement(m) => &m.parameter_set_digest,
    }
}

pub(super) fn encode_issuance_view(
    op: CustodyOperationKind,
    view: &IssuanceSecretView,
) -> Result<Vec<u8>, CustodyError> {
    let rk = CustodyRecordKind::ErasedRzIssuanceSecret;
    let mut out = Vec::new();
    let param_bytes =
        |d: &ParameterSetDigest| -> Result<[u8; BYTES64_IDENTIFIER_BYTES], CustodyError> {
            d.decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map(|v| v.bytes)
            .map_err(|_| corrupt_err(op, rk))
        };
    match view {
        IssuanceSecretView::C12MpCat5Asset(m) | IssuanceSecretView::C12MpCat3Asset(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), op, rk)?;
        }
        IssuanceSecretView::BonehBoyenBls12_381Asset(m)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(m)
        | IssuanceSecretView::BonehBoyenBn254Asset(m)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                op,
                rk,
            )?;
        }
        IssuanceSecretView::AlternativeDDualEntitlement(m) => {
            out.extend_from_slice(&param_bytes(&m.parameter_set_digest)?);
            push_len_prefixed(&mut out, m.trapdoor_t0.expose_secret_bytes(), op, rk)?;
            push_len_prefixed(
                &mut out,
                m.master_scalar_alpha.expose_secret_bytes(),
                op,
                rk,
            )?;
        }
    }
    Ok(out)
}

pub(super) fn decode_issuance_product(
    op: CustodyOperationKind,
    form: IssuanceSecretFormDescriptor,
    bytes: &[u8],
) -> Result<IssuanceSecretProduct, CustodyError> {
    let rk = CustodyRecordKind::ErasedRzIssuanceSecret;
    let mut cursor = ByteCursor::new(bytes, op, rk);
    let digest_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: digest_bytes,
        },
    })
    .map_err(|_| corrupt_err(op, rk))?;
    let wrap = |b: Vec<u8>| {
        wrap_secret(
            op,
            rk,
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: b.len(),
            },
            b,
        )
    };
    let mk_c12 = |c: &mut ByteCursor<'_>| -> Result<C12MpIssuanceSecretMaterialView, CustodyError> {
        Ok(C12MpIssuanceSecretMaterialView {
            parameter_set_digest: parameter_set_digest.clone(),
            trapdoor_t0: wrap(c.take_vec()?)?,
        })
    };
    let mk_bb =
        |c: &mut ByteCursor<'_>| -> Result<BonehBoyenIssuanceSecretMaterialView, CustodyError> {
            Ok(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest: parameter_set_digest.clone(),
                master_scalar_alpha: wrap(c.take_vec()?)?,
            })
        };
    let view = match form {
        IssuanceSecretFormDescriptor::C12MpCat5Asset => {
            IssuanceSecretView::C12MpCat5Asset(mk_c12(&mut cursor)?)
        }
        IssuanceSecretFormDescriptor::C12MpCat3Asset => {
            IssuanceSecretView::C12MpCat3Asset(mk_c12(&mut cursor)?)
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset => {
            IssuanceSecretView::BonehBoyenBls12_381Asset(mk_bb(&mut cursor)?)
        }
        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Entitlement => {
            IssuanceSecretView::BonehBoyenBls12_381Entitlement(mk_bb(&mut cursor)?)
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset => {
            IssuanceSecretView::BonehBoyenBn254Asset(mk_bb(&mut cursor)?)
        }
        IssuanceSecretFormDescriptor::BonehBoyenBn254Entitlement => {
            IssuanceSecretView::BonehBoyenBn254Entitlement(mk_bb(&mut cursor)?)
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
    .map_err(|_| corrupt_err(op, rk))
}

pub(super) fn encode_envelope_secret_view(
    op: CustodyOperationKind,
    view: &EnvelopeSecretKeyView,
) -> Result<(CompatibilitySuiteId, Vec<u8>), CustodyError> {
    let rk = CustodyRecordKind::RecipientEnvelopeSecret;
    let mut out = Vec::new();
    let suite_bytes =
        |s: &CompatibilitySuiteId| -> Result<[u8; BYTES64_IDENTIFIER_BYTES], CustodyError> {
            s.decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map(|v| v.bytes)
            .map_err(|_| corrupt_err(op, rk))
        };
    match view {
        EnvelopeSecretKeyView::ModuleLweCat5Recipient(m)
        | EnvelopeSecretKeyView::ModuleLweCat3Recipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(&mut out, m.short_secret_s_b.expose_secret_bytes(), op, rk)?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::ElGamalBls12_381Recipient(m)
        | EnvelopeSecretKeyView::ElGamalBn254Recipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(&mut out, m.scalar_x.expose_secret_bytes(), op, rk)?;
            push_len_prefixed(&mut out, m.scalar_y.expose_secret_bytes(), op, rk)?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::AlternativeDDualRecipient(m) => {
            out.extend_from_slice(&suite_bytes(&m.suite_id)?);
            push_len_prefixed(&mut out, m.short_secret_s_b.expose_secret_bytes(), op, rk)?;
            push_len_prefixed(&mut out, m.scalar_x.expose_secret_bytes(), op, rk)?;
            push_len_prefixed(&mut out, m.scalar_y.expose_secret_bytes(), op, rk)?;
            Ok((m.suite_id.clone(), out))
        }
        EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(_) => Err(corrupt_err(op, rk)),
    }
}

pub(super) fn decode_envelope_secret_product(
    op: CustodyOperationKind,
    form: EnvelopeSecretKeyFormDescriptor,
    bytes: &[u8],
) -> Result<EnvelopeSecretKeyProduct, CustodyError> {
    let rk = CustodyRecordKind::RecipientEnvelopeSecret;
    let mut cursor = ByteCursor::new(bytes, op, rk);
    let suite_bytes = cursor.take_fixed::<BYTES64_IDENTIFIER_BYTES>()?;
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes: suite_bytes },
    })
    .map_err(|_| corrupt_err(op, rk))?;
    let wrap = |b: Vec<u8>| {
        wrap_secret(
            op,
            rk,
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: b.len(),
            },
            b,
        )
    };
    let mk_mlwe = |c: &mut ByteCursor<'_>| -> Result<MlweEnvelopeSecretKeyView, CustodyError> {
        Ok(MlweEnvelopeSecretKeyView {
            suite_id: suite_id.clone(),
            short_secret_s_b: wrap(c.take_vec()?)?,
        })
    };
    let mk_eg = |c: &mut ByteCursor<'_>| -> Result<ElGamalRecipientSecretKeyView, CustodyError> {
        Ok(ElGamalRecipientSecretKeyView {
            suite_id: suite_id.clone(),
            scalar_x: wrap(c.take_vec()?)?,
            scalar_y: wrap(c.take_vec()?)?,
        })
    };
    let view = match form {
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(mk_mlwe(&mut cursor)?)
        }
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
            EnvelopeSecretKeyView::ModuleLweCat3Recipient(mk_mlwe(&mut cursor)?)
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(mk_eg(&mut cursor)?)
        }
        EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopeSecretKeyView::ElGamalBn254Recipient(mk_eg(&mut cursor)?)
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
        | EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return Err(corrupt_err(op, rk));
        }
    };
    cursor.finish()?;
    EnvelopeSecretKeyProduct::try_new(EnvelopeSecretKeyProductConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(|_| corrupt_err(op, rk))
}
