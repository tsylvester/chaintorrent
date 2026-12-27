//! Pure deterministic Stage-1 `Base` `DeliveryStatementProduct` frame decoder and cross-checker for [`super`] (`CD-04`, `CR-04@v3`, `XA-01@v2`).

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    DecodeFrameParams, DecodeFramePayload, FieldValue, ICanonicalWordCodec,
};
use protocol_products::credential_forms::{
    BLS12_381_EIP2537_G1_BYTES, BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES,
    BN254_EIP197_G2_BYTES,
};
use protocol_products::delivery_statements::{
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView, DeliveryPurpose,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams,
    DeliveryStatementFormDescriptor, DeliveryStatementProduct, DeliveryStatementReceiptParams,
    DeliveryStatementView, DeliveryStatementsEncodingVersion,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, ENCODING_VERSION_TAG_BYTES,
    EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId,
    EntitlementIdConstructorParams, EntitlementIdFormDescriptor, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    ElGamalBls12_381PublicKeyView, ElGamalBn254PublicKeyView, EnvelopeFormsEncodingVersion,
    EnvelopeProduct, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProduct, EnvelopePublicKeyProductConstructorParams,
    EnvelopePublicKeyProductReceiptParams, EnvelopePublicKeyView,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::decode_envelope::{copy_fixed, decode_stage_one_envelope_frame};

fn corrupted() -> Box<BaseChainErrorDetail> {
    Box::new(BaseChainErrorDetail::ArchiveRecovery {
        reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
    })
}

const fn is_stage_one_base_statement_form(form: DeliveryStatementFormDescriptor) -> bool {
    match form {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint
        | DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => true,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
        | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
        | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => false,
    }
}

fn decode_stage_one_public_key_frame(
    expected_form: EnvelopePublicKeyFormDescriptor,
    raw_v1_bytes: &[u8],
) -> Result<EnvelopePublicKeyProduct, Box<BaseChainErrorDetail>> {
    let Some((&version_byte, abi_bytes)) = raw_v1_bytes.split_first() else {
        return Err(corrupted());
    };
    let version =
        EnvelopeFormsEncodingVersion::try_from_wire_code(version_byte).map_err(|_| corrupted())?;
    match version {
        EnvelopeFormsEncodingVersion::V1 => {}
    }
    if raw_v1_bytes.len() <= ENCODING_VERSION_TAG_BYTES {
        return Err(corrupted());
    }
    let schema = expected_form.schema().map_err(|_| corrupted())?;
    let fields = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: abi_bytes },
        )
        .map_err(|_| corrupted())?
        .frame
        .fields()
        .to_vec();
    let [
        FieldValue::Uint8(alg_code),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Bytes(pk1_raw),
        FieldValue::Bytes(pk2_raw),
    ] = fields.as_slice()
    else {
        return Err(corrupted());
    };
    if *alg_code != expected_form.envelope_algebra().wire_code() {
        return Err(corrupted());
    }
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: *suite_bytes,
        },
    })
    .map_err(|_| corrupted())?;
    let view = match expected_form {
        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient => {
            EnvelopePublicKeyView::ElGamalBls12_381Recipient(ElGamalBls12_381PublicKeyView {
                suite_id,
                pk1_g1: copy_fixed::<BLS12_381_EIP2537_G1_BYTES>(pk1_raw)?,
                pk2_g2: copy_fixed::<BLS12_381_EIP2537_G2_BYTES>(pk2_raw)?,
            })
        }
        EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient => {
            EnvelopePublicKeyView::ElGamalBn254Recipient(ElGamalBn254PublicKeyView {
                suite_id,
                pk1_g1: copy_fixed::<BN254_EIP196_G1_BYTES>(pk1_raw)?,
                pk2_g2: copy_fixed::<BN254_EIP197_G2_BYTES>(pk2_raw)?,
            })
        }
        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient
        | EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient
        | EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient
        | EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral
        | EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
            return Err(corrupted());
        }
    };
    let product = EnvelopePublicKeyProduct::try_new(EnvelopePublicKeyProductConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(|_| corrupted())?;
    let _ = product
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(|_| corrupted())?;
    Ok(product)
}

fn decode_evm_principal(raw: &[u8]) -> Result<PrincipalId, Box<BaseChainErrorDetail>> {
    let bytes: [u8; EVM_PRINCIPAL_ID_BYTES] = copy_fixed(raw)?;
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
    })
    .map_err(|_| corrupted())
}

fn decode_evm_entitlement(raw: &[u8]) -> Result<EntitlementId, Box<BaseChainErrorDetail>> {
    let bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] = copy_fixed(raw)?;
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes }),
    })
    .map_err(|_| corrupted())
}

fn decode_statement_interval(interval: u64) -> Result<IntervalIndex, Box<BaseChainErrorDetail>> {
    let form_descriptor = if interval == 0 {
        IntervalIndexFormDescriptor::GenesisZero
    } else {
        IntervalIndexFormDescriptor::PostGenesisPositive
    };
    IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor,
        view: IntervalIndexView { interval },
    })
    .map_err(|_| corrupted())
}

fn decode_statement_common_context(
    expected_form: DeliveryStatementFormDescriptor,
    header_fields: &[FieldValue],
) -> Result<DeliveryStatementCommonContext, Box<BaseChainErrorDetail>> {
    let [
        FieldValue::Uint16(raw_version),
        FieldValue::Uint8(raw_verifier_form),
        FieldValue::Uint8(raw_credential_form),
        FieldValue::Uint8(raw_identity_scope),
        FieldValue::Uint16(raw_purpose),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Uint64(chain_id),
        FieldValue::Uint8(raw_principal_form),
        FieldValue::Bytes(contract_raw),
        FieldValue::Uint8(raw_asset_root_scheme),
        FieldValue::Bytes64(asset_root_bytes),
        FieldValue::Bytes64(param_digest_bytes),
        FieldValue::Uint8(raw_entitlement_form),
        FieldValue::Bytes(source_ent_raw),
        FieldValue::Bytes(target_ent_raw),
        FieldValue::Uint64(old_interval_val),
        FieldValue::Uint64(new_interval_val),
        FieldValue::Bytes(author_raw),
        FieldValue::Bytes(recipient_raw),
        FieldValue::Uint16(raw_pq_anchor_scheme),
        FieldValue::Bytes64(pq_commitment_bytes),
        FieldValue::Uint64(expiry_unix_seconds),
    ] = header_fields
    else {
        return Err(corrupted());
    };
    if *raw_version != expected_form.statement_version().wire_code()
        || *raw_verifier_form != expected_form.verifier_form().wire_code()
        || *raw_credential_form != expected_form.credential_form().wire_code()
        || *raw_identity_scope != expected_form.identity_scope().wire_code()
    {
        return Err(corrupted());
    }
    let purpose = DeliveryPurpose::try_from_wire_code(*raw_purpose).map_err(|_| corrupted())?;
    let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(*raw_principal_form)
        .map_err(|_| corrupted())?;
    let entitlement_form = EntitlementIdFormDescriptor::try_from_wire_code(*raw_entitlement_form)
        .map_err(|_| corrupted())?;
    if principal_form != PrincipalIdFormDescriptor::EvmBytes20
        || entitlement_form != EntitlementIdFormDescriptor::EvmUint256
    {
        return Err(corrupted());
    }
    let asset_root_scheme =
        CommitmentSchemeId::try_from_wire_code(*raw_asset_root_scheme).map_err(|_| corrupted())?;
    let pq_anchor_scheme =
        SignatureSchemeId::try_from_wire_code(*raw_pq_anchor_scheme).map_err(|_| corrupted())?;
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: *suite_bytes,
        },
    })
    .map_err(|_| corrupted())?;
    let asset_root = MerkleRoot::try_new(MerkleRootConstructorParams {
        scheme_id: asset_root_scheme,
        bytes: *asset_root_bytes,
    })
    .map_err(|_| corrupted())?;
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: *param_digest_bytes,
        },
    })
    .map_err(|_| corrupted())?;
    let recipient_pq_key_commitment = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: pq_anchor_scheme,
            commitment: *pq_commitment_bytes,
        }),
    })
    .map_err(|_| corrupted())?;
    Ok(DeliveryStatementCommonContext {
        purpose,
        suite_id,
        chain_id: *chain_id,
        entitlement_contract: decode_evm_principal(contract_raw)?,
        asset_root,
        parameter_set_digest,
        source_entitlement: decode_evm_entitlement(source_ent_raw)?,
        target_entitlement: decode_evm_entitlement(target_ent_raw)?,
        old_interval: decode_statement_interval(*old_interval_val)?,
        new_interval: decode_statement_interval(*new_interval_val)?,
        author_principal: decode_evm_principal(author_raw)?,
        recipient_principal: decode_evm_principal(recipient_raw)?,
        recipient_pq_key_commitment,
        expiry_unix_seconds: *expiry_unix_seconds,
    })
}

fn decode_schnorr_mint_view(
    expected_form: DeliveryStatementFormDescriptor,
    common: DeliveryStatementCommonContext,
    trailing_fields: &[FieldValue],
) -> Result<ChainedSchnorrMintStatementView, Box<BaseChainErrorDetail>> {
    let [
        FieldValue::Bytes(recipient_pk_raw),
        FieldValue::Bytes(new_env_raw),
    ] = trailing_fields
    else {
        return Err(corrupted());
    };
    let recipient_envelope_public_key = decode_stage_one_public_key_frame(
        expected_form.recipient_public_key_form(),
        recipient_pk_raw,
    )?;
    let new_envelope = decode_stage_one_envelope_frame(expected_form.envelope_form(), new_env_raw)?;
    Ok(ChainedSchnorrMintStatementView {
        verifier_form: expected_form.verifier_form(),
        credential_form: expected_form.credential_form(),
        common,
        recipient_envelope_public_key,
        new_envelope,
    })
}

fn decode_schnorr_transfer_view(
    expected_form: DeliveryStatementFormDescriptor,
    common: DeliveryStatementCommonContext,
    trailing_fields: &[FieldValue],
) -> Result<ChainedSchnorrTransferStatementView, Box<BaseChainErrorDetail>> {
    let [
        FieldValue::Bytes(author_pk_raw),
        FieldValue::Bytes(recipient_pk_raw),
        FieldValue::Bytes64(previous_envelope_digest),
        FieldValue::Bytes(prev_env_raw),
        FieldValue::Bytes(new_env_raw),
    ] = trailing_fields
    else {
        return Err(corrupted());
    };
    let pk_form = expected_form.recipient_public_key_form();
    let env_form = expected_form.envelope_form();
    let author_envelope_public_key = decode_stage_one_public_key_frame(pk_form, author_pk_raw)?;
    let recipient_envelope_public_key =
        decode_stage_one_public_key_frame(pk_form, recipient_pk_raw)?;
    let previous_envelope = decode_stage_one_envelope_frame(env_form, prev_env_raw)?;
    let new_envelope = decode_stage_one_envelope_frame(env_form, new_env_raw)?;
    Ok(ChainedSchnorrTransferStatementView {
        verifier_form: expected_form.verifier_form(),
        credential_form: expected_form.credential_form(),
        common,
        author_envelope_public_key,
        recipient_envelope_public_key,
        previous_envelope_digest: *previous_envelope_digest,
        previous_envelope,
        new_envelope,
    })
}

pub(super) struct StageOneStatementExpectation<'a> {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) envelope_form: EnvelopeProductFormDescriptor,
    pub(super) purpose: DeliveryPurpose,
    pub(super) recipient: &'a PrincipalId,
    pub(super) entitlement: &'a EntitlementId,
    pub(super) interval: u64,
    pub(super) envelope: &'a EnvelopeProduct,
}

pub(super) fn decode_and_verify_stage_one_statement_frame(
    expected: StageOneStatementExpectation<'_>,
    raw_v1_bytes: &[u8],
) -> Result<DeliveryStatementProduct, Box<BaseChainErrorDetail>> {
    let expected_statement_form = expected.statement_form;
    if !is_stage_one_base_statement_form(expected_statement_form)
        || expected_statement_form.envelope_form() != expected.envelope_form
    {
        return Err(corrupted());
    }
    let Some((&version_byte, abi_bytes)) = raw_v1_bytes.split_first() else {
        return Err(corrupted());
    };
    let version = DeliveryStatementsEncodingVersion::try_from_wire_code(version_byte)
        .map_err(|_| corrupted())?;
    match version {
        DeliveryStatementsEncodingVersion::V1 => {}
    }
    if raw_v1_bytes.len() <= ENCODING_VERSION_TAG_BYTES {
        return Err(corrupted());
    }
    let schema = expected_statement_form.schema().map_err(|_| corrupted())?;
    let fields = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: abi_bytes },
        )
        .map_err(|_| corrupted())?
        .frame
        .fields()
        .to_vec();
    let (Some(header_fields), Some(trailing_fields)) = (fields.get(..22), fields.get(22..)) else {
        return Err(corrupted());
    };
    let common = decode_statement_common_context(expected_statement_form, header_fields)?;
    let view =
        match expected_statement_form {
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => {
                DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(decode_schnorr_mint_view(
                    expected_statement_form,
                    common,
                    trailing_fields,
                )?)
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => {
                DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(
                    decode_schnorr_mint_view(expected_statement_form, common, trailing_fields)?,
                )
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => {
                DeliveryStatementView::ChainedSchnorrBn254AssetMint(decode_schnorr_mint_view(
                    expected_statement_form,
                    common,
                    trailing_fields,
                )?)
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => {
                DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(decode_schnorr_mint_view(
                    expected_statement_form,
                    common,
                    trailing_fields,
                )?)
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => {
                DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(
                    decode_schnorr_transfer_view(expected_statement_form, common, trailing_fields)?,
                )
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => {
                DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(
                    decode_schnorr_transfer_view(expected_statement_form, common, trailing_fields)?,
                )
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => {
                DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(
                    decode_schnorr_transfer_view(expected_statement_form, common, trailing_fields)?,
                )
            }
            DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => {
                DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(
                    decode_schnorr_transfer_view(expected_statement_form, common, trailing_fields)?,
                )
            }
            DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
            | DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
            | DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
            | DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => {
                return Err(corrupted());
            }
        };
    let statement = DeliveryStatementProduct::try_new(DeliveryStatementConstructorParams {
        form_descriptor: expected_statement_form,
        view,
    })
    .map_err(|_| corrupted())?;
    let validated_view = statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: expected_statement_form,
        })
        .map_err(|_| corrupted())?;
    let (decoded_common, stmt_envelope) = match &validated_view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
            (&v.common, &v.new_envelope)
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
            (&v.common, &v.new_envelope)
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(_) => {
            return Err(corrupted());
        }
    };
    let stmt_interval = decoded_common
        .new_interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: decoded_common.new_interval.form_descriptor(),
        })
        .map_err(|_| corrupted())?
        .interval;
    if decoded_common.purpose != expected.purpose
        || &decoded_common.recipient_principal != expected.recipient
        || &decoded_common.target_entitlement != expected.entitlement
        || stmt_interval != expected.interval
        || stmt_envelope != expected.envelope
    {
        return Err(corrupted());
    }
    Ok(statement)
}
