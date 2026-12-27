//! Canonical Stage-1 `Base` `DeliveryStatementProduct` and `EnvelopePublicKeyProduct` `V1` test-frame encoders for [`super::mock`].

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    EncodeFrameParams, EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldValue,
    ICanonicalWordCodec,
};
use protocol_products::delivery_statements::{
    DeliveryStatementCommonContext, DeliveryStatementFormDescriptor, DeliveryStatementProduct,
    DeliveryStatementReceiptParams, DeliveryStatementView, DeliveryStatementsEncodingVersion,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    ENCODING_VERSION_TAG_BYTES, EntitlementId, EntitlementIdReceiptParams, EntitlementIdView,
    IntervalIndex, IntervalIndexReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams, PrincipalId, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeFormsEncodingVersion, EnvelopePublicKeyProduct, EnvelopePublicKeyProductReceiptParams,
    EnvelopePublicKeyView,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use super::mock::encode_test_envelope_v1_frame;

fn extract_test_principal_bytes(principal: &PrincipalId) -> Vec<u8> {
    match principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: principal.form_descriptor(),
        })
        .expect("valid test PrincipalId")
    {
        PrincipalIdView::EvmBytes20(v) => v.bytes.to_vec(),
        PrincipalIdView::ProtocolBytes64(v) => v.bytes.to_vec(),
    }
}

fn extract_test_entitlement_bytes(entitlement: &EntitlementId) -> Vec<u8> {
    match entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: entitlement.form_descriptor(),
        })
        .expect("valid test EntitlementId")
    {
        EntitlementIdView::EvmUint256(v) => v.bytes.to_vec(),
        EntitlementIdView::ProtocolBytes64(v) => v.bytes.to_vec(),
    }
}

fn extract_test_interval(interval: &IntervalIndex) -> u64 {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .expect("valid test IntervalIndex")
        .interval
}

fn encode_test_public_key_v1_frame(public_key: &EnvelopePublicKeyProduct) -> Vec<u8> {
    let form = public_key.form_descriptor();
    let view = public_key
        .decode_receipt(EnvelopePublicKeyProductReceiptParams {
            accepted_form: form,
        })
        .expect("valid test EnvelopePublicKeyProduct");
    let alg_code = form.envelope_algebra().wire_code();
    let (suite_id, pk1, pk2) = match view {
        EnvelopePublicKeyView::ElGamalBls12_381Recipient(v) => {
            Some((v.suite_id, v.pk1_g1.to_vec(), v.pk2_g2.to_vec()))
        }
        EnvelopePublicKeyView::ElGamalBn254Recipient(v) => {
            Some((v.suite_id, v.pk1_g1.to_vec(), v.pk2_g2.to_vec()))
        }
        EnvelopePublicKeyView::ModuleLweCat5Recipient(_)
        | EnvelopePublicKeyView::ModuleLweCat3Recipient(_)
        | EnvelopePublicKeyView::AlternativeDDualRecipient(_)
        | EnvelopePublicKeyView::MlKem1024PairwiseEphemeral(_)
        | EnvelopePublicKeyView::MlKem1024P384PairwiseEphemeral(_) => None,
    }
    .expect("test public key encoder only supports Stage-1 Base pairing forms");
    let suite_bytes = suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .expect("valid test CompatibilitySuiteId")
        .bytes;
    let schema = form.schema().expect("valid public key schema");
    let frame = FieldFrame::try_new(FieldFrameConstructorParams {
        fields: vec![
            FieldValue::Uint8(alg_code),
            FieldValue::Bytes64(suite_bytes),
            FieldValue::Bytes(pk1),
            FieldValue::Bytes(pk2),
        ],
    })
    .expect("valid public key FieldFrame");
    let abi_bytes = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .expect("valid public key ABI encode")
        .bytes;
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(abi_bytes.len()));
    out.push(EnvelopeFormsEncodingVersion::V1.wire_code());
    out.extend_from_slice(&abi_bytes);
    out
}

fn encode_test_statement_header_fields(
    form: DeliveryStatementFormDescriptor,
    common: &DeliveryStatementCommonContext,
) -> Vec<FieldValue> {
    let suite_bytes = common
        .suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .expect("valid test suite_id")
        .bytes;
    let param_digest_bytes = common
        .parameter_set_digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .expect("valid test parameter_set_digest")
        .bytes;
    let pq_anchor = match common
        .recipient_pq_key_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .expect("valid test InitialMlDsa87Anchor")
    {
        PqKeyCommitmentView::InitialAnchor(v) => Some(v),
        PqKeyCommitmentView::RotationGuarded(_) => None,
    }
    .expect("expected InitialAnchor");
    vec![
        FieldValue::Uint16(form.statement_version().wire_code()),
        FieldValue::Uint8(form.verifier_form().wire_code()),
        FieldValue::Uint8(form.credential_form().wire_code()),
        FieldValue::Uint8(form.identity_scope().wire_code()),
        FieldValue::Uint16(common.purpose.wire_code()),
        FieldValue::Bytes64(suite_bytes),
        FieldValue::Uint64(common.chain_id),
        FieldValue::Uint8(common.entitlement_contract.form_descriptor().wire_code()),
        FieldValue::Bytes(extract_test_principal_bytes(&common.entitlement_contract)),
        FieldValue::Uint8(common.asset_root.scheme_id().wire_code()),
        FieldValue::Bytes64(common.asset_root.to_bytes()),
        FieldValue::Bytes64(param_digest_bytes),
        FieldValue::Uint8(common.source_entitlement.form_descriptor().wire_code()),
        FieldValue::Bytes(extract_test_entitlement_bytes(&common.source_entitlement)),
        FieldValue::Bytes(extract_test_entitlement_bytes(&common.target_entitlement)),
        FieldValue::Uint64(extract_test_interval(&common.old_interval)),
        FieldValue::Uint64(extract_test_interval(&common.new_interval)),
        FieldValue::Bytes(extract_test_principal_bytes(&common.author_principal)),
        FieldValue::Bytes(extract_test_principal_bytes(&common.recipient_principal)),
        FieldValue::Uint16(pq_anchor.scheme_id.wire_code()),
        FieldValue::Bytes64(pq_anchor.commitment),
        FieldValue::Uint64(common.expiry_unix_seconds),
    ]
}

pub(crate) fn encode_test_statement_v1_frame(statement: &DeliveryStatementProduct) -> Vec<u8> {
    let form = statement.form_descriptor();
    let view = statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: form,
        })
        .expect("valid test DeliveryStatementProduct");
    let fields = match view {
        DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetMint(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(v) => {
            let mut fields = encode_test_statement_header_fields(form, &v.common);
            fields.push(FieldValue::Bytes(encode_test_public_key_v1_frame(
                &v.recipient_envelope_public_key,
            )));
            fields.push(FieldValue::Bytes(encode_test_envelope_v1_frame(
                &v.new_envelope,
            )));
            Some(fields)
        }
        DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(v)
        | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(v) => {
            let mut fields = encode_test_statement_header_fields(form, &v.common);
            fields.push(FieldValue::Bytes(encode_test_public_key_v1_frame(
                &v.author_envelope_public_key,
            )));
            fields.push(FieldValue::Bytes(encode_test_public_key_v1_frame(
                &v.recipient_envelope_public_key,
            )));
            fields.push(FieldValue::Bytes64(v.previous_envelope_digest));
            fields.push(FieldValue::Bytes(encode_test_envelope_v1_frame(
                &v.previous_envelope,
            )));
            fields.push(FieldValue::Bytes(encode_test_envelope_v1_frame(
                &v.new_envelope,
            )));
            Some(fields)
        }
        DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(_)
        | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(_)
        | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(_) => None,
    }
    .expect("test statement encoder only supports Stage-1 Base pairing forms");
    let schema = form.schema().expect("valid statement schema");
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("valid statement FieldFrame");
    let abi_bytes = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .expect("valid statement ABI encode")
        .bytes;
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(abi_bytes.len()));
    out.push(DeliveryStatementsEncodingVersion::V1.wire_code());
    out.extend_from_slice(&abi_bytes);
    out
}
