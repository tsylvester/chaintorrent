//! Reusable `test-support` builders for raw archive frames, event logs, and pure decode parameter structs in [`super`].

#![allow(clippy::expect_used)]

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
    ICanonicalWordCodec,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementProduct,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, ParameterSetDigestConstructorParamsOverrides,
    SettlementTierIdentifier, build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES, ElGamalBls12_381EnvelopeView,
    ElGamalBn254EnvelopeView, EnvelopeProduct, EnvelopeProductFormDescriptor,
    EnvelopeProductReceiptParams, EnvelopeView, build_envelope_product,
};
use protocol_products::key_commitment::SignatureSchemeId;

use crate::abi_bindings::BaseAbiFunctionKind;

use super::interface::{
    BaseArchiveEventKind, BaseArchiveRawEventLog, BaseArchiveRawTransactionFrame,
    EVM_LOG_TOPIC_BYTES, MAX_ARCHIVE_CALLDATA_BYTES, MAX_ARCHIVE_EVENT_DATA_BYTES,
};
use super::interface_async::{
    DecodeArchiveEnvelopeCalldataParams, DecodeArchiveEnvelopeLogParams,
    DecodePqRotationCalldataParams,
};
use super::mock_statement::encode_test_statement_v1_frame;

/// Default test `DeliveryVerifier` contract address (`[0xD1; 20]`).
pub const DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS: [u8; EVM_PRINCIPAL_ID_BYTES] =
    [0xD1_u8; EVM_PRINCIPAL_ID_BYTES];
/// Default test `Binding` / `IdentityAccount` contract address (`[0xB1; 20]`).
pub const DEFAULT_TEST_BINDING_CONTRACT_ADDRESS: [u8; EVM_PRINCIPAL_ID_BYTES] =
    [0xB1_u8; EVM_PRINCIPAL_ID_BYTES];
/// Default test `B_freeze` block number (`1_000_000`).
pub const DEFAULT_TEST_FREEZE_BLOCK_NUMBER: u64 = 1_000_000_u64;

pub(crate) fn encode_test_abi_frame(
    descriptors: Vec<FieldDescriptor>,
    fields: Vec<FieldValue>,
    max_encoded_bytes: usize,
) -> Vec<u8> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .expect("valid test FieldFrameSchema");
    let frame =
        FieldFrame::try_new(FieldFrameConstructorParams { fields }).expect("valid test FieldFrame");
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .expect("valid test EvmAbiCodec::encode_frame")
        .bytes
}

pub(crate) fn encode_test_envelope_v1_frame(envelope: &EnvelopeProduct) -> Vec<u8> {
    let form = envelope.form_descriptor();
    let view = envelope
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: form,
        })
        .expect("valid test EnvelopeProduct");
    let alg_code = form.envelope_algebra().wire_code();
    let fields = match view {
        EnvelopeView::BonehBoyenBls12_381AssetElGamal(v)
        | EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(v) => {
            Some(encode_bls12_envelope_fields(alg_code, v))
        }
        EnvelopeView::BonehBoyenBn254AssetElGamal(v)
        | EnvelopeView::BonehBoyenBn254EntitlementElGamal(v) => {
            Some(encode_bn254_envelope_fields(alg_code, v))
        }
        EnvelopeView::C12MpCat5AssetMlwe(_)
        | EnvelopeView::C12MpCat3AssetMlwe(_)
        | EnvelopeView::AlternativeDDualEntitlement(_)
        | EnvelopeView::MlKem1024PairwiseSecretSync(_)
        | EnvelopeView::MlKem1024P384PairwiseSecretSync(_) => None,
    }
    .expect("test envelope encoder only supports Stage-1 Base pairing forms");
    let schema = form.schema().expect("valid envelope schema");
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .expect("valid envelope FieldFrame");
    let abi_bytes = EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .expect("valid envelope ABI encode")
        .bytes;
    let mut out = Vec::with_capacity(ENCODING_VERSION_TAG_BYTES.saturating_add(abi_bytes.len()));
    out.push(1_u8);
    out.extend_from_slice(&abi_bytes);
    out
}

fn encode_bls12_envelope_fields(alg_code: u8, v: ElGamalBls12_381EnvelopeView) -> Vec<FieldValue> {
    let digest = v
        .parameter_set_digest
        .decode_receipt(
            protocol_products::deployment_identity::ParameterSetDigestReceiptParams {
                accepted_form: v.parameter_set_digest.form_descriptor(),
            },
        )
        .expect("valid parameter_set_digest")
        .bytes;
    vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Uint8(v.credential_form.wire_code()),
        FieldValue::Bytes64(digest),
        FieldValue::Bytes64(v.recipient_public_key_digest),
        FieldValue::Bytes(v.c1_g1.to_vec()),
        FieldValue::Bytes(v.c2_g1.to_vec()),
        FieldValue::Bytes(v.d1_g2.to_vec()),
        FieldValue::Bytes(v.d2_g2.to_vec()),
    ]
}

fn encode_bn254_envelope_fields(alg_code: u8, v: ElGamalBn254EnvelopeView) -> Vec<FieldValue> {
    let digest = v
        .parameter_set_digest
        .decode_receipt(
            protocol_products::deployment_identity::ParameterSetDigestReceiptParams {
                accepted_form: v.parameter_set_digest.form_descriptor(),
            },
        )
        .expect("valid parameter_set_digest")
        .bytes;
    vec![
        FieldValue::Uint8(alg_code),
        FieldValue::Uint8(v.credential_form.wire_code()),
        FieldValue::Bytes64(digest),
        FieldValue::Bytes64(v.recipient_public_key_digest),
        FieldValue::Bytes(v.c1_g1.to_vec()),
        FieldValue::Bytes(v.c2_g1.to_vec()),
        FieldValue::Bytes(v.d1_g2.to_vec()),
        FieldValue::Bytes(v.d2_g2.to_vec()),
    ]
}

pub(crate) fn build_default_bn254_envelope() -> EnvelopeProduct {
    build_envelope_product(
        protocol_products::envelope_and_pop_forms::EnvelopeProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
            view: Some(EnvelopeView::BonehBoyenBn254AssetElGamal(
                ElGamalBn254EnvelopeView {
                    credential_form: CredentialForm::BonehBoyenBn254Asset,
                    parameter_set_digest: build_parameter_set_digest(
                        ParameterSetDigestConstructorParamsOverrides::default(),
                    ),
                    recipient_public_key_digest: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
                    c1_g1: [0x31_u8; 64],
                    c2_g1: [0x32_u8; 64],
                    d1_g2: [0x33_u8; 128],
                    d2_g2: [0x34_u8; 128],
                },
            )),
        },
    )
}

/// Builds canonical `VerifyAndSettleDelivery` archive calldata bytes for a Stage-1 `Base` envelope and optional statement.
#[must_use]
pub fn build_valid_archive_envelope_calldata_bytes(
    deployment_id: [u8; BYTES64_IDENTIFIER_BYTES],
    entitlement_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    interval_index: u64,
    recipient_principal: [u8; EVM_PRINCIPAL_ID_BYTES],
    delivery_purpose: DeliveryPurpose,
    envelope: &EnvelopeProduct,
    statement: Option<&DeliveryStatementProduct>,
) -> Vec<u8> {
    let envelope_frame = encode_test_envelope_v1_frame(envelope);
    let statement_frame = statement
        .map(encode_test_statement_v1_frame)
        .unwrap_or_default();
    let abi_args = encode_test_abi_frame(
        vec![
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint256,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES,
            }),
            FieldDescriptor::Bool,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 0,
                max_bytes: MAX_ARCHIVE_CALLDATA_BYTES,
            }),
        ],
        vec![
            FieldValue::Bytes64(deployment_id),
            FieldValue::Uint256(entitlement_id),
            FieldValue::Uint64(interval_index),
            FieldValue::Bytes20(recipient_principal),
            FieldValue::Uint16(delivery_purpose.wire_code()),
            FieldValue::Uint8(envelope.form_descriptor().wire_code()),
            FieldValue::Bytes(envelope_frame),
            FieldValue::Bool(statement.is_some()),
            FieldValue::Bytes(statement_frame),
        ],
        MAX_ARCHIVE_CALLDATA_BYTES,
    );
    let mut calldata = Vec::with_capacity(4_usize.saturating_add(abi_args.len()));
    calldata.extend_from_slice(&BaseAbiFunctionKind::VerifyAndSettleDelivery.selector());
    calldata.extend_from_slice(&abi_args);
    calldata
}

/// Builds canonical `RotatePqKeyCommitment` archive calldata bytes.
#[must_use]
pub fn build_valid_pq_rotation_calldata_bytes(
    scheme_id: SignatureSchemeId,
    account_principal: [u8; EVM_PRINCIPAL_ID_BYTES],
    previous_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    new_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    explicit_rotation_nonce: u64,
    public_key: Vec<u8>,
    signature: Vec<u8>,
) -> Vec<u8> {
    let abi_args = encode_test_abi_frame(
        vec![
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes20,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_ARCHIVE_CALLDATA_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: MAX_ARCHIVE_CALLDATA_BYTES,
            }),
        ],
        vec![
            FieldValue::Uint16(scheme_id.wire_code()),
            FieldValue::Bytes20(account_principal),
            FieldValue::Bytes64(previous_commitment),
            FieldValue::Bytes64(new_commitment),
            FieldValue::Uint64(explicit_rotation_nonce),
            FieldValue::Bytes(public_key),
            FieldValue::Bytes(signature),
        ],
        MAX_ARCHIVE_CALLDATA_BYTES,
    );
    let mut calldata = Vec::with_capacity(4_usize.saturating_add(abi_args.len()));
    calldata.extend_from_slice(&BaseAbiFunctionKind::RotatePqKeyCommitment.selector());
    calldata.extend_from_slice(&abi_args);
    calldata
}

/// Optional field overrides for [`build_base_archive_raw_transaction_frame`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseArchiveRawTransactionFrameOverrides {
    /// Optional replacement `tx_hash`.
    pub tx_hash: Option<[u8; 32]>,
    /// Optional replacement `block_number`.
    pub block_number: Option<u64>,
    /// Optional replacement `block_hash`.
    pub block_hash: Option<[u8; 32]>,
    /// Optional replacement `to_address`.
    pub to_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `calldata_bytes`.
    pub calldata_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`BaseArchiveRawTransactionFrame`] carrying `VerifyAndSettleDelivery` calldata by default.
#[must_use]
pub fn build_base_archive_raw_transaction_frame(
    overrides: BaseArchiveRawTransactionFrameOverrides,
) -> BaseArchiveRawTransactionFrame {
    let calldata_bytes = overrides.calldata_bytes.unwrap_or_else(|| {
        let env = build_default_bn254_envelope();
        build_valid_archive_envelope_calldata_bytes(
            [0x11_u8; BYTES64_IDENTIFIER_BYTES],
            [0x22_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
            0_u64,
            [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
            DeliveryPurpose::Mint,
            &env,
            None,
        )
    });
    BaseArchiveRawTransactionFrame {
        tx_hash: overrides.tx_hash.unwrap_or([0xA1_u8; 32]),
        block_number: overrides
            .block_number
            .unwrap_or(DEFAULT_TEST_FREEZE_BLOCK_NUMBER),
        block_hash: overrides.block_hash.unwrap_or([0xB2_u8; 32]),
        to_address: overrides
            .to_address
            .unwrap_or(DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS),
        calldata_bytes,
    }
}

/// Builds canonical `DeliveryEnvelopeRecorded` archive event log `topics` and `data_bytes`.
#[must_use]
pub fn build_valid_archive_envelope_log_parts(
    deployment_id: [u8; BYTES64_IDENTIFIER_BYTES],
    entitlement_id: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    interval_index: u64,
    recipient_principal: [u8; EVM_PRINCIPAL_ID_BYTES],
    delivery_purpose: DeliveryPurpose,
    envelope: &EnvelopeProduct,
) -> (Vec<[u8; EVM_LOG_TOPIC_BYTES]>, Vec<u8>) {
    let mut recipient_topic = [0_u8; EVM_LOG_TOPIC_BYTES];
    recipient_topic[12..32].copy_from_slice(&recipient_principal);
    let topics = vec![
        BaseArchiveEventKind::DeliveryEnvelopeRecorded.topic_zero(),
        recipient_topic,
        entitlement_id,
    ];
    let env_frame = encode_test_envelope_v1_frame(envelope);
    let data_bytes = encode_test_abi_frame(
        vec![
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint16,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: 1,
                max_bytes: BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES,
            }),
        ],
        vec![
            FieldValue::Bytes64(deployment_id),
            FieldValue::Uint64(interval_index),
            FieldValue::Uint16(delivery_purpose.wire_code()),
            FieldValue::Uint8(envelope.form_descriptor().wire_code()),
            FieldValue::Bytes(env_frame),
        ],
        MAX_ARCHIVE_EVENT_DATA_BYTES,
    );
    (topics, data_bytes)
}

/// Optional field overrides for [`build_base_archive_raw_event_log`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseArchiveRawEventLogOverrides {
    /// Optional replacement `tx_hash`.
    pub tx_hash: Option<[u8; 32]>,
    /// Optional replacement `block_number`.
    pub block_number: Option<u64>,
    /// Optional replacement `block_hash`.
    pub block_hash: Option<[u8; 32]>,
    /// Optional replacement `log_index`.
    pub log_index: Option<u64>,
    /// Optional replacement `emitter_address`.
    pub emitter_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `topics`.
    pub topics: Option<Vec<[u8; EVM_LOG_TOPIC_BYTES]>>,
    /// Optional replacement `data_bytes`.
    pub data_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`BaseArchiveRawEventLog`] for `DeliveryEnvelopeRecorded`.
#[must_use]
pub fn build_base_archive_raw_event_log(
    overrides: BaseArchiveRawEventLogOverrides,
) -> BaseArchiveRawEventLog {
    let (default_topics, default_data) = build_valid_archive_envelope_log_parts(
        [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        [0x22_u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
        0_u64,
        [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
        DeliveryPurpose::Mint,
        &build_default_bn254_envelope(),
    );
    BaseArchiveRawEventLog {
        tx_hash: overrides.tx_hash.unwrap_or([0xA1_u8; 32]),
        block_number: overrides
            .block_number
            .unwrap_or(DEFAULT_TEST_FREEZE_BLOCK_NUMBER),
        block_hash: overrides.block_hash.unwrap_or([0xB2_u8; 32]),
        log_index: overrides.log_index.unwrap_or(0_u64),
        emitter_address: overrides
            .emitter_address
            .unwrap_or(DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS),
        topics: overrides.topics.unwrap_or(default_topics),
        data_bytes: overrides.data_bytes.unwrap_or(default_data),
    }
}

/// Optional field overrides for [`build_decode_archive_envelope_calldata_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeArchiveEnvelopeCalldataParamsOverrides {
    /// Optional replacement `expected_delivery_verifier_address`.
    pub expected_delivery_verifier_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `expected_envelope_form`.
    pub expected_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `expected_statement_form`.
    pub expected_statement_form: Option<Option<DeliveryStatementFormDescriptor>>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `max_calldata_bytes`.
    pub max_calldata_bytes: Option<usize>,
}

/// Builds a valid [`DecodeArchiveEnvelopeCalldataParams`].
#[must_use]
pub fn build_decode_archive_envelope_calldata_params(
    overrides: DecodeArchiveEnvelopeCalldataParamsOverrides,
) -> DecodeArchiveEnvelopeCalldataParams {
    DecodeArchiveEnvelopeCalldataParams {
        expected_delivery_verifier_address: overrides
            .expected_delivery_verifier_address
            .unwrap_or(DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS),
        expected_envelope_form: overrides
            .expected_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
        expected_statement_form: overrides.expected_statement_form.unwrap_or(None),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        max_calldata_bytes: overrides
            .max_calldata_bytes
            .unwrap_or(MAX_ARCHIVE_CALLDATA_BYTES),
    }
}

/// Optional field overrides for [`build_decode_archive_envelope_log_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodeArchiveEnvelopeLogParamsOverrides {
    /// Optional replacement `expected_emitter_address`.
    pub expected_emitter_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `expected_envelope_form`.
    pub expected_envelope_form: Option<EnvelopeProductFormDescriptor>,
    /// Optional replacement `settlement_tier`.
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `max_event_data_bytes`.
    pub max_event_data_bytes: Option<usize>,
}

/// Builds a valid [`DecodeArchiveEnvelopeLogParams`].
#[must_use]
pub fn build_decode_archive_envelope_log_params(
    overrides: DecodeArchiveEnvelopeLogParamsOverrides,
) -> DecodeArchiveEnvelopeLogParams {
    DecodeArchiveEnvelopeLogParams {
        expected_emitter_address: overrides
            .expected_emitter_address
            .unwrap_or(DEFAULT_TEST_DELIVERY_VERIFIER_ADDRESS),
        expected_envelope_form: overrides
            .expected_envelope_form
            .unwrap_or(EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        max_event_data_bytes: overrides
            .max_event_data_bytes
            .unwrap_or(MAX_ARCHIVE_EVENT_DATA_BYTES),
    }
}

/// Optional field overrides for [`build_decode_pq_rotation_calldata_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DecodePqRotationCalldataParamsOverrides {
    /// Optional replacement `expected_binding_contract_address`.
    pub expected_binding_contract_address: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `max_calldata_bytes`.
    pub max_calldata_bytes: Option<usize>,
}

/// Builds a valid [`DecodePqRotationCalldataParams`].
#[must_use]
pub fn build_decode_pq_rotation_calldata_params(
    overrides: DecodePqRotationCalldataParamsOverrides,
) -> DecodePqRotationCalldataParams {
    DecodePqRotationCalldataParams {
        expected_binding_contract_address: overrides
            .expected_binding_contract_address
            .unwrap_or(DEFAULT_TEST_BINDING_CONTRACT_ADDRESS),
        max_calldata_bytes: overrides
            .max_calldata_bytes
            .unwrap_or(MAX_ARCHIVE_CALLDATA_BYTES),
    }
}
