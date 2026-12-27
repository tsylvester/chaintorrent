//! Pure deterministic `E_n` credential envelope calldata and event-log decoders for [`super`] (`CD-04`, `CR-04@v3`, `XA-01@v2`).

use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, DecodeFrameParams, DecodeFramePayload, FieldDescriptor, FieldFrameSchema,
    FieldFrameSchemaConstructorParams, FieldValue, ICanonicalWordCodec,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{DeliveryPurpose, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, DeploymentIdView,
    ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor,
    EntitlementIdReceiptParams, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    IntervalIndexFormDescriptor, IntervalIndexReceiptParams, IntervalIndexView, ParameterSetDigest,
    ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES, ElGamalBls12_381EnvelopeView,
    ElGamalBn254EnvelopeView, EnvelopeAlgebraIdentifier, EnvelopeProduct,
    EnvelopeProductConstructorParams, EnvelopeProductFormDescriptor, EnvelopeProductReceiptParams,
    EnvelopeView,
};

use crate::abi_bindings::{BaseAbiFunctionKind, EVM_FUNCTION_SELECTOR_BYTES};
use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};

use super::decode_statement::{
    StageOneStatementExpectation, decode_and_verify_stage_one_statement_frame,
};
use super::interface::{
    BaseArchiveEnvelopeSourceKind, BaseArchiveEventKind, BaseArchiveRawEventLog,
    BaseArchiveRawTransactionFrame, MAX_ARCHIVE_CALLDATA_BYTES, MAX_ARCHIVE_EVENT_DATA_BYTES,
    MAX_ARCHIVE_EVENT_TOPICS, RecoveredArchiveEnvelope,
};
use super::interface_async::{
    DecodeArchiveEnvelopeCalldataParams, DecodeArchiveEnvelopeLogParams,
    DecodeArchiveEnvelopeReturn,
};

pub(super) const fn is_stage_one_base_envelope_form(form: EnvelopeProductFormDescriptor) -> bool {
    matches!(
        form.envelope_algebra(),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 | EnvelopeAlgebraIdentifier::ElGamalBn254
    ) && matches!(
        form,
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal
            | EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal
    )
}

pub(super) fn decode_evm_fields(
    descriptors: Vec<FieldDescriptor>,
    max_encoded_bytes: usize,
    raw: &[u8],
) -> Result<Vec<FieldValue>, Box<BaseChainErrorDetail>> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(|_| {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    })?;
    EvmAbiCodec::new(EvmAbiCodecConstructorParams)
        .decode_frame(
            DecodeFrameParams { schema },
            DecodeFramePayload { bytes: raw },
        )
        .map(|decoded| decoded.frame.fields().to_vec())
        .map_err(|_| {
            Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })
        })
}

pub(super) fn copy_fixed<const N: usize>(
    slice: &[u8],
) -> Result<[u8; N], Box<BaseChainErrorDetail>> {
    slice.try_into().map_err(|_| {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    })
}

pub(super) fn decode_stage_one_envelope_frame(
    expected_form: EnvelopeProductFormDescriptor,
    raw_v1_bytes: &[u8],
) -> Result<EnvelopeProduct, Box<BaseChainErrorDetail>> {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let Some((&version_byte, abi_bytes)) = raw_v1_bytes.split_first() else {
        return Err(corrupted());
    };
    if version_byte != 1_u8 || raw_v1_bytes.len() <= ENCODING_VERSION_TAG_BYTES {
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
    if fields.len() != 8 {
        return Err(corrupted());
    }
    let (
        FieldValue::Uint8(alg_code),
        FieldValue::Uint8(cf_code),
        FieldValue::Bytes64(param_digest_bytes),
        FieldValue::Bytes64(recip_pk_digest),
        FieldValue::Bytes(c1),
        FieldValue::Bytes(c2),
        FieldValue::Bytes(d1),
        FieldValue::Bytes(d2),
    ) = (
        &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &fields[6],
        &fields[7],
    )
    else {
        return Err(corrupted());
    };
    if *alg_code != expected_form.envelope_algebra().wire_code() {
        return Err(corrupted());
    }
    let credential_form = CredentialForm::try_from_wire_code(*cf_code).map_err(|_| corrupted())?;
    let parameter_set_digest = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView {
            bytes: *param_digest_bytes,
        },
    })
    .map_err(|_| corrupted())?;
    let view = match expected_form {
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            EnvelopeView::BonehBoyenBls12_381AssetElGamal(ElGamalBls12_381EnvelopeView {
                credential_form,
                parameter_set_digest,
                recipient_public_key_digest: *recip_pk_digest,
                c1_g1: copy_fixed(c1)?,
                c2_g1: copy_fixed(c2)?,
                d1_g2: copy_fixed(d1)?,
                d2_g2: copy_fixed(d2)?,
            })
        }
        EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            EnvelopeView::BonehBoyenBls12_381EntitlementElGamal(ElGamalBls12_381EnvelopeView {
                credential_form,
                parameter_set_digest,
                recipient_public_key_digest: *recip_pk_digest,
                c1_g1: copy_fixed(c1)?,
                c2_g1: copy_fixed(c2)?,
                d1_g2: copy_fixed(d1)?,
                d2_g2: copy_fixed(d2)?,
            })
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal => {
            EnvelopeView::BonehBoyenBn254AssetElGamal(ElGamalBn254EnvelopeView {
                credential_form,
                parameter_set_digest,
                recipient_public_key_digest: *recip_pk_digest,
                c1_g1: copy_fixed(c1)?,
                c2_g1: copy_fixed(c2)?,
                d1_g2: copy_fixed(d1)?,
                d2_g2: copy_fixed(d2)?,
            })
        }
        EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            EnvelopeView::BonehBoyenBn254EntitlementElGamal(ElGamalBn254EnvelopeView {
                credential_form,
                parameter_set_digest,
                recipient_public_key_digest: *recip_pk_digest,
                c1_g1: copy_fixed(c1)?,
                c2_g1: copy_fixed(c2)?,
                d1_g2: copy_fixed(d1)?,
                d2_g2: copy_fixed(d2)?,
            })
        }
        EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe
        | EnvelopeProductFormDescriptor::AlternativeDDualEntitlement
        | EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
        | EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync
        | EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe => return Err(corrupted()),
    };
    let product = EnvelopeProduct::try_new(EnvelopeProductConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(|_| corrupted())?;
    let _validated = product
        .decode_receipt(EnvelopeProductReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(|_| corrupted())?;
    Ok(product)
}

fn validate_common_identities(
    dep_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    ent_bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES],
    interval_val: u64,
    recip_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
) -> Result<(DeploymentId, EntitlementId, IntervalIndex, PrincipalId), Box<BaseChainErrorDetail>> {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes: dep_bytes },
    })
    .map_err(|_| corrupted())?;
    let _ = deployment_id
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .map_err(|_| corrupted())?;
    let entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::EvmUint256,
        view: EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes: ent_bytes }),
    })
    .map_err(|_| corrupted())?;
    let _ = entitlement_id
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: EntitlementIdFormDescriptor::EvmUint256,
        })
        .map_err(|_| corrupted())?;
    let interval_index = IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor: IntervalIndexFormDescriptor::UnconstrainedU64,
        view: IntervalIndexView {
            interval: interval_val,
        },
    })
    .map_err(|_| corrupted())?;
    let _ = interval_index
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: IntervalIndexFormDescriptor::UnconstrainedU64,
        })
        .map_err(|_| corrupted())?;
    let recipient_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: recip_bytes }),
    })
    .map_err(|_| corrupted())?;
    let _ = recipient_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .map_err(|_| corrupted())?;
    Ok((
        deployment_id,
        entitlement_id,
        interval_index,
        recipient_principal,
    ))
}

/// Decodes and validates an `E_n` credential envelope from historical `Base` `VerifyAndSettleDelivery` transaction calldata (`CD-04`, `CR-04@v3`, `XA-01@v2`).
pub fn decode_archive_envelope_from_calldata(
    params: DecodeArchiveEnvelopeCalldataParams,
    raw_frame: &BaseArchiveRawTransactionFrame,
) -> DecodeArchiveEnvelopeReturn {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    if params.max_calldata_bytes < EVM_FUNCTION_SELECTOR_BYTES
        || params.max_calldata_bytes > MAX_ARCHIVE_CALLDATA_BYTES
        || raw_frame.calldata_bytes.len() > params.max_calldata_bytes
        || !is_stage_one_base_envelope_form(params.expected_envelope_form)
    {
        return Err(corrupted());
    }
    if raw_frame.to_address == [0_u8; EVM_PRINCIPAL_ID_BYTES]
        || raw_frame.to_address != params.expected_delivery_verifier_address
        || raw_frame.calldata_bytes.len() < EVM_FUNCTION_SELECTOR_BYTES
        || raw_frame.calldata_bytes[..EVM_FUNCTION_SELECTOR_BYTES]
            != BaseAbiFunctionKind::VerifyAndSettleDelivery.selector()
    {
        return Err(corrupted());
    }
    let abi_body = &raw_frame.calldata_bytes[EVM_FUNCTION_SELECTOR_BYTES..];
    let fields = decode_evm_fields(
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
        params.max_calldata_bytes,
        abi_body,
    )?;
    let (
        FieldValue::Bytes64(dep_bytes),
        FieldValue::Uint256(ent_bytes),
        FieldValue::Uint64(interval_val),
        FieldValue::Bytes20(recip_bytes),
        FieldValue::Uint16(purpose_code),
        FieldValue::Uint8(env_form_code),
        FieldValue::Bytes(env_frame_bytes),
        FieldValue::Bool(has_statement),
        FieldValue::Bytes(stmt_frame_bytes),
    ) = (
        &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5], &fields[6],
        &fields[7], &fields[8],
    )
    else {
        return Err(corrupted());
    };
    let delivery_purpose =
        DeliveryPurpose::try_from_wire_code(*purpose_code).map_err(|_| corrupted())?;
    let declared_form = EnvelopeProductFormDescriptor::try_from_wire_code(*env_form_code)
        .map_err(|_| corrupted())?;
    if declared_form != params.expected_envelope_form {
        return Err(corrupted());
    }
    let (deployment_id, entitlement_id, interval_index, recipient_principal) =
        validate_common_identities(*dep_bytes, *ent_bytes, *interval_val, *recip_bytes)?;
    let envelope = decode_stage_one_envelope_frame(params.expected_envelope_form, env_frame_bytes)?;
    let statement = if let Some(expected_stmt_form) = params.expected_statement_form {
        if !*has_statement || stmt_frame_bytes.is_empty() {
            return Err(corrupted());
        }
        Some(decode_and_verify_stage_one_statement_frame(
            StageOneStatementExpectation {
                statement_form: expected_stmt_form,
                envelope_form: params.expected_envelope_form,
                purpose: delivery_purpose,
                recipient: &recipient_principal,
                entitlement: &entitlement_id,
                interval: *interval_val,
                envelope: &envelope,
            },
            stmt_frame_bytes,
        )?)
    } else {
        None
    };
    Ok(RecoveredArchiveEnvelope {
        source_kind: BaseArchiveEnvelopeSourceKind::TransactionCalldata,
        tx_hash: raw_frame.tx_hash,
        block_number: raw_frame.block_number,
        settlement_tier: params.settlement_tier,
        deployment_id,
        entitlement_id,
        interval_index,
        recipient_principal,
        delivery_purpose,
        envelope_form: params.expected_envelope_form,
        envelope,
        statement,
    })
}

/// Decodes and validates an `E_n` credential envelope from a historical `Base` `DeliveryEnvelopeRecorded` event log (`CD-04`, `CR-04@v3`, `XA-01@v2`).
pub fn decode_archive_envelope_from_log(
    params: DecodeArchiveEnvelopeLogParams,
    raw_log: &BaseArchiveRawEventLog,
) -> DecodeArchiveEnvelopeReturn {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let missing_event = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
        })
    };
    if params.max_event_data_bytes == 0
        || params.max_event_data_bytes > MAX_ARCHIVE_EVENT_DATA_BYTES
        || raw_log.data_bytes.len() > params.max_event_data_bytes
        || !is_stage_one_base_envelope_form(params.expected_envelope_form)
    {
        return Err(corrupted());
    }
    if raw_log.topics.is_empty()
        || raw_log.topics.len() > MAX_ARCHIVE_EVENT_TOPICS
        || raw_log.emitter_address == [0_u8; EVM_PRINCIPAL_ID_BYTES]
        || raw_log.emitter_address != params.expected_emitter_address
        || raw_log.topics[0] != BaseArchiveEventKind::DeliveryEnvelopeRecorded.topic_zero()
    {
        return Err(missing_event());
    }
    if raw_log.topics.len() < 3 {
        return Err(corrupted());
    }
    let recipient_topic = raw_log.topics[1];
    if recipient_topic[..12] != [0_u8; 12] {
        return Err(corrupted());
    }
    let recip_bytes: [u8; EVM_PRINCIPAL_ID_BYTES] = copy_fixed(&recipient_topic[12..32])?;
    let ent_bytes: [u8; EVM_UINT256_ENTITLEMENT_ID_BYTES] = raw_log.topics[2];
    let fields = decode_evm_fields(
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
        params.max_event_data_bytes,
        &raw_log.data_bytes,
    )?;
    let (
        FieldValue::Bytes64(dep_bytes),
        FieldValue::Uint64(interval_val),
        FieldValue::Uint16(purpose_code),
        FieldValue::Uint8(env_form_code),
        FieldValue::Bytes(env_frame_bytes),
    ) = (&fields[0], &fields[1], &fields[2], &fields[3], &fields[4])
    else {
        return Err(corrupted());
    };
    let delivery_purpose =
        DeliveryPurpose::try_from_wire_code(*purpose_code).map_err(|_| corrupted())?;
    let declared_form = EnvelopeProductFormDescriptor::try_from_wire_code(*env_form_code)
        .map_err(|_| corrupted())?;
    if declared_form != params.expected_envelope_form {
        return Err(corrupted());
    }
    let (deployment_id, entitlement_id, interval_index, recipient_principal) =
        validate_common_identities(*dep_bytes, ent_bytes, *interval_val, recip_bytes)?;
    let envelope = decode_stage_one_envelope_frame(params.expected_envelope_form, env_frame_bytes)?;
    Ok(RecoveredArchiveEnvelope {
        source_kind: BaseArchiveEnvelopeSourceKind::EventLog,
        tx_hash: raw_log.tx_hash,
        block_number: raw_log.block_number,
        settlement_tier: params.settlement_tier,
        deployment_id,
        entitlement_id,
        interval_index,
        recipient_principal,
        delivery_purpose,
        envelope_form: params.expected_envelope_form,
        envelope,
        statement: None,
    })
}

impl RecoveredArchiveEnvelope {
    /// Archive record source kind (`TransactionCalldata` or `EventLog`).
    #[must_use]
    pub const fn source_kind(&self) -> BaseArchiveEnvelopeSourceKind {
        self.source_kind
    }

    /// `32`-byte Ethereum transaction hash.
    #[must_use]
    pub const fn tx_hash(&self) -> &[u8; 32] {
        &self.tx_hash
    }

    /// Historical block number containing the recovered envelope.
    #[must_use]
    pub const fn block_number(&self) -> u64 {
        self.block_number
    }

    /// Observed settlement finality tier.
    #[must_use]
    pub const fn settlement_tier(&self) -> SettlementTierIdentifier {
        self.settlement_tier
    }

    /// Validated `DeploymentId`.
    #[must_use]
    pub const fn deployment_id(&self) -> &DeploymentId {
        &self.deployment_id
    }

    /// Validated `EvmUint256` `EntitlementId`.
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }

    /// Validated delivery `IntervalIndex`.
    #[must_use]
    pub const fn interval_index(&self) -> &IntervalIndex {
        &self.interval_index
    }

    /// Validated `EvmBytes20` recipient `PrincipalId`.
    #[must_use]
    pub const fn recipient_principal(&self) -> &PrincipalId {
        &self.recipient_principal
    }

    /// Validated `DeliveryPurpose`.
    #[must_use]
    pub const fn delivery_purpose(&self) -> DeliveryPurpose {
        self.delivery_purpose
    }

    /// Validated Stage-1 `Base` pairing-algebra `EnvelopeProductFormDescriptor`.
    #[must_use]
    pub const fn envelope_form(&self) -> EnvelopeProductFormDescriptor {
        self.envelope_form
    }

    /// Validated `EnvelopeProduct`.
    #[must_use]
    pub const fn envelope(&self) -> &EnvelopeProduct {
        &self.envelope
    }

    /// Optional validated `DeliveryStatementProduct`.
    #[must_use]
    pub const fn statement(&self) -> Option<&DeliveryStatementProduct> {
        self.statement.as_ref()
    }
}
