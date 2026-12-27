//! Four-slot asynchronous `Base` archive envelope recovery and `ML-DSA-87` rotation calldata verification for [`super`] (`CD-04`, `CR-03@v4`, `CR-04@v3`, `LC-01`, `X33@v2`, `XA-01@v2`).

use std::num::NonZeroU8;

use envelope_port::acceptance::{
    EnvelopeAcceptanceParams, EnvelopeAcceptancePayload, accept_envelope,
};
use envelope_port::call::{EnvelopeCallInvocation, EnvelopeCallParams, call_envelope};
use protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};
use serde_json::Value;
use signature_port::acceptance::{
    SignatureAcceptanceParams, SignatureAcceptancePayload, SignatureInputForms,
    SignatureProtocolFormBinding, SignatureVerifyInputForms, accept_signature_forms,
};
use signature_port::call::{
    SignatureCallInput, SignatureCallOutput, SignatureCallParams, SignatureCallPayload,
    call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, ExactNonEmptyDomainContextBoundsParams, NonEmptyDomainContextBounds,
    SignatureCollaboratorSet, SignatureContextPolicy, SignatureContextPolicyBounds,
    SignatureIdentifier, SignatureKeyUsageIsolation, SignatureLayerRole,
    SignatureMessageConstructorParams, SignatureMessageFormDescriptor, SignatureMessageProduct,
    SignatureMessageView, SignatureOperationKind, SignatureReplayBinding, SignatureStagePlanParams,
    SignatureStagePlanParamsFromTypedParams, SignatureVerificationFormDescriptor,
    SignatureVerificationReceiptParams, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
    VerifyingKeyProduct, VerifyingKeyView,
};
use signature_port::port::SignatureVerifyInput;

use crate::error::{BaseArchiveRecoveryReason, BaseChainErrorDetail};
use crate::rpc_transport::execute_base_json_rpc;

use super::decode_envelope::{
    decode_archive_envelope_from_calldata, decode_archive_envelope_from_log,
};
use super::decode_rotation::decode_pq_rotation_calldata;
use super::interface::{
    ARCHIVE_HEX_PREFIX, BaseArchiveEnvelopeSourceKind, BaseArchiveRawEventLog,
    BaseArchiveRawTransactionFrame, EVM_LOG_TOPIC_BYTES, MAX_ARCHIVE_EVENT_TOPICS,
    MAX_ARCHIVE_LOGS_PER_RECOVERY, PQ_ROTATION_DOMAIN_CONTEXT, VerifiedPqRotationRecord,
};
use super::interface_async::{
    BaseArchiveEnvelopeRecoveryDeps, BaseArchiveEnvelopeRecoveryParams,
    BaseArchiveEnvelopeRecoveryPayload, BasePqRotationVerifyDeps, BasePqRotationVerifyParams,
    BasePqRotationVerifyPayload, DecodeArchiveEnvelopeCalldataParams,
    DecodeArchiveEnvelopeLogParams, DecodePqRotationCalldataParams, RecoverArchiveEnvelopeFuture,
    VerifyPqRotationFuture,
};

fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn decode_prefixed_hex_bytes(
    hex_str: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<BaseChainErrorDetail>> {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let Some(stripped) = hex_str.strip_prefix(ARCHIVE_HEX_PREFIX) else {
        return Err(corrupted());
    };
    if stripped.len() % 2 != 0 {
        return Err(corrupted());
    }
    let byte_len = stripped.len() / 2;
    if byte_len > max_bytes {
        return Err(corrupted());
    }
    let mut out = Vec::with_capacity(byte_len);
    let raw = stripped.as_bytes();
    let mut index = 0_usize;
    while index < raw.len() {
        let hi = decode_hex_nibble(raw[index]).ok_or_else(corrupted)?;
        let next = index.checked_add(1).ok_or_else(corrupted)?;
        let lo = decode_hex_nibble(raw[next]).ok_or_else(corrupted)?;
        out.push((hi << 4) | lo);
        index = index.checked_add(2).ok_or_else(corrupted)?;
    }
    Ok(out)
}

fn decode_prefixed_fixed_hex<const N: usize>(
    hex_str: &str,
) -> Result<[u8; N], Box<BaseChainErrorDetail>> {
    let bytes = decode_prefixed_hex_bytes(hex_str, N)?;
    bytes.try_into().map_err(|_| {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    })
}

fn decode_prefixed_hex_u64(hex_str: &str) -> Result<u64, Box<BaseChainErrorDetail>> {
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let Some(stripped) = hex_str.strip_prefix(ARCHIVE_HEX_PREFIX) else {
        return Err(corrupted());
    };
    if stripped.is_empty() || stripped.len() > 16 {
        return Err(corrupted());
    }
    u64::from_str_radix(stripped, 16).map_err(|_| corrupted())
}

fn parse_tx_frame_from_json(
    result: &Value,
    max_payload_bytes: usize,
) -> Result<BaseArchiveRawTransactionFrame, Box<BaseChainErrorDetail>> {
    if result.is_null() {
        return Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
        }));
    }
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let obj = result.as_object().ok_or_else(corrupted)?;
    let tx_hash_str = obj
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let block_num_str = obj
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let block_hash_str = obj
        .get("blockHash")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let to_str = obj
        .get("to")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let input_str = obj
        .get("input")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    Ok(BaseArchiveRawTransactionFrame {
        tx_hash: decode_prefixed_fixed_hex::<32>(tx_hash_str)?,
        block_number: decode_prefixed_hex_u64(block_num_str)?,
        block_hash: decode_prefixed_fixed_hex::<32>(block_hash_str)?,
        to_address: decode_prefixed_fixed_hex::<EVM_PRINCIPAL_ID_BYTES>(to_str)?,
        calldata_bytes: decode_prefixed_hex_bytes(input_str, max_payload_bytes)?,
    })
}

fn parse_first_event_log_from_json(
    result: &Value,
    max_payload_bytes: usize,
) -> Result<BaseArchiveRawEventLog, Box<BaseChainErrorDetail>> {
    if result.is_null() {
        return Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
        }));
    }
    let corrupted = || {
        Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
        })
    };
    let arr = result.as_array().ok_or_else(corrupted)?;
    if arr.is_empty() {
        return Err(Box::new(BaseChainErrorDetail::ArchiveRecovery {
            reason: BaseArchiveRecoveryReason::EnvelopeEventMissing,
        }));
    }
    if arr.len() > MAX_ARCHIVE_LOGS_PER_RECOVERY {
        return Err(corrupted());
    }
    let obj = arr[0].as_object().ok_or_else(corrupted)?;
    let tx_hash_str = obj
        .get("transactionHash")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let block_num_str = obj
        .get("blockNumber")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let block_hash_str = obj
        .get("blockHash")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let log_index_str = obj
        .get("logIndex")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let address_str = obj
        .get("address")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let data_str = obj
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(corrupted)?;
    let topics_arr = obj
        .get("topics")
        .and_then(Value::as_array)
        .ok_or_else(corrupted)?;
    if topics_arr.len() > MAX_ARCHIVE_EVENT_TOPICS {
        return Err(corrupted());
    }
    let mut topics = Vec::with_capacity(topics_arr.len());
    for topic_val in topics_arr {
        let topic_str = topic_val.as_str().ok_or_else(corrupted)?;
        topics.push(decode_prefixed_fixed_hex::<EVM_LOG_TOPIC_BYTES>(topic_str)?);
    }
    Ok(BaseArchiveRawEventLog {
        tx_hash: decode_prefixed_fixed_hex::<32>(tx_hash_str)?,
        block_number: decode_prefixed_hex_u64(block_num_str)?,
        block_hash: decode_prefixed_fixed_hex::<32>(block_hash_str)?,
        log_index: decode_prefixed_hex_u64(log_index_str)?,
        emitter_address: decode_prefixed_fixed_hex::<EVM_PRINCIPAL_ID_BYTES>(address_str)?,
        topics,
        data_bytes: decode_prefixed_hex_bytes(data_str, max_payload_bytes)?,
    })
}

/// Recovers a validated Stage-1 `Base` `E_n` credential envelope from historical archive RPC transaction calldata or event logs (`CD-04`, `CR-04@v3`, `XA-01@v2`).
pub fn recover_archive_envelope<'a>(
    deps: &'a BaseArchiveEnvelopeRecoveryDeps,
    params: BaseArchiveEnvelopeRecoveryParams,
    payload: BaseArchiveEnvelopeRecoveryPayload,
) -> RecoverArchiveEnvelopeFuture<'a> {
    Box::pin(async move {
        let _custody_guard = payload.single_use_custody_guard;
        let rpc_response =
            execute_base_json_rpc(&deps.rpc_deps, params.rpc_params, payload.rpc_payload).await?;
        let recovered = match params.source_kind {
            BaseArchiveEnvelopeSourceKind::TransactionCalldata => {
                let raw_frame =
                    parse_tx_frame_from_json(rpc_response.result_json(), params.max_payload_bytes)?;
                decode_archive_envelope_from_calldata(
                    DecodeArchiveEnvelopeCalldataParams {
                        expected_delivery_verifier_address: params.expected_contract_address,
                        expected_envelope_form: params.expected_envelope_form,
                        expected_statement_form: params.expected_statement_form,
                        settlement_tier: params.settlement_tier,
                        max_calldata_bytes: params.max_payload_bytes,
                    },
                    &raw_frame,
                )?
            }
            BaseArchiveEnvelopeSourceKind::EventLog => {
                let raw_log = parse_first_event_log_from_json(
                    rpc_response.result_json(),
                    params.max_payload_bytes,
                )?;
                decode_archive_envelope_from_log(
                    DecodeArchiveEnvelopeLogParams {
                        expected_emitter_address: params.expected_contract_address,
                        expected_envelope_form: params.expected_envelope_form,
                        settlement_tier: params.settlement_tier,
                        max_event_data_bytes: params.max_payload_bytes,
                    },
                    &raw_log,
                )?
            }
        };

        if let (Some(declaration), Some(plan_params)) = (
            params.envelope_member_declaration,
            params.envelope_plan_params,
        ) && let Some(call_template) = payload.envelope_call_template
        {
            if let EnvelopeCallInvocation::Fresh(ref input) = call_template.invocation {
                let input_forms = input.input_forms();
                accept_envelope(
                    &deps.envelope_acceptance_deps,
                    EnvelopeAcceptanceParams {
                        declaration: declaration.clone(),
                        plan_params,
                    },
                    EnvelopeAcceptancePayload { input_forms },
                )
                .map_err(|_| {
                    Box::new(BaseChainErrorDetail::ArchiveRecovery {
                        reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
                    })
                })?;
            }
            if let Some(ref call_deps) = deps.envelope_call_deps {
                let _ = call_envelope(
                    call_deps,
                    EnvelopeCallParams {
                        identifier: declaration.identifier(),
                        plan_params,
                    },
                    call_template,
                )
                .await
                .map_err(|err| Box::new(BaseChainErrorDetail::Envelope(err)))?;
            }
        }

        Ok(recovered)
    })
}

/// Decodes and verifies an `ML-DSA-87` `pq_key_commitment` rotation calldata self-signature through [`signature_port::acceptance`] and [`signature_port::call`] (`LC-01`, `CR-03@v4`, `X33@v2`, `XA-01@v2`).
pub fn verify_pq_rotation_calldata<'a>(
    deps: &'a BasePqRotationVerifyDeps,
    params: BasePqRotationVerifyParams,
    payload: BasePqRotationVerifyPayload,
) -> VerifyPqRotationFuture<'a> {
    Box::pin(async move {
        let corrupted = || {
            Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::CalldataFrameCorrupted,
            })
        };
        let sig_rejected = || {
            Box::new(BaseChainErrorDetail::ArchiveRecovery {
                reason: BaseArchiveRecoveryReason::RotationSelfSignatureRejected,
            })
        };
        let raw_frame = match payload.inline_frame {
            Some(frame) => frame,
            None => {
                let (Some(rpc_deps), Some(rpc_params), Some(rpc_payload)) = (
                    deps.rpc_deps.as_ref(),
                    params.rpc_params,
                    payload.rpc_payload,
                ) else {
                    return Err(corrupted());
                };
                let rpc_response = execute_base_json_rpc(rpc_deps, rpc_params, rpc_payload).await?;
                parse_tx_frame_from_json(rpc_response.result_json(), params.max_calldata_bytes)?
            }
        };

        let decoded = decode_pq_rotation_calldata(
            DecodePqRotationCalldataParams {
                expected_binding_contract_address: params.expected_binding_contract_address,
                max_calldata_bytes: params.max_calldata_bytes,
            },
            &raw_frame,
        )?;

        let _preimage = SignatureSchemeId::MlDsa87
            .frame_commitment_preimage(decoded.authorizing_mldsa87_public_key())
            .map_err(|_| sig_rejected())?;
        let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
            form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
            view: VerifyingKeyView {
                scheme_id: SignatureSchemeId::MlDsa87,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                key_commitment: *decoded.previous_commitment(),
                composite_component_commitments: None,
                public_key_bytes: decoded.authorizing_mldsa87_public_key().to_vec(),
            },
        })
        .map_err(|_| sig_rejected())?;
        let message = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
            form_descriptor: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            view: SignatureMessageView {
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                domain_context: PQ_ROTATION_DOMAIN_CONTEXT.to_vec(),
                replay_binding: SignatureReplayBinding::ExplicitRotationCounter(
                    decoded.explicit_rotation_nonce(),
                ),
                message_bytes: decoded.canonical_rotation_transcript().to_vec(),
            },
        })
        .map_err(|_| sig_rejected())?;
        let signature = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
            form_descriptor: DigitalSignatureFormDescriptor::MlDsa87,
            view: DigitalSignatureView {
                scheme_id: SignatureSchemeId::MlDsa87,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                signer_key_commitment: *decoded.previous_commitment(),
                signature_bytes: decoded.mldsa87_self_signature().to_vec(),
            },
        })
        .map_err(|_| sig_rejected())?;

        let ctx_len = u8::try_from(PQ_ROTATION_DOMAIN_CONTEXT.len())
            .ok()
            .and_then(NonZeroU8::new)
            .ok_or_else(sig_rejected)?;
        let context_bounds =
            NonEmptyDomainContextBounds::exact(ExactNonEmptyDomainContextBoundsParams {
                exact_bytes: ctx_len,
            });
        let plan_params = SignatureStagePlanParams::new(SignatureStagePlanParamsFromTypedParams {
            operation: SignatureOperationKind::Verify,
            layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            context_policy_bounds: SignatureContextPolicyBounds::RequiredNonEmpty {
                declared_bounds: context_bounds,
            },
            disallowed_component_exclusions: params.disallowed_component_exclusions,
        });
        let verify_input_forms = SignatureVerifyInputForms {
            verifying_key_form: VerifyingKeyFormDescriptor::MlDsa87,
            message_form: SignatureMessageFormDescriptor::PqAnchorRotationNonEmptyContext,
            signature_form: DigitalSignatureFormDescriptor::MlDsa87,
        };
        let _accepted = accept_signature_forms(
            &deps.signature_acceptance_deps,
            SignatureAcceptanceParams {
                declaration: params.signature_member_declaration,
                plan_params: plan_params.clone(),
                collaborator_set: SignatureCollaboratorSet::RandomSource,
            },
            SignatureAcceptancePayload {
                input_forms: SignatureInputForms::Verify(verify_input_forms),
                protocol_binding: Some(SignatureProtocolFormBinding::PqAnchorCommitment(
                    PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                )),
                provenance: None,
            },
        )
        .map_err(|_| sig_rejected())?;

        let call_output = call_signature(
            &deps.signature_call_deps,
            SignatureCallParams {
                identifier: SignatureIdentifier::MlDsa87,
                plan_params,
            },
            SignatureCallPayload {
                idempotency_key: payload.signature_call_template.idempotency_key,
                input: SignatureCallInput::Verify(SignatureVerifyInput {
                    verifying_key,
                    message,
                    signature,
                }),
            },
        )
        .await
        .map_err(|err| Box::new(BaseChainErrorDetail::Signature(err)))?;

        let SignatureCallOutput::VerificationReceipt(verification_receipt) = call_output else {
            return Err(sig_rejected());
        };
        let receipt_view = verification_receipt
            .decode_receipt(SignatureVerificationReceiptParams {
                accepted_form: SignatureVerificationFormDescriptor::MlDsa87,
            })
            .map_err(|_| sig_rejected())?;
        if receipt_view.verified_key_commitment != *decoded.previous_commitment()
            || receipt_view.replay_binding
                != SignatureReplayBinding::ExplicitRotationCounter(
                    decoded.explicit_rotation_nonce(),
                )
        {
            return Err(sig_rejected());
        }

        Ok(VerifiedPqRotationRecord {
            account_principal: decoded.account_principal().clone(),
            previous_commitment: *decoded.previous_commitment(),
            new_commitment: *decoded.new_commitment(),
            explicit_rotation_nonce: decoded.explicit_rotation_nonce(),
            pq_key_commitment: decoded.pq_key_commitment().clone(),
            verification_receipt,
        })
    })
}
