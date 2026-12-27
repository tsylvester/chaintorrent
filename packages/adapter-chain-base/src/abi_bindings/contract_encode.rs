//! Four-slot EVM contract calldata encoder (`encode_base_contract_call`) for [`super`].

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use chain_forms_port::declaration::{
    ChainIntentTranscriptFormDescriptor, ChainIntentTranscriptReceiptParams,
    ChainIntentTranscriptView, ChainStatementTranscriptReceiptParams, ChainStatementTranscriptView,
    MAX_INTENT_TRANSCRIPT_WIRE_BYTES, MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
};
use protocol_products::deployment_identity::MAX_CONTENT_TERMS_ENCODED_BYTES;
use protocol_products::key_commitment::{
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use super::contract_subframes::{
    decode_deployment_id_bytes, decode_evm_entitlement_bytes, decode_evm_principal_bytes,
    decode_parameter_set_digest_bytes, encode_abi_fields, encode_content_terms_subframe,
    encode_piece_geometry_subframe,
};
use super::contract_suite_subframes::{
    encode_compatibility_statement_subframe, encode_locator_list_subframe,
};
use super::interface::{
    BaseAbiBindingError, BaseAbiFunctionKind, BaseAbiProductErrorKind, BasePairingPrecompileKind,
    EVM_FUNCTION_SELECTOR_BYTES, MAX_ABI_CALLDATA_BYTES, MAX_ABI_RETURN_BYTES,
    MAX_AUTHORIZATION_BATCH_PAGE_SIZE,
};
use super::interface_codecs::{
    BaseAbiEncodeDeps, BaseAbiEncodeParams, BaseAbiEncodePayload, BaseAbiEncodeReturn,
    BasePrecompileCodecDeps, BasePrecompileEncodeParams, BasePrecompileEncodePayload,
    EncodedBaseContractCall,
};
use super::precompile_codec::encode_base_precompile_call;

fn extract_statement_transcript_wire(view: ChainStatementTranscriptView) -> Vec<u8> {
    match view {
        ChainStatementTranscriptView::EvmChainedSchnorr(v)
        | ChainStatementTranscriptView::EvmUnchainedLnp22(v) => v.canonical_transcript_bytes,
        ChainStatementTranscriptView::EvmAlternativeDConjunctive(v) => v.canonical_transcript_bytes,
        ChainStatementTranscriptView::PqUnchainedLnp22(v) => v.canonical_transcript_bytes,
        ChainStatementTranscriptView::PqAlternativeDConjunctive(v) => v.canonical_transcript_bytes,
        ChainStatementTranscriptView::EvmRecipientPop(v) => v.canonical_transcript_bytes,
        ChainStatementTranscriptView::PqRecipientPop(v) => v.canonical_transcript_bytes,
    }
}

/// Validates Stage-1 `Base` invariants and encodes selector-prefixed canonical `32`-byte EVM ABI calldata (`XA-01@v2`, `CR-09@v4`).
pub fn encode_base_contract_call(
    _deps: &BaseAbiEncodeDeps,
    params: BaseAbiEncodeParams,
    payload: BaseAbiEncodePayload,
) -> BaseAbiEncodeReturn {
    if params.max_calldata_bytes < EVM_FUNCTION_SELECTOR_BYTES
        || params.max_calldata_bytes > MAX_ABI_CALLDATA_BYTES
    {
        return Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: params.max_calldata_bytes,
            max_allowed: MAX_ABI_CALLDATA_BYTES,
        });
    }
    let function = params.function;
    let abi_args = match (function, payload) {
        (
            BaseAbiFunctionKind::BindIdentityAccount,
            BaseAbiEncodePayload::BindIdentityAccount {
                account,
                pq_key_commitment,
            },
        ) => {
            let account_bytes = decode_evm_principal_bytes(&account, 0)?;
            let view = pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                })
                .map_err(|_| BaseAbiBindingError::ProductReceipt {
                    payload_byte_length: 0,
                    kind: BaseAbiProductErrorKind::KeyCommitment,
                })?;
            let PqKeyCommitmentView::InitialAnchor(anchor) = view else {
                return Err(BaseAbiBindingError::ProductReceipt {
                    payload_byte_length: 0,
                    kind: BaseAbiProductErrorKind::KeyCommitment,
                });
            };
            encode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bytes64],
                vec![
                    FieldValue::Bytes20(account_bytes),
                    FieldValue::Bytes64(anchor.commitment),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::RotatePqKeyCommitment,
            BaseAbiEncodePayload::RotatePqKeyCommitment {
                account,
                rotated_commitment,
            },
        ) => {
            let account_bytes = decode_evm_principal_bytes(&account, 0)?;
            let form = rotated_commitment.form_descriptor();
            let view = rotated_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: form,
                })
                .map_err(|_| BaseAbiBindingError::ProductReceipt {
                    payload_byte_length: 0,
                    kind: BaseAbiProductErrorKind::KeyCommitment,
                })?;
            match view {
                PqKeyCommitmentView::InitialAnchor(anchor) => encode_abi_fields(
                    vec![FieldDescriptor::Bytes20, FieldDescriptor::Bytes64],
                    vec![
                        FieldValue::Bytes20(account_bytes),
                        FieldValue::Bytes64(anchor.commitment),
                    ],
                    MAX_ABI_CALLDATA_BYTES,
                )?,
                PqKeyCommitmentView::RotationGuarded(rot) => encode_abi_fields(
                    vec![
                        FieldDescriptor::Bytes20,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Bytes64,
                        FieldDescriptor::Uint64,
                        FieldDescriptor::Bytes(ByteLengthBounds {
                            min_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                            max_bytes: ML_DSA_87_PUBLIC_KEY_BYTES,
                        }),
                        FieldDescriptor::Bytes(ByteLengthBounds {
                            min_bytes: ML_DSA_87_SIGNATURE_BYTES,
                            max_bytes: ML_DSA_87_SIGNATURE_BYTES,
                        }),
                    ],
                    vec![
                        FieldValue::Bytes20(account_bytes),
                        FieldValue::Bytes64(rot.previous_commitment),
                        FieldValue::Bytes64(rot.new_commitment),
                        FieldValue::Uint64(rot.explicit_rotation_nonce),
                        FieldValue::Bytes(rot.authorizing_mldsa87_public_key),
                        FieldValue::Bytes(rot.mldsa87_self_signature),
                    ],
                    MAX_ABI_CALLDATA_BYTES,
                )?,
            }
        }
        (
            BaseAbiFunctionKind::ExecuteSignedIntent,
            BaseAbiEncodePayload::ExecuteSignedIntent {
                intent_transcript,
                signature_bytes,
            },
        ) => {
            let decoded = intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: ChainIntentTranscriptFormDescriptor::EvmEip712,
                })
                .map_err(|source| BaseAbiBindingError::ChainFormsDeclaration {
                    payload_byte_length: 0,
                    source,
                })?;
            let wire = match decoded {
                ChainIntentTranscriptView::EvmEip712(v) => v.canonical_unsigned_transcript_bytes,
                ChainIntentTranscriptView::PqMlDsa87(_) => {
                    return Err(BaseAbiBindingError::SelectorOrVariantMismatch {
                        expected_function: function,
                        payload_byte_length: 0,
                    });
                }
            };
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: MAX_INTENT_TRANSCRIPT_WIRE_BYTES,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 4_731,
                    }),
                ],
                vec![FieldValue::Bytes(wire), FieldValue::Bytes(signature_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::RegisterEnvelopeKey,
            BaseAbiEncodePayload::RegisterEnvelopeKey { pop_transcript },
        ) => {
            let form = pop_transcript.form_descriptor();
            let decoded = pop_transcript
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: form,
                })
                .map_err(|source| BaseAbiBindingError::ChainFormsDeclaration {
                    payload_byte_length: 0,
                    source,
                })?;
            let wire = extract_statement_transcript_wire(decoded);
            encode_abi_fields(
                vec![FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: 1,
                    max_bytes: MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                })],
                vec![FieldValue::Bytes(wire)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::RegisterDeployment,
            BaseAbiEncodePayload::RegisterDeployment {
                deployment_id,
                publisher,
                pricing_code,
                content_terms,
                piece_geometry,
                ciphertext_root,
                locators,
                compatibility_statement,
            },
        ) => {
            let dep_bytes = decode_deployment_id_bytes(&deployment_id, 0)?;
            let pub_bytes = decode_evm_principal_bytes(&publisher, 0)?;
            let terms_bytes = encode_content_terms_subframe(&content_terms, 0)?;
            let geom_bytes = encode_piece_geometry_subframe(&piece_geometry, 0)?;
            let locs_bytes = encode_locator_list_subframe(&locators, 0)?;
            let stmt_bytes = encode_compatibility_statement_subframe(&compatibility_statement, 0)?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 256,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 70_000,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 640,
                    }),
                ],
                vec![
                    FieldValue::Bytes64(dep_bytes),
                    FieldValue::Bytes20(pub_bytes),
                    FieldValue::Uint8(pricing_code.wire_code()),
                    FieldValue::Uint8(ciphertext_root.scheme_id().wire_code()),
                    FieldValue::Bytes64(*ciphertext_root.as_bytes()),
                    FieldValue::Bytes(terms_bytes),
                    FieldValue::Bytes(geom_bytes),
                    FieldValue::Bytes(locs_bytes),
                    FieldValue::Bytes(stmt_bytes),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::ReadDeploymentView,
            BaseAbiEncodePayload::ReadDeploymentView { deployment_id },
        ) => {
            let dep_bytes = decode_deployment_id_bytes(&deployment_id, 0)?;
            encode_abi_fields(
                vec![FieldDescriptor::Bytes64],
                vec![FieldValue::Bytes64(dep_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::VerifyAndSettleDelivery,
            BaseAbiEncodePayload::VerifyAndSettleDelivery {
                delivery_transcript,
                proof_bytes,
            },
        ) => {
            let form = delivery_transcript.form_descriptor();
            let decoded = delivery_transcript
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: form,
                })
                .map_err(|source| BaseAbiBindingError::ChainFormsDeclaration {
                    payload_byte_length: 0,
                    source,
                })?;
            let wire = extract_statement_transcript_wire(decoded);
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: MAX_ABI_RETURN_BYTES,
                    }),
                ],
                vec![FieldValue::Bytes(wire), FieldValue::Bytes(proof_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::EvaluateAuthorizationBatch,
            BaseAbiEncodePayload::EvaluateAuthorizationBatch {
                holder,
                start_cursor,
                page_size,
            },
        ) => {
            let page_usize = usize::from(page_size);
            if page_usize == 0 || page_usize > MAX_AUTHORIZATION_BATCH_PAGE_SIZE {
                return Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
                    actual_value: u64::from(page_size),
                    max_allowed: u64::try_from(MAX_AUTHORIZATION_BATCH_PAGE_SIZE).unwrap_or(128),
                    payload_byte_length: 0,
                });
            }
            let holder_bytes = decode_evm_principal_bytes(&holder, 0)?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint16,
                ],
                vec![
                    FieldValue::Bytes20(holder_bytes),
                    FieldValue::Uint64(start_cursor),
                    FieldValue::Uint16(page_size),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::ReadEntitlementState,
            BaseAbiEncodePayload::ReadEntitlementState {
                entitlement_id,
                direct_transfer_requested,
            },
        ) => {
            if direct_transfer_requested {
                return Err(BaseAbiBindingError::DirectEntitlementTransferDisabled {
                    payload_byte_length: 0,
                });
            }
            let ent_bytes = decode_evm_entitlement_bytes(&entitlement_id, 0)?;
            encode_abi_fields(
                vec![FieldDescriptor::Uint256],
                vec![FieldValue::Uint256(ent_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::CreateOrWithdrawLock,
            BaseAbiEncodePayload::CreateOrWithdrawLock {
                locker,
                entitlement_id,
                is_create,
                direct_transfer_requested,
            },
        ) => {
            if direct_transfer_requested {
                return Err(BaseAbiBindingError::DirectEntitlementTransferDisabled {
                    payload_byte_length: 0,
                });
            }
            let locker_bytes = decode_evm_principal_bytes(&locker, 0)?;
            let ent_bytes = decode_evm_entitlement_bytes(&entitlement_id, 0)?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bool,
                ],
                vec![
                    FieldValue::Bytes20(locker_bytes),
                    FieldValue::Uint256(ent_bytes),
                    FieldValue::Bool(is_create),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::RegisterEscrowDeployment,
            BaseAbiEncodePayload::RegisterEscrowDeployment {
                deployment_id,
                content_terms,
                locators,
            },
        ) => {
            let dep_bytes = decode_deployment_id_bytes(&deployment_id, 0)?;
            let terms_bytes = encode_content_terms_subframe(&content_terms, 0)?;
            let locs_bytes = encode_locator_list_subframe(&locators, 0)?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES,
                    }),
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 70_000,
                    }),
                ],
                vec![
                    FieldValue::Bytes64(dep_bytes),
                    FieldValue::Bytes(terms_bytes),
                    FieldValue::Bytes(locs_bytes),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::RedeemClaimVoucher,
            BaseAbiEncodePayload::RedeemClaimVoucher {
                deployment_id,
                claimant,
                voucher_bytes,
            },
        ) => {
            let dep_bytes = decode_deployment_id_bytes(&deployment_id, 0)?;
            let claimant_bytes = decode_evm_principal_bytes(&claimant, 0)?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes: 65_536,
                    }),
                ],
                vec![
                    FieldValue::Bytes64(dep_bytes),
                    FieldValue::Bytes20(claimant_bytes),
                    FieldValue::Bytes(voucher_bytes),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::ReadVerifierKeyState,
            BaseAbiEncodePayload::ReadVerifierKeyState {
                parameter_set_digest,
            },
        ) => {
            let digest_bytes = decode_parameter_set_digest_bytes(&parameter_set_digest, 0)?;
            encode_abi_fields(
                vec![FieldDescriptor::Bytes64],
                vec![FieldValue::Bytes64(digest_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::VerifyP256Attestation,
            BaseAbiEncodePayload::VerifyP256Attestation { attestation },
        ) => {
            let _ = encode_base_precompile_call(
                &BasePrecompileCodecDeps {},
                BasePrecompileEncodeParams {
                    kind: BasePairingPrecompileKind::Rip7212P256Verify,
                },
                BasePrecompileEncodePayload::Rip7212P256Verify(attestation),
            )?;
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                vec![
                    FieldValue::Bytes32(attestation.message_hash),
                    FieldValue::Bytes32(attestation.r),
                    FieldValue::Bytes32(attestation.s),
                    FieldValue::Bytes32(attestation.public_key_x),
                    FieldValue::Bytes32(attestation.public_key_y),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::ResolveAdapterBinding,
            BaseAbiEncodePayload::ResolveAdapterBinding {
                adapter_registry,
                deployment_id,
            },
        ) => {
            let reg_bytes = decode_evm_principal_bytes(&adapter_registry, 0)?;
            let dep_bytes = decode_deployment_id_bytes(&deployment_id, 0)?;
            encode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bytes64],
                vec![
                    FieldValue::Bytes20(reg_bytes),
                    FieldValue::Bytes64(dep_bytes),
                ],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        (
            BaseAbiFunctionKind::ReadParameterSetStatus,
            BaseAbiEncodePayload::ReadParameterSetStatus {
                parameter_set_digest,
            },
        ) => {
            let digest_bytes = decode_parameter_set_digest_bytes(&parameter_set_digest, 0)?;
            encode_abi_fields(
                vec![FieldDescriptor::Bytes64],
                vec![FieldValue::Bytes64(digest_bytes)],
                MAX_ABI_CALLDATA_BYTES,
            )?
        }
        _ => {
            return Err(BaseAbiBindingError::SelectorOrVariantMismatch {
                expected_function: function,
                payload_byte_length: 0,
            });
        }
    };
    let total_len = EVM_FUNCTION_SELECTOR_BYTES
        .checked_add(abi_args.len())
        .ok_or(BaseAbiBindingError::PayloadExceedsCeiling {
            actual_bytes: usize::MAX,
            max_bytes: params.max_calldata_bytes,
        })?;
    if total_len > params.max_calldata_bytes {
        return Err(BaseAbiBindingError::PayloadExceedsCeiling {
            actual_bytes: total_len,
            max_bytes: params.max_calldata_bytes,
        });
    }
    let selector = function.selector();
    let mut calldata = Vec::with_capacity(total_len);
    calldata.extend_from_slice(&selector);
    calldata.extend_from_slice(&abi_args);
    Ok(EncodedBaseContractCall {
        contract: function.contract(),
        function,
        selector,
        calldata,
    })
}
