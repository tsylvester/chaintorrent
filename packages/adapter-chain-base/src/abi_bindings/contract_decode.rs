//! Four-slot untrusted EVM contract return decoder (`decode_base_contract_return`) for [`super`].

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_CONTENT_TERMS_ENCODED_BYTES,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};

use super::contract_subframes::{
    construct_deployment_id, construct_evm_entitlement, construct_evm_principal,
    construct_parameter_set_digest, decode_abi_fields, decode_content_terms_subframe,
    decode_piece_geometry_subframe,
};
use super::contract_suite_subframes::{
    decode_compatibility_statement_subframe, decode_locator_list_subframe,
};
use super::interface::{
    BaseAbiBindingError, BaseAbiFunctionKind, BaseAbiProductErrorKind, BaseStageOnePricingCode,
    MAX_ABI_RETURN_BYTES, MAX_AUTHORIZATION_BATCH_PAGE_SIZE,
};
use super::interface_codecs::{
    BaseAbiDecodeDeps, BaseAbiDecodeParams, BaseAbiDecodePayload, BaseAbiDecodeReturn,
    BaseAdapterBindingView, BaseAuthorizationBatchItem, BaseAuthorizationBatchPage,
    BaseBooleanAckView, BaseDeliverySettlementReceiptView, BaseDeploymentView,
    BaseEntitlementStateView, BaseIdentityBindingView, BaseP256AttestationResultView,
    BaseParameterSetStatusView, BaseVerifierKeyStatusView, DecodedBaseContractReturn,
};

pub(super) fn deployment_view_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Bytes64,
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
    ]
}

pub(super) fn authorization_batch_descriptors() -> Vec<FieldDescriptor> {
    vec![
        FieldDescriptor::Uint16,
        FieldDescriptor::Bool,
        FieldDescriptor::Uint64,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: 0,
            max_bytes: MAX_ABI_RETURN_BYTES,
        }),
    ]
}

/// Validates ceilings, decodes canonical `32`-byte EVM ABI return tuples, and verifies all `protocol-products` receipts (`XA-01@v2`, `CR-09@v4`).
pub fn decode_base_contract_return(
    _deps: &BaseAbiDecodeDeps,
    params: BaseAbiDecodeParams,
    payload: BaseAbiDecodePayload,
) -> BaseAbiDecodeReturn {
    if params.max_return_bytes < EVM_ABI_WORD_BYTES
        || params.max_return_bytes > MAX_ABI_RETURN_BYTES
    {
        return Err(BaseAbiBindingError::InvalidCeilingParam {
            actual: params.max_return_bytes,
            max_allowed: MAX_ABI_RETURN_BYTES,
        });
    }
    let raw = &payload.raw_return_bytes;
    let raw_len = raw.len();
    if raw_len > params.max_return_bytes {
        return Err(BaseAbiBindingError::PayloadExceedsCeiling {
            actual_bytes: raw_len,
            max_bytes: params.max_return_bytes,
        });
    }
    if raw_len == 0 || raw_len.checked_rem(EVM_ABI_WORD_BYTES) != Some(0) {
        return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
            needed_bytes: EVM_ABI_WORD_BYTES,
            actual_bytes: raw_len,
        });
    }
    match params.function {
        BaseAbiFunctionKind::ReadDeploymentView => {
            let f = decode_abi_fields(
                deployment_view_descriptors(),
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (
                Some(FieldValue::Bytes64(dep_bytes)),
                Some(FieldValue::Uint8(pricing_raw)),
                Some(FieldValue::Uint8(scheme_raw)),
                Some(FieldValue::Bytes64(root_bytes)),
                Some(FieldValue::Bytes(terms_bytes)),
                Some(FieldValue::Bytes(geom_bytes)),
                Some(FieldValue::Bytes(locs_bytes)),
                Some(FieldValue::Bytes(stmt_bytes)),
            ) = (
                f.first(),
                f.get(1),
                f.get(2),
                f.get(3),
                f.get(4),
                f.get(5),
                f.get(6),
                f.get(7),
            )
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            let pricing_code =
                BaseStageOnePricingCode::try_from_wire_code(*pricing_raw).map_err(|_| {
                    BaseAbiBindingError::DisallowedStageOnePricingPolicy {
                        raw_code: *pricing_raw,
                        payload_byte_length: raw_len,
                    }
                })?;
            let deployment_id = construct_deployment_id(*dep_bytes, raw_len)?;
            let scheme_id = CommitmentSchemeId::try_from_wire_code(*scheme_raw).map_err(|_| {
                BaseAbiBindingError::ProductReceipt {
                    payload_byte_length: raw_len,
                    kind: BaseAbiProductErrorKind::MerkleCommitment,
                }
            })?;
            let ciphertext_root = MerkleRoot::try_new(MerkleRootConstructorParams {
                scheme_id,
                bytes: *root_bytes,
            })
            .map_err(|_| BaseAbiBindingError::ProductReceipt {
                payload_byte_length: raw_len,
                kind: BaseAbiProductErrorKind::MerkleCommitment,
            })?;
            let content_terms = decode_content_terms_subframe(terms_bytes, raw_len)?;
            let piece_geometry = decode_piece_geometry_subframe(geom_bytes, raw_len)?;
            let locators = decode_locator_list_subframe(locs_bytes, raw_len)?;
            let compatibility_statement =
                decode_compatibility_statement_subframe(stmt_bytes, raw_len)?;
            Ok(DecodedBaseContractReturn::DeploymentView(
                BaseDeploymentView {
                    deployment_id,
                    pricing_code,
                    content_terms,
                    piece_geometry,
                    ciphertext_root,
                    locators,
                    compatibility_statement,
                },
            ))
        }
        BaseAbiFunctionKind::EvaluateAuthorizationBatch => {
            let f = decode_abi_fields(
                authorization_batch_descriptors(),
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (
                Some(FieldValue::Uint16(count_u16)),
                Some(FieldValue::Bool(has_next)),
                Some(FieldValue::Uint64(next_cursor_val)),
                Some(FieldValue::Bytes(packed_items)),
            ) = (f.first(), f.get(1), f.get(2), f.get(3))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            let count = usize::from(*count_u16);
            if count > MAX_AUTHORIZATION_BATCH_PAGE_SIZE {
                return Err(BaseAbiBindingError::OutOfRangePaginationOrWord {
                    actual_value: u64::from(*count_u16),
                    max_allowed: u64::try_from(MAX_AUTHORIZATION_BATCH_PAGE_SIZE).unwrap_or(128),
                    payload_byte_length: raw_len,
                });
            }
            let item_width = EVM_ABI_WORD_BYTES.saturating_mul(2);
            let expected_packed_len = count.checked_mul(item_width).ok_or(
                BaseAbiBindingError::OutOfRangePaginationOrWord {
                    actual_value: u64::from(*count_u16),
                    max_allowed: u64::try_from(MAX_AUTHORIZATION_BATCH_PAGE_SIZE).unwrap_or(128),
                    payload_byte_length: raw_len,
                },
            )?;
            if packed_items.len() != expected_packed_len {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: expected_packed_len,
                    actual_bytes: raw_len,
                });
            }
            let mut items = Vec::with_capacity(count);
            for chunk in packed_items.chunks_exact(item_width) {
                let item_fields = decode_abi_fields(
                    vec![FieldDescriptor::Uint256, FieldDescriptor::Bool],
                    item_width,
                    chunk,
                    raw_len,
                )?;
                let (Some(FieldValue::Uint256(ent_bytes)), Some(FieldValue::Bool(authorized))) =
                    (item_fields.first(), item_fields.get(1))
                else {
                    return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                        needed_bytes: item_width,
                        actual_bytes: raw_len,
                    });
                };
                items.push(BaseAuthorizationBatchItem {
                    entitlement_id: construct_evm_entitlement(*ent_bytes, raw_len)?,
                    authorized: *authorized,
                });
            }
            Ok(DecodedBaseContractReturn::AuthorizationBatchPage(
                BaseAuthorizationBatchPage {
                    items,
                    next_cursor: if *has_next {
                        Some(*next_cursor_val)
                    } else {
                        None
                    },
                },
            ))
        }
        BaseAbiFunctionKind::ReadEntitlementState => {
            let f = decode_abi_fields(
                vec![
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                ],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (
                Some(FieldValue::Uint256(ent_bytes)),
                Some(FieldValue::Bytes20(holder_bytes)),
                Some(FieldValue::Uint256(supply_be)),
                Some(FieldValue::Bool(direct_disabled)),
                Some(FieldValue::Bool(envelope_recorded)),
            ) = (f.first(), f.get(1), f.get(2), f.get(3), f.get(4))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            if !*direct_disabled || !*envelope_recorded {
                return Err(BaseAbiBindingError::DirectEntitlementTransferDisabled {
                    payload_byte_length: raw_len,
                });
            }
            Ok(DecodedBaseContractReturn::EntitlementStateView(
                BaseEntitlementStateView {
                    entitlement_id: construct_evm_entitlement(*ent_bytes, raw_len)?,
                    holder: construct_evm_principal(*holder_bytes, raw_len)?,
                    total_minted_supply_be: *supply_be,
                    direct_transfer_disabled: *direct_disabled,
                    envelope_recorded: *envelope_recorded,
                },
            ))
        }
        BaseAbiFunctionKind::VerifyAndSettleDelivery => {
            let f = decode_abi_fields(
                vec![
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bool,
                ],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (
                Some(FieldValue::Uint256(ent_bytes)),
                Some(FieldValue::Bytes20(recipient_bytes)),
                Some(FieldValue::Uint64(block_num)),
                Some(FieldValue::Bool(settled)),
            ) = (f.first(), f.get(1), f.get(2), f.get(3))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::DeliverySettlementReceiptView(
                BaseDeliverySettlementReceiptView {
                    entitlement_id: construct_evm_entitlement(*ent_bytes, raw_len)?,
                    recipient: construct_evm_principal(*recipient_bytes, raw_len)?,
                    settled_block_number: *block_num,
                    settled: *settled,
                },
            ))
        }
        BaseAbiFunctionKind::BindIdentityAccount | BaseAbiFunctionKind::RotatePqKeyCommitment => {
            let f = decode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bytes64],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (Some(FieldValue::Bytes20(account_bytes)), Some(FieldValue::Bytes64(pq_bytes))) =
                (f.first(), f.get(1))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            if *pq_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(BaseAbiBindingError::ProductReceipt {
                    payload_byte_length: raw_len,
                    kind: BaseAbiProductErrorKind::KeyCommitment,
                });
            }
            Ok(DecodedBaseContractReturn::IdentityBindingView(
                BaseIdentityBindingView {
                    account: construct_evm_principal(*account_bytes, raw_len)?,
                    pq_key_commitment_bytes: *pq_bytes,
                },
            ))
        }
        BaseAbiFunctionKind::ResolveAdapterBinding => {
            let f = decode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bool],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (Some(FieldValue::Bytes20(adapter_bytes)), Some(FieldValue::Bool(active))) =
                (f.first(), f.get(1))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::AdapterBindingView(
                BaseAdapterBindingView {
                    adapter_principal: construct_evm_principal(*adapter_bytes, raw_len)?,
                    active: *active,
                },
            ))
        }
        BaseAbiFunctionKind::VerifyP256Attestation => {
            let f = decode_abi_fields(
                vec![FieldDescriptor::Bool],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let Some(FieldValue::Bool(valid)) = f.first() else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::P256AttestationResultView(
                BaseP256AttestationResultView { valid: *valid },
            ))
        }
        BaseAbiFunctionKind::ReadVerifierKeyState => {
            let f = decode_abi_fields(
                vec![FieldDescriptor::Bytes64, FieldDescriptor::Bool],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (Some(FieldValue::Bytes64(digest_bytes)), Some(FieldValue::Bool(active))) =
                (f.first(), f.get(1))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::VerifierKeyStatusView(
                BaseVerifierKeyStatusView {
                    parameter_set_digest: construct_parameter_set_digest(*digest_bytes, raw_len)?,
                    active: *active,
                },
            ))
        }
        BaseAbiFunctionKind::ReadParameterSetStatus => {
            let f = decode_abi_fields(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Uint64,
                ],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let (
                Some(FieldValue::Bytes64(digest_bytes)),
                Some(FieldValue::Bool(live)),
                Some(FieldValue::Uint64(revision)),
            ) = (f.first(), f.get(1), f.get(2))
            else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::ParameterSetStatusView(
                BaseParameterSetStatusView {
                    parameter_set_digest: construct_parameter_set_digest(*digest_bytes, raw_len)?,
                    live: *live,
                    revision: *revision,
                },
            ))
        }
        BaseAbiFunctionKind::ExecuteSignedIntent
        | BaseAbiFunctionKind::RegisterEnvelopeKey
        | BaseAbiFunctionKind::RegisterDeployment
        | BaseAbiFunctionKind::CreateOrWithdrawLock
        | BaseAbiFunctionKind::RegisterEscrowDeployment
        | BaseAbiFunctionKind::RedeemClaimVoucher => {
            let f = decode_abi_fields(
                vec![FieldDescriptor::Bool],
                params.max_return_bytes,
                raw,
                raw_len,
            )?;
            let Some(FieldValue::Bool(accepted)) = f.first() else {
                return Err(BaseAbiBindingError::TruncatedOrMisalignedPayload {
                    needed_bytes: EVM_ABI_WORD_BYTES,
                    actual_bytes: raw_len,
                });
            };
            Ok(DecodedBaseContractReturn::BooleanAckView(
                BaseBooleanAckView {
                    accepted: *accepted,
                },
            ))
        }
    }
}
