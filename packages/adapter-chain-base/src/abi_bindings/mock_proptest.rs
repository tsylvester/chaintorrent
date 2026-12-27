//! `#[cfg(any(test, feature = "test-support"))]` valid and shrinking malformed `proptest` strategies for [`super`].

use canonical_codec::evm_abi::{
    EVM_ABI_WORD_BYTES, MalformedEvmAbiStrategyParamsOverrides, arb_malformed_evm_abi_bytes,
    build_malformed_evm_abi_strategy_params,
};
use canonical_codec::field_frame::{
    FieldDescriptor, FieldFrameSchemaConstructorParamsOverrides, FieldValue,
    build_field_frame_schema,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_EVM_BYTES, BLS12_381_G2_EVM_BYTES, BN254_G1_EVM_BYTES,
};
use proptest::prelude::{Just, Strategy, any, prop_oneof};

use super::contract_decode::{authorization_batch_descriptors, deployment_view_descriptors};
use super::contract_subframes::{
    decode_deployment_id_bytes, decode_evm_entitlement_bytes, decode_evm_principal_bytes,
    decode_parameter_set_digest_bytes, encode_abi_fields, encode_content_terms_subframe,
    encode_piece_geometry_subframe,
};
use super::contract_suite_subframes::{
    encode_compatibility_statement_subframe, encode_locator_list_subframe,
};
use super::interface::{
    BaseAbiFunctionKind, BasePairingPrecompileKind, BaseStageOnePricingCode,
    EVM_PAIRING_CHECK_OUTPUT_BYTES, MAX_ABI_RETURN_BYTES, RIP7212_P256_OUTPUT_BYTES,
};
use super::interface_codecs::{
    DecodedBaseContractReturn, MalformedBaseContractReturnBytesStrategy,
    MalformedBasePrecompileOutputBytesStrategy, ValidBaseContractReturnBytesStrategy,
    ValidBasePrecompileOutputBytesStrategy,
};
use super::mock::{
    BaseAdapterBindingViewOverrides, BaseAuthorizationBatchPageOverrides,
    BaseBooleanAckViewOverrides, BaseDeliverySettlementReceiptViewOverrides,
    BaseDeploymentViewOverrides, BaseEntitlementStateViewOverrides,
    BaseIdentityBindingViewOverrides, BaseP256AttestationResultViewOverrides,
    BaseParameterSetStatusViewOverrides, BaseVerifierKeyStatusViewOverrides,
    build_base_adapter_binding_view, build_base_authorization_batch_page,
    build_base_boolean_ack_view, build_base_delivery_settlement_receipt_view,
    build_base_deployment_view, build_base_entitlement_state_view,
    build_base_identity_binding_view, build_base_p256_attestation_result_view,
    build_base_parameter_set_status_view, build_base_verifier_key_status_view,
};
use super::mock_precompile::{
    sample_bls12_g1_evm_bytes, sample_bls12_g2_evm_bytes, sample_bn254_g1_evm_bytes,
};

fn build_valid_return_view_for_function(
    function: BaseAbiFunctionKind,
    toggle: bool,
) -> DecodedBaseContractReturn {
    match function {
        BaseAbiFunctionKind::BindIdentityAccount | BaseAbiFunctionKind::RotatePqKeyCommitment => {
            DecodedBaseContractReturn::IdentityBindingView(build_base_identity_binding_view(
                BaseIdentityBindingViewOverrides::default(),
            ))
        }
        BaseAbiFunctionKind::ExecuteSignedIntent
        | BaseAbiFunctionKind::RegisterEnvelopeKey
        | BaseAbiFunctionKind::RegisterDeployment
        | BaseAbiFunctionKind::CreateOrWithdrawLock
        | BaseAbiFunctionKind::RegisterEscrowDeployment
        | BaseAbiFunctionKind::RedeemClaimVoucher => DecodedBaseContractReturn::BooleanAckView(
            build_base_boolean_ack_view(BaseBooleanAckViewOverrides {
                accepted: Some(toggle),
            }),
        ),
        BaseAbiFunctionKind::ReadDeploymentView => {
            let pricing = if toggle {
                BaseStageOnePricingCode::PlaintextZeroPrice
            } else {
                BaseStageOnePricingCode::DogfoodFlowProof
            };
            DecodedBaseContractReturn::DeploymentView(build_base_deployment_view(
                BaseDeploymentViewOverrides {
                    pricing_code: Some(pricing),
                    ..BaseDeploymentViewOverrides::default()
                },
            ))
        }
        BaseAbiFunctionKind::VerifyAndSettleDelivery => {
            DecodedBaseContractReturn::DeliverySettlementReceiptView(
                build_base_delivery_settlement_receipt_view(
                    BaseDeliverySettlementReceiptViewOverrides {
                        settled: Some(toggle),
                        ..BaseDeliverySettlementReceiptViewOverrides::default()
                    },
                ),
            )
        }
        BaseAbiFunctionKind::EvaluateAuthorizationBatch => {
            DecodedBaseContractReturn::AuthorizationBatchPage(build_base_authorization_batch_page(
                BaseAuthorizationBatchPageOverrides {
                    next_cursor: Some(if toggle { Some(16_u64) } else { None }),
                    ..BaseAuthorizationBatchPageOverrides::default()
                },
            ))
        }
        BaseAbiFunctionKind::ReadEntitlementState => {
            DecodedBaseContractReturn::EntitlementStateView(build_base_entitlement_state_view(
                BaseEntitlementStateViewOverrides::default(),
            ))
        }
        BaseAbiFunctionKind::ReadVerifierKeyState => {
            DecodedBaseContractReturn::VerifierKeyStatusView(build_base_verifier_key_status_view(
                BaseVerifierKeyStatusViewOverrides {
                    active: Some(toggle),
                    ..BaseVerifierKeyStatusViewOverrides::default()
                },
            ))
        }
        BaseAbiFunctionKind::VerifyP256Attestation => {
            DecodedBaseContractReturn::P256AttestationResultView(
                build_base_p256_attestation_result_view(BaseP256AttestationResultViewOverrides {
                    valid: Some(toggle),
                }),
            )
        }
        BaseAbiFunctionKind::ResolveAdapterBinding => {
            DecodedBaseContractReturn::AdapterBindingView(build_base_adapter_binding_view(
                BaseAdapterBindingViewOverrides {
                    active: Some(toggle),
                    ..BaseAdapterBindingViewOverrides::default()
                },
            ))
        }
        BaseAbiFunctionKind::ReadParameterSetStatus => {
            DecodedBaseContractReturn::ParameterSetStatusView(build_base_parameter_set_status_view(
                BaseParameterSetStatusViewOverrides {
                    live: Some(toggle),
                    ..BaseParameterSetStatusViewOverrides::default()
                },
            ))
        }
    }
}

/// Strategy generating valid canonical EVM ABI return bytes across all `16` [`BaseAbiFunctionKind`] variants.
pub fn arb_valid_base_contract_return_bytes() -> ValidBaseContractReturnBytesStrategy {
    let function_strategy = proptest::sample::select(BaseAbiFunctionKind::ALL.to_vec());
    (function_strategy, any::<bool>())
        .prop_map(|(function, toggle)| {
            let view = build_valid_return_view_for_function(function, toggle);
            let encoded = encode_decoded_contract_return_for_fixture(&view);
            (function, encoded)
        })
        .boxed()
}

/// Strategy generating valid EVM precompile return bytes across all `9` [`BasePairingPrecompileKind`] variants.
pub fn arb_valid_base_precompile_output_bytes() -> ValidBasePrecompileOutputBytesStrategy {
    let kind_strategy = proptest::sample::select(BasePairingPrecompileKind::ALL.to_vec());
    (kind_strategy, any::<bool>(), any::<bool>())
        .prop_map(|(kind, verdict, empty_false)| {
            let bytes = match kind {
                BasePairingPrecompileKind::Eip2537Bls12G1Add
                | BasePairingPrecompileKind::Eip2537Bls12G1Msm => {
                    sample_bls12_g1_evm_bytes().to_vec()
                }
                BasePairingPrecompileKind::Eip2537Bls12G2Add
                | BasePairingPrecompileKind::Eip2537Bls12G2Msm => {
                    sample_bls12_g2_evm_bytes().to_vec()
                }
                BasePairingPrecompileKind::Eip196Bn254G1Add
                | BasePairingPrecompileKind::Eip196Bn254G1Mul => {
                    sample_bn254_g1_evm_bytes().to_vec()
                }
                BasePairingPrecompileKind::Eip2537Bls12PairingCheck
                | BasePairingPrecompileKind::Eip197Bn254PairingCheck => {
                    let mut word = vec![0_u8; EVM_PAIRING_CHECK_OUTPUT_BYTES];
                    if verdict {
                        word[31] = 1_u8;
                    }
                    word
                }
                BasePairingPrecompileKind::Rip7212P256Verify => {
                    if !verdict && empty_false {
                        Vec::new()
                    } else {
                        let mut word = vec![0_u8; RIP7212_P256_OUTPUT_BYTES];
                        if verdict {
                            word[31] = 1_u8;
                        }
                        word
                    }
                }
            };
            (kind, bytes)
        })
        .boxed()
}

/// Shrinking strategy generating malformed EVM ABI return bytes refused by [`super::decode_base_contract_return`].
pub fn arb_malformed_base_contract_return_bytes() -> MalformedBaseContractReturnBytesStrategy {
    let bool_schema = build_field_frame_schema(FieldFrameSchemaConstructorParamsOverrides {
        descriptors: Some(vec![FieldDescriptor::Bool]),
        max_encoded_bytes: Some(EVM_ABI_WORD_BYTES),
    });
    let mut canonical_bool = vec![0_u8; EVM_ABI_WORD_BYTES];
    canonical_bool[31] = 1_u8;
    let malformed_bool_abi = arb_malformed_evm_abi_bytes(build_malformed_evm_abi_strategy_params(
        MalformedEvmAbiStrategyParamsOverrides {
            schema: Some(bool_schema),
            canonical_bytes: Some(canonical_bool),
        },
    ))
    .prop_map(|bytes| (BaseAbiFunctionKind::VerifyP256Attestation, bytes));

    let misaligned = (
        proptest::sample::select(BaseAbiFunctionKind::ALL.to_vec()),
        1_usize..32_usize,
    )
        .prop_map(|(function, len)| (function, vec![0xAA_u8; len]));

    let empty = proptest::sample::select(BaseAbiFunctionKind::ALL.to_vec())
        .prop_map(|function| (function, Vec::new()));

    let oversized = Just((
        BaseAbiFunctionKind::VerifyP256Attestation,
        vec![0_u8; MAX_ABI_RETURN_BYTES.saturating_add(32)],
    ));

    let disallowed_pricing = (3_u8..=u8::MAX).prop_map(|bad_code| {
        let mut valid_view = encode_decoded_contract_return_for_fixture(
            &build_valid_return_view_for_function(BaseAbiFunctionKind::ReadDeploymentView, true),
        );
        // Slot 1 (after 64-byte DeploymentId) is the uint8 pricing code word at offset 64..96.
        if let Some(byte) = valid_view.get_mut(95) {
            *byte = bad_code;
        }
        (BaseAbiFunctionKind::ReadDeploymentView, valid_view)
    });

    prop_oneof![
        malformed_bool_abi,
        misaligned,
        empty,
        oversized,
        disallowed_pricing,
    ]
    .boxed()
}

/// Shrinking strategy generating malformed EVM precompile return bytes refused by [`super::decode_base_precompile_return`].
pub fn arb_malformed_base_precompile_output_bytes() -> MalformedBasePrecompileOutputBytesStrategy {
    let wrong_len = (
        proptest::sample::select(BasePairingPrecompileKind::ALL.to_vec()),
        1_usize..31_usize,
    )
        .prop_map(|(kind, len)| (kind, vec![0x55_u8; len]));

    let bad_bool_word = (
        proptest::sample::select(vec![
            BasePairingPrecompileKind::Eip2537Bls12PairingCheck,
            BasePairingPrecompileKind::Eip197Bn254PairingCheck,
            BasePairingPrecompileKind::Rip7212P256Verify,
        ]),
        2_u8..=u8::MAX,
    )
        .prop_map(|(kind, tail)| {
            let mut word = vec![0_u8; 32];
            word[31] = tail;
            (kind, word)
        });

    let dirty_bool_prefix = (
        proptest::sample::select(vec![
            BasePairingPrecompileKind::Eip2537Bls12PairingCheck,
            BasePairingPrecompileKind::Eip197Bn254PairingCheck,
            BasePairingPrecompileKind::Rip7212P256Verify,
        ]),
        0_usize..31_usize,
        1_u8..=u8::MAX,
    )
        .prop_map(|(kind, idx, val)| {
            let mut word = vec![0_u8; 32];
            if let Some(slot) = word.get_mut(idx) {
                *slot = val;
            }
            (kind, word)
        });

    let bad_bls_g1 = Just((
        BasePairingPrecompileKind::Eip2537Bls12G1Add,
        vec![0xFF_u8; BLS12_381_G1_EVM_BYTES],
    ));
    let bad_bls_g2 = Just((
        BasePairingPrecompileKind::Eip2537Bls12G2Add,
        vec![0xFF_u8; BLS12_381_G2_EVM_BYTES],
    ));
    let bad_bn_g1 = Just((
        BasePairingPrecompileKind::Eip196Bn254G1Add,
        vec![0xFF_u8; BN254_G1_EVM_BYTES],
    ));

    prop_oneof![
        wrong_len,
        bad_bool_word,
        dirty_bool_prefix,
        bad_bls_g1,
        bad_bls_g2,
        bad_bn_g1,
    ]
    .boxed()
}

/// Test-support helper encoding a [`DecodedBaseContractReturn`] into canonical EVM ABI return bytes.
#[must_use]
pub(super) fn encode_decoded_contract_return_for_fixture(
    view: &DecodedBaseContractReturn,
) -> Vec<u8> {
    let encoded = match view {
        DecodedBaseContractReturn::DeploymentView(v) => {
            let Ok(dep) = decode_deployment_id_bytes(&v.deployment_id, 0) else {
                return Vec::new();
            };
            let Ok(terms) = encode_content_terms_subframe(&v.content_terms, 0) else {
                return Vec::new();
            };
            let Ok(geom) = encode_piece_geometry_subframe(&v.piece_geometry, 0) else {
                return Vec::new();
            };
            let Ok(locs) = encode_locator_list_subframe(&v.locators, 0) else {
                return Vec::new();
            };
            let Ok(stmt) = encode_compatibility_statement_subframe(&v.compatibility_statement, 0)
            else {
                return Vec::new();
            };
            encode_abi_fields(
                deployment_view_descriptors(),
                vec![
                    FieldValue::Bytes64(dep),
                    FieldValue::Uint8(v.pricing_code.wire_code()),
                    FieldValue::Uint8(v.ciphertext_root.scheme_id().wire_code()),
                    FieldValue::Bytes64(*v.ciphertext_root.as_bytes()),
                    FieldValue::Bytes(terms),
                    FieldValue::Bytes(geom),
                    FieldValue::Bytes(locs),
                    FieldValue::Bytes(stmt),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::AuthorizationBatchPage(v) => {
            let mut packed = Vec::new();
            for item in &v.items {
                let Ok(ent) = decode_evm_entitlement_bytes(&item.entitlement_id, 0) else {
                    return Vec::new();
                };
                if let Ok(chunk) = encode_abi_fields(
                    vec![FieldDescriptor::Uint256, FieldDescriptor::Bool],
                    vec![FieldValue::Uint256(ent), FieldValue::Bool(item.authorized)],
                    64,
                ) {
                    packed.extend_from_slice(&chunk);
                }
            }
            encode_abi_fields(
                authorization_batch_descriptors(),
                vec![
                    FieldValue::Uint16(u16::try_from(v.items.len()).unwrap_or(u16::MAX)),
                    FieldValue::Bool(v.next_cursor.is_some()),
                    FieldValue::Uint64(v.next_cursor.unwrap_or(0_u64)),
                    FieldValue::Bytes(packed),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::EntitlementStateView(v) => {
            let Ok(ent) = decode_evm_entitlement_bytes(&v.entitlement_id, 0) else {
                return Vec::new();
            };
            let Ok(holder) = decode_evm_principal_bytes(&v.holder, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Bool,
                ],
                vec![
                    FieldValue::Uint256(ent),
                    FieldValue::Bytes20(holder),
                    FieldValue::Uint256(v.total_minted_supply_be),
                    FieldValue::Bool(v.direct_transfer_disabled),
                    FieldValue::Bool(v.envelope_recorded),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::DeliverySettlementReceiptView(v) => {
            let Ok(ent) = decode_evm_entitlement_bytes(&v.entitlement_id, 0) else {
                return Vec::new();
            };
            let Ok(recipient) = decode_evm_principal_bytes(&v.recipient, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![
                    FieldDescriptor::Uint256,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bool,
                ],
                vec![
                    FieldValue::Uint256(ent),
                    FieldValue::Bytes20(recipient),
                    FieldValue::Uint64(v.settled_block_number),
                    FieldValue::Bool(v.settled),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::IdentityBindingView(v) => {
            let Ok(account) = decode_evm_principal_bytes(&v.account, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bytes64],
                vec![
                    FieldValue::Bytes20(account),
                    FieldValue::Bytes64(v.pq_key_commitment_bytes),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::AdapterBindingView(v) => {
            let Ok(adapter) = decode_evm_principal_bytes(&v.adapter_principal, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![FieldDescriptor::Bytes20, FieldDescriptor::Bool],
                vec![FieldValue::Bytes20(adapter), FieldValue::Bool(v.active)],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::P256AttestationResultView(v) => encode_abi_fields(
            vec![FieldDescriptor::Bool],
            vec![FieldValue::Bool(v.valid)],
            MAX_ABI_RETURN_BYTES,
        ),
        DecodedBaseContractReturn::VerifierKeyStatusView(v) => {
            let Ok(digest) = decode_parameter_set_digest_bytes(&v.parameter_set_digest, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![FieldDescriptor::Bytes64, FieldDescriptor::Bool],
                vec![FieldValue::Bytes64(digest), FieldValue::Bool(v.active)],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::ParameterSetStatusView(v) => {
            let Ok(digest) = decode_parameter_set_digest_bytes(&v.parameter_set_digest, 0) else {
                return Vec::new();
            };
            encode_abi_fields(
                vec![
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bool,
                    FieldDescriptor::Uint64,
                ],
                vec![
                    FieldValue::Bytes64(digest),
                    FieldValue::Bool(v.live),
                    FieldValue::Uint64(v.revision),
                ],
                MAX_ABI_RETURN_BYTES,
            )
        }
        DecodedBaseContractReturn::BooleanAckView(v) => encode_abi_fields(
            vec![FieldDescriptor::Bool],
            vec![FieldValue::Bool(v.accepted)],
            MAX_ABI_RETURN_BYTES,
        ),
    };
    encoded.unwrap_or_default()
}
