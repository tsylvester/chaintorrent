//! Fuzz helpers exercising all fourteen public boundary-validating witness `try_new` constructors in `chain_port::declaration`.

use std::collections::BTreeSet;

use chain_port::declaration::{
    BaseServiceCapabilities, BoundedChainPqMaxContractCodeBytes,
    BoundedChainPqMaxContractCodeBytesConstructorParams, BoundedChainPqTxMaxBytes,
    BoundedChainPqTxMaxBytesConstructorParams, BoundedCtJmtProofCeilingBytes,
    BoundedCtJmtProofCeilingBytesConstructorParams, BoundedPoaValidatorCount,
    BoundedPoaValidatorCountConstructorParams, BoundedQuorumEndpointCount,
    BoundedQuorumEndpointCountConstructorParams, CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
    ChainAccessScope, ChainAccessScopeChainNarrowing, ChainOperation, ChainPqServiceCapabilities,
    DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
    DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams,
    EVM_BLOCK_HASH_BYTES, MAX_SCOPE_ALLOWED_CONTRACTS, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT, NonZeroEvmDigest32, NonZeroEvmDigest32ConstructorParams,
    VerifiedBaseContractAllowlist, VerifiedBaseContractAllowlistConstructorParams,
    VerifiedBaseOperationScope, VerifiedBaseOperationScopeConstructorParams,
    VerifiedBaseScopeAndCapabilities, VerifiedBaseScopeAndCapabilitiesConstructorParams,
    VerifiedChainPqContractAllowlist, VerifiedChainPqContractAllowlistConstructorParams,
    VerifiedChainPqOperationScope, VerifiedChainPqOperationScopeConstructorParams,
    VerifiedChainPqScopeAndCapabilities, VerifiedChainPqScopeAndCapabilitiesConstructorParams,
    build_base_service_capabilities, build_chain_pq_service_capabilities,
};
use chain_port::ledger_views::MAX_CT_PROOF_PACKET_BYTES;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::MAX_INTENT_CALL_PAYLOAD_BYTES;

use super::{build_evm_principal, build_pq_principal, copy_array, select_all};

fn candidate_principals(selector: u8, seed_fill: u8) -> BTreeSet<PrincipalId> {
    let mut set = BTreeSet::new();
    match selector & 0x03 {
        0 => {}
        1 => {
            set.insert(build_evm_principal(seed_fill.max(1)));
        }
        2 => {
            set.insert(build_pq_principal(seed_fill.max(1)));
        }
        _ => {
            for offset in 0_u8..=33_u8 {
                let fill = seed_fill.wrapping_add(offset).max(1);
                set.insert(if (selector & 0x04) == 0 {
                    build_evm_principal(fill)
                } else {
                    build_pq_principal(fill)
                });
            }
        }
    }
    set
}

pub(super) fn exercise_boundary_witnesses(
    data: &[u8],
    fuzzed_scope: Option<&ChainAccessScope>,
    fuzzed_base: Option<&BaseServiceCapabilities>,
    fuzzed_pq: Option<&ChainPqServiceCapabilities>,
) {
    let [b0, b1, b2, b3, b4, b5, b6, b7] = copy_array(data, 96);
    let principals = candidate_principals(b0, b1);

    if let Ok(base_list) =
        VerifiedBaseContractAllowlist::try_new(VerifiedBaseContractAllowlistConstructorParams {
            principals: principals.clone(),
        })
    {
        assert!((1..=MAX_SCOPE_ALLOWED_CONTRACTS).contains(&base_list.principals().len()));
    }
    if let Ok(pq_list) = VerifiedChainPqContractAllowlist::try_new(
        VerifiedChainPqContractAllowlistConstructorParams { principals },
    ) {
        assert!((1..=MAX_SCOPE_ALLOWED_CONTRACTS).contains(&pq_list.principals().len()));
    }

    let reg_fill = b1.max(1);
    let adapter_fill = if (b0 & 0x08) != 0 {
        reg_fill
    } else {
        b1.wrapping_add(1).max(1)
    };
    let evm_reg = if (b0 & 0x10) != 0 {
        build_pq_principal(reg_fill)
    } else {
        build_evm_principal(reg_fill)
    };
    let pq_reg = if (b0 & 0x20) != 0 {
        build_evm_principal(reg_fill)
    } else {
        build_pq_principal(reg_fill)
    };
    if let Ok(pair) = DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
        registry_contract: evm_reg,
        adapter_registry_contract: build_evm_principal(adapter_fill),
    }) {
        assert_ne!(pair.registry_contract(), pair.adapter_registry_contract());
    }
    if let Ok(pair) =
        DistinctChainPqContractPair::try_new(DistinctChainPqContractPairConstructorParams {
            registry_contract: pq_reg,
            adapter_registry_contract: build_pq_principal(adapter_fill),
        })
    {
        assert_ne!(pair.registry_contract(), pair.adapter_registry_contract());
    }

    let digest_bytes: [u8; EVM_BLOCK_HASH_BYTES] = copy_array(data, 104);
    if let Ok(digest) = NonZeroEvmDigest32::try_new(NonZeroEvmDigest32ConstructorParams {
        bytes: digest_bytes,
    }) {
        assert_ne!(digest.to_bytes(), [0_u8; EVM_BLOCK_HASH_BYTES]);
    }

    let proof_bytes = usize::from(u16::from_le_bytes([b2, b3]));
    if let Ok(bound) =
        BoundedCtJmtProofCeilingBytes::try_new(BoundedCtJmtProofCeilingBytesConstructorParams {
            bytes: proof_bytes,
        })
    {
        assert!((1..=MAX_CT_PROOF_PACKET_BYTES).contains(&bound.bytes()));
    }

    let tx_bytes = MAX_INTENT_CALL_PAYLOAD_BYTES
        .saturating_sub(usize::from(b4 & 0x0F))
        .saturating_add(usize::from(b5 & 0x0F));
    if let Ok(bound) =
        BoundedChainPqTxMaxBytes::try_new(BoundedChainPqTxMaxBytesConstructorParams {
            bytes: tx_bytes,
        })
    {
        assert!(bound.bytes() >= MAX_INTENT_CALL_PAYLOAD_BYTES);
    }

    let code_bytes = CHAIN_PQ_MAX_CONTRACT_CODE_BYTES
        .saturating_sub(usize::from(b5 & 0x0F))
        .saturating_add(usize::from(b6 & 0x0F));
    if let Ok(bound) = BoundedChainPqMaxContractCodeBytes::try_new(
        BoundedChainPqMaxContractCodeBytesConstructorParams { bytes: code_bytes },
    ) {
        assert!(bound.bytes() >= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES);
    }

    let poa_count = u16::from_le_bytes([b6, b7 & 0x01]);
    if let Ok(bound) =
        BoundedPoaValidatorCount::try_new(BoundedPoaValidatorCountConstructorParams {
            operator_count: poa_count,
        })
    {
        assert!(bound.operator_count() >= MIN_POA_VALIDATOR_OPERATOR_COUNT);
    }

    if let Ok(bound) =
        BoundedQuorumEndpointCount::try_new(BoundedQuorumEndpointCountConstructorParams {
            endpoint_count: b7,
        })
    {
        assert!(bound.endpoint_count() >= MIN_QUORUM_ENDPOINT_COUNT);
    }

    let op = select_all(&ChainOperation::ALL, b2);
    if let Some(scope) = fuzzed_scope {
        match scope.clone().into_chain_narrowing() {
            ChainAccessScopeChainNarrowing::Base(base_scope) => {
                if let Ok(op_scope) = VerifiedBaseOperationScope::try_new(
                    VerifiedBaseOperationScopeConstructorParams {
                        operation: op,
                        required_access_scope: base_scope.clone(),
                    },
                ) {
                    assert!(
                        op_scope
                            .required_access_scope()
                            .as_access_scope()
                            .admits_operation(op_scope.operation())
                    );
                }
                let caps = fuzzed_base
                    .cloned()
                    .unwrap_or_else(|| build_base_service_capabilities(Default::default()));
                if let Ok(pair) = VerifiedBaseScopeAndCapabilities::try_new(
                    VerifiedBaseScopeAndCapabilitiesConstructorParams {
                        access_scope: base_scope,
                        service_capabilities: caps,
                    },
                ) {
                    assert_eq!(
                        pair.access_scope().as_access_scope().caip2_chain_id(),
                        pair.service_capabilities().caip2_chain_id()
                    );
                }
            }
            ChainAccessScopeChainNarrowing::ChainPq(pq_scope) => {
                if let Ok(op_scope) = VerifiedChainPqOperationScope::try_new(
                    VerifiedChainPqOperationScopeConstructorParams {
                        operation: op,
                        required_access_scope: pq_scope.clone(),
                    },
                ) {
                    assert!(
                        op_scope
                            .required_access_scope()
                            .as_access_scope()
                            .admits_operation(op_scope.operation())
                    );
                }
                let caps = fuzzed_pq
                    .cloned()
                    .unwrap_or_else(|| build_chain_pq_service_capabilities(Default::default()));
                if let Ok(pair) = VerifiedChainPqScopeAndCapabilities::try_new(
                    VerifiedChainPqScopeAndCapabilitiesConstructorParams {
                        access_scope: pq_scope,
                        service_capabilities: caps,
                    },
                ) {
                    assert_eq!(
                        pair.access_scope().as_access_scope().caip2_chain_id(),
                        pair.service_capabilities().caip2_chain_id()
                    );
                }
            }
        }
    }
}
