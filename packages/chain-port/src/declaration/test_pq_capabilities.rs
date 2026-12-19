//! Unit tests for Stage-2 `Chain_PQ` bound witnesses and [`ChainPqServiceCapabilities`].

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, MAX_INTENT_CALL_PAYLOAD_BYTES,
    build_caip2_chain_id,
};

use crate::ledger_views::{
    CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES, MAX_CT_PROOF_PACKET_BYTES, PqPairingPrecompileMode,
};

use super::{
    BoundedChainPqMaxContractCodeBytes,
    BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides, BoundedChainPqTxMaxBytes,
    BoundedChainPqTxMaxBytesConstructorParamsOverrides, BoundedCtJmtProofCeilingBytes,
    BoundedCtJmtProofCeilingBytesConstructorParamsOverrides, BoundedPoaValidatorCount,
    BoundedPoaValidatorCountConstructorParamsOverrides, CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
    ChainDeclarationError, ChainPqAdmittedVerifierForm, ChainPqServiceCapabilities,
    ChainPqServiceCapabilitiesConstructorParamsOverrides, DistinctChainPqContractPair,
    DistinctChainPqContractPairConstructorParamsOverrides, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT, ValidatedChainPqServiceCapabilitiesParamsOverrides,
    ValidatedChainPqVerifierPolicy,
    build_bounded_chain_pq_max_contract_code_bytes_constructor_params,
    build_bounded_chain_pq_tx_max_bytes_constructor_params,
    build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params,
    build_bounded_poa_validator_count_constructor_params,
    build_chain_pq_service_capabilities_constructor_params,
    build_distinct_chain_pq_contract_pair_constructor_params,
    build_validated_chain_pq_service_capabilities_params,
};

/// Covers: LC-01, LC-08, LC04, BS29, BRANCH-PQ-CAPABILITIES-PRECOMPILE-VERIFIER-OR-WIDTH-REFUSAL
/// Contract: DistinctChainPqContractPair::try_new and ChainPqServiceCapabilities::try_new refuse Eip155 CAIP-2, 20B or duplicate contracts, all 8 disabled QRVM precompile or legacy 0x01/0x07 guards, empty verifier sets, standalone classical Schnorr* verifiers, and conjunctive Alternative D verifiers under DisabledStandaloneClassical.
/// Arrange: Eip155 CAIP-2, 20B contract, duplicate 64B contracts, all 8 precompile/genesis guard false overrides, empty verifiers, SchnorrG2Direct verifier, and AlternativeDConjunctiveRegimeB under DisabledStandaloneClassical.
/// Act: evaluate DistinctChainPqContractPair::try_new and ChainPqServiceCapabilities::try_new on each invalid case.
/// Assert: each refusal returns its exact ChainDeclarationError (with reference-downcast DeploymentIdentityError on 20B contract width mismatch).
#[test]
fn chain_pq_capabilities_refuse_wrong_namespace_width_disabled_precompiles_and_disallowed_verifiers()
 {
    // Arrange
    let evm_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let same_pq = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });

    // Act
    let width_err = DistinctChainPqContractPair::try_new(
        build_distinct_chain_pq_contract_pair_constructor_params(
            DistinctChainPqContractPairConstructorParamsOverrides {
                registry_contract: Some(evm_contract),
                ..Default::default()
            },
        ),
    )
    .expect_err("20B contract on Chain_PQ must fail");
    let dup_pair = DistinctChainPqContractPair::try_new(
        build_distinct_chain_pq_contract_pair_constructor_params(
            DistinctChainPqContractPairConstructorParamsOverrides {
                registry_contract: Some(same_pq.clone()),
                adapter_registry_contract: Some(same_pq),
            },
        ),
    );
    let wrong_ns = ChainPqServiceCapabilities::try_new(
        build_chain_pq_service_capabilities_constructor_params(
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                caip2_chain_id: Some(build_caip2_chain_id(
                    Caip2ChainIdConstructorParamsOverrides {
                        namespace: Some(Caip2ChainNamespace::Eip155),
                        chain_id: Some(8_453),
                    },
                )),
                ..Default::default()
            },
        ),
    );
    let disabled_precompile_guards = [
        (
            "0x03_cshake",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                native_mldsa87_0x03_and_cshake256_512_enabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x06_0x08",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                shake256_0x06_and_kmac256_0x08_enabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x09_0x0a",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                mlwe_pop_0x09_and_deliver_0x0a_enabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x0b_contract",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                contract_only_p256_p384_0x0b_enabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x0b_sender_off",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                p256_p384_0x0b_sender_auth_disabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x0d_0x0e",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                sha512_0x0d_and_randao_0x0e_enabled: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x01_off",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                legacy_0x01_ecrecover_disabled_from_genesis: Some(false),
                ..Default::default()
            },
        ),
        (
            "0x07_off",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                legacy_0x07_disabled_from_genesis: Some(false),
                ..Default::default()
            },
        ),
    ];
    let empty_verifiers = ChainPqServiceCapabilities::try_new(
        build_chain_pq_service_capabilities_constructor_params(
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                admitted_verifier_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
        ),
    );
    let standalone_classical = ChainPqServiceCapabilities::try_new(
        build_chain_pq_service_capabilities_constructor_params(
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                admitted_verifier_forms: Some(BTreeSet::from([VerifierForm::SchnorrG2Direct])),
                ..Default::default()
            },
        ),
    );
    let conjunctive_when_disabled = ChainPqServiceCapabilities::try_new(
        build_chain_pq_service_capabilities_constructor_params(
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                pairing_precompile_mode: Some(PqPairingPrecompileMode::DisabledStandaloneClassical),
                admitted_verifier_forms: Some(BTreeSet::from([
                    VerifierForm::AlternativeDConjunctiveRegimeB,
                ])),
                ..Default::default()
            },
        ),
    );

    // Assert
    let expected_dep_err = DeploymentIdentityError::PrincipalIdFormMismatch {
        expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        actual_form: PrincipalIdFormDescriptor::EvmBytes20,
    };
    assert_eq!(
        width_err,
        ChainDeclarationError::DeploymentIdentity(expected_dep_err.clone())
    );
    assert_eq!(
        width_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_dep_err)
    );
    assert_eq!(
        dup_pair,
        Err(ChainDeclarationError::DuplicateRegistryAndAdapterContracts)
    );
    assert_eq!(
        wrong_ns,
        Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch {
            expected_namespace: Caip2ChainNamespace::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    for (guard_name, overrides) in disabled_precompile_guards {
        assert_eq!(
            ChainPqServiceCapabilities::try_new(
                build_chain_pq_service_capabilities_constructor_params(overrides)
            ),
            Err(ChainDeclarationError::MandatoryProtocolGuardDisabled),
            "disabling Chain_PQ precompile guard '{guard_name}' must fail"
        );
    }
    assert_eq!(
        empty_verifiers,
        Err(ChainDeclarationError::EmptyAdmittedFormSet)
    );
    assert_eq!(
        standalone_classical,
        Err(
            ChainDeclarationError::StandaloneClassicalVerifierOnChainPq {
                verifier_form: VerifierForm::SchnorrG2Direct,
            }
        )
    );
    assert_eq!(
        conjunctive_when_disabled,
        Err(
            ChainDeclarationError::ConjunctivePairingVerifierDisallowedByMode {
                verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
                pairing_mode: PqPairingPrecompileMode::DisabledStandaloneClassical,
            }
        )
    );
} // chain_pq_capabilities_refuse_wrong_namespace_width_disabled_precompiles_and_disallowed_verifiers

/// Covers: LC-06, LC-07, LC-10, LC-11, FF-04, LI-01, R10, R13, LC09, BRANCH-PQ-CAPABILITIES-PROOF-RUNTIME-OR-POA-REFUSAL
/// Contract: Chain_PQ bound witnesses and ChainPqServiceCapabilities::try_new refuse 0 or >= 4 KiB proof ceilings, undersized txMaxSize/MaxCodeSize, < 21 PoA operators or >= 1/3 operator voting power, all 8 disabled runtime/protocol guards, empty form sets, and < 3 quorum endpoints.
/// Arrange: proof ceilings 0 and 4_096, txMaxSize 1_572_863, MaxCodeSize 65_535, PoA count 20, single_operator_power_below_one_third = false, all 8 runtime/protocol guard false overrides, empty content_terms/payment_asset forms, and quorum_endpoint_count = 2.
/// Act: evaluate try_new on the four Chain_PQ bound witnesses and ChainPqServiceCapabilities across the refusal table.
/// Assert: each refusal returns ProofCeilingOutOfBounds, ChainPqRuntimeLimitBelowFloor, ValidatorSetBelowBftFloor, MandatoryProtocolGuardDisabled, EmptyAdmittedFormSet, or QuorumEndpointCountBelowMinimum.
#[test]
fn chain_pq_capabilities_and_bound_witnesses_refuse_4kib_proof_overflow_undersized_runtime_and_sub_bft_poa()
 {
    // Arrange
    let zero_proof_params = build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params(
        BoundedCtJmtProofCeilingBytesConstructorParamsOverrides { bytes: Some(0) },
    );
    let low_tx_params = build_bounded_chain_pq_tx_max_bytes_constructor_params(
        BoundedChainPqTxMaxBytesConstructorParamsOverrides {
            bytes: Some(MAX_INTENT_CALL_PAYLOAD_BYTES - 1),
        },
    );
    let low_code_params = build_bounded_chain_pq_max_contract_code_bytes_constructor_params(
        BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides {
            bytes: Some(CHAIN_PQ_MAX_CONTRACT_CODE_BYTES - 1),
        },
    );
    let low_poa_params = build_bounded_poa_validator_count_constructor_params(
        BoundedPoaValidatorCountConstructorParamsOverrides {
            operator_count: Some(20),
        },
    );
    let cap_refusals = [
        (
            "4kib_proof",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                ct_jmt_512_proof_ceiling_bytes: Some(CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES),
                ..Default::default()
            },
            ChainDeclarationError::ProofCeilingOutOfBounds {
                actual_bytes: CT_PROOF_PACKET_EXCLUSIVE_CEILING_BYTES,
                max_bytes: MAX_CT_PROOF_PACKET_BYTES,
            },
        ),
        (
            "low_tx",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                tx_max_size_bytes: Some(MAX_INTENT_CALL_PAYLOAD_BYTES - 1),
                ..Default::default()
            },
            ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES - 1,
                min_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            },
        ),
        (
            "low_code",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                max_contract_code_bytes: Some(CHAIN_PQ_MAX_CONTRACT_CODE_BYTES - 1),
                ..Default::default()
            },
            ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES - 1,
                min_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
            },
        ),
        (
            "low_poa",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                poa_validator_operator_count: Some(20),
                ..Default::default()
            },
            ChainDeclarationError::ValidatorSetBelowBftFloor {
                operator_count: 20,
                min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                single_operator_power_below_one_third: true,
            },
        ),
        (
            "concentrated_poa",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                single_operator_power_below_one_third: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::ValidatorSetBelowBftFloor {
                operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                single_operator_power_below_one_third: false,
            },
        ),
        (
            "receipts_root_64b",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                receipts_root_64b_and_segregated_witness_enabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "sponsorship",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                native_sponsorship_and_quota_allowances_enabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "vector_metering",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                three_dimensional_vector_metering_enabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "content_terms_guard",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                requires_mandatory_content_terms: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "delivery_only",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                direct_entitlement_transfer_and_approval_disabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "reentrancy_envelope",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                reentrancy_and_envelope_recording_enforced: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "unbounded_supply",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                dynamic_unbounded_supply_enabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "state_locked_deploy_id",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                state_locked_deployment_id_allocation_enabled: Some(false),
                ..Default::default()
            },
            ChainDeclarationError::MandatoryProtocolGuardDisabled,
        ),
        (
            "empty_terms",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                admitted_content_terms_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
            ChainDeclarationError::EmptyAdmittedFormSet,
        ),
        (
            "empty_assets",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                admitted_payment_asset_forms: Some(BTreeSet::new()),
                ..Default::default()
            },
            ChainDeclarationError::EmptyAdmittedFormSet,
        ),
        (
            "low_quorum",
            ChainPqServiceCapabilitiesConstructorParamsOverrides {
                quorum_endpoint_count: Some(2),
                ..Default::default()
            },
            ChainDeclarationError::QuorumEndpointCountBelowMinimum {
                actual_count: 2,
                min_count: MIN_QUORUM_ENDPOINT_COUNT,
            },
        ),
    ];

    // Act
    let zero_proof = BoundedCtJmtProofCeilingBytes::try_new(zero_proof_params);
    let low_tx = BoundedChainPqTxMaxBytes::try_new(low_tx_params);
    let low_code = BoundedChainPqMaxContractCodeBytes::try_new(low_code_params);
    let low_poa_witness = BoundedPoaValidatorCount::try_new(low_poa_params);

    // Assert
    assert_eq!(
        zero_proof,
        Err(ChainDeclarationError::ProofCeilingOutOfBounds {
            actual_bytes: 0,
            max_bytes: MAX_CT_PROOF_PACKET_BYTES,
        })
    );
    assert_eq!(
        low_tx,
        Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
            actual_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES - 1,
            min_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
        })
    );
    assert_eq!(
        low_code,
        Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
            actual_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES - 1,
            min_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
        })
    );
    assert_eq!(
        low_poa_witness,
        Err(ChainDeclarationError::ValidatorSetBelowBftFloor {
            operator_count: 20,
            min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
            single_operator_power_below_one_third: true,
        })
    );
    for (case_name, overrides, expected) in cap_refusals {
        assert_eq!(
            ChainPqServiceCapabilities::try_new(
                build_chain_pq_service_capabilities_constructor_params(overrides)
            ),
            Err(expected),
            "Chain_PQ capability refusal case '{case_name}' must match"
        );
    }
} // chain_pq_capabilities_and_bound_witnesses_refuse_4kib_proof_overflow_undersized_runtime_and_sub_bft_poa

/// Covers: LC-01, LC-06, LC-07, LC-08, LC-10, LC-11, FF-04, LI-01, R10, R11, R13, LC04, LC09, BS29, S43, X33, BRANCH-PQ-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID
/// Contract: ChainPqServiceCapabilities::try_new and ChainPqServiceCapabilities::from_validated encapsulate 64B contracts, 0x03..0x19 QRVM precompile posture, < 4 KiB proof ceiling, 1.5 MiB txMaxSize, 64 KiB MaxCodeSize, 21+ < 1/3 PoA operators, B_freeze continuity, and >= 3 quorum endpoints.
/// Arrange: valid ChainPqServiceCapabilitiesConstructorParams and ValidatedChainPqServiceCapabilitiesParams under ConjunctiveAlternativeDOnly.
/// Act: construct via try_new and from_validated and inspect typed getters.
/// Assert: both instances expose ChainPq CAIP-2, distinct 64B contracts, ct_jmt_512_proof_ceiling_bytes <= 4_095, tx_max_size_bytes >= 1_572_864, max_contract_code_bytes >= 65_536, poa_validator_operator_count >= 21, and pairing_precompile_mode ConjunctiveAlternativeDOnly.
#[test]
fn chain_pq_capabilities_try_new_and_from_validated_encapsulate_post_quantum_runtime_invariants() {
    // Arrange
    let try_params = build_chain_pq_service_capabilities_constructor_params(
        ChainPqServiceCapabilitiesConstructorParamsOverrides::default(),
    );
    let val_params = build_validated_chain_pq_service_capabilities_params(
        ValidatedChainPqServiceCapabilitiesParamsOverrides {
            verifier_policy: Some(
                ValidatedChainPqVerifierPolicy::ConjunctiveAlternativeDOnly {
                    primary_verifier: ChainPqAdmittedVerifierForm::AlternativeDConjunctiveRegimeB,
                    additional_verifiers: BTreeSet::from([
                        ChainPqAdmittedVerifierForm::Lnp22VeCat5RegimeB,
                    ]),
                },
            ),
            ..ValidatedChainPqServiceCapabilitiesParamsOverrides::default()
        },
    );

    // Act
    let from_try =
        ChainPqServiceCapabilities::try_new(try_params).expect("valid Chain_PQ capabilities");
    let from_val = ChainPqServiceCapabilities::from_validated(val_params);

    // Assert
    for caps in [&from_try, &from_val] {
        assert_eq!(
            caps.caip2_chain_id().namespace(),
            Caip2ChainNamespace::ChainPq
        );
        assert_eq!(
            caps.registry_contract().form_descriptor(),
            PrincipalIdFormDescriptor::ProtocolBytes64
        );
        assert_eq!(
            caps.adapter_registry_contract().form_descriptor(),
            PrincipalIdFormDescriptor::ProtocolBytes64
        );
        assert_ne!(caps.registry_contract(), caps.adapter_registry_contract());
        assert!(caps.native_mldsa87_0x03_and_cshake256_512_enabled());
        assert!(caps.legacy_0x01_ecrecover_disabled_from_genesis());
        assert!(caps.legacy_0x07_disabled_from_genesis());
        assert_eq!(
            caps.ct_jmt_512_proof_ceiling_bytes(),
            MAX_CT_PROOF_PACKET_BYTES
        );
        assert_eq!(caps.tx_max_size_bytes(), MAX_INTENT_CALL_PAYLOAD_BYTES);
        assert_eq!(
            caps.max_contract_code_bytes(),
            CHAIN_PQ_MAX_CONTRACT_CODE_BYTES
        );
        assert_eq!(
            caps.poa_validator_operator_count(),
            MIN_POA_VALIDATOR_OPERATOR_COUNT
        );
        assert!(caps.single_operator_power_below_one_third());
        assert_eq!(
            caps.pairing_precompile_mode(),
            PqPairingPrecompileMode::ConjunctiveAlternativeDOnly
        );
    }
    assert!(
        from_val
            .admitted_verifier_forms()
            .contains(&VerifierForm::AlternativeDConjunctiveRegimeB)
    );
} // chain_pq_capabilities_try_new_and_from_validated_encapsulate_post_quantum_runtime_invariants
