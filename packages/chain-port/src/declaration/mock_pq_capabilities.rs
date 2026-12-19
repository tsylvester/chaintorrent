//! Reusable `test-support` builders for [`ImportedHardBFreezeSnapshot`] and [`ChainPqServiceCapabilities`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ChainPqCaip2ChainId, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot,
    MerkleRootConstructorParamsOverrides, build_ct_merkle_512_root, build_merkle_root,
};

use crate::ledger_views::{
    ChainIdentifier, MAX_CT_PROOF_PACKET_BYTES, PqPairingPrecompileMode, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture,
};

use super::interface::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, EVM_BLOCK_HASH_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT, PureLatticePqVerifierForm,
};
use super::interface_capabilities::{
    BoundedChainPqMaxContractCodeBytes, BoundedChainPqTxMaxBytes, BoundedCtJmtProofCeilingBytes,
    BoundedPoaValidatorCount, BoundedQuorumEndpointCount, ChainPqBFreezeContinuitySummary,
    ChainPqServiceCapabilities, ChainPqServiceCapabilitiesConstructorParams,
    DistinctChainPqContractPair, ImportedHardBFreezeSnapshot,
    ImportedHardBFreezeSnapshotConstructorParams, NonZeroEvmDigest32,
    ValidatedChainPqServiceCapabilitiesParams, ValidatedChainPqVerifierPolicy,
    ValidatedImportedHardBFreezeSnapshotParams,
};
use super::mock::{build_pq_principal_with_fill, default_caip2_for_chain, default_chain_pq_caip2};
use super::mock_capabilities::{
    BoundedChainPqMaxContractCodeBytesOverrides, BoundedChainPqTxMaxBytesOverrides,
    BoundedCtJmtProofCeilingBytesOverrides, BoundedPoaValidatorCountOverrides,
    BoundedQuorumEndpointCountOverrides, DistinctChainPqContractPairOverrides,
    NonZeroEvmDigest32Overrides, build_bounded_chain_pq_max_contract_code_bytes,
    build_bounded_chain_pq_tx_max_bytes, build_bounded_ct_jmt_proof_ceiling_bytes,
    build_bounded_poa_validator_count, build_bounded_quorum_endpoint_count,
    build_distinct_chain_pq_contract_pair, build_non_zero_evm_digest32,
};

/// Optional field overrides for [`build_imported_hard_b_freeze_snapshot_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportedHardBFreezeSnapshotConstructorParamsOverrides {
    pub base_freeze_block_height: Option<u64>,
    pub base_freeze_block_hash: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
    pub base_freeze_state_root: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
    pub imported_genesis_state_root: Option<MerkleRoot>,
    pub verified_mldsa87_anchor_records: Option<u64>,
    pub auto_refunded_undelivered_locks: Option<u64>,
    pub secp256k1_migration_authority_admitted: Option<bool>,
    pub swarm_ciphertext_reencryption_required: Option<bool>,
}

/// Builds valid [`ImportedHardBFreezeSnapshotConstructorParams`].
#[must_use]
pub fn build_imported_hard_b_freeze_snapshot_constructor_params(
    overrides: ImportedHardBFreezeSnapshotConstructorParamsOverrides,
) -> ImportedHardBFreezeSnapshotConstructorParams {
    ImportedHardBFreezeSnapshotConstructorParams {
        base_freeze_block_height: overrides.base_freeze_block_height.unwrap_or(10_000_000),
        base_freeze_block_hash: overrides
            .base_freeze_block_hash
            .unwrap_or([0x71_u8; EVM_BLOCK_HASH_BYTES]),
        base_freeze_state_root: overrides
            .base_freeze_state_root
            .unwrap_or([0x82_u8; EVM_BLOCK_HASH_BYTES]),
        imported_genesis_state_root: overrides.imported_genesis_state_root.unwrap_or_else(|| {
            build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0x93_u8; MERKLE_ROOT_BYTE_LENGTH]),
            })
        }),
        verified_mldsa87_anchor_records: overrides.verified_mldsa87_anchor_records.unwrap_or(128),
        auto_refunded_undelivered_locks: overrides.auto_refunded_undelivered_locks.unwrap_or(4),
        secp256k1_migration_authority_admitted: overrides
            .secp256k1_migration_authority_admitted
            .unwrap_or(false),
        swarm_ciphertext_reencryption_required: overrides
            .swarm_ciphertext_reencryption_required
            .unwrap_or(false),
    }
}

/// Optional field overrides for [`build_validated_imported_hard_b_freeze_snapshot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedImportedHardBFreezeSnapshotParamsOverrides {
    pub base_freeze_block_height: Option<NonZeroU64>,
    pub base_freeze_block_hash: Option<NonZeroEvmDigest32>,
    pub base_freeze_state_root: Option<NonZeroEvmDigest32>,
    pub imported_genesis_state_root: Option<CtMerkle512Root>,
    pub verified_mldsa87_anchor_records: Option<u64>,
    pub auto_refunded_undelivered_locks: Option<u64>,
}

/// Builds valid [`ValidatedImportedHardBFreezeSnapshotParams`].
#[must_use]
pub fn build_validated_imported_hard_b_freeze_snapshot_params(
    overrides: ValidatedImportedHardBFreezeSnapshotParamsOverrides,
) -> ValidatedImportedHardBFreezeSnapshotParams {
    ValidatedImportedHardBFreezeSnapshotParams {
        base_freeze_block_height: overrides
            .base_freeze_block_height
            .unwrap_or_else(|| NonZeroU64::new(10_000_000).expect("constant height is non-zero")),
        base_freeze_block_hash: overrides.base_freeze_block_hash.unwrap_or_else(|| {
            build_non_zero_evm_digest32(NonZeroEvmDigest32Overrides {
                bytes: Some([0x71_u8; EVM_BLOCK_HASH_BYTES]),
            })
        }),
        base_freeze_state_root: overrides.base_freeze_state_root.unwrap_or_else(|| {
            build_non_zero_evm_digest32(NonZeroEvmDigest32Overrides {
                bytes: Some([0x82_u8; EVM_BLOCK_HASH_BYTES]),
            })
        }),
        imported_genesis_state_root: overrides
            .imported_genesis_state_root
            .unwrap_or_else(|| build_ct_merkle_512_root(Default::default())),
        verified_mldsa87_anchor_records: overrides.verified_mldsa87_anchor_records.unwrap_or(128),
        auto_refunded_undelivered_locks: overrides.auto_refunded_undelivered_locks.unwrap_or(4),
    }
}

/// Optional field overrides for [`build_imported_hard_b_freeze_snapshot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportedHardBFreezeSnapshotOverrides {
    pub base_freeze_block_height: Option<u64>,
    pub base_freeze_block_hash: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
    pub base_freeze_state_root: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
    pub imported_genesis_state_root: Option<MerkleRoot>,
    pub verified_mldsa87_anchor_records: Option<u64>,
    pub auto_refunded_undelivered_locks: Option<u64>,
    pub secp256k1_migration_authority_admitted: Option<bool>,
    pub swarm_ciphertext_reencryption_required: Option<bool>,
}

/// Builds a validated [`ImportedHardBFreezeSnapshot`].
#[must_use]
pub fn build_imported_hard_b_freeze_snapshot(
    overrides: ImportedHardBFreezeSnapshotOverrides,
) -> ImportedHardBFreezeSnapshot {
    ImportedHardBFreezeSnapshot::try_new(build_imported_hard_b_freeze_snapshot_constructor_params(
        ImportedHardBFreezeSnapshotConstructorParamsOverrides {
            base_freeze_block_height: overrides.base_freeze_block_height,
            base_freeze_block_hash: overrides.base_freeze_block_hash,
            base_freeze_state_root: overrides.base_freeze_state_root,
            imported_genesis_state_root: overrides.imported_genesis_state_root,
            verified_mldsa87_anchor_records: overrides.verified_mldsa87_anchor_records,
            auto_refunded_undelivered_locks: overrides.auto_refunded_undelivered_locks,
            secp256k1_migration_authority_admitted: overrides
                .secp256k1_migration_authority_admitted,
            swarm_ciphertext_reencryption_required: overrides
                .swarm_ciphertext_reencryption_required,
        },
    ))
    .expect("built ImportedHardBFreezeSnapshotConstructorParams satisfy B_freeze invariants")
}

/// Optional field overrides for [`build_chain_pq_service_capabilities_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqServiceCapabilitiesConstructorParamsOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub registry_contract: Option<PrincipalId>,
    pub adapter_registry_contract: Option<PrincipalId>,
    pub native_mldsa87_0x03_and_cshake256_512_enabled: Option<bool>,
    pub shake256_0x06_and_kmac256_0x08_enabled: Option<bool>,
    pub mlwe_pop_0x09_and_deliver_0x0a_enabled: Option<bool>,
    pub contract_only_p256_p384_0x0b_enabled: Option<bool>,
    pub p256_p384_0x0b_sender_auth_disabled: Option<bool>,
    pub sha512_0x0d_and_randao_0x0e_enabled: Option<bool>,
    pub legacy_0x01_ecrecover_disabled_from_genesis: Option<bool>,
    pub legacy_0x07_disabled_from_genesis: Option<bool>,
    pub pairing_precompile_mode: Option<PqPairingPrecompileMode>,
    pub utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    pub stark_verifier_posture: Option<PqStarkVerifierPosture>,
    pub ct_jmt_512_proof_ceiling_bytes: Option<usize>,
    pub receipts_root_64b_and_segregated_witness_enabled: Option<bool>,
    pub tx_max_size_bytes: Option<usize>,
    pub max_contract_code_bytes: Option<usize>,
    pub poa_validator_operator_count: Option<u16>,
    pub single_operator_power_below_one_third: Option<bool>,
    pub native_sponsorship_and_quota_allowances_enabled: Option<bool>,
    pub three_dimensional_vector_metering_enabled: Option<bool>,
    pub requires_mandatory_content_terms: Option<bool>,
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    pub b_freeze_continuity: Option<ChainPqBFreezeContinuitySummary>,
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<u8>,
}

/// Builds valid [`ChainPqServiceCapabilitiesConstructorParams`].
#[must_use]
pub fn build_chain_pq_service_capabilities_constructor_params(
    overrides: ChainPqServiceCapabilitiesConstructorParamsOverrides,
) -> ChainPqServiceCapabilitiesConstructorParams {
    let pairing_precompile_mode = overrides
        .pairing_precompile_mode
        .unwrap_or(PqPairingPrecompileMode::ConjunctiveAlternativeDOnly);
    let admitted_verifier_forms =
        overrides
            .admitted_verifier_forms
            .unwrap_or_else(|| match pairing_precompile_mode {
                PqPairingPrecompileMode::DisabledStandaloneClassical => BTreeSet::from([
                    VerifierForm::Lnp22VeCat5RegimeB,
                    VerifierForm::Lnp22VeCat3RegimeB,
                ]),
                PqPairingPrecompileMode::ConjunctiveAlternativeDOnly => BTreeSet::from([
                    VerifierForm::Lnp22VeCat5RegimeB,
                    VerifierForm::AlternativeDConjunctiveRegimeB,
                    VerifierForm::Lnp22VeCat3RegimeB,
                ]),
            });
    ChainPqServiceCapabilitiesConstructorParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(|| default_caip2_for_chain(ChainIdentifier::ChainPq)),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| build_pq_principal_with_fill(0x51_u8)),
        adapter_registry_contract: overrides
            .adapter_registry_contract
            .unwrap_or_else(|| build_pq_principal_with_fill(0x62_u8)),
        native_mldsa87_0x03_and_cshake256_512_enabled: overrides
            .native_mldsa87_0x03_and_cshake256_512_enabled
            .unwrap_or(true),
        shake256_0x06_and_kmac256_0x08_enabled: overrides
            .shake256_0x06_and_kmac256_0x08_enabled
            .unwrap_or(true),
        mlwe_pop_0x09_and_deliver_0x0a_enabled: overrides
            .mlwe_pop_0x09_and_deliver_0x0a_enabled
            .unwrap_or(true),
        contract_only_p256_p384_0x0b_enabled: overrides
            .contract_only_p256_p384_0x0b_enabled
            .unwrap_or(true),
        p256_p384_0x0b_sender_auth_disabled: overrides
            .p256_p384_0x0b_sender_auth_disabled
            .unwrap_or(true),
        sha512_0x0d_and_randao_0x0e_enabled: overrides
            .sha512_0x0d_and_randao_0x0e_enabled
            .unwrap_or(true),
        legacy_0x01_ecrecover_disabled_from_genesis: overrides
            .legacy_0x01_ecrecover_disabled_from_genesis
            .unwrap_or(true),
        legacy_0x07_disabled_from_genesis: overrides
            .legacy_0x07_disabled_from_genesis
            .unwrap_or(true),
        pairing_precompile_mode,
        utility_precompile_posture: overrides
            .utility_precompile_posture
            .unwrap_or(PqUtilityPrecompilePosture::RetainedQrvm512Adapted),
        stark_verifier_posture: overrides
            .stark_verifier_posture
            .unwrap_or(PqStarkVerifierPosture::ReservedFutureSeamInactive),
        ct_jmt_512_proof_ceiling_bytes: overrides
            .ct_jmt_512_proof_ceiling_bytes
            .unwrap_or(MAX_CT_PROOF_PACKET_BYTES),
        receipts_root_64b_and_segregated_witness_enabled: overrides
            .receipts_root_64b_and_segregated_witness_enabled
            .unwrap_or(true),
        tx_max_size_bytes: overrides
            .tx_max_size_bytes
            .unwrap_or(MAX_INTENT_CALL_PAYLOAD_BYTES),
        max_contract_code_bytes: overrides
            .max_contract_code_bytes
            .unwrap_or(CHAIN_PQ_MAX_CONTRACT_CODE_BYTES),
        poa_validator_operator_count: overrides
            .poa_validator_operator_count
            .unwrap_or(MIN_POA_VALIDATOR_OPERATOR_COUNT),
        single_operator_power_below_one_third: overrides
            .single_operator_power_below_one_third
            .unwrap_or(true),
        native_sponsorship_and_quota_allowances_enabled: overrides
            .native_sponsorship_and_quota_allowances_enabled
            .unwrap_or(true),
        three_dimensional_vector_metering_enabled: overrides
            .three_dimensional_vector_metering_enabled
            .unwrap_or(true),
        requires_mandatory_content_terms: overrides
            .requires_mandatory_content_terms
            .unwrap_or(true),
        direct_entitlement_transfer_and_approval_disabled: overrides
            .direct_entitlement_transfer_and_approval_disabled
            .unwrap_or(true),
        reentrancy_and_envelope_recording_enforced: overrides
            .reentrancy_and_envelope_recording_enforced
            .unwrap_or(true),
        dynamic_unbounded_supply_enabled: overrides
            .dynamic_unbounded_supply_enabled
            .unwrap_or(true),
        state_locked_deployment_id_allocation_enabled: overrides
            .state_locked_deployment_id_allocation_enabled
            .unwrap_or(true),
        b_freeze_continuity: overrides.b_freeze_continuity.unwrap_or_else(|| {
            ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(
                build_imported_hard_b_freeze_snapshot(
                    ImportedHardBFreezeSnapshotOverrides::default(),
                ),
            )
        }),
        admitted_verifier_forms,
        admitted_content_terms_forms: overrides
            .admitted_content_terms_forms
            .unwrap_or_else(|| BTreeSet::from(ContentTermsFormDescriptor::ALL)),
        admitted_payment_asset_forms: overrides
            .admitted_payment_asset_forms
            .unwrap_or_else(|| BTreeSet::from(PaymentAssetIdFormDescriptor::ALL)),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        quorum_endpoint_count: overrides
            .quorum_endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
    }
}

/// Optional field overrides for [`build_validated_chain_pq_service_capabilities_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqServiceCapabilitiesParamsOverrides {
    pub caip2_chain_id: Option<ChainPqCaip2ChainId>,
    pub contracts: Option<DistinctChainPqContractPair>,
    pub verifier_policy: Option<ValidatedChainPqVerifierPolicy>,
    pub utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    pub stark_verifier_posture: Option<PqStarkVerifierPosture>,
    pub ct_jmt_512_proof_ceiling_bytes: Option<BoundedCtJmtProofCeilingBytes>,
    pub tx_max_size_bytes: Option<BoundedChainPqTxMaxBytes>,
    pub max_contract_code_bytes: Option<BoundedChainPqMaxContractCodeBytes>,
    pub poa_validator_operator_count: Option<BoundedPoaValidatorCount>,
    pub b_freeze_continuity: Option<ChainPqBFreezeContinuitySummary>,
    pub primary_content_terms_form: Option<ContentTermsFormDescriptor>,
    pub additional_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub primary_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub additional_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<BoundedQuorumEndpointCount>,
}

/// Builds valid [`ValidatedChainPqServiceCapabilitiesParams`].
#[must_use]
pub fn build_validated_chain_pq_service_capabilities_params(
    overrides: ValidatedChainPqServiceCapabilitiesParamsOverrides,
) -> ValidatedChainPqServiceCapabilitiesParams {
    ValidatedChainPqServiceCapabilitiesParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_chain_pq_caip2),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_chain_pq_contract_pair(DistinctChainPqContractPairOverrides::default())
        }),
        verifier_policy: overrides.verifier_policy.unwrap_or(
            ValidatedChainPqVerifierPolicy::DisabledStandaloneClassical {
                primary_verifier: PureLatticePqVerifierForm::Cat5RegimeB,
                additional_verifiers: BTreeSet::from([PureLatticePqVerifierForm::Cat3RegimeB]),
            },
        ),
        utility_precompile_posture: overrides
            .utility_precompile_posture
            .unwrap_or(PqUtilityPrecompilePosture::RetainedQrvm512Adapted),
        stark_verifier_posture: overrides
            .stark_verifier_posture
            .unwrap_or(PqStarkVerifierPosture::ReservedFutureSeamInactive),
        ct_jmt_512_proof_ceiling_bytes: overrides.ct_jmt_512_proof_ceiling_bytes.unwrap_or_else(
            || {
                build_bounded_ct_jmt_proof_ceiling_bytes(
                    BoundedCtJmtProofCeilingBytesOverrides::default(),
                )
            },
        ),
        tx_max_size_bytes: overrides.tx_max_size_bytes.unwrap_or_else(|| {
            build_bounded_chain_pq_tx_max_bytes(BoundedChainPqTxMaxBytesOverrides::default())
        }),
        max_contract_code_bytes: overrides.max_contract_code_bytes.unwrap_or_else(|| {
            build_bounded_chain_pq_max_contract_code_bytes(
                BoundedChainPqMaxContractCodeBytesOverrides::default(),
            )
        }),
        poa_validator_operator_count: overrides.poa_validator_operator_count.unwrap_or_else(|| {
            build_bounded_poa_validator_count(BoundedPoaValidatorCountOverrides::default())
        }),
        b_freeze_continuity: overrides
            .b_freeze_continuity
            .unwrap_or(ChainPqBFreezeContinuitySummary::PreCutoverBaseLive),
        primary_content_terms_form: overrides
            .primary_content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        additional_content_terms_forms: overrides
            .additional_content_terms_forms
            .unwrap_or_default(),
        primary_payment_asset_form: overrides
            .primary_payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        additional_payment_asset_forms: overrides
            .additional_payment_asset_forms
            .unwrap_or_default(),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        quorum_endpoint_count: overrides.quorum_endpoint_count.unwrap_or_else(|| {
            build_bounded_quorum_endpoint_count(BoundedQuorumEndpointCountOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_chain_pq_service_capabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqServiceCapabilitiesOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub registry_contract: Option<PrincipalId>,
    pub adapter_registry_contract: Option<PrincipalId>,
    pub native_mldsa87_0x03_and_cshake256_512_enabled: Option<bool>,
    pub shake256_0x06_and_kmac256_0x08_enabled: Option<bool>,
    pub mlwe_pop_0x09_and_deliver_0x0a_enabled: Option<bool>,
    pub contract_only_p256_p384_0x0b_enabled: Option<bool>,
    pub p256_p384_0x0b_sender_auth_disabled: Option<bool>,
    pub sha512_0x0d_and_randao_0x0e_enabled: Option<bool>,
    pub legacy_0x01_ecrecover_disabled_from_genesis: Option<bool>,
    pub legacy_0x07_disabled_from_genesis: Option<bool>,
    pub pairing_precompile_mode: Option<PqPairingPrecompileMode>,
    pub utility_precompile_posture: Option<PqUtilityPrecompilePosture>,
    pub stark_verifier_posture: Option<PqStarkVerifierPosture>,
    pub ct_jmt_512_proof_ceiling_bytes: Option<usize>,
    pub receipts_root_64b_and_segregated_witness_enabled: Option<bool>,
    pub tx_max_size_bytes: Option<usize>,
    pub max_contract_code_bytes: Option<usize>,
    pub poa_validator_operator_count: Option<u16>,
    pub single_operator_power_below_one_third: Option<bool>,
    pub native_sponsorship_and_quota_allowances_enabled: Option<bool>,
    pub three_dimensional_vector_metering_enabled: Option<bool>,
    pub requires_mandatory_content_terms: Option<bool>,
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    pub b_freeze_continuity: Option<ChainPqBFreezeContinuitySummary>,
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<u8>,
}

/// Builds a validated [`ChainPqServiceCapabilities`].
#[must_use]
pub fn build_chain_pq_service_capabilities(
    overrides: ChainPqServiceCapabilitiesOverrides,
) -> ChainPqServiceCapabilities {
    ChainPqServiceCapabilities::try_new(build_chain_pq_service_capabilities_constructor_params(
        ChainPqServiceCapabilitiesConstructorParamsOverrides {
            caip2_chain_id: overrides.caip2_chain_id,
            registry_contract: overrides.registry_contract,
            adapter_registry_contract: overrides.adapter_registry_contract,
            native_mldsa87_0x03_and_cshake256_512_enabled: overrides
                .native_mldsa87_0x03_and_cshake256_512_enabled,
            shake256_0x06_and_kmac256_0x08_enabled: overrides
                .shake256_0x06_and_kmac256_0x08_enabled,
            mlwe_pop_0x09_and_deliver_0x0a_enabled: overrides
                .mlwe_pop_0x09_and_deliver_0x0a_enabled,
            contract_only_p256_p384_0x0b_enabled: overrides.contract_only_p256_p384_0x0b_enabled,
            p256_p384_0x0b_sender_auth_disabled: overrides.p256_p384_0x0b_sender_auth_disabled,
            sha512_0x0d_and_randao_0x0e_enabled: overrides.sha512_0x0d_and_randao_0x0e_enabled,
            legacy_0x01_ecrecover_disabled_from_genesis: overrides
                .legacy_0x01_ecrecover_disabled_from_genesis,
            legacy_0x07_disabled_from_genesis: overrides.legacy_0x07_disabled_from_genesis,
            pairing_precompile_mode: overrides.pairing_precompile_mode,
            utility_precompile_posture: overrides.utility_precompile_posture,
            stark_verifier_posture: overrides.stark_verifier_posture,
            ct_jmt_512_proof_ceiling_bytes: overrides.ct_jmt_512_proof_ceiling_bytes,
            receipts_root_64b_and_segregated_witness_enabled: overrides
                .receipts_root_64b_and_segregated_witness_enabled,
            tx_max_size_bytes: overrides.tx_max_size_bytes,
            max_contract_code_bytes: overrides.max_contract_code_bytes,
            poa_validator_operator_count: overrides.poa_validator_operator_count,
            single_operator_power_below_one_third: overrides.single_operator_power_below_one_third,
            native_sponsorship_and_quota_allowances_enabled: overrides
                .native_sponsorship_and_quota_allowances_enabled,
            three_dimensional_vector_metering_enabled: overrides
                .three_dimensional_vector_metering_enabled,
            requires_mandatory_content_terms: overrides.requires_mandatory_content_terms,
            direct_entitlement_transfer_and_approval_disabled: overrides
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: overrides
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: overrides.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: overrides
                .state_locked_deployment_id_allocation_enabled,
            b_freeze_continuity: overrides.b_freeze_continuity,
            admitted_verifier_forms: overrides.admitted_verifier_forms,
            admitted_content_terms_forms: overrides.admitted_content_terms_forms,
            admitted_payment_asset_forms: overrides.admitted_payment_asset_forms,
            tls_profile_form: overrides.tls_profile_form,
            quorum_endpoint_count: overrides.quorum_endpoint_count,
        },
    ))
    .expect("built ChainPqServiceCapabilitiesConstructorParams satisfy Chain_PQ invariants")
}
