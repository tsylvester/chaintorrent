//! Reusable `test-support` builders for contract/digest/bound witnesses and [`BaseServiceCapabilities`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Eip155Caip2ChainId, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{BaseCatalogPricingPolicy, ChainIdentifier, MAX_CT_PROOF_PACKET_BYTES};

use super::interface::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, EVM_BLOCK_HASH_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT, ValidatedBasePricingPolicySet,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, BaseServiceCapabilitiesConstructorParams,
    BoundedChainPqMaxContractCodeBytes, BoundedChainPqMaxContractCodeBytesConstructorParams,
    BoundedChainPqTxMaxBytes, BoundedChainPqTxMaxBytesConstructorParams,
    BoundedCtJmtProofCeilingBytes, BoundedCtJmtProofCeilingBytesConstructorParams,
    BoundedPoaValidatorCount, BoundedPoaValidatorCountConstructorParams,
    BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
    DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams, NonZeroEvmDigest32,
    NonZeroEvmDigest32ConstructorParams, ValidatedBaseServiceCapabilitiesParams,
};
use super::mock::{
    build_evm_principal_with_fill, build_pq_principal_with_fill, default_caip2_for_chain,
    default_eip155_caip2,
};

/// Optional field overrides for [`build_distinct_base_contract_pair_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctBaseContractPairConstructorParamsOverrides {
    /// Optional replacement `20`-byte `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement distinct `20`-byte `adapter_registry_contract`.
    pub adapter_registry_contract: Option<PrincipalId>,
}

/// Builds valid [`DistinctBaseContractPairConstructorParams`].
#[must_use]
pub fn build_distinct_base_contract_pair_constructor_params(
    overrides: DistinctBaseContractPairConstructorParamsOverrides,
) -> DistinctBaseContractPairConstructorParams {
    DistinctBaseContractPairConstructorParams {
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| build_evm_principal_with_fill(0x11_u8)),
        adapter_registry_contract: overrides
            .adapter_registry_contract
            .unwrap_or_else(|| build_evm_principal_with_fill(0x22_u8)),
    }
}

/// Optional field overrides for [`build_distinct_base_contract_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctBaseContractPairOverrides {
    /// Optional replacement `20`-byte `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement distinct `20`-byte `adapter_registry_contract`.
    pub adapter_registry_contract: Option<PrincipalId>,
}

/// Builds a validated [`DistinctBaseContractPair`].
#[must_use]
pub fn build_distinct_base_contract_pair(
    overrides: DistinctBaseContractPairOverrides,
) -> DistinctBaseContractPair {
    DistinctBaseContractPair::try_new(build_distinct_base_contract_pair_constructor_params(
        DistinctBaseContractPairConstructorParamsOverrides {
            registry_contract: overrides.registry_contract,
            adapter_registry_contract: overrides.adapter_registry_contract,
        },
    ))
    .expect("built DistinctBaseContractPairConstructorParams satisfy distinct Base invariants")
}

/// Optional field overrides for [`build_distinct_chain_pq_contract_pair_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctChainPqContractPairConstructorParamsOverrides {
    /// Optional replacement `64`-byte `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement distinct `64`-byte `adapter_registry_contract`.
    pub adapter_registry_contract: Option<PrincipalId>,
}

/// Builds valid [`DistinctChainPqContractPairConstructorParams`].
#[must_use]
pub fn build_distinct_chain_pq_contract_pair_constructor_params(
    overrides: DistinctChainPqContractPairConstructorParamsOverrides,
) -> DistinctChainPqContractPairConstructorParams {
    DistinctChainPqContractPairConstructorParams {
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| build_pq_principal_with_fill(0x51_u8)),
        adapter_registry_contract: overrides
            .adapter_registry_contract
            .unwrap_or_else(|| build_pq_principal_with_fill(0x62_u8)),
    }
}

/// Optional field overrides for [`build_distinct_chain_pq_contract_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctChainPqContractPairOverrides {
    /// Optional replacement `64`-byte `registry_contract`.
    pub registry_contract: Option<PrincipalId>,
    /// Optional replacement distinct `64`-byte `adapter_registry_contract`.
    pub adapter_registry_contract: Option<PrincipalId>,
}

/// Builds a validated [`DistinctChainPqContractPair`].
#[must_use]
pub fn build_distinct_chain_pq_contract_pair(
    overrides: DistinctChainPqContractPairOverrides,
) -> DistinctChainPqContractPair {
    DistinctChainPqContractPair::try_new(build_distinct_chain_pq_contract_pair_constructor_params(
        DistinctChainPqContractPairConstructorParamsOverrides {
            registry_contract: overrides.registry_contract,
            adapter_registry_contract: overrides.adapter_registry_contract,
        },
    ))
    .expect("built DistinctChainPqContractPairConstructorParams satisfy Chain_PQ invariants")
}

/// Optional field overrides for [`build_non_zero_evm_digest32_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroEvmDigest32ConstructorParamsOverrides {
    /// Optional replacement `32`-byte digest array.
    pub bytes: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
}

/// Builds valid [`NonZeroEvmDigest32ConstructorParams`].
#[must_use]
pub fn build_non_zero_evm_digest32_constructor_params(
    overrides: NonZeroEvmDigest32ConstructorParamsOverrides,
) -> NonZeroEvmDigest32ConstructorParams {
    NonZeroEvmDigest32ConstructorParams {
        bytes: overrides.bytes.unwrap_or([0xAB_u8; EVM_BLOCK_HASH_BYTES]),
    }
}

/// Optional field overrides for [`build_non_zero_evm_digest32`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroEvmDigest32Overrides {
    /// Optional replacement `32`-byte digest array.
    pub bytes: Option<[u8; EVM_BLOCK_HASH_BYTES]>,
}

/// Builds a validated [`NonZeroEvmDigest32`].
#[must_use]
pub fn build_non_zero_evm_digest32(overrides: NonZeroEvmDigest32Overrides) -> NonZeroEvmDigest32 {
    NonZeroEvmDigest32::try_new(build_non_zero_evm_digest32_constructor_params(
        NonZeroEvmDigest32ConstructorParamsOverrides {
            bytes: overrides.bytes,
        },
    ))
    .expect("built NonZeroEvmDigest32ConstructorParams carry non-zero bytes")
}

/// Optional field overrides for [`build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedCtJmtProofCeilingBytesConstructorParamsOverrides {
    /// Optional replacement `< 4 KiB` proof ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds valid [`BoundedCtJmtProofCeilingBytesConstructorParams`].
#[must_use]
pub fn build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params(
    overrides: BoundedCtJmtProofCeilingBytesConstructorParamsOverrides,
) -> BoundedCtJmtProofCeilingBytesConstructorParams {
    BoundedCtJmtProofCeilingBytesConstructorParams {
        bytes: overrides.bytes.unwrap_or(MAX_CT_PROOF_PACKET_BYTES),
    }
}

/// Optional field overrides for [`build_bounded_ct_jmt_proof_ceiling_bytes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedCtJmtProofCeilingBytesOverrides {
    /// Optional replacement `< 4 KiB` proof ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds a validated [`BoundedCtJmtProofCeilingBytes`].
#[must_use]
pub fn build_bounded_ct_jmt_proof_ceiling_bytes(
    overrides: BoundedCtJmtProofCeilingBytesOverrides,
) -> BoundedCtJmtProofCeilingBytes {
    BoundedCtJmtProofCeilingBytes::try_new(
        build_bounded_ct_jmt_proof_ceiling_bytes_constructor_params(
            BoundedCtJmtProofCeilingBytesConstructorParamsOverrides {
                bytes: overrides.bytes,
            },
        ),
    )
    .expect("built BoundedCtJmtProofCeilingBytesConstructorParams lie within 1..=4_095")
}

/// Optional field overrides for [`build_bounded_chain_pq_tx_max_bytes_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqTxMaxBytesConstructorParamsOverrides {
    /// Optional replacement `txMaxSize` ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds valid [`BoundedChainPqTxMaxBytesConstructorParams`].
#[must_use]
pub fn build_bounded_chain_pq_tx_max_bytes_constructor_params(
    overrides: BoundedChainPqTxMaxBytesConstructorParamsOverrides,
) -> BoundedChainPqTxMaxBytesConstructorParams {
    BoundedChainPqTxMaxBytesConstructorParams {
        bytes: overrides.bytes.unwrap_or(MAX_INTENT_CALL_PAYLOAD_BYTES),
    }
}

/// Optional field overrides for [`build_bounded_chain_pq_tx_max_bytes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqTxMaxBytesOverrides {
    /// Optional replacement `txMaxSize` ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds a validated [`BoundedChainPqTxMaxBytes`].
#[must_use]
pub fn build_bounded_chain_pq_tx_max_bytes(
    overrides: BoundedChainPqTxMaxBytesOverrides,
) -> BoundedChainPqTxMaxBytes {
    BoundedChainPqTxMaxBytes::try_new(build_bounded_chain_pq_tx_max_bytes_constructor_params(
        BoundedChainPqTxMaxBytesConstructorParamsOverrides {
            bytes: overrides.bytes,
        },
    ))
    .expect("built BoundedChainPqTxMaxBytesConstructorParams meet >= 1.5 MiB floor")
}

/// Optional field overrides for [`build_bounded_chain_pq_max_contract_code_bytes_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides {
    /// Optional replacement `QRVM` `MaxCodeSize` ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds valid [`BoundedChainPqMaxContractCodeBytesConstructorParams`].
#[must_use]
pub fn build_bounded_chain_pq_max_contract_code_bytes_constructor_params(
    overrides: BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides,
) -> BoundedChainPqMaxContractCodeBytesConstructorParams {
    BoundedChainPqMaxContractCodeBytesConstructorParams {
        bytes: overrides.bytes.unwrap_or(CHAIN_PQ_MAX_CONTRACT_CODE_BYTES),
    }
}

/// Optional field overrides for [`build_bounded_chain_pq_max_contract_code_bytes`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqMaxContractCodeBytesOverrides {
    /// Optional replacement `QRVM` `MaxCodeSize` ceiling in bytes.
    pub bytes: Option<usize>,
}

/// Builds a validated [`BoundedChainPqMaxContractCodeBytes`].
#[must_use]
pub fn build_bounded_chain_pq_max_contract_code_bytes(
    overrides: BoundedChainPqMaxContractCodeBytesOverrides,
) -> BoundedChainPqMaxContractCodeBytes {
    BoundedChainPqMaxContractCodeBytes::try_new(
        build_bounded_chain_pq_max_contract_code_bytes_constructor_params(
            BoundedChainPqMaxContractCodeBytesConstructorParamsOverrides {
                bytes: overrides.bytes,
            },
        ),
    )
    .expect("built BoundedChainPqMaxContractCodeBytesConstructorParams meet >= 64 KiB floor")
}

/// Optional field overrides for [`build_bounded_poa_validator_count_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPoaValidatorCountConstructorParamsOverrides {
    /// Optional replacement independent PoA operator count.
    pub operator_count: Option<u16>,
}

/// Builds valid [`BoundedPoaValidatorCountConstructorParams`].
#[must_use]
pub fn build_bounded_poa_validator_count_constructor_params(
    overrides: BoundedPoaValidatorCountConstructorParamsOverrides,
) -> BoundedPoaValidatorCountConstructorParams {
    BoundedPoaValidatorCountConstructorParams {
        operator_count: overrides
            .operator_count
            .unwrap_or(MIN_POA_VALIDATOR_OPERATOR_COUNT),
    }
}

/// Optional field overrides for [`build_bounded_poa_validator_count`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPoaValidatorCountOverrides {
    /// Optional replacement independent PoA operator count.
    pub operator_count: Option<u16>,
}

/// Builds a validated [`BoundedPoaValidatorCount`].
#[must_use]
pub fn build_bounded_poa_validator_count(
    overrides: BoundedPoaValidatorCountOverrides,
) -> BoundedPoaValidatorCount {
    BoundedPoaValidatorCount::try_new(build_bounded_poa_validator_count_constructor_params(
        BoundedPoaValidatorCountConstructorParamsOverrides {
            operator_count: overrides.operator_count,
        },
    ))
    .expect("built BoundedPoaValidatorCountConstructorParams meet >= 21 PoA floor")
}

/// Optional field overrides for [`build_bounded_quorum_endpoint_count_constructor_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedQuorumEndpointCountConstructorParamsOverrides {
    /// Optional replacement quorum endpoint count.
    pub endpoint_count: Option<u8>,
}

/// Builds valid [`BoundedQuorumEndpointCountConstructorParams`].
#[must_use]
pub fn build_bounded_quorum_endpoint_count_constructor_params(
    overrides: BoundedQuorumEndpointCountConstructorParamsOverrides,
) -> BoundedQuorumEndpointCountConstructorParams {
    BoundedQuorumEndpointCountConstructorParams {
        endpoint_count: overrides
            .endpoint_count
            .unwrap_or(MIN_QUORUM_ENDPOINT_COUNT),
    }
}

/// Optional field overrides for [`build_bounded_quorum_endpoint_count`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedQuorumEndpointCountOverrides {
    /// Optional replacement quorum endpoint count.
    pub endpoint_count: Option<u8>,
}

/// Builds a validated [`BoundedQuorumEndpointCount`].
#[must_use]
pub fn build_bounded_quorum_endpoint_count(
    overrides: BoundedQuorumEndpointCountOverrides,
) -> BoundedQuorumEndpointCount {
    BoundedQuorumEndpointCount::try_new(build_bounded_quorum_endpoint_count_constructor_params(
        BoundedQuorumEndpointCountConstructorParamsOverrides {
            endpoint_count: overrides.endpoint_count,
        },
    ))
    .expect("built BoundedQuorumEndpointCountConstructorParams meet >= 3 quorum floor")
}

/// Optional field overrides for [`build_base_service_capabilities_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseServiceCapabilitiesConstructorParamsOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub registry_contract: Option<PrincipalId>,
    pub adapter_registry_contract: Option<PrincipalId>,
    pub admitted_pricing_policies: Option<BTreeSet<BaseCatalogPricingPolicy>>,
    pub confidential_paid_catalogs_disabled: Option<bool>,
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub requires_mandatory_content_terms: Option<bool>,
    pub requires_day_one_pq_key_commitment: Option<bool>,
    pub requires_mldsa87_rotation_self_signature: Option<bool>,
    pub rip7212_p256_attestation_verifier_enabled: Option<bool>,
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<u8>,
}

/// Builds valid [`BaseServiceCapabilitiesConstructorParams`].
#[must_use]
pub fn build_base_service_capabilities_constructor_params(
    overrides: BaseServiceCapabilitiesConstructorParamsOverrides,
) -> BaseServiceCapabilitiesConstructorParams {
    BaseServiceCapabilitiesConstructorParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(|| default_caip2_for_chain(ChainIdentifier::Base)),
        registry_contract: overrides
            .registry_contract
            .unwrap_or_else(|| build_evm_principal_with_fill(0x11_u8)),
        adapter_registry_contract: overrides
            .adapter_registry_contract
            .unwrap_or_else(|| build_evm_principal_with_fill(0x22_u8)),
        admitted_pricing_policies: overrides.admitted_pricing_policies.unwrap_or_else(|| {
            BTreeSet::from([
                BaseCatalogPricingPolicy::PublicPlaintextZeroPrice,
                BaseCatalogPricingPolicy::ProjectDogfoodFlowProof,
            ])
        }),
        confidential_paid_catalogs_disabled: overrides
            .confidential_paid_catalogs_disabled
            .unwrap_or(true),
        admitted_content_terms_forms: overrides
            .admitted_content_terms_forms
            .unwrap_or_else(|| BTreeSet::from(ContentTermsFormDescriptor::ALL)),
        requires_mandatory_content_terms: overrides
            .requires_mandatory_content_terms
            .unwrap_or(true),
        requires_day_one_pq_key_commitment: overrides
            .requires_day_one_pq_key_commitment
            .unwrap_or(true),
        requires_mldsa87_rotation_self_signature: overrides
            .requires_mldsa87_rotation_self_signature
            .unwrap_or(true),
        rip7212_p256_attestation_verifier_enabled: overrides
            .rip7212_p256_attestation_verifier_enabled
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
        admitted_verifier_forms: overrides
            .admitted_verifier_forms
            .unwrap_or_else(|| BTreeSet::from(VerifierForm::ALL)),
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

/// Optional field overrides for [`build_validated_base_service_capabilities_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseServiceCapabilitiesParamsOverrides {
    pub caip2_chain_id: Option<Eip155Caip2ChainId>,
    pub contracts: Option<DistinctBaseContractPair>,
    pub pricing_policy_set: Option<ValidatedBasePricingPolicySet>,
    pub primary_content_terms_form: Option<ContentTermsFormDescriptor>,
    pub additional_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub primary_verifier_form: Option<VerifierForm>,
    pub additional_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub primary_payment_asset_form: Option<PaymentAssetIdFormDescriptor>,
    pub additional_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<BoundedQuorumEndpointCount>,
}

/// Builds valid [`ValidatedBaseServiceCapabilitiesParams`].
#[must_use]
pub fn build_validated_base_service_capabilities_params(
    overrides: ValidatedBaseServiceCapabilitiesParamsOverrides,
) -> ValidatedBaseServiceCapabilitiesParams {
    ValidatedBaseServiceCapabilitiesParams {
        caip2_chain_id: overrides
            .caip2_chain_id
            .unwrap_or_else(default_eip155_caip2),
        contracts: overrides.contracts.unwrap_or_else(|| {
            build_distinct_base_contract_pair(DistinctBaseContractPairOverrides::default())
        }),
        pricing_policy_set: overrides
            .pricing_policy_set
            .unwrap_or(ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof),
        primary_content_terms_form: overrides
            .primary_content_terms_form
            .unwrap_or(ContentTermsFormDescriptor::RightsHolder),
        additional_content_terms_forms: overrides
            .additional_content_terms_forms
            .unwrap_or_else(|| BTreeSet::from([ContentTermsFormDescriptor::ProjectPackage])),
        primary_verifier_form: overrides
            .primary_verifier_form
            .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB),
        additional_verifier_forms: overrides
            .additional_verifier_forms
            .unwrap_or_else(|| BTreeSet::from([VerifierForm::SchnorrG2Direct])),
        primary_payment_asset_form: overrides
            .primary_payment_asset_form
            .unwrap_or(PaymentAssetIdFormDescriptor::Caip19Native),
        additional_payment_asset_forms: overrides
            .additional_payment_asset_forms
            .unwrap_or_else(|| BTreeSet::from([PaymentAssetIdFormDescriptor::Caip19ContractAsset])),
        tls_profile_form: overrides
            .tls_profile_form
            .unwrap_or(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
        quorum_endpoint_count: overrides.quorum_endpoint_count.unwrap_or_else(|| {
            build_bounded_quorum_endpoint_count(BoundedQuorumEndpointCountOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_base_service_capabilities`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseServiceCapabilitiesOverrides {
    pub caip2_chain_id: Option<Caip2ChainId>,
    pub registry_contract: Option<PrincipalId>,
    pub adapter_registry_contract: Option<PrincipalId>,
    pub admitted_pricing_policies: Option<BTreeSet<BaseCatalogPricingPolicy>>,
    pub confidential_paid_catalogs_disabled: Option<bool>,
    pub admitted_content_terms_forms: Option<BTreeSet<ContentTermsFormDescriptor>>,
    pub requires_mandatory_content_terms: Option<bool>,
    pub requires_day_one_pq_key_commitment: Option<bool>,
    pub requires_mldsa87_rotation_self_signature: Option<bool>,
    pub rip7212_p256_attestation_verifier_enabled: Option<bool>,
    pub direct_entitlement_transfer_and_approval_disabled: Option<bool>,
    pub reentrancy_and_envelope_recording_enforced: Option<bool>,
    pub dynamic_unbounded_supply_enabled: Option<bool>,
    pub state_locked_deployment_id_allocation_enabled: Option<bool>,
    pub admitted_verifier_forms: Option<BTreeSet<VerifierForm>>,
    pub admitted_payment_asset_forms: Option<BTreeSet<PaymentAssetIdFormDescriptor>>,
    pub tls_profile_form: Option<TlsProfileDescriptorFormDescriptor>,
    pub quorum_endpoint_count: Option<u8>,
}

/// Builds a validated [`BaseServiceCapabilities`].
#[must_use]
pub fn build_base_service_capabilities(
    overrides: BaseServiceCapabilitiesOverrides,
) -> BaseServiceCapabilities {
    BaseServiceCapabilities::try_new(build_base_service_capabilities_constructor_params(
        BaseServiceCapabilitiesConstructorParamsOverrides {
            caip2_chain_id: overrides.caip2_chain_id,
            registry_contract: overrides.registry_contract,
            adapter_registry_contract: overrides.adapter_registry_contract,
            admitted_pricing_policies: overrides.admitted_pricing_policies,
            confidential_paid_catalogs_disabled: overrides.confidential_paid_catalogs_disabled,
            admitted_content_terms_forms: overrides.admitted_content_terms_forms,
            requires_mandatory_content_terms: overrides.requires_mandatory_content_terms,
            requires_day_one_pq_key_commitment: overrides.requires_day_one_pq_key_commitment,
            requires_mldsa87_rotation_self_signature: overrides
                .requires_mldsa87_rotation_self_signature,
            rip7212_p256_attestation_verifier_enabled: overrides
                .rip7212_p256_attestation_verifier_enabled,
            direct_entitlement_transfer_and_approval_disabled: overrides
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: overrides
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: overrides.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: overrides
                .state_locked_deployment_id_allocation_enabled,
            admitted_verifier_forms: overrides.admitted_verifier_forms,
            admitted_payment_asset_forms: overrides.admitted_payment_asset_forms,
            tls_profile_form: overrides.tls_profile_form,
            quorum_endpoint_count: overrides.quorum_endpoint_count,
        },
    ))
    .expect("built BaseServiceCapabilitiesConstructorParams satisfy Base invariants")
}
