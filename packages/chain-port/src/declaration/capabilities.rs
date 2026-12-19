//! Contract, digest, and runtime/quorum bound witnesses and [`BaseServiceCapabilities`] implementation for [`super`].

use std::collections::BTreeSet;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdNarrowing, Caip2ChainNamespace, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{BaseCatalogPricingPolicy, MAX_CT_PROOF_PACKET_BYTES};

use super::interface::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, EVM_BLOCK_HASH_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT,
    MIN_QUORUM_ENDPOINT_COUNT,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, BaseServiceCapabilitiesConstructorParams,
    BaseServiceCapabilitiesTryNewReturn, BoundedChainPqMaxContractCodeBytes,
    BoundedChainPqMaxContractCodeBytesConstructorParams,
    BoundedChainPqMaxContractCodeBytesTryNewReturn, BoundedChainPqTxMaxBytes,
    BoundedChainPqTxMaxBytesConstructorParams, BoundedChainPqTxMaxBytesTryNewReturn,
    BoundedCtJmtProofCeilingBytes, BoundedCtJmtProofCeilingBytesConstructorParams,
    BoundedCtJmtProofCeilingBytesTryNewReturn, BoundedPoaValidatorCount,
    BoundedPoaValidatorCountConstructorParams, BoundedPoaValidatorCountTryNewReturn,
    BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    BoundedQuorumEndpointCountTryNewReturn, DistinctBaseContractPair,
    DistinctBaseContractPairConstructorParams, DistinctBaseContractPairTryNewReturn,
    DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams,
    DistinctChainPqContractPairTryNewReturn, NonZeroEvmDigest32,
    NonZeroEvmDigest32ConstructorParams, NonZeroEvmDigest32TryNewReturn,
    ValidatedBaseServiceCapabilitiesParams,
};
use super::interface_error::{ChainDeclarationError, InternalUnitReturn};

pub(super) fn validate_distinct_contract_pair(
    registry_contract: &PrincipalId,
    adapter_registry_contract: &PrincipalId,
    accepted_form: PrincipalIdFormDescriptor,
) -> InternalUnitReturn {
    registry_contract
        .decode_receipt(PrincipalIdReceiptParams { accepted_form })
        .map_err(ChainDeclarationError::DeploymentIdentity)?;
    adapter_registry_contract
        .decode_receipt(PrincipalIdReceiptParams { accepted_form })
        .map_err(ChainDeclarationError::DeploymentIdentity)?;
    if registry_contract == adapter_registry_contract {
        return Err(ChainDeclarationError::DuplicateRegistryAndAdapterContracts);
    }
    Ok(())
}

impl DistinctBaseContractPair {
    /// Validates distinct non-zero `20`-byte `Base` `EvmBytes20` registry and adapter-registry contracts.
    pub fn try_new(
        params: DistinctBaseContractPairConstructorParams,
    ) -> DistinctBaseContractPairTryNewReturn {
        validate_distinct_contract_pair(
            &params.registry_contract,
            &params.adapter_registry_contract,
            PrincipalIdFormDescriptor::EvmBytes20,
        )?;
        Ok(Self {
            registry_contract: params.registry_contract,
            adapter_registry_contract: params.adapter_registry_contract,
        })
    }

    /// Borrows the validated `20`-byte `Base` protocol registry contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Borrows the validated `20`-byte `Base` adapter registry contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        &self.adapter_registry_contract
    }
}

impl DistinctChainPqContractPair {
    /// Validates distinct non-zero `64`-byte `Chain_PQ` `ProtocolBytes64` registry and adapter-registry contracts.
    pub fn try_new(
        params: DistinctChainPqContractPairConstructorParams,
    ) -> DistinctChainPqContractPairTryNewReturn {
        validate_distinct_contract_pair(
            &params.registry_contract,
            &params.adapter_registry_contract,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        )?;
        Ok(Self {
            registry_contract: params.registry_contract,
            adapter_registry_contract: params.adapter_registry_contract,
        })
    }

    /// Borrows the validated `64`-byte `Chain_PQ` protocol registry contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Borrows the validated `64`-byte `Chain_PQ` adapter registry contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        &self.adapter_registry_contract
    }
}

impl NonZeroEvmDigest32 {
    /// Validates a non-zero `32`-byte `Base` block-hash or state-root digest.
    pub fn try_new(params: NonZeroEvmDigest32ConstructorParams) -> NonZeroEvmDigest32TryNewReturn {
        if params.bytes == [0_u8; EVM_BLOCK_HASH_BYTES] {
            return Err(ChainDeclarationError::InvalidBFreezeContinuitySnapshot);
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Borrows the validated `32`-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; EVM_BLOCK_HASH_BYTES] {
        &self.bytes
    }

    /// Copies the validated `32`-byte digest array.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; EVM_BLOCK_HASH_BYTES] {
        self.bytes
    }
}

impl BoundedCtJmtProofCeilingBytes {
    /// Enforces `1..=MAX_CT_PROOF_PACKET_BYTES` (`4_095`, strictly `< 4 KiB`, `LC-06`).
    pub fn try_new(
        params: BoundedCtJmtProofCeilingBytesConstructorParams,
    ) -> BoundedCtJmtProofCeilingBytesTryNewReturn {
        if !(1..=MAX_CT_PROOF_PACKET_BYTES).contains(&params.bytes) {
            return Err(ChainDeclarationError::ProofCeilingOutOfBounds {
                actual_bytes: params.bytes,
                max_bytes: MAX_CT_PROOF_PACKET_BYTES,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Validated `< 4 KiB` proof ceiling in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.bytes
    }
}

impl BoundedChainPqTxMaxBytes {
    /// Enforces `>= MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`, `1.5 MiB`).
    pub fn try_new(
        params: BoundedChainPqTxMaxBytesConstructorParams,
    ) -> BoundedChainPqTxMaxBytesTryNewReturn {
        if params.bytes < MAX_INTENT_CALL_PAYLOAD_BYTES {
            return Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: params.bytes,
                min_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Validated `txMaxSize` ceiling in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.bytes
    }
}

impl BoundedChainPqMaxContractCodeBytes {
    /// Enforces `>= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES` (`65_536`, `64 KiB`).
    pub fn try_new(
        params: BoundedChainPqMaxContractCodeBytesConstructorParams,
    ) -> BoundedChainPqMaxContractCodeBytesTryNewReturn {
        if params.bytes < CHAIN_PQ_MAX_CONTRACT_CODE_BYTES {
            return Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: params.bytes,
                min_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
            });
        }
        Ok(Self {
            bytes: params.bytes,
        })
    }

    /// Validated `QRVM` `MaxCodeSize` ceiling in bytes.
    #[must_use]
    pub const fn bytes(self) -> usize {
        self.bytes
    }
}

impl BoundedPoaValidatorCount {
    /// Enforces `>= MIN_POA_VALIDATOR_OPERATOR_COUNT` (`21`, `LC09`, `R13`).
    pub fn try_new(
        params: BoundedPoaValidatorCountConstructorParams,
    ) -> BoundedPoaValidatorCountTryNewReturn {
        if params.operator_count < MIN_POA_VALIDATOR_OPERATOR_COUNT {
            return Err(ChainDeclarationError::ValidatorSetBelowBftFloor {
                operator_count: params.operator_count,
                min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                single_operator_power_below_one_third: true,
            });
        }
        Ok(Self {
            operator_count: params.operator_count,
        })
    }

    /// Validated federated PoA independent validator-operator count.
    #[must_use]
    pub const fn operator_count(self) -> u16 {
        self.operator_count
    }
}

impl BoundedQuorumEndpointCount {
    /// Enforces `>= MIN_QUORUM_ENDPOINT_COUNT` (`3`, `LC-06`, `R13`).
    pub fn try_new(
        params: BoundedQuorumEndpointCountConstructorParams,
    ) -> BoundedQuorumEndpointCountTryNewReturn {
        if params.endpoint_count < MIN_QUORUM_ENDPOINT_COUNT {
            return Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum {
                actual_count: params.endpoint_count,
                min_count: MIN_QUORUM_ENDPOINT_COUNT,
            });
        }
        Ok(Self {
            endpoint_count: params.endpoint_count,
        })
    }

    /// Validated independent RPC quorum endpoint count.
    #[must_use]
    pub const fn endpoint_count(self) -> u8 {
        self.endpoint_count
    }
}

impl BaseServiceCapabilities {
    /// Validates Stage-1 `Base` pre-fold service capabilities before DAG fold admission.
    pub fn try_new(
        params: BaseServiceCapabilitiesConstructorParams,
    ) -> BaseServiceCapabilitiesTryNewReturn {
        let caip2_chain_id = match params.caip2_chain_id.into_narrowing() {
            Caip2ChainIdNarrowing::Eip155(id) => id.into_caip2_chain_id(),
            Caip2ChainIdNarrowing::ChainPq(pq) => {
                return Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch {
                    expected_namespace: Caip2ChainNamespace::Eip155,
                    actual_namespace: pq.as_caip2_chain_id().namespace(),
                });
            }
        };
        validate_distinct_contract_pair(
            &params.registry_contract,
            &params.adapter_registry_contract,
            PrincipalIdFormDescriptor::EvmBytes20,
        )?;
        if !params.confidential_paid_catalogs_disabled
            || !params
                .admitted_pricing_policies
                .contains(&BaseCatalogPricingPolicy::PublicPlaintextZeroPrice)
        {
            return Err(ChainDeclarationError::BaseConfidentialOrUnrestrictedPricingDisallowed);
        }
        if !params.requires_mandatory_content_terms
            || !params.requires_day_one_pq_key_commitment
            || !params.requires_mldsa87_rotation_self_signature
            || !params.rip7212_p256_attestation_verifier_enabled
            || !params.direct_entitlement_transfer_and_approval_disabled
            || !params.reentrancy_and_envelope_recording_enforced
            || !params.dynamic_unbounded_supply_enabled
            || !params.state_locked_deployment_id_allocation_enabled
        {
            return Err(ChainDeclarationError::MandatoryProtocolGuardDisabled);
        }
        if params.admitted_content_terms_forms.is_empty()
            || params.admitted_verifier_forms.is_empty()
            || params.admitted_payment_asset_forms.is_empty()
        {
            return Err(ChainDeclarationError::EmptyAdmittedFormSet);
        }
        if params.quorum_endpoint_count < MIN_QUORUM_ENDPOINT_COUNT {
            return Err(ChainDeclarationError::QuorumEndpointCountBelowMinimum {
                actual_count: params.quorum_endpoint_count,
                min_count: MIN_QUORUM_ENDPOINT_COUNT,
            });
        }
        Ok(Self {
            caip2_chain_id,
            registry_contract: params.registry_contract,
            adapter_registry_contract: params.adapter_registry_contract,
            admitted_pricing_policies: params.admitted_pricing_policies,
            confidential_paid_catalogs_disabled: params.confidential_paid_catalogs_disabled,
            admitted_content_terms_forms: params.admitted_content_terms_forms,
            requires_mandatory_content_terms: params.requires_mandatory_content_terms,
            requires_day_one_pq_key_commitment: params.requires_day_one_pq_key_commitment,
            requires_mldsa87_rotation_self_signature: params
                .requires_mldsa87_rotation_self_signature,
            rip7212_p256_attestation_verifier_enabled: params
                .rip7212_p256_attestation_verifier_enabled,
            direct_entitlement_transfer_and_approval_disabled: params
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: params
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: params.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: params
                .state_locked_deployment_id_allocation_enabled,
            admitted_verifier_forms: params.admitted_verifier_forms,
            admitted_payment_asset_forms: params.admitted_payment_asset_forms,
            tls_profile_form: params.tls_profile_form,
            quorum_endpoint_count: params.quorum_endpoint_count,
        })
    }

    /// Infallibly constructs [`BaseServiceCapabilities`] from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedBaseServiceCapabilitiesParams) -> Self {
        let mut admitted_content_terms_forms = BTreeSet::from([params.primary_content_terms_form]);
        admitted_content_terms_forms.extend(params.additional_content_terms_forms);
        let mut admitted_verifier_forms = BTreeSet::from([params.primary_verifier_form]);
        admitted_verifier_forms.extend(params.additional_verifier_forms);
        let mut admitted_payment_asset_forms = BTreeSet::from([params.primary_payment_asset_form]);
        admitted_payment_asset_forms.extend(params.additional_payment_asset_forms);
        Self {
            caip2_chain_id: params.caip2_chain_id.into_caip2_chain_id(),
            registry_contract: params.contracts.registry_contract,
            adapter_registry_contract: params.contracts.adapter_registry_contract,
            admitted_pricing_policies: params.pricing_policy_set.into_pricing_policy_set(),
            confidential_paid_catalogs_disabled: true,
            admitted_content_terms_forms,
            requires_mandatory_content_terms: true,
            requires_day_one_pq_key_commitment: true,
            requires_mldsa87_rotation_self_signature: true,
            rip7212_p256_attestation_verifier_enabled: true,
            direct_entitlement_transfer_and_approval_disabled: true,
            reentrancy_and_envelope_recording_enforced: true,
            dynamic_unbounded_supply_enabled: true,
            state_locked_deployment_id_allocation_enabled: true,
            admitted_verifier_forms,
            admitted_payment_asset_forms,
            tls_profile_form: params.tls_profile_form,
            quorum_endpoint_count: params.quorum_endpoint_count.endpoint_count(),
        }
    }

    /// Validated `eip155:<chain_id>` `CAIP-2` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// `20`-byte `Base` protocol registry contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Distinct `20`-byte `Base` adapter registry contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        &self.adapter_registry_contract
    }

    /// Non-empty admitted `Base` catalog pricing policies.
    #[must_use]
    pub const fn admitted_pricing_policies(&self) -> &BTreeSet<BaseCatalogPricingPolicy> {
        &self.admitted_pricing_policies
    }

    /// Whether paid confidential catalogs are disabled (`true`).
    #[must_use]
    pub const fn confidential_paid_catalogs_disabled(&self) -> bool {
        self.confidential_paid_catalogs_disabled
    }

    /// Non-empty admitted `LI-01` content-terms forms.
    #[must_use]
    pub const fn admitted_content_terms_forms(&self) -> &BTreeSet<ContentTermsFormDescriptor> {
        &self.admitted_content_terms_forms
    }

    /// Whether mandatory `LI-01` content terms are enforced (`true`).
    #[must_use]
    pub const fn requires_mandatory_content_terms(&self) -> bool {
        self.requires_mandatory_content_terms
    }

    /// Whether Day-1 `ML-DSA-87` `pq_key_commitment` anchoring is enforced (`true`).
    #[must_use]
    pub const fn requires_day_one_pq_key_commitment(&self) -> bool {
        self.requires_day_one_pq_key_commitment
    }

    /// Whether `ML-DSA-87` self-signed rotation calldata is enforced (`true`).
    #[must_use]
    pub const fn requires_mldsa87_rotation_self_signature(&self) -> bool {
        self.requires_mldsa87_rotation_self_signature
    }

    /// Whether `RIP-7212` `P-256` attestation verification is active (`true`).
    #[must_use]
    pub const fn rip7212_p256_attestation_verifier_enabled(&self) -> bool {
        self.rip7212_p256_attestation_verifier_enabled
    }

    /// Whether direct entitlement transfer and approval entrypoints are disabled (`true`).
    #[must_use]
    pub const fn direct_entitlement_transfer_and_approval_disabled(&self) -> bool {
        self.direct_entitlement_transfer_and_approval_disabled
    }

    /// Whether post-final-state reentrancy protection and interval envelope recording are enforced (`true`).
    #[must_use]
    pub const fn reentrancy_and_envelope_recording_enforced(&self) -> bool {
        self.reentrancy_and_envelope_recording_enforced
    }

    /// Whether dynamic unbounded entitlement supply is enabled (`true`).
    #[must_use]
    pub const fn dynamic_unbounded_supply_enabled(&self) -> bool {
        self.dynamic_unbounded_supply_enabled
    }

    /// Whether state-locked `deployment_id` allocation is enabled (`true`).
    #[must_use]
    pub const fn state_locked_deployment_id_allocation_enabled(&self) -> bool {
        self.state_locked_deployment_id_allocation_enabled
    }

    /// Non-empty admitted delivery-proof verifier forms.
    #[must_use]
    pub const fn admitted_verifier_forms(&self) -> &BTreeSet<VerifierForm> {
        &self.admitted_verifier_forms
    }

    /// Non-empty admitted payment-asset forms.
    #[must_use]
    pub const fn admitted_payment_asset_forms(&self) -> &BTreeSet<PaymentAssetIdFormDescriptor> {
        &self.admitted_payment_asset_forms
    }

    /// Declared TLS 1.3 peer-authentication profile form.
    #[must_use]
    pub const fn tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.tls_profile_form
    }

    /// Validated `>= 3` independent RPC quorum endpoint count.
    #[must_use]
    pub const fn quorum_endpoint_count(&self) -> u8 {
        self.quorum_endpoint_count
    }
}
