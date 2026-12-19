//! [`ChainPqServiceCapabilities`] implementation for [`super`].

use std::collections::BTreeSet;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
    PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdNarrowing, Caip2ChainNamespace, MAX_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

use crate::ledger_views::{
    MAX_CT_PROOF_PACKET_BYTES, PqPairingPrecompileMode, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture,
};

use super::capabilities::validate_distinct_contract_pair;
use super::interface::{
    CHAIN_PQ_MAX_CONTRACT_CODE_BYTES, MIN_POA_VALIDATOR_OPERATOR_COUNT, MIN_QUORUM_ENDPOINT_COUNT,
};
use super::interface_capabilities::{
    ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities,
    ChainPqServiceCapabilitiesConstructorParams, ChainPqServiceCapabilitiesTryNewReturn,
    ValidatedChainPqServiceCapabilitiesParams, ValidatedChainPqVerifierPolicy,
};
use super::interface_error::ChainDeclarationError;

impl ChainPqServiceCapabilities {
    /// Validates Stage-2 `Chain_PQ` pre-fold service capabilities before DAG fold admission.
    pub fn try_new(
        params: ChainPqServiceCapabilitiesConstructorParams,
    ) -> ChainPqServiceCapabilitiesTryNewReturn {
        let caip2_chain_id = match params.caip2_chain_id.into_narrowing() {
            Caip2ChainIdNarrowing::ChainPq(id) => id.into_caip2_chain_id(),
            Caip2ChainIdNarrowing::Eip155(evm) => {
                return Err(ChainDeclarationError::ServiceCaip2NamespaceMismatch {
                    expected_namespace: Caip2ChainNamespace::ChainPq,
                    actual_namespace: evm.as_caip2_chain_id().namespace(),
                });
            }
        };
        validate_distinct_contract_pair(
            &params.registry_contract,
            &params.adapter_registry_contract,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        )?;
        if !params.native_mldsa87_0x03_and_cshake256_512_enabled
            || !params.shake256_0x06_and_kmac256_0x08_enabled
            || !params.mlwe_pop_0x09_and_deliver_0x0a_enabled
            || !params.contract_only_p256_p384_0x0b_enabled
            || !params.p256_p384_0x0b_sender_auth_disabled
            || !params.sha512_0x0d_and_randao_0x0e_enabled
            || !params.legacy_0x01_ecrecover_disabled_from_genesis
            || !params.legacy_0x07_disabled_from_genesis
        {
            return Err(ChainDeclarationError::MandatoryProtocolGuardDisabled);
        }
        if params.admitted_verifier_forms.is_empty() {
            return Err(ChainDeclarationError::EmptyAdmittedFormSet);
        }
        for &verifier_form in &params.admitted_verifier_forms {
            if !verifier_form.uses_lattice_verifier() {
                return Err(
                    ChainDeclarationError::StandaloneClassicalVerifierOnChainPq { verifier_form },
                );
            }
            if verifier_form.is_conjunctive_hybrid()
                && params.pairing_precompile_mode
                    == PqPairingPrecompileMode::DisabledStandaloneClassical
            {
                return Err(
                    ChainDeclarationError::ConjunctivePairingVerifierDisallowedByMode {
                        verifier_form,
                        pairing_mode: params.pairing_precompile_mode,
                    },
                );
            }
        }
        if !(1..=MAX_CT_PROOF_PACKET_BYTES).contains(&params.ct_jmt_512_proof_ceiling_bytes) {
            return Err(ChainDeclarationError::ProofCeilingOutOfBounds {
                actual_bytes: params.ct_jmt_512_proof_ceiling_bytes,
                max_bytes: MAX_CT_PROOF_PACKET_BYTES,
            });
        }
        if !params.receipts_root_64b_and_segregated_witness_enabled {
            return Err(ChainDeclarationError::MandatoryProtocolGuardDisabled);
        }
        if params.tx_max_size_bytes < MAX_INTENT_CALL_PAYLOAD_BYTES {
            return Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: params.tx_max_size_bytes,
                min_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
            });
        }
        if params.max_contract_code_bytes < CHAIN_PQ_MAX_CONTRACT_CODE_BYTES {
            return Err(ChainDeclarationError::ChainPqRuntimeLimitBelowFloor {
                actual_bytes: params.max_contract_code_bytes,
                min_bytes: CHAIN_PQ_MAX_CONTRACT_CODE_BYTES,
            });
        }
        if params.poa_validator_operator_count < MIN_POA_VALIDATOR_OPERATOR_COUNT
            || !params.single_operator_power_below_one_third
        {
            return Err(ChainDeclarationError::ValidatorSetBelowBftFloor {
                operator_count: params.poa_validator_operator_count,
                min_operator_count: MIN_POA_VALIDATOR_OPERATOR_COUNT,
                single_operator_power_below_one_third: params.single_operator_power_below_one_third,
            });
        }
        if !params.native_sponsorship_and_quota_allowances_enabled
            || !params.three_dimensional_vector_metering_enabled
            || !params.requires_mandatory_content_terms
            || !params.direct_entitlement_transfer_and_approval_disabled
            || !params.reentrancy_and_envelope_recording_enforced
            || !params.dynamic_unbounded_supply_enabled
            || !params.state_locked_deployment_id_allocation_enabled
        {
            return Err(ChainDeclarationError::MandatoryProtocolGuardDisabled);
        }
        if params.admitted_content_terms_forms.is_empty()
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
            native_mldsa87_0x03_and_cshake256_512_enabled: params
                .native_mldsa87_0x03_and_cshake256_512_enabled,
            shake256_0x06_and_kmac256_0x08_enabled: params.shake256_0x06_and_kmac256_0x08_enabled,
            mlwe_pop_0x09_and_deliver_0x0a_enabled: params.mlwe_pop_0x09_and_deliver_0x0a_enabled,
            contract_only_p256_p384_0x0b_enabled: params.contract_only_p256_p384_0x0b_enabled,
            p256_p384_0x0b_sender_auth_disabled: params.p256_p384_0x0b_sender_auth_disabled,
            sha512_0x0d_and_randao_0x0e_enabled: params.sha512_0x0d_and_randao_0x0e_enabled,
            legacy_0x01_ecrecover_disabled_from_genesis: params
                .legacy_0x01_ecrecover_disabled_from_genesis,
            legacy_0x07_disabled_from_genesis: params.legacy_0x07_disabled_from_genesis,
            pairing_precompile_mode: params.pairing_precompile_mode,
            utility_precompile_posture: params.utility_precompile_posture,
            stark_verifier_posture: params.stark_verifier_posture,
            ct_jmt_512_proof_ceiling_bytes: params.ct_jmt_512_proof_ceiling_bytes,
            receipts_root_64b_and_segregated_witness_enabled: params
                .receipts_root_64b_and_segregated_witness_enabled,
            tx_max_size_bytes: params.tx_max_size_bytes,
            max_contract_code_bytes: params.max_contract_code_bytes,
            poa_validator_operator_count: params.poa_validator_operator_count,
            single_operator_power_below_one_third: params.single_operator_power_below_one_third,
            native_sponsorship_and_quota_allowances_enabled: params
                .native_sponsorship_and_quota_allowances_enabled,
            three_dimensional_vector_metering_enabled: params
                .three_dimensional_vector_metering_enabled,
            requires_mandatory_content_terms: params.requires_mandatory_content_terms,
            direct_entitlement_transfer_and_approval_disabled: params
                .direct_entitlement_transfer_and_approval_disabled,
            reentrancy_and_envelope_recording_enforced: params
                .reentrancy_and_envelope_recording_enforced,
            dynamic_unbounded_supply_enabled: params.dynamic_unbounded_supply_enabled,
            state_locked_deployment_id_allocation_enabled: params
                .state_locked_deployment_id_allocation_enabled,
            b_freeze_continuity: params.b_freeze_continuity,
            admitted_verifier_forms: params.admitted_verifier_forms,
            admitted_content_terms_forms: params.admitted_content_terms_forms,
            admitted_payment_asset_forms: params.admitted_payment_asset_forms,
            tls_profile_form: params.tls_profile_form,
            quorum_endpoint_count: params.quorum_endpoint_count,
        })
    }

    /// Infallibly constructs [`ChainPqServiceCapabilities`] from pre-validated typed state with zero runtime checks.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: LC-08, LC-11, LI-01, R10, R11, R13, LC09, S43, BRANCH-BFREEZE-SUMMARY-POSTURE-AND-VALID-SNAPSHOT, BRANCH-PQ-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID, BRANCH-SERVICE-CAPABILITIES-HASH-CARD-AND-FORM-PREDICATES
    /// // Contract: ChainPqServiceCapabilities::from_validated seals Stage-2 QRVM contract-only 0x0B, delivery-only LC-11, mandatory LI-01 content terms, R10 unbounded supply, 21+ < 1/3 PoA operators, ImportedHardBFreezeSnapshot continuity (zero secp256k1 migration authority and zero swarm re-encryption), and priced confidential catalog admission.
    /// // Arrange: ValidatedChainPqServiceCapabilitiesParams carrying an ImportedHardBFreezeSnapshot at height 1, 21 PoA operators, 3 quorum endpoints, and pure-lattice Cat5RegimeB verifier policy.
    /// // Act: construct ImportedHardBFreezeSnapshot and ChainPqServiceCapabilities via from_validated, wrap in ChainServiceCapabilities::ChainPq, and inspect capability flags, B_freeze posture, and hash-card admission.
    /// // Assert: LC-08/LC-11/LI-01/R10/R13 guards are true, B_freeze posture is ImportedHardBFreezeSnapshot with false secp256k1 and re-encryption flags, priced ConfidentialCatalog is admitted, and priced FirstFinderEscrowPublic is refused.
    /// use std::collections::BTreeSet;
    /// use std::num::NonZeroU64;
    /// use chain_port::declaration::{
    ///     BoundedChainPqMaxContractCodeBytes, BoundedChainPqMaxContractCodeBytesConstructorParams,
    ///     BoundedChainPqTxMaxBytes, BoundedChainPqTxMaxBytesConstructorParams,
    ///     BoundedCtJmtProofCeilingBytes, BoundedCtJmtProofCeilingBytesConstructorParams,
    ///     BoundedPoaValidatorCount, BoundedPoaValidatorCountConstructorParams,
    ///     BoundedQuorumEndpointCount, BoundedQuorumEndpointCountConstructorParams,
    ///     ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities, ChainServiceCapabilities,
    ///     DistinctChainPqContractPair, DistinctChainPqContractPairConstructorParams,
    ///     EVM_BLOCK_HASH_BYTES, ImportedHardBFreezeSnapshot, NonZeroEvmDigest32,
    ///     NonZeroEvmDigest32ConstructorParams, PureLatticePqVerifierForm,
    ///     ValidatedChainPqServiceCapabilitiesParams, ValidatedChainPqVerifierPolicy,
    ///     ValidatedImportedHardBFreezeSnapshotParams,
    /// };
    /// use chain_port::ledger_views::{
    ///     BFreezeContinuityPosture, PqStarkVerifierPosture, PqUtilityPrecompilePosture,
    /// };
    /// use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
    /// use protocol_products::deployment_identity::{
    ///     BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor,
    ///     PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ///     ProtocolBytes64PrincipalView,
    /// };
    /// use protocol_products::intent_and_voucher_forms::{
    ///     ChainPqCaip2ChainId, ChainPqCaip2ChainIdConstructorParams,
    /// };
    /// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
    /// use protocol_products::merkle_commitment::{
    ///     CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
    /// };
    ///
    /// // Arrange
    /// let caip2 = ChainPqCaip2ChainId::try_new(ChainPqCaip2ChainIdConstructorParams {
    ///     chain_id: 512_001,
    /// })?;
    /// let reg = PrincipalId::try_new(PrincipalIdConstructorParams {
    ///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
    ///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
    ///         bytes: [0x51_u8; BYTES64_IDENTIFIER_BYTES],
    ///     }),
    /// })?;
    /// let adapter = PrincipalId::try_new(PrincipalIdConstructorParams {
    ///     form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
    ///     view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
    ///         bytes: [0x62_u8; BYTES64_IDENTIFIER_BYTES],
    ///     }),
    /// })?;
    /// let snapshot = ImportedHardBFreezeSnapshot::from_validated(
    ///     ValidatedImportedHardBFreezeSnapshotParams {
    ///         base_freeze_block_height: NonZeroU64::MIN,
    ///         base_freeze_block_hash: NonZeroEvmDigest32::try_new(
    ///             NonZeroEvmDigest32ConstructorParams { bytes: [0x71_u8; EVM_BLOCK_HASH_BYTES] },
    ///         )?,
    ///         base_freeze_state_root: NonZeroEvmDigest32::try_new(
    ///             NonZeroEvmDigest32ConstructorParams { bytes: [0x82_u8; EVM_BLOCK_HASH_BYTES] },
    ///         )?,
    ///         imported_genesis_state_root: CtMerkle512Root::try_new(
    ///             CtMerkle512RootConstructorParams { bytes: [0x93_u8; MERKLE_ROOT_BYTE_LENGTH] },
    ///         )?,
    ///         verified_mldsa87_anchor_records: 64,
    ///         auto_refunded_undelivered_locks: 2,
    ///     },
    /// );
    ///
    /// // Act
    /// let pq = ChainPqServiceCapabilities::from_validated(ValidatedChainPqServiceCapabilitiesParams {
    ///     caip2_chain_id: caip2,
    ///     contracts: DistinctChainPqContractPair::try_new(
    ///         DistinctChainPqContractPairConstructorParams {
    ///             registry_contract: reg,
    ///             adapter_registry_contract: adapter,
    ///         },
    ///     )?,
    ///     verifier_policy: ValidatedChainPqVerifierPolicy::DisabledStandaloneClassical {
    ///         primary_verifier: PureLatticePqVerifierForm::Cat5RegimeB,
    ///         additional_verifiers: BTreeSet::new(),
    ///     },
    ///     utility_precompile_posture: PqUtilityPrecompilePosture::RetainedQrvm512Adapted,
    ///     stark_verifier_posture: PqStarkVerifierPosture::ReservedFutureSeamInactive,
    ///     ct_jmt_512_proof_ceiling_bytes: BoundedCtJmtProofCeilingBytes::try_new(
    ///         BoundedCtJmtProofCeilingBytesConstructorParams { bytes: 4_095 },
    ///     )?,
    ///     tx_max_size_bytes: BoundedChainPqTxMaxBytes::try_new(
    ///         BoundedChainPqTxMaxBytesConstructorParams { bytes: 1_572_864 },
    ///     )?,
    ///     max_contract_code_bytes: BoundedChainPqMaxContractCodeBytes::try_new(
    ///         BoundedChainPqMaxContractCodeBytesConstructorParams { bytes: 65_536 },
    ///     )?,
    ///     poa_validator_operator_count: BoundedPoaValidatorCount::try_new(
    ///         BoundedPoaValidatorCountConstructorParams { operator_count: 21 },
    ///     )?,
    ///     b_freeze_continuity: ChainPqBFreezeContinuitySummary::ImportedHardSnapshot(snapshot),
    ///     primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
    ///     additional_content_terms_forms: BTreeSet::new(),
    ///     primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
    ///     additional_payment_asset_forms: BTreeSet::new(),
    ///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
    ///     quorum_endpoint_count: BoundedQuorumEndpointCount::try_new(
    ///         BoundedQuorumEndpointCountConstructorParams { endpoint_count: 3 },
    ///     )?,
    /// });
    /// let service = ChainServiceCapabilities::ChainPq(pq.clone());
    ///
    /// // Assert
    /// assert!(pq.contract_only_p256_p384_0x0b_enabled());
    /// assert!(pq.p256_p384_0x0b_sender_auth_disabled());
    /// assert!(pq.direct_entitlement_transfer_and_approval_disabled());
    /// assert!(pq.reentrancy_and_envelope_recording_enforced());
    /// assert!(pq.requires_mandatory_content_terms());
    /// assert!(pq.dynamic_unbounded_supply_enabled());
    /// assert_eq!(pq.poa_validator_operator_count(), 21);
    /// assert!(pq.single_operator_power_below_one_third());
    /// assert_eq!(pq.b_freeze_continuity().posture(), BFreezeContinuityPosture::ImportedHardBFreezeSnapshot);
    /// assert!(!snapshot.secp256k1_migration_authority_admitted());
    /// assert!(!snapshot.swarm_ciphertext_reencryption_required());
    /// assert!(service.admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential, true));
    /// assert!(!service.admits_hash_card_form(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic, true));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn from_validated(params: ValidatedChainPqServiceCapabilitiesParams) -> Self {
        let (pairing_precompile_mode, admitted_verifier_forms) = match params.verifier_policy {
            ValidatedChainPqVerifierPolicy::DisabledStandaloneClassical {
                primary_verifier,
                additional_verifiers,
            } => {
                let mut forms = BTreeSet::from([primary_verifier.into_verifier_form()]);
                for v in additional_verifiers {
                    forms.insert(v.into_verifier_form());
                }
                (PqPairingPrecompileMode::DisabledStandaloneClassical, forms)
            }
            ValidatedChainPqVerifierPolicy::ConjunctiveAlternativeDOnly {
                primary_verifier,
                additional_verifiers,
            } => {
                let mut forms = BTreeSet::from([primary_verifier.into_verifier_form()]);
                for v in additional_verifiers {
                    forms.insert(v.into_verifier_form());
                }
                (PqPairingPrecompileMode::ConjunctiveAlternativeDOnly, forms)
            }
        };
        let mut admitted_content_terms_forms = BTreeSet::from([params.primary_content_terms_form]);
        admitted_content_terms_forms.extend(params.additional_content_terms_forms);
        let mut admitted_payment_asset_forms = BTreeSet::from([params.primary_payment_asset_form]);
        admitted_payment_asset_forms.extend(params.additional_payment_asset_forms);
        Self {
            caip2_chain_id: params.caip2_chain_id.into_caip2_chain_id(),
            registry_contract: params.contracts.registry_contract,
            adapter_registry_contract: params.contracts.adapter_registry_contract,
            native_mldsa87_0x03_and_cshake256_512_enabled: true,
            shake256_0x06_and_kmac256_0x08_enabled: true,
            mlwe_pop_0x09_and_deliver_0x0a_enabled: true,
            contract_only_p256_p384_0x0b_enabled: true,
            p256_p384_0x0b_sender_auth_disabled: true,
            sha512_0x0d_and_randao_0x0e_enabled: true,
            legacy_0x01_ecrecover_disabled_from_genesis: true,
            legacy_0x07_disabled_from_genesis: true,
            pairing_precompile_mode,
            utility_precompile_posture: params.utility_precompile_posture,
            stark_verifier_posture: params.stark_verifier_posture,
            ct_jmt_512_proof_ceiling_bytes: params.ct_jmt_512_proof_ceiling_bytes.bytes(),
            receipts_root_64b_and_segregated_witness_enabled: true,
            tx_max_size_bytes: params.tx_max_size_bytes.bytes(),
            max_contract_code_bytes: params.max_contract_code_bytes.bytes(),
            poa_validator_operator_count: params.poa_validator_operator_count.operator_count(),
            single_operator_power_below_one_third: true,
            native_sponsorship_and_quota_allowances_enabled: true,
            three_dimensional_vector_metering_enabled: true,
            requires_mandatory_content_terms: true,
            direct_entitlement_transfer_and_approval_disabled: true,
            reentrancy_and_envelope_recording_enforced: true,
            dynamic_unbounded_supply_enabled: true,
            state_locked_deployment_id_allocation_enabled: true,
            b_freeze_continuity: params.b_freeze_continuity,
            admitted_verifier_forms,
            admitted_content_terms_forms,
            admitted_payment_asset_forms,
            tls_profile_form: params.tls_profile_form,
            quorum_endpoint_count: params.quorum_endpoint_count.endpoint_count(),
        }
    }

    /// Validated `chainpq:<chain_id>` `CAIP-2` chain identifier.
    #[must_use]
    pub const fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// `64`-byte `Chain_PQ` protocol registry contract principal.
    #[must_use]
    pub const fn registry_contract(&self) -> &PrincipalId {
        &self.registry_contract
    }

    /// Distinct `64`-byte `Chain_PQ` adapter registry contract principal.
    #[must_use]
    pub const fn adapter_registry_contract(&self) -> &PrincipalId {
        &self.adapter_registry_contract
    }

    /// Whether `0x03` `ML-DSA-87` and `CSHAKE256_512` support is active (`true`).
    #[must_use]
    pub const fn native_mldsa87_0x03_and_cshake256_512_enabled(&self) -> bool {
        self.native_mldsa87_0x03_and_cshake256_512_enabled
    }

    /// Whether `0x06` `SHAKE256` and `0x08` `KMAC256` precompiles are active (`true`).
    #[must_use]
    pub const fn shake256_0x06_and_kmac256_0x08_enabled(&self) -> bool {
        self.shake256_0x06_and_kmac256_0x08_enabled
    }

    /// Whether `0x09` `Module-LWE` PoP and `0x0A` `LNP22` delivery verifiers are active (`true`).
    #[must_use]
    pub const fn mlwe_pop_0x09_and_deliver_0x0a_enabled(&self) -> bool {
        self.mlwe_pop_0x09_and_deliver_0x0a_enabled
    }

    /// Whether `0x0B` contract-only `P-256`/`P-384` attestation verification is active (`true`).
    #[must_use]
    pub const fn contract_only_p256_p384_0x0b_enabled(&self) -> bool {
        self.contract_only_p256_p384_0x0b_enabled
    }

    /// Whether `0x0B` `P-256`/`P-384` sender authentication is disabled (`true`).
    #[must_use]
    pub const fn p256_p384_0x0b_sender_auth_disabled(&self) -> bool {
        self.p256_p384_0x0b_sender_auth_disabled
    }

    /// Whether `0x0D` `SHA-512` and `0x0E` `RANDAO` precompiles are active (`true`).
    #[must_use]
    pub const fn sha512_0x0d_and_randao_0x0e_enabled(&self) -> bool {
        self.sha512_0x0d_and_randao_0x0e_enabled
    }

    /// Whether legacy `0x01` `ecrecover` is disabled from genesis (`true`).
    #[must_use]
    pub const fn legacy_0x01_ecrecover_disabled_from_genesis(&self) -> bool {
        self.legacy_0x01_ecrecover_disabled_from_genesis
    }

    /// Whether legacy `0x07` classical curve precompile is disabled from genesis (`true`).
    #[must_use]
    pub const fn legacy_0x07_disabled_from_genesis(&self) -> bool {
        self.legacy_0x07_disabled_from_genesis
    }

    /// Active `0x10`–`0x19` pairing precompile mode.
    #[must_use]
    pub const fn pairing_precompile_mode(&self) -> PqPairingPrecompileMode {
        self.pairing_precompile_mode
    }

    /// Active `QRVM` `512`-bit utility precompile posture.
    #[must_use]
    pub const fn utility_precompile_posture(&self) -> PqUtilityPrecompilePosture {
        self.utility_precompile_posture
    }

    /// Active hash-based `FRI` STARK verifier seam posture.
    #[must_use]
    pub const fn stark_verifier_posture(&self) -> PqStarkVerifierPosture {
        self.stark_verifier_posture
    }

    /// Validated `< 4 KiB` (`1..=4_095` B) `CT-JMT-512` `ct_getProof` ceiling.
    #[must_use]
    pub const fn ct_jmt_512_proof_ceiling_bytes(&self) -> usize {
        self.ct_jmt_512_proof_ceiling_bytes
    }

    /// Whether `receipts_root_64B` and segregated witness trees are active (`true`).
    #[must_use]
    pub const fn receipts_root_64b_and_segregated_witness_enabled(&self) -> bool {
        self.receipts_root_64b_and_segregated_witness_enabled
    }

    /// Validated `>= 1.5 MiB` `txMaxSize` ceiling.
    #[must_use]
    pub const fn tx_max_size_bytes(&self) -> usize {
        self.tx_max_size_bytes
    }

    /// Validated `>= 64 KiB` `QRVM` `MaxCodeSize` ceiling.
    #[must_use]
    pub const fn max_contract_code_bytes(&self) -> usize {
        self.max_contract_code_bytes
    }

    /// Validated `>= 21` independent federated PoA validator-operator count.
    #[must_use]
    pub const fn poa_validator_operator_count(&self) -> u16 {
        self.poa_validator_operator_count
    }

    /// Whether every PoA operator's BFT voting power is `< 1/3` (`true`).
    #[must_use]
    pub const fn single_operator_power_below_one_third(&self) -> bool {
        self.single_operator_power_below_one_third
    }

    /// Whether native sponsorship and rolling quota allowances are active (`true`).
    #[must_use]
    pub const fn native_sponsorship_and_quota_allowances_enabled(&self) -> bool {
        self.native_sponsorship_and_quota_allowances_enabled
    }

    /// Whether three-dimensional vector metering and `StateSlotQuota` are active (`true`).
    #[must_use]
    pub const fn three_dimensional_vector_metering_enabled(&self) -> bool {
        self.three_dimensional_vector_metering_enabled
    }

    /// Whether mandatory `LI-01` content terms are enforced (`true`).
    #[must_use]
    pub const fn requires_mandatory_content_terms(&self) -> bool {
        self.requires_mandatory_content_terms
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

    /// `B_freeze` continuity posture and optional hard-snapshot anchor summary.
    #[must_use]
    pub const fn b_freeze_continuity(&self) -> &ChainPqBFreezeContinuitySummary {
        &self.b_freeze_continuity
    }

    /// Non-empty admitted post-quantum/conjunctive verifier forms.
    #[must_use]
    pub const fn admitted_verifier_forms(&self) -> &BTreeSet<VerifierForm> {
        &self.admitted_verifier_forms
    }

    /// Non-empty admitted `LI-01` content-terms forms.
    #[must_use]
    pub const fn admitted_content_terms_forms(&self) -> &BTreeSet<ContentTermsFormDescriptor> {
        &self.admitted_content_terms_forms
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
