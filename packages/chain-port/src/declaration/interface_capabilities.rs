//! Pre-fold service-read capability descriptors ([`BaseServiceCapabilities`], [`ImportedHardBFreezeSnapshot`], [`ChainPqBFreezeContinuitySummary`], [`ChainPqServiceCapabilities`], and [`ChainServiceCapabilities`]) and contract/digest/bound witnesses for [`super`].

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PaymentAssetIdFormDescriptor, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ChainPqCaip2ChainId, Eip155Caip2ChainId,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleRoot};

use crate::ledger_views::{
    BaseCatalogPricingPolicy, PqPairingPrecompileMode, PqStarkVerifierPosture,
    PqUtilityPrecompilePosture,
};

use super::interface::{
    ChainPqAdmittedVerifierForm, EVM_BLOCK_HASH_BYTES, PureLatticePqVerifierForm,
    ValidatedBasePricingPolicySet,
};
use super::interface_error::ChainDeclarationError;

/// Constructor parameters for [`DistinctBaseContractPair::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctBaseContractPairConstructorParams {
    /// Non-zero `20`-byte `Base` protocol registry contract principal.
    pub registry_contract: PrincipalId,
    /// Distinct non-zero `20`-byte `Base` adapter registry contract principal.
    pub adapter_registry_contract: PrincipalId,
}

/// Two-arm boundary constructor return type for [`DistinctBaseContractPair::try_new`].
pub type DistinctBaseContractPairTryNewReturn =
    Result<DistinctBaseContractPair, ChainDeclarationError>;

/// Validated distinct non-zero `20`-byte `Base` `(registry_contract, adapter_registry_contract)` witness (`LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctBaseContractPair {
    pub(super) registry_contract: PrincipalId,
    pub(super) adapter_registry_contract: PrincipalId,
}

/// Constructor parameters for [`DistinctChainPqContractPair::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctChainPqContractPairConstructorParams {
    /// Non-zero `64`-byte `Chain_PQ` protocol registry contract principal.
    pub registry_contract: PrincipalId,
    /// Distinct non-zero `64`-byte `Chain_PQ` adapter registry contract principal.
    pub adapter_registry_contract: PrincipalId,
}

/// Two-arm boundary constructor return type for [`DistinctChainPqContractPair::try_new`].
pub type DistinctChainPqContractPairTryNewReturn =
    Result<DistinctChainPqContractPair, ChainDeclarationError>;

/// Validated distinct non-zero `64`-byte `Chain_PQ` `(registry_contract, adapter_registry_contract)` witness (`LC04`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctChainPqContractPair {
    pub(super) registry_contract: PrincipalId,
    pub(super) adapter_registry_contract: PrincipalId,
}

/// Constructor parameters for [`NonZeroEvmDigest32::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroEvmDigest32ConstructorParams {
    /// Candidate non-zero `32`-byte `Base` block-hash or state-root digest.
    pub bytes: [u8; EVM_BLOCK_HASH_BYTES],
}

/// Two-arm boundary constructor return type for [`NonZeroEvmDigest32::try_new`].
pub type NonZeroEvmDigest32TryNewReturn = Result<NonZeroEvmDigest32, ChainDeclarationError>;

/// Validated non-zero `32`-byte `Base` block-hash or state-root digest witness (`LC09`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NonZeroEvmDigest32 {
    pub(super) bytes: [u8; EVM_BLOCK_HASH_BYTES],
}

/// Constructor parameters for [`BoundedCtJmtProofCeilingBytes::try_new`] (`LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedCtJmtProofCeilingBytesConstructorParams {
    /// Candidate `CT-JMT-512` `ct_getProof` ceiling in `1..=MAX_CT_PROOF_PACKET_BYTES` (`4_095`).
    pub bytes: usize,
}

/// Two-arm boundary constructor return type for [`BoundedCtJmtProofCeilingBytes::try_new`].
pub type BoundedCtJmtProofCeilingBytesTryNewReturn =
    Result<BoundedCtJmtProofCeilingBytes, ChainDeclarationError>;

/// Validated `< 4 KiB` (`1..=4_095` B) `CT-JMT-512` `ct_getProof` packet ceiling witness (`LC-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedCtJmtProofCeilingBytes {
    pub(super) bytes: usize,
}

/// Constructor parameters for [`BoundedChainPqTxMaxBytes::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqTxMaxBytesConstructorParams {
    /// Candidate `Chain_PQ` `txMaxSize` ceiling (`>= MAX_INTENT_CALL_PAYLOAD_BYTES` `1_572_864`).
    pub bytes: usize,
}

/// Two-arm boundary constructor return type for [`BoundedChainPqTxMaxBytes::try_new`].
pub type BoundedChainPqTxMaxBytesTryNewReturn =
    Result<BoundedChainPqTxMaxBytes, ChainDeclarationError>;

/// Validated `Chain_PQ` `txMaxSize` capability witness (`>= 1.5 MiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqTxMaxBytes {
    pub(super) bytes: usize,
}

/// Constructor parameters for [`BoundedChainPqMaxContractCodeBytes::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqMaxContractCodeBytesConstructorParams {
    /// Candidate `Chain_PQ` `QRVM` `MaxCodeSize` ceiling (`>= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES` `65_536`).
    pub bytes: usize,
}

/// Two-arm boundary constructor return type for [`BoundedChainPqMaxContractCodeBytes::try_new`].
pub type BoundedChainPqMaxContractCodeBytesTryNewReturn =
    Result<BoundedChainPqMaxContractCodeBytes, ChainDeclarationError>;

/// Validated `Chain_PQ` `QRVM` `MaxCodeSize` capability witness (`>= 64 KiB`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedChainPqMaxContractCodeBytes {
    pub(super) bytes: usize,
}

/// Constructor parameters for [`BoundedPoaValidatorCount::try_new`] (`LC09`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPoaValidatorCountConstructorParams {
    /// Candidate federated PoA independent validator-operator count (`>= MIN_POA_VALIDATOR_OPERATOR_COUNT` `21`).
    pub operator_count: u16,
}

/// Two-arm boundary constructor return type for [`BoundedPoaValidatorCount::try_new`].
pub type BoundedPoaValidatorCountTryNewReturn =
    Result<BoundedPoaValidatorCount, ChainDeclarationError>;

/// Validated `Chain_PQ` federated PoA independent operator-count witness (`>= 21`, `LC09`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedPoaValidatorCount {
    pub(super) operator_count: u16,
}

/// Constructor parameters for [`BoundedQuorumEndpointCount::try_new`] (`LC-06`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedQuorumEndpointCountConstructorParams {
    /// Candidate independent RPC endpoint count (`>= MIN_QUORUM_ENDPOINT_COUNT` `3`).
    pub endpoint_count: u8,
}

/// Two-arm boundary constructor return type for [`BoundedQuorumEndpointCount::try_new`].
pub type BoundedQuorumEndpointCountTryNewReturn =
    Result<BoundedQuorumEndpointCount, ChainDeclarationError>;

/// Validated `2`-of-`3` quorum endpoint-count witness (`>= 3`, `LC-06`, `R13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoundedQuorumEndpointCount {
    pub(super) endpoint_count: u8,
}

/// Boundary constructor parameters for [`BaseServiceCapabilities::try_new`] (`LC-01`, `LC-03`, `LC-06`, `LC-08`, `LC-11`, `FF-04`, `LI-01`, `R10`, `S23`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseServiceCapabilitiesConstructorParams {
    /// `CAIP-2` chain identifier (`Caip2ChainNamespace::Eip155` required).
    pub caip2_chain_id: Caip2ChainId,
    /// Non-zero `20`-byte `Base` protocol registry contract principal.
    pub registry_contract: PrincipalId,
    /// Distinct non-zero `20`-byte `Base` adapter registry contract principal.
    pub adapter_registry_contract: PrincipalId,
    /// Non-empty admitted `Base` catalog pricing policies (`PublicPlaintextZeroPrice` required).
    pub admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    /// Whether paid confidential catalogs are disabled on `Base` (`true` required, `LC-03`, `S23`).
    pub confidential_paid_catalogs_disabled: bool,
    /// Non-empty admitted `LI-01` content-terms form descriptors.
    pub admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Whether mandatory `LI-01` content terms are enforced (`true` required).
    pub requires_mandatory_content_terms: bool,
    /// Whether Day-1 `ML-DSA-87` `pq_key_commitment` anchoring is enforced (`true` required, `LC-01`, `X33`).
    pub requires_day_one_pq_key_commitment: bool,
    /// Whether `ML-DSA-87` self-signed rotation calldata is enforced (`true` required, `LC-01`, `X33`).
    pub requires_mldsa87_rotation_self_signature: bool,
    /// Whether `RIP-7212` `P-256` attestation verification is active (`true` required, `LC-08`).
    pub rip7212_p256_attestation_verifier_enabled: bool,
    /// Whether direct ERC-721-style entitlement transfer and approval entrypoints are disabled (`true` required, `LC-11`).
    pub direct_entitlement_transfer_and_approval_disabled: bool,
    /// Whether post-final-state reentrancy protection and interval `E_n` envelope recording are enforced (`true` required, `LC-11`).
    pub reentrancy_and_envelope_recording_enforced: bool,
    /// Whether dynamic unbounded entitlement supply is enabled (`true` required, `R10`).
    pub dynamic_unbounded_supply_enabled: bool,
    /// Whether state-locked `deployment_id` allocation is enabled (`true` required, `FF-04`).
    pub state_locked_deployment_id_allocation_enabled: bool,
    /// Non-empty admitted verifiable-delivery proof verifier forms.
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Non-empty admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Independent RPC quorum endpoint count (`>= MIN_QUORUM_ENDPOINT_COUNT` `3`).
    pub quorum_endpoint_count: u8,
}

/// Validated parameters consumed by infallible [`BaseServiceCapabilities::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedBaseServiceCapabilitiesParams {
    /// Narrowed `eip155:<chain_id>` `CAIP-2` chain identifier.
    pub caip2_chain_id: Eip155Caip2ChainId,
    /// Distinct non-zero `20`-byte `(registry_contract, adapter_registry_contract)` pair.
    pub contracts: DistinctBaseContractPair,
    /// Non-empty `Base` `$0.00` public / project-dogfood pricing policy set.
    pub pricing_policy_set: ValidatedBasePricingPolicySet,
    /// Primary mandatory `LI-01` content-terms form descriptor.
    pub primary_content_terms_form: ContentTermsFormDescriptor,
    /// Additional admitted `LI-01` content-terms form descriptors.
    pub additional_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Primary admitted delivery-proof verifier form.
    pub primary_verifier_form: VerifierForm,
    /// Additional admitted delivery-proof verifier forms.
    pub additional_verifier_forms: BTreeSet<VerifierForm>,
    /// Primary admitted `CAIP-19` / `bytes64` payment-asset form.
    pub primary_payment_asset_form: PaymentAssetIdFormDescriptor,
    /// Additional admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub additional_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Validated `>= 3` quorum endpoint count.
    pub quorum_endpoint_count: BoundedQuorumEndpointCount,
}

/// Two-arm boundary constructor return type for [`BaseServiceCapabilities::try_new`].
pub type BaseServiceCapabilitiesTryNewReturn =
    Result<BaseServiceCapabilities, ChainDeclarationError>;

/// Validated pre-fold Stage-1 `Base` service capability declaration (`LC-01`, `LC-03`, `LC-06`, `LC-08`, `LC-11`, `FF-04`, `LI-01`, `R10`, `S23`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BaseServiceCapabilities {
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) adapter_registry_contract: PrincipalId,
    pub(super) admitted_pricing_policies: BTreeSet<BaseCatalogPricingPolicy>,
    pub(super) confidential_paid_catalogs_disabled: bool,
    pub(super) admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    pub(super) requires_mandatory_content_terms: bool,
    pub(super) requires_day_one_pq_key_commitment: bool,
    pub(super) requires_mldsa87_rotation_self_signature: bool,
    pub(super) rip7212_p256_attestation_verifier_enabled: bool,
    pub(super) direct_entitlement_transfer_and_approval_disabled: bool,
    pub(super) reentrancy_and_envelope_recording_enforced: bool,
    pub(super) dynamic_unbounded_supply_enabled: bool,
    pub(super) state_locked_deployment_id_allocation_enabled: bool,
    pub(super) admitted_verifier_forms: BTreeSet<VerifierForm>,
    pub(super) admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    pub(super) tls_profile_form: TlsProfileDescriptorFormDescriptor,
    pub(super) quorum_endpoint_count: u8,
}

/// Boundary constructor parameters for [`ImportedHardBFreezeSnapshot::try_new`] (`LC09`, `S43`, `R11`, `R13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportedHardBFreezeSnapshotConstructorParams {
    /// Positive `Base` `Hard`-finalized `B_freeze` block height (`>= 1`).
    pub base_freeze_block_height: u64,
    /// Non-zero `32`-byte `Base` `B_freeze` block hash.
    pub base_freeze_block_hash: [u8; EVM_BLOCK_HASH_BYTES],
    /// Non-zero `32`-byte `Base` `B_freeze` world state root.
    pub base_freeze_state_root: [u8; EVM_BLOCK_HASH_BYTES],
    /// Imported `Chain_PQ` genesis state root (`CommitmentSchemeId::CtMerkle512_4kV1` required).
    pub imported_genesis_state_root: MerkleRoot,
    /// Count of `ML-DSA-87`-anchored records imported across `B_freeze`.
    pub verified_mldsa87_anchor_records: u64,
    /// Count of undelivered payment locks auto-refunded at `B_freeze`.
    pub auto_refunded_undelivered_locks: u64,
    /// Whether classical `secp256k1` migration authority was admitted (`false` required, `X33`).
    pub secp256k1_migration_authority_admitted: bool,
    /// Whether swarm ciphertext re-encryption was required at cutover (`false` required, `LC09`, `S43`, `R11`, `R13`).
    pub swarm_ciphertext_reencryption_required: bool,
}

/// Validated parameters consumed by infallible [`ImportedHardBFreezeSnapshot::from_validated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedImportedHardBFreezeSnapshotParams {
    /// Non-zero `Base` `Hard`-finalized `B_freeze` block height.
    pub base_freeze_block_height: NonZeroU64,
    /// Non-zero `32`-byte `Base` `B_freeze` block hash.
    pub base_freeze_block_hash: NonZeroEvmDigest32,
    /// Non-zero `32`-byte `Base` `B_freeze` world state root.
    pub base_freeze_state_root: NonZeroEvmDigest32,
    /// Narrowed `CtMerkle512_4kV1` `Chain_PQ` genesis state root.
    pub imported_genesis_state_root: CtMerkle512Root,
    /// Count of `ML-DSA-87`-anchored records imported across `B_freeze`.
    pub verified_mldsa87_anchor_records: u64,
    /// Count of undelivered payment locks auto-refunded at `B_freeze`.
    pub auto_refunded_undelivered_locks: u64,
}

/// Two-arm boundary constructor return type for [`ImportedHardBFreezeSnapshot::try_new`].
pub type ImportedHardBFreezeSnapshotTryNewReturn =
    Result<ImportedHardBFreezeSnapshot, ChainDeclarationError>;

/// Validated `Hard`-finalized `B_freeze` continuity snapshot imported into `Chain_PQ` genesis with zero `secp256k1` migration authority and zero swarm re-encryption (`LC09`, `S43`, `R11`, `R13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportedHardBFreezeSnapshot {
    pub(super) base_freeze_block_height: u64,
    pub(super) base_freeze_block_hash: [u8; EVM_BLOCK_HASH_BYTES],
    pub(super) base_freeze_state_root: [u8; EVM_BLOCK_HASH_BYTES],
    pub(super) imported_genesis_state_root: CtMerkle512Root,
    pub(super) verified_mldsa87_anchor_records: u64,
    pub(super) auto_refunded_undelivered_locks: u64,
}

/// Closed `Chain_PQ` `B_freeze` cutover continuity summary (`LC09`, `S43`, `R11`, `R13`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainPqBFreezeContinuitySummary {
    /// Pre-cutover posture while Stage-1 `Base` remains live prior to `B_freeze`.
    PreCutoverBaseLive,
    /// Post-cutover posture anchored to a validated `Hard`-finalized `B_freeze` snapshot.
    ImportedHardSnapshot(ImportedHardBFreezeSnapshot),
}

/// Mode-coupled `Chain_PQ` pairing-precompile and verifier-form policy making standalone classical and unconfigured conjunctive verifiers unrepresentable (`BS29`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValidatedChainPqVerifierPolicy {
    /// `0x10`–`0x19` pairing precompiles disabled; restricts verifiers strictly to pure-lattice [`PureLatticePqVerifierForm`].
    DisabledStandaloneClassical {
        /// Primary pure-lattice `LNP22` verifier form.
        primary_verifier: PureLatticePqVerifierForm,
        /// Additional pure-lattice `LNP22` verifier forms.
        additional_verifiers: BTreeSet<PureLatticePqVerifierForm>,
    },
    /// `0x10`–`0x19` pairing precompiles enabled strictly for conjunctive `Alternative D`; admits [`ChainPqAdmittedVerifierForm`].
    ConjunctiveAlternativeDOnly {
        /// Primary post-quantum or conjunctive `Alternative D` verifier form.
        primary_verifier: ChainPqAdmittedVerifierForm,
        /// Additional post-quantum or conjunctive `Alternative D` verifier forms.
        additional_verifiers: BTreeSet<ChainPqAdmittedVerifierForm>,
    },
}

/// Boundary constructor parameters for [`ChainPqServiceCapabilities::try_new`] (`LC-01`, `LC-06`–`LC-08`, `LC-10`, `LC-11`, `FF-04`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqServiceCapabilitiesConstructorParams {
    /// `CAIP-2` chain identifier (`Caip2ChainNamespace::ChainPq` required).
    pub caip2_chain_id: Caip2ChainId,
    /// Non-zero `64`-byte `Chain_PQ` protocol registry contract principal.
    pub registry_contract: PrincipalId,
    /// Distinct non-zero `64`-byte `Chain_PQ` adapter registry contract principal.
    pub adapter_registry_contract: PrincipalId,
    /// Whether `0x03` `ML-DSA-87` and `CSHAKE256_512` opcode/precompile support is active (`true` required).
    pub native_mldsa87_0x03_and_cshake256_512_enabled: bool,
    /// Whether `0x06` `SHAKE256` and `0x08` `KMAC256` precompiles are active (`true` required).
    pub shake256_0x06_and_kmac256_0x08_enabled: bool,
    /// Whether `0x09` `Module-LWE` PoP and `0x0A` `LNP22` delivery verifiers are active (`true` required).
    pub mlwe_pop_0x09_and_deliver_0x0a_enabled: bool,
    /// Whether `0x0B` contract-only `P-256`/`P-384` attestation verification is active (`true` required).
    pub contract_only_p256_p384_0x0b_enabled: bool,
    /// Whether `0x0B` `P-256`/`P-384` sender authentication is disabled (`true` required).
    pub p256_p384_0x0b_sender_auth_disabled: bool,
    /// Whether `0x0D` `SHA-512` and `0x0E` `RANDAO` precompiles are active (`true` required).
    pub sha512_0x0d_and_randao_0x0e_enabled: bool,
    /// Whether legacy `0x01` `ecrecover` is disabled from genesis (`true` required).
    pub legacy_0x01_ecrecover_disabled_from_genesis: bool,
    /// Whether legacy `0x07` classical curve precompile is disabled from genesis (`true` required).
    pub legacy_0x07_disabled_from_genesis: bool,
    /// `0x10`–`0x19` pairing precompile mode (`DisabledStandaloneClassical` or `ConjunctiveAlternativeDOnly`, `BS29`).
    pub pairing_precompile_mode: PqPairingPrecompileMode,
    /// `QRVM` `512`-bit utility precompile posture.
    pub utility_precompile_posture: PqUtilityPrecompilePosture,
    /// Hash-based `FRI` STARK verifier seam posture.
    pub stark_verifier_posture: PqStarkVerifierPosture,
    /// `< 4 KiB` `CT-JMT-512` `ct_getProof` byte ceiling (`1..=MAX_CT_PROOF_PACKET_BYTES` `4_095`, `LC-06`).
    pub ct_jmt_512_proof_ceiling_bytes: usize,
    /// Whether `64`-byte `receipts_root_64B` and segregated transaction witness trees are active (`true` required, `LC-06`).
    pub receipts_root_64b_and_segregated_witness_enabled: bool,
    /// Maximum `Chain_PQ` transaction payload ceiling (`>= MAX_INTENT_CALL_PAYLOAD_BYTES` `1_572_864`).
    pub tx_max_size_bytes: usize,
    /// Maximum `QRVM` contract bytecode ceiling (`>= CHAIN_PQ_MAX_CONTRACT_CODE_BYTES` `65_536`).
    pub max_contract_code_bytes: usize,
    /// Independent federated PoA validator-operator count (`>= MIN_POA_VALIDATOR_OPERATOR_COUNT` `21`, `LC09`, `R13`).
    pub poa_validator_operator_count: u16,
    /// Whether every PoA operator's BFT voting power is strictly `< 1/3` (`true` required, `LC09`, `R13`).
    pub single_operator_power_below_one_third: bool,
    /// Whether native sponsorship and rolling quota allowances are active (`true` required, `LC-07`, `LC-10`).
    pub native_sponsorship_and_quota_allowances_enabled: bool,
    /// Whether three-dimensional `[exec_gas, transient_witness_bytes, archive_bytes]` + `StateSlotQuota` metering is active (`true` required, `LC-07`, `LC-10`, `R13`).
    pub three_dimensional_vector_metering_enabled: bool,
    /// Whether mandatory `LI-01` content terms are enforced (`true` required).
    pub requires_mandatory_content_terms: bool,
    /// Whether direct entitlement transfer and approval entrypoints are disabled (`true` required, `LC-11`).
    pub direct_entitlement_transfer_and_approval_disabled: bool,
    /// Whether post-final-state reentrancy protection and interval `E_n` envelope recording are enforced (`true` required, `LC-11`).
    pub reentrancy_and_envelope_recording_enforced: bool,
    /// Whether dynamic unbounded entitlement supply is enabled (`true` required, `R10`).
    pub dynamic_unbounded_supply_enabled: bool,
    /// Whether state-locked `deployment_id` allocation is enabled (`true` required, `FF-04`).
    pub state_locked_deployment_id_allocation_enabled: bool,
    /// `B_freeze` continuity posture and optional hard-snapshot anchor summary.
    pub b_freeze_continuity: ChainPqBFreezeContinuitySummary,
    /// Non-empty admitted delivery-proof verifier forms (`BS29`).
    pub admitted_verifier_forms: BTreeSet<VerifierForm>,
    /// Non-empty admitted `LI-01` content-terms form descriptors.
    pub admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Non-empty admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Independent RPC quorum endpoint count (`>= MIN_QUORUM_ENDPOINT_COUNT` `3`).
    pub quorum_endpoint_count: u8,
}

/// Validated parameters consumed by infallible [`ChainPqServiceCapabilities::from_validated`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedChainPqServiceCapabilitiesParams {
    /// Narrowed `chainpq:<chain_id>` `CAIP-2` chain identifier.
    pub caip2_chain_id: ChainPqCaip2ChainId,
    /// Distinct non-zero `64`-byte `(registry_contract, adapter_registry_contract)` pair.
    pub contracts: DistinctChainPqContractPair,
    /// Mode-coupled pairing-precompile and verifier-form policy.
    pub verifier_policy: ValidatedChainPqVerifierPolicy,
    /// `QRVM` `512`-bit utility precompile posture.
    pub utility_precompile_posture: PqUtilityPrecompilePosture,
    /// Hash-based `FRI` STARK verifier seam posture.
    pub stark_verifier_posture: PqStarkVerifierPosture,
    /// Validated `< 4 KiB` (`1..=4_095` B) `CT-JMT-512` `ct_getProof` ceiling.
    pub ct_jmt_512_proof_ceiling_bytes: BoundedCtJmtProofCeilingBytes,
    /// Validated `>= 1.5 MiB` `txMaxSize` ceiling.
    pub tx_max_size_bytes: BoundedChainPqTxMaxBytes,
    /// Validated `>= 64 KiB` `QRVM` `MaxCodeSize` ceiling.
    pub max_contract_code_bytes: BoundedChainPqMaxContractCodeBytes,
    /// Validated `>= 21` independent PoA validator-operator count.
    pub poa_validator_operator_count: BoundedPoaValidatorCount,
    /// `B_freeze` continuity posture and optional hard-snapshot anchor summary.
    pub b_freeze_continuity: ChainPqBFreezeContinuitySummary,
    /// Primary mandatory `LI-01` content-terms form descriptor.
    pub primary_content_terms_form: ContentTermsFormDescriptor,
    /// Additional admitted `LI-01` content-terms form descriptors.
    pub additional_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    /// Primary admitted `CAIP-19` / `bytes64` payment-asset form.
    pub primary_payment_asset_form: PaymentAssetIdFormDescriptor,
    /// Additional admitted `CAIP-19` / `bytes64` payment-asset forms.
    pub additional_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    /// Declared TLS 1.3 peer-authentication profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Validated `>= 3` quorum endpoint count.
    pub quorum_endpoint_count: BoundedQuorumEndpointCount,
}

/// Two-arm boundary constructor return type for [`ChainPqServiceCapabilities::try_new`].
pub type ChainPqServiceCapabilitiesTryNewReturn =
    Result<ChainPqServiceCapabilities, ChainDeclarationError>;

/// Validated pre-fold Stage-2 `Chain_PQ` service capability declaration (`LC-01`, `LC-06`–`LC-08`, `LC-10`, `LC-11`, `FF-04`, `LI-01`, `R10`, `R11`, `R13`, `LC04`, `LC09`, `BS29`, `S43`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainPqServiceCapabilities {
    pub(super) caip2_chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) adapter_registry_contract: PrincipalId,
    pub(super) native_mldsa87_0x03_and_cshake256_512_enabled: bool,
    pub(super) shake256_0x06_and_kmac256_0x08_enabled: bool,
    pub(super) mlwe_pop_0x09_and_deliver_0x0a_enabled: bool,
    pub(super) contract_only_p256_p384_0x0b_enabled: bool,
    pub(super) p256_p384_0x0b_sender_auth_disabled: bool,
    pub(super) sha512_0x0d_and_randao_0x0e_enabled: bool,
    pub(super) legacy_0x01_ecrecover_disabled_from_genesis: bool,
    pub(super) legacy_0x07_disabled_from_genesis: bool,
    pub(super) pairing_precompile_mode: PqPairingPrecompileMode,
    pub(super) utility_precompile_posture: PqUtilityPrecompilePosture,
    pub(super) stark_verifier_posture: PqStarkVerifierPosture,
    pub(super) ct_jmt_512_proof_ceiling_bytes: usize,
    pub(super) receipts_root_64b_and_segregated_witness_enabled: bool,
    pub(super) tx_max_size_bytes: usize,
    pub(super) max_contract_code_bytes: usize,
    pub(super) poa_validator_operator_count: u16,
    pub(super) single_operator_power_below_one_third: bool,
    pub(super) native_sponsorship_and_quota_allowances_enabled: bool,
    pub(super) three_dimensional_vector_metering_enabled: bool,
    pub(super) requires_mandatory_content_terms: bool,
    pub(super) direct_entitlement_transfer_and_approval_disabled: bool,
    pub(super) reentrancy_and_envelope_recording_enforced: bool,
    pub(super) dynamic_unbounded_supply_enabled: bool,
    pub(super) state_locked_deployment_id_allocation_enabled: bool,
    pub(super) b_freeze_continuity: ChainPqBFreezeContinuitySummary,
    pub(super) admitted_verifier_forms: BTreeSet<VerifierForm>,
    pub(super) admitted_content_terms_forms: BTreeSet<ContentTermsFormDescriptor>,
    pub(super) admitted_payment_asset_forms: BTreeSet<PaymentAssetIdFormDescriptor>,
    pub(super) tls_profile_form: TlsProfileDescriptorFormDescriptor,
    pub(super) quorum_endpoint_count: u8,
}

/// Closed pre-fold chain service capability sum across Stage-1 `Base` and Stage-2 `Chain_PQ`.
///
/// # Examples
///
/// ```
/// // Covers: LC-03, S23, BRANCH-BASE-CAPABILITIES-TRY-NEW-AND-INFALLIBLE-VALID, BRANCH-SERVICE-CAPABILITIES-HASH-CARD-AND-FORM-PREDICATES
/// // Contract: ChainServiceCapabilities::Base refuses priced FirstFinderEscrowPublic, priced PublicRightsHolder, and any ExplicitPublisherConfidential hash card while admitting priced ProjectPackage under WithProjectDogfoodFlowProof.
/// // Arrange: BaseServiceCapabilities constructed via from_validated with WithProjectDogfoodFlowProof.
/// // Act: evaluate admits_hash_card_form across unpriced and priced hash-card descriptors.
/// // Assert: unpriced PublicRightsHolder and priced ExplicitPublisherPublicProjectPackage return true; priced FirstFinderEscrowPublic, priced PublicRightsHolder, and ExplicitPublisherConfidential return false.
/// use std::collections::BTreeSet;
/// use chain_port::declaration::{
///     BaseServiceCapabilities, BoundedQuorumEndpointCount,
///     BoundedQuorumEndpointCountConstructorParams, ChainServiceCapabilities,
///     DistinctBaseContractPair, DistinctBaseContractPairConstructorParams,
///     ValidatedBasePricingPolicySet, ValidatedBaseServiceCapabilitiesParams,
/// };
/// use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
/// use protocol_products::delivery_statements::VerifierForm;
/// use protocol_products::deployment_identity::{
///     ContentTermsFormDescriptor, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
///     PaymentAssetIdFormDescriptor, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
///
/// // Arrange
/// let caip2 = Eip155Caip2ChainId::try_new(Eip155Caip2ChainIdConstructorParams { chain_id: 8_453 })?;
/// let reg = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let adapter = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES] }),
/// })?;
/// let contracts = DistinctBaseContractPair::try_new(DistinctBaseContractPairConstructorParams {
///     registry_contract: reg,
///     adapter_registry_contract: adapter,
/// })?;
/// let quorum = BoundedQuorumEndpointCount::try_new(BoundedQuorumEndpointCountConstructorParams {
///     endpoint_count: 3,
/// })?;
/// let base = BaseServiceCapabilities::from_validated(ValidatedBaseServiceCapabilitiesParams {
///     caip2_chain_id: caip2,
///     contracts,
///     pricing_policy_set: ValidatedBasePricingPolicySet::WithProjectDogfoodFlowProof,
///     primary_content_terms_form: ContentTermsFormDescriptor::RightsHolder,
///     additional_content_terms_forms: BTreeSet::new(),
///     primary_verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     additional_verifier_forms: BTreeSet::new(),
///     primary_payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
///     additional_payment_asset_forms: BTreeSet::new(),
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     quorum_endpoint_count: quorum,
/// });
/// let caps = ChainServiceCapabilities::Base(base);
///
/// // Act
/// let unpriced_rh = caps.admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder, false);
/// let priced_rh = caps.admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder, true);
/// let priced_dogfood = caps.admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage, true);
/// let priced_escrow = caps.admits_hash_card_form(DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic, true);
/// let confidential = caps.admits_hash_card_form(DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential, false);
///
/// // Assert
/// assert!(unpriced_rh);
/// assert!(!priced_rh);
/// assert!(priced_dogfood);
/// assert!(!priced_escrow);
/// assert!(!confidential);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainServiceCapabilities {
    /// Stage-1 `Base` EVM service capabilities.
    Base(BaseServiceCapabilities),
    /// Stage-2 `Chain_PQ` post-quantum `QRVM` service capabilities.
    ChainPq(ChainPqServiceCapabilities),
}
