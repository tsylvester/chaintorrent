//! Thread-safe secret-free [`ChainDeclarationError`], internal admission/validation return aliases, and `test-support` `proptest` strategy aliases for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use chain_forms_port::declaration::ChainFormsIdentifier;
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use crate::ledger_views::{ChainIdentifier, ChainLedgerViewError, PqPairingPrecompileMode};

#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    BaseRecipientArchiveEnvelopeForm, BaseUnpricedHashCardForm, ChainPqAdmittedVerifierForm,
    ChainPqPricedHashCardForm, ChainPqRecipientArchiveEnvelopeForm, NonArchiveChainOperation,
    PricedSettlementTier, PureLatticePqVerifierForm, ValidatedBasePricingPolicySet,
};
use super::interface::{
    ChainCrashRepetitionPolicy, ChainDeclarationDomain, ChainEffectPosture, ChainOperation,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    ChainCrossSlotRelation, ChainFinalityMode, ChainInputSlot, ChainOutputSlot,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_capabilities::{
    BaseServiceCapabilities, ChainPqBFreezeContinuitySummary, ChainPqServiceCapabilities,
    ChainServiceCapabilities, ImportedHardBFreezeSnapshot,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_forms_and_tables::ResourceEstimationInputForm;
#[cfg(any(test, feature = "test-support"))]
use super::interface_member_and_plan::ChainMemberDeclaration;
#[cfg(any(test, feature = "test-support"))]
use super::interface_scope::{
    ChainAccessScope, ValidatedOperationsAndNamespaces, VerifiedAliasNamespaceAllowlist,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_slot_tables::{ChainInputForms, ChainOutputForms};
#[cfg(any(test, feature = "test-support"))]
use super::interface_stage_plan::{ChainStagePlanParams, ValidatedOperationIncludedScope};

pub(super) type InternalAdmissionReturn<T> = Result<T, ChainDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), ChainDeclarationError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, ChainDeclarationError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalAliasNamespaceAllowlistStrategy =
    BoxedStrategy<VerifiedAliasNamespaceAllowlist>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalOperationsAndNamespacesStrategy =
    BoxedStrategy<ValidatedOperationsAndNamespaces>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalOperationIncludedScopeStrategy =
    BoxedStrategy<ValidatedOperationIncludedScope>;

/// Uniquely owned thread-safe secret-free error returned across `chain-port/declaration` admissions, capability checks, stage-plan checks, and declaration fingerprinting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainDeclarationError {
    /// Upstream [`crate::ledger_views`] error surfaced intact.
    LedgerViews(ChainLedgerViewError),
    /// Upstream [`boundary_wrappers::idempotency_primitives`] error surfaced intact.
    IdempotencyPrimitives(IdempotencyPrimitiveError),
    /// Upstream [`boundary_wrappers::secret_wrapper`] error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`protocol_products::deployment_identity`] error surfaced intact.
    DeploymentIdentity(DeploymentIdentityError),
    /// Boundary string matched no canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that refused `unrecognized_name`.
        domain: ChainDeclarationDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no closed variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that refused `wire_code`.
        domain: ChainDeclarationDomain,
        /// Unrecognized or reserved `0_u8` wire code.
        wire_code: u8,
    },
    /// Caller-supplied `KMAC256` context slice exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES`.
    DigestContextExceedsMaximum {
        /// Supplied context byte length.
        actual_bytes: usize,
        /// Maximum permitted context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked transcript byte-length conversion or addition overflowed.
    DigestTranscriptLengthOverflow,
    /// `ChainAccessScope` `CAIP-2` namespace disagreed with `chain`.
    ScopeCaip2NamespaceMismatch {
        /// Declared chain member.
        chain: ChainIdentifier,
        /// Discrepant `CAIP-2` namespace supplied at the boundary.
        actual_namespace: Caip2ChainNamespace,
    },
    /// `ChainAccessScope` declared an empty `allowed_operations` set.
    EmptyAllowedOperations,
    /// `ChainAccessScope` included `RecoverArchiveEnvelope` while `!permits_archive_history_reads`.
    ArchiveRecoveryDisallowedByScope,
    /// Contract `PrincipalId` allowlist count lay outside `1..=MAX_SCOPE_ALLOWED_CONTRACTS`.
    ContractAllowlistCountOutOfBounds {
        /// Supplied contract allowlist cardinality.
        actual_count: usize,
        /// Inclusive upper bound (`32`).
        max_count: usize,
    },
    /// `AllowlistedNamespaces` was supplied without `ReadAssetSupplyAndParameterSets` in `allowed_operations`.
    NamespaceAllowlistRequiresAssetReadOperation,
    /// Alias-namespace allowlist count lay outside `1..=MAX_SCOPE_ALLOWED_NAMESPACES`.
    NamespaceAllowlistCountOutOfBounds {
        /// Supplied namespace allowlist cardinality.
        actual_count: usize,
        /// Inclusive upper bound (`64`).
        max_count: usize,
    },
    /// Alias namespace violated `MIN_ALIAS_NAMESPACE_BYTES..=MAX_ALIAS_NAMESPACE_BYTES` or non-whitespace printable-ASCII rules (`LC-01`).
    InvalidAliasNamespaceSpelling {
        /// Byte length of the offending namespace candidate.
        byte_length: usize,
    },
    /// Service capability `CAIP-2` namespace disagreed with the service's chain member.
    ServiceCaip2NamespaceMismatch {
        /// Expected `CAIP-2` namespace (`Eip155` or `ChainPq`).
        expected_namespace: Caip2ChainNamespace,
        /// Actual `CAIP-2` namespace supplied.
        actual_namespace: Caip2ChainNamespace,
    },
    /// `registry_contract` and `adapter_registry_contract` resolved to identical principals.
    DuplicateRegistryAndAdapterContracts,
    /// `BaseServiceCapabilities` enabled paid confidential catalogs or omitted `PublicPlaintextZeroPrice` (`LC-03`, `S23`).
    BaseConfidentialOrUnrestrictedPricingDisallowed,
    /// An admitted form set (`content_terms`, `verifier`, `payment_asset`, or `archive_envelope`) was empty.
    EmptyAdmittedFormSet,
    /// A mandatory protocol security, settlement, supply, or precompile guard flag was `false`.
    MandatoryProtocolGuardDisabled,
    /// Declared `quorum_endpoint_count` lay below `MIN_QUORUM_ENDPOINT_COUNT` (`3`, `LC-06`, `R13`).
    QuorumEndpointCountBelowMinimum {
        /// Supplied RPC endpoint count.
        actual_count: u8,
        /// Required `2`-of-`3` quorum floor (`3`).
        min_count: u8,
    },
    /// Standalone classical pairing verifier was declared on `Chain_PQ` (`BS29`).
    StandaloneClassicalVerifierOnChainPq {
        /// Disallowed standalone classical verifier form.
        verifier_form: VerifierForm,
    },
    /// Conjunctive `Alternative D` pairing verifier was declared while `Chain_PQ` pairing precompiles were disabled (`BS29`).
    ConjunctivePairingVerifierDisallowedByMode {
        /// Disallowed conjunctive verifier form.
        verifier_form: VerifierForm,
        /// Active `Chain_PQ` pairing precompile mode.
        pairing_mode: PqPairingPrecompileMode,
    },
    /// `Chain_PQ` `CT-JMT-512` `ct_getProof` ceiling lay outside `1..=MAX_CT_PROOF_PACKET_BYTES` (`4_095`, `LC-06`).
    ProofCeilingOutOfBounds {
        /// Supplied proof ceiling in bytes.
        actual_bytes: usize,
        /// Inclusive `< 4 KiB` maximum (`4_095`).
        max_bytes: usize,
    },
    /// `Chain_PQ` `tx_max_size_bytes` or `max_contract_code_bytes` lay below its protocol floor.
    ChainPqRuntimeLimitBelowFloor {
        /// Supplied runtime limit in bytes.
        actual_bytes: usize,
        /// Required protocol floor in bytes.
        min_bytes: usize,
    },
    /// `Chain_PQ` federated PoA validator set violated `>= 21` independent operators or `< 1/3` single-operator BFT power (`LC09`, `R13`).
    ValidatorSetBelowBftFloor {
        /// Declared independent PoA validator operator count.
        operator_count: u16,
        /// Minimum required operator count (`21`).
        min_operator_count: u16,
        /// Whether every operator's BFT voting power was strictly below `1/3`.
        single_operator_power_below_one_third: bool,
    },
    /// `ImportedHardBFreezeSnapshot` or `NonZeroEvmDigest32` violated `B_freeze` height, non-zero root, `CtMerkle512_4kV1`, `X33`, or zero-re-encryption invariants.
    InvalidBFreezeContinuitySnapshot,
    /// Scope or service capabilities disagreed with the declared `ChainIdentifier`.
    MemberChainMismatch {
        /// Expected chain member declared on the outer record.
        declared_chain: ChainIdentifier,
        /// Discrepant chain member found on the inner scope or capability record.
        actual_chain: ChainIdentifier,
    },
    /// `ChainAccessScope::caip2_chain_id` disagreed with `ChainServiceCapabilities::caip2_chain_id`.
    MemberCaip2ChainIdMismatch,
    /// `expected_chain_forms` disagreed with `ChainIdentifier::chain_forms_identifier`.
    ChainFormsMismatch {
        /// Expected `ChainFormsIdentifier` projected from `ChainIdentifier`.
        expected_forms: ChainFormsIdentifier,
        /// Discrepant `ChainFormsIdentifier` supplied.
        actual_forms: ChainFormsIdentifier,
    },
    /// Archive envelope form was pairwise (`Q17g`) or used standalone classical algebra on `Chain_PQ` (`LC-05`, `BS29`).
    DisallowedArchiveEnvelopeForm {
        /// Offending envelope product form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// `operation_declarations` did not match the canonical thirteen-operation ascending read-only `CHAIN_OPERATION_DECLARATIONS` table.
    InvalidOperationDeclarationTable,
    /// `ChainMemberDeclaration` claimed an irreversible effect, non-idempotent write policy, or disabled post-admission `ValueRefusal`.
    NonReadOnlyChainEffectDeclared {
        /// Declared effect posture.
        effect_posture: ChainEffectPosture,
        /// Declared crash-repetition policy.
        crash_repetition: ChainCrashRepetitionPolicy,
        /// Declared `can_raise_post_admission_refusal` flag.
        can_raise_post_admission_refusal: bool,
    },
    /// Stage `operation` was absent from `required_access_scope.allowed_operations()`.
    StageOperationOutsideAccessScope {
        /// Unadmitted `ChainOperation`.
        operation: ChainOperation,
    },
    /// `ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly` was requested on Stage-1 `Base`.
    PostQuantumOnlyReleaseSetOnBase,
    /// Stage `expected_hash_card_form` violated `LC-03`/`S23` pricing or confidentiality rules.
    DisallowedStageHashCardPolicy {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Offending deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Whether the stage plan declared a priced deployment.
        is_priced: bool,
    },
    /// Stage `expected_verifier_form` was disallowed on `chain` (`BS29`).
    DisallowedStageVerifierForm {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Offending delivery-proof verifier form.
        verifier_form: VerifierForm,
    },
}

/// Boxed `proptest` strategy emitting [`ChainDeclarationDomain`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainDeclarationDomainStrategy = BoxedStrategy<ChainDeclarationDomain>;

/// Boxed `proptest` strategy emitting [`ChainOperation`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainOperationStrategy = BoxedStrategy<ChainOperation>;

/// Boxed `proptest` strategy emitting [`ChainInputSlot`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainInputSlotStrategy = BoxedStrategy<ChainInputSlot>;

/// Boxed `proptest` strategy emitting [`ChainOutputSlot`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainOutputSlotStrategy = BoxedStrategy<ChainOutputSlot>;

/// Boxed `proptest` strategy emitting [`ChainCrossSlotRelation`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainCrossSlotRelationStrategy = BoxedStrategy<ChainCrossSlotRelation>;

/// Boxed `proptest` strategy emitting [`ChainEffectPosture`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainEffectPostureStrategy = BoxedStrategy<ChainEffectPosture>;

/// Boxed `proptest` strategy emitting [`ChainFinalityMode`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainFinalityModeStrategy = BoxedStrategy<ChainFinalityMode>;

/// Boxed `proptest` strategy emitting [`ChainCrashRepetitionPolicy`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainCrashRepetitionPolicyStrategy = BoxedStrategy<ChainCrashRepetitionPolicy>;

/// Boxed `proptest` strategy emitting [`PricedSettlementTier`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PricedSettlementTierStrategy = BoxedStrategy<PricedSettlementTier>;

/// Boxed `proptest` strategy emitting [`NonArchiveChainOperation`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type NonArchiveChainOperationStrategy = BoxedStrategy<NonArchiveChainOperation>;

/// Boxed `proptest` strategy emitting [`BaseUnpricedHashCardForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type BaseUnpricedHashCardFormStrategy = BoxedStrategy<BaseUnpricedHashCardForm>;

/// Boxed `proptest` strategy emitting [`ChainPqPricedHashCardForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqPricedHashCardFormStrategy = BoxedStrategy<ChainPqPricedHashCardForm>;

/// Boxed `proptest` strategy emitting [`PureLatticePqVerifierForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type PureLatticePqVerifierFormStrategy = BoxedStrategy<PureLatticePqVerifierForm>;

/// Boxed `proptest` strategy emitting [`ChainPqAdmittedVerifierForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqAdmittedVerifierFormStrategy = BoxedStrategy<ChainPqAdmittedVerifierForm>;

/// Boxed `proptest` strategy emitting [`BaseRecipientArchiveEnvelopeForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type BaseRecipientArchiveEnvelopeFormStrategy = BoxedStrategy<BaseRecipientArchiveEnvelopeForm>;

/// Boxed `proptest` strategy emitting [`ChainPqRecipientArchiveEnvelopeForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqRecipientArchiveEnvelopeFormStrategy =
    BoxedStrategy<ChainPqRecipientArchiveEnvelopeForm>;

/// Boxed `proptest` strategy emitting [`ValidatedBasePricingPolicySet`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ValidatedBasePricingPolicySetStrategy = BoxedStrategy<ValidatedBasePricingPolicySet>;

/// Boxed `proptest` strategy emitting validated [`ChainAccessScope`] instances across `Base` and `Chain_PQ`.
#[cfg(any(test, feature = "test-support"))]
pub type ChainAccessScopeStrategy = BoxedStrategy<ChainAccessScope>;

/// Boxed `proptest` strategy emitting validated [`BaseServiceCapabilities`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type BaseServiceCapabilitiesStrategy = BoxedStrategy<BaseServiceCapabilities>;

/// Boxed `proptest` strategy emitting validated [`ImportedHardBFreezeSnapshot`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ImportedHardBFreezeSnapshotStrategy = BoxedStrategy<ImportedHardBFreezeSnapshot>;

/// Boxed `proptest` strategy emitting [`ChainPqBFreezeContinuitySummary`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqBFreezeContinuitySummaryStrategy = BoxedStrategy<ChainPqBFreezeContinuitySummary>;

/// Boxed `proptest` strategy emitting validated [`ChainPqServiceCapabilities`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainPqServiceCapabilitiesStrategy = BoxedStrategy<ChainPqServiceCapabilities>;

/// Boxed `proptest` strategy emitting validated [`ChainServiceCapabilities`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainServiceCapabilitiesStrategy = BoxedStrategy<ChainServiceCapabilities>;

/// Boxed `proptest` strategy emitting validated [`ChainMemberDeclaration`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainMemberDeclarationStrategy = BoxedStrategy<ChainMemberDeclaration>;

/// Boxed `proptest` strategy emitting [`ResourceEstimationInputForm`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type ResourceEstimationInputFormStrategy = BoxedStrategy<ResourceEstimationInputForm>;

/// Boxed `proptest` strategy emitting validated [`ChainStagePlanParams`] instances.
#[cfg(any(test, feature = "test-support"))]
pub type ChainStagePlanParamsStrategy = BoxedStrategy<ChainStagePlanParams>;

/// Boxed `proptest` strategy emitting all thirteen [`ChainInputForms`] variants across `Base` and `Chain_PQ`.
#[cfg(any(test, feature = "test-support"))]
pub type ChainInputFormsStrategy = BoxedStrategy<ChainInputForms>;

/// Boxed `proptest` strategy emitting all thirteen [`ChainOutputForms`] variants across `Base` and `Chain_PQ`.
#[cfg(any(test, feature = "test-support"))]
pub type ChainOutputFormsStrategy = BoxedStrategy<ChainOutputForms>;
