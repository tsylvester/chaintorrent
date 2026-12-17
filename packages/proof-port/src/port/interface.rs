//! Public addressing-form, execution-context, operation-parameter, slot-input, payload, and invocation-envelope definitions for [`super`].

use boundary_wrappers::idempotency_primitives::{InputFingerprint, StageIdempotencyKey};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{ParameterSetProduct, ReissueWitnessProduct};
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeSecretKeyProduct, WrapCoinsProduct};

use crate::declaration::{DeliveryProofIntervalSlotForms, DeliveryProofStagePlanParams};

pub use super::interface_outputs_and_port::{
    DeliveryProofOperationOutput, DeliveryProofPortBox, DeliveryProofPortRef, IDeliveryProofPort,
    ProveMintOutput, ProveMintPortFuture, ProveMintPortReturn, ProveTransferOutput,
    ProveTransferPortFuture, ProveTransferPortReturn, VerifiedDeliveryBinding,
    VerifyDeliveryOutput, VerifyDeliveryPortFuture, VerifyDeliveryPortReturn,
};

/// Explicit received chain-addressing and interval slot form descriptors carried alongside [`DeliveryStatementProduct`] (`CD-01`, `CD-02`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, BRANCH-ADDRESSING-FORMS-MINT-GENESIS, BRANCH-ADDRESSING-FORMS-GRANT-GENESIS-TARGET, BRANCH-ADDRESSING-FORMS-TRANSFER-OR-REPLACEMENT-POST-GENESIS
/// // Contract: DeliveryProofAddressingForms::for_purpose maps Mint, Grant, Resale, and Replacement onto their canonical (old_interval_form, new_interval_form) descriptors alongside the caller's principal and entitlement forms.
/// // Arrange: ChainPq (ProtocolBytes64, ProtocolBytes64) and Base EVM (EvmBytes20, EvmUint256) addressing descriptors across all four DeliveryPurpose variants.
/// // Act: invoke DeliveryProofAddressingForms::for_purpose for Mint, Grant, Resale, and Replacement.
/// // Assert: Mint binds (GenesisZero, GenesisZero), Grant binds (UnconstrainedU64, GenesisZero), and Resale and Replacement bind (UnconstrainedU64, PostGenesisPositive).
/// use proof_port::declaration::DeliveryProofIntervalSlotForms;
/// use proof_port::port::DeliveryProofAddressingForms;
/// use protocol_products::delivery_statements::DeliveryPurpose;
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
/// };
///
/// // Arrange
/// let pq_principal = PrincipalIdFormDescriptor::ProtocolBytes64;
/// let pq_entitlement = EntitlementIdFormDescriptor::ProtocolBytes64;
/// let evm_principal = PrincipalIdFormDescriptor::EvmBytes20;
/// let evm_entitlement = EntitlementIdFormDescriptor::EvmUint256;
///
/// // Act
/// let mint_forms =
///     DeliveryProofAddressingForms::for_purpose(pq_principal, pq_entitlement, DeliveryPurpose::Mint);
/// let grant_forms = DeliveryProofAddressingForms::for_purpose(
///     pq_principal,
///     pq_entitlement,
///     DeliveryPurpose::Grant,
/// );
/// let resale_forms = DeliveryProofAddressingForms::for_purpose(
///     evm_principal,
///     evm_entitlement,
///     DeliveryPurpose::Resale,
/// );
/// let replacement_forms = DeliveryProofAddressingForms::for_purpose(
///     evm_principal,
///     evm_entitlement,
///     DeliveryPurpose::Replacement,
/// );
///
/// // Assert
/// assert_eq!(
///     mint_forms.interval_forms,
///     DeliveryProofIntervalSlotForms {
///         old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
///         new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
///     }
/// );
/// assert_eq!(
///     grant_forms.interval_forms,
///     DeliveryProofIntervalSlotForms {
///         old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
///     }
/// );
/// assert_eq!(
///     resale_forms.interval_forms,
///     DeliveryProofIntervalSlotForms {
///         old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
///         new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
///     }
/// );
/// assert_eq!(replacement_forms, resale_forms);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofAddressingForms {
    /// Closed [`PrincipalIdFormDescriptor`] governing contract, author, and recipient principals.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Closed [`EntitlementIdFormDescriptor`] governing source and target entitlement identifiers.
    pub entitlement_form: EntitlementIdFormDescriptor,
    /// Expected `(old_interval_form, new_interval_form)` descriptors for the settlement transition.
    pub interval_forms: DeliveryProofIntervalSlotForms,
}

/// Per-call stage idempotency and optional secret-safe input-fingerprint execution context (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofExecutionContext {
    /// Deterministic stage-scoped [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Optional secret-safe [`InputFingerprint`] computed ahead of port invocation.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Fixed stage plan parameters passed to [`IDeliveryProofPort::prove_mint`] (`CD-01`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-PARAMS-OPERATION-MATCH, BRANCH-PARAMS-OPERATION-MISMATCH
/// // Contract: ProveMintParams, ProveTransferParams, and VerifyDeliveryParams expose their fixed expected_operation() and detect operation alignment via matches_expected_operation().
/// // Arrange: DeliveryProofStagePlanParams for ProveMint and Verify wrapped inside ProveMintParams, ProveTransferParams, and VerifyDeliveryParams.
/// // Act: query expected_operation() and evaluate matches_expected_operation() on matching and mismatched wrappers.
/// // Assert: expected_operation() returns ProveMint, ProveTransfer, and Verify respectively; aligned wrappers return true and misaligned wrappers return false.
/// use proof_port::declaration::{DeliveryProofOperationKind, DeliveryProofStagePlanParams};
/// use proof_port::port::{ProveMintParams, ProveTransferParams, VerifyDeliveryParams};
/// use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
/// use protocol_products::credential_forms::CredentialForm;
/// use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
///
/// // Arrange
/// let mint_plan = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::ProveMint,
///     purpose: DeliveryPurpose::Mint,
///     verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
///     credential_form: CredentialForm::C12MpCat5Asset,
///     chain_forms: SuiteChainFormsIdentifier::ChainPq,
/// };
/// let verify_plan = DeliveryProofStagePlanParams {
///     operation: DeliveryProofOperationKind::Verify,
///     ..mint_plan
/// };
///
/// // Act
/// let matching_mint = ProveMintParams { plan_params: mint_plan };
/// let mismatched_transfer = ProveTransferParams { plan_params: mint_plan };
/// let matching_verify = VerifyDeliveryParams { plan_params: verify_plan };
///
/// // Assert
/// assert_eq!(ProveMintParams::expected_operation(), DeliveryProofOperationKind::ProveMint);
/// assert_eq!(
///     ProveTransferParams::expected_operation(),
///     DeliveryProofOperationKind::ProveTransfer
/// );
/// assert_eq!(VerifyDeliveryParams::expected_operation(), DeliveryProofOperationKind::Verify);
/// assert!(matching_mint.matches_expected_operation());
/// assert!(!mismatched_transfer.matches_expected_operation());
/// assert!(matching_verify.matches_expected_operation());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProveMintParams {
    /// Admitted [`DeliveryProofStagePlanParams`] governing the mint or replacement proving stage.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Fixed stage plan parameters passed to [`IDeliveryProofPort::prove_transfer`] (`CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProveTransferParams {
    /// Admitted [`DeliveryProofStagePlanParams`] governing the resale or asset-scope grant proving stage.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Fixed stage plan parameters passed to [`IDeliveryProofPort::verify`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifyDeliveryParams {
    /// Admitted [`DeliveryProofStagePlanParams`] governing the stateless verification stage.
    pub plan_params: DeliveryProofStagePlanParams,
}

/// Move-only input bundle for [`IDeliveryProofPort::prove_mint`] carrying public statement products alongside single-use mint witness and wrap-coins wrappers (`CD-01`, `CR-09`).
pub struct ProveMintInput {
    /// Public credential-KEM [`ParameterSetProduct`].
    pub parameter_set: ParameterSetProduct,
    /// Public verifiable-delivery [`DeliveryStatementProduct`].
    pub statement: DeliveryStatementProduct,
    /// Received chain-addressing and interval slot form descriptors.
    pub addressing_forms: DeliveryProofAddressingForms,
    /// Move-only single-use mint [`ReissueWitnessProduct`].
    pub witness: ReissueWitnessProduct,
    /// Optional boundary [`SingleUseFormDescriptor`] accompanying `witness`.
    pub witness_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Move-only single-use envelope [`WrapCoinsProduct`].
    pub wrap_coins: WrapCoinsProduct,
    /// Optional boundary [`SingleUseFormDescriptor`] accompanying `wrap_coins`.
    pub wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>,
}

/// Move-only invocation payload for [`IDeliveryProofPort::prove_mint`] pairing [`DeliveryProofExecutionContext`] with [`ProveMintInput`] (`CD-01`, `CR-09`).
pub struct ProveMintPayload {
    /// Stage idempotency and input-fingerprint execution context.
    pub context: DeliveryProofExecutionContext,
    /// Move-only mint proving slot inputs.
    pub input: ProveMintInput,
}

/// Move-only input bundle for [`IDeliveryProofPort::prove_transfer`] carrying public statement products, single-use transfer witness and wrap-coins wrappers, and optional custody-protected author envelope secret key (`CD-02`, `CR-09`).
pub struct ProveTransferInput {
    /// Public credential-KEM [`ParameterSetProduct`].
    pub parameter_set: ParameterSetProduct,
    /// Public verifiable-delivery [`DeliveryStatementProduct`].
    pub statement: DeliveryStatementProduct,
    /// Received chain-addressing and interval slot form descriptors.
    pub addressing_forms: DeliveryProofAddressingForms,
    /// Move-only single-use transfer [`ReissueWitnessProduct`].
    pub witness: ReissueWitnessProduct,
    /// Optional boundary [`SingleUseFormDescriptor`] accompanying `witness`.
    pub witness_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Move-only single-use envelope [`WrapCoinsProduct`].
    pub wrap_coins: WrapCoinsProduct,
    /// Optional boundary [`SingleUseFormDescriptor`] accompanying `wrap_coins`.
    pub wrap_coins_single_use_descriptor: Option<SingleUseFormDescriptor>,
    /// Optional custody-protected author [`EnvelopeSecretKeyProduct`] (`None` on unchained `LNP22` transfers; `Some` on `E_o`-chained `Schnorr*` and conjunctive `Alternative D` transfers).
    pub author_envelope_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional boundary [`SecretFormDescriptor`] accompanying `author_envelope_secret_key`.
    pub author_secret_descriptor: Option<SecretFormDescriptor>,
}

/// Move-only invocation payload for [`IDeliveryProofPort::prove_transfer`] pairing [`DeliveryProofExecutionContext`] with [`ProveTransferInput`] (`CD-02`, `CR-09`).
pub struct ProveTransferPayload {
    /// Stage idempotency and input-fingerprint execution context.
    pub context: DeliveryProofExecutionContext,
    /// Move-only transfer proving slot inputs.
    pub input: ProveTransferInput,
}

/// Public cloneable input bundle for [`IDeliveryProofPort::verify`] holding zero secret or single-use wrappers (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryInput {
    /// Public credential-KEM [`ParameterSetProduct`].
    pub parameter_set: ParameterSetProduct,
    /// Public verifiable-delivery [`DeliveryStatementProduct`].
    pub statement: DeliveryStatementProduct,
    /// Received chain-addressing and interval slot form descriptors.
    pub addressing_forms: DeliveryProofAddressingForms,
    /// Public verifiable-delivery [`DeliveryProofProduct`] under verification.
    pub proof: DeliveryProofProduct,
}

/// Public cloneable invocation payload for [`IDeliveryProofPort::verify`] pairing [`DeliveryProofExecutionContext`] with [`VerifyDeliveryInput`] (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct VerifyDeliveryPayload {
    /// Stage idempotency and input-fingerprint execution context.
    pub context: DeliveryProofExecutionContext,
    /// Public verification slot inputs.
    pub input: VerifyDeliveryInput,
}

/// Closed move-only boundary invocation envelope across delivery-proof family operations, omitting key-only store-custody resume because single-use `ProtocolWitness` material is `MemoryOnly` (`CD-01`, `CD-02`, `CR-09`).
pub enum DeliveryProofInvocationEnvelope {
    /// Primary mint or faulted-delivery replacement proving input.
    ProveMint(ProveMintInput),
    /// Secondary resale or asset-scoped holder-assisted grant proving input.
    ProveTransfer(ProveTransferInput),
    /// Stateless public statement-and-proof verification input.
    Verify(VerifyDeliveryInput),
}
