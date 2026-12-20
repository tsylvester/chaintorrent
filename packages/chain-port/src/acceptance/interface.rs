//! Public closed acceptance identifiers, four-slot acceptance signature types, and [`ChainCompositionRefusal`] error surface for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_forms_port::acceptance::ChainFormsCompositionRefusal;
use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, ChainWordLayout,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, EntitlementIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::swarm_locators::{SwarmLocatorForm, SwarmLocatorScope};

use crate::declaration::{
    ChainInputForms, ChainMemberDeclaration, ChainOperation, ChainOutputForms, ChainStagePlanParams,
};
use crate::ledger_views::{ArchiveEnvelopeSourceKind, ChainIdentifier};

pub(super) type InternalAcceptanceAdmissionReturn<T> = Result<T, ChainCompositionRefusal>;
pub(super) type InternalAcceptanceUnitReturn = Result<(), ChainCompositionRefusal>;

/// Closed identifier naming every wire-coded closed-set domain in [`super`] (`1_u8..=3_u8`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-ACCEPTANCE-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ACCEPTANCE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ChainAcceptanceDomain maps all three variants to distinct lowercase snake-case spellings and 1..=3 u8 wire codes and round-trips through boundary admissions.
/// // Arrange: ChainAcceptanceDomain::ALL across Domain, CheckedSlot, and SingleUseInspection.
/// // Act: inspect name() and wire_code() and round-trip via try_from_name and try_from_wire_code.
/// // Assert: every variant round-trips identically and carries nonzero ascending wire codes 1..=3.
/// use chain_port::acceptance::{ChainAcceptanceDomain, ChainCompositionRefusal};
///
/// // Arrange
/// let all = ChainAcceptanceDomain::ALL;
///
/// // Act
/// let mut codes = Vec::new();
/// for domain in all {
///     let by_name = ChainAcceptanceDomain::try_from_name(domain.name())?;
///     let by_code = ChainAcceptanceDomain::try_from_wire_code(domain.wire_code())?;
///     assert_eq!(by_name, domain);
///     assert_eq!(by_code, domain);
///     codes.push(domain.wire_code());
/// }
///
/// // Assert
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8]);
/// # Ok::<(), ChainCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainAcceptanceDomain {
    /// Acceptance domain identifier set itself (`"acceptance_domain"`, wire code `1_u8`).
    Domain,
    /// Acceptance checked-slot identifier set (`"acceptance_slot"`, wire code `2_u8`).
    CheckedSlot,
    /// Borrowed single-use inspection-mode identifier set (`"single_use_inspection_mode"`, wire code `3_u8`).
    SingleUseInspection,
}

/// Two-arm boundary admission return type for [`ChainAcceptanceDomain`].
pub type ChainAcceptanceDomainAdmissionReturn =
    Result<ChainAcceptanceDomain, ChainCompositionRefusal>;

/// Closed identifier naming every acceptance-checked slot so [`ChainCompositionRefusal`] identifies failing slots as typed values (`1_u8..=31_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainAcceptanceSlot {
    /// Selected chain member identifier (`"selected_chain_member"`, `1_u8`).
    SelectedChainMember,
    /// Selected `chain-forms-port` member identifier (`"chain_forms_selection"`, `2_u8`).
    ChainFormsSelection,
    /// Stage execution `IdempotencyScopeKind` (`"execution_scope"`, `3_u8`).
    ExecutionScope,
    /// Read-only `OutputSlotCustodyMode` (`"output_custody_mode"`, `4_u8`).
    OutputCustodyMode,
    /// Holder-scoped least-authority `ChainAccessScope` (`"holder_access_scope"`, `5_u8`).
    HolderAccessScope,
    /// Pre-fold service-read `ChainServiceCapabilities` (`"service_capabilities"`, `6_u8`).
    ServiceCapabilities,
    /// Canonical `256`-bit EVM or `512`-bit `QRVM` word layout (`"word_layout"`, `7_u8`).
    WordLayout,
    /// Principal addressing width (`20` B vs `64` B, `"principal_address"`, `8_u8`).
    PrincipalAddress,
    /// Entitlement token addressing width (`32` B vs `64` B, `"entitlement_token"`, `9_u8`).
    EntitlementToken,
    /// Settlement finality tier and pricing floor (`"settlement_tier"`, `10_u8`).
    SettlementTier,
    /// Per-attempt authorization context (`"attempt_context"`, `11_u8`).
    AttemptContext,
    /// Asset Merkle-root commitment scheme and form (`"asset_root_commitment"`, `12_u8`).
    AssetRootCommitment,
    /// State-locked deployment identity (`"deployment_identity"`, `13_u8`).
    DeploymentIdentity,
    /// Deployment hash-card pricing/catalog policy (`"deployment_hash_card"`, `14_u8`).
    DeploymentHashCard,
    /// CAN piece-geometry codec form (`"piece_geometry"`, `15_u8`).
    PieceGeometry,
    /// Mandatory `LI-01` content-terms form (`"content_terms"`, `16_u8`).
    ContentTerms,
    /// Transport-independent ciphertext/sidecar swarm locator (`"swarm_locator"`, `17_u8`).
    SwarmLocator,
    /// Cryptographic parameter-set capability form (`"parameter_set"`, `18_u8`).
    ParameterSet,
    /// Compatibility-suite and release compatibility set (`"compatibility_suite"`, `19_u8`).
    CompatibilitySuite,
    /// Handshake signer key-commitment form (`"handshake_commitment"`, `20_u8`).
    HandshakeCommitment,
    /// Mandatory `ML-DSA-87` post-quantum anchor commitment form (`"post_quantum_anchor"`, `21_u8`).
    PostQuantumAnchor,
    /// On-chain DID-document anchor commitment form (`"did_document_anchor"`, `22_u8`).
    DidDocumentAnchor,
    /// Recipient envelope public-key and PoP statement alignment (`"envelope_key_and_pop"`, `23_u8`).
    EnvelopeKeyAndPop,
    /// Delivery verifier and statement transcript alignment (`"delivery_verifier_and_statement"`, `24_u8`).
    DeliveryVerifierAndStatement,
    /// Payment-asset form admission (`"payment_asset"`, `25_u8`).
    PaymentAsset,
    /// `< 4 KiB` `CT-JMT-512` state and `receipts_root_64B` event proof packet (`"proof_transport_packet"`, `26_u8`).
    ProofTransportPacket,
    /// Recipient-delivery archive `E_n` envelope recovery (`"archive_envelope_recovery"`, `27_u8`).
    ArchiveEnvelopeRecovery,
    /// Fee, vector resource, and sponsorship estimation target (`"resource_estimation_target"`, `28_u8`).
    ResourceEstimationTarget,
    /// Claim-voucher form and single-use byte-bound check (`"claim_voucher"`, `29_u8`).
    ClaimVoucher,
    /// TLS 1.3 peer-authentication profile form (`"tls_transport_profile"`, `30_u8`).
    TlsTransportProfile,
    /// Borrow-only non-consuming single-use custody mode (`"single_use_custody"`, `31_u8`).
    SingleUseCustody,
}

/// Two-arm boundary admission return type for [`ChainAcceptanceSlot`].
pub type ChainAcceptanceSlotAdmissionReturn = Result<ChainAcceptanceSlot, ChainCompositionRefusal>;

/// Closed non-consuming single-use inspection mode distinguishing pre-run DAG folding from borrowed receipt-wrapper checks (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainSingleUseInspection {
    /// Pre-run DAG fold evaluating declarations and stage plan parameters without runtime payload lengths (`"fold_declaration_only"`, `1_u8`).
    FoldDeclarationOnly,
    /// On-receipt pre-decode non-consuming borrow of a variable-length `SingleUseWrapper` form descriptor (`"borrowed_receipt_wrapper"`, `2_u8`).
    BorrowedReceiptWrapper(SingleUseFormDescriptor),
}

/// Fieldless collaborator struct preserving the standalone four-slot signature for pure deterministic synchronous [`super::accept_chain`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptanceDeps;

/// Stage declaration and invariant-checked stage plan parameters supplied to [`super::accept_chain`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptanceParams {
    /// Pre-fold read-only `chain-port` member declaration.
    pub declaration: ChainMemberDeclaration,
    /// Invariant-checked stage plan parameters.
    pub plan_params: ChainStagePlanParams,
}

/// Operation input forms, execution scope, output custody mode, and single-use inspection mode supplied to [`super::accept_chain`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainAcceptancePayload {
    /// Closed thirteen-operation input form bundle.
    pub input_forms: ChainInputForms,
    /// Execution idempotency scope (`IdempotencyScopeKind::SagaRun` refused).
    pub execution_scope: IdempotencyScopeKind,
    /// Emitted output custody mode (must equal `OutputSlotCustodyMode::PublicMultiUse`).
    pub output_custody_mode: OutputSlotCustodyMode,
    /// Pre-run DAG fold vs borrowed receipt-wrapper inspection mode.
    pub single_use_inspection: ChainSingleUseInspection,
}

/// Direct two-arm return type of [`super::accept_chain`] with zero per-function wrapper structs.
pub type ChainAcceptanceReturn = Result<ChainOutputForms, ChainCompositionRefusal>;

/// Standalone function-pointer signature of [`super::accept_chain`].
pub type AcceptChainFn = fn(
    &ChainAcceptanceDeps,
    ChainAcceptanceParams,
    ChainAcceptancePayload,
) -> ChainAcceptanceReturn;

/// Distinct pre-run DAG-fold and pre-decode on-receipt composition refusal error for `chain-port/acceptance` (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainCompositionRefusal {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Target closed-set domain.
        domain: ChainAcceptanceDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared member (including reserved `0_u8`).
    UnknownWireCode {
        /// Target closed-set domain.
        domain: ChainAcceptanceDomain,
        /// Unrecognized wire code.
        wire_code: u8,
    },
    /// Member declaration's chain identifier disagrees with stage plan `expected_chain()`.
    SelectedChainDisagreement {
        /// Member declaration's chain identifier.
        declared_chain: ChainIdentifier,
        /// Stage plan's expected chain identifier.
        expected_chain: ChainIdentifier,
    },
    /// Input form bundle's chain identifier disagrees with member declaration's chain identifier.
    InputChainDisagreement {
        /// Member declaration's chain identifier.
        declared_chain: ChainIdentifier,
        /// Input bundle's chain identifier.
        input_chain: ChainIdentifier,
    },
    /// Selected or projected `ChainFormsIdentifier` disagrees with member declaration's `expected_chain_forms()`.
    ChainFormsMemberDisagreement {
        /// Slot where the `chain-forms-port` member disagreement occurred.
        slot: ChainAcceptanceSlot,
        /// Member declaration's expected `ChainFormsIdentifier`.
        expected_chain_forms: ChainFormsIdentifier,
        /// Supplied or projected `ChainFormsIdentifier`.
        actual_chain_forms: ChainFormsIdentifier,
    },
    /// Stage plan `operation()` disagrees with `input_forms.operation()`.
    OperationSlotDisagreement {
        /// Stage plan's operation.
        plan_operation: ChainOperation,
        /// Input form bundle's operation.
        input_operation: ChainOperation,
    },
    /// Caller misused enclosing `IdempotencyScopeKind::SagaRun` as a port invocation scope.
    DisallowedSagaRunExecutionScope {
        /// Refused execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Read-only `chain-port` view was asked to emit non-`PublicMultiUse` output custody.
    InadmissibleReadOnlyOutputCustody {
        /// Refused output custody mode.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Stage plan attempts to widen holder-scoped least-authority `ChainAccessScope`.
    HolderScopeWideningRefused {
        /// Slot where scope widening was detected.
        slot: ChainAcceptanceSlot,
        /// Operation whose scope widened authority.
        operation: ChainOperation,
    },
    /// `RecoverArchiveEnvelope` requested on a handle disallowing archive history reads.
    ArchiveReadPermissionDenied {
        /// Target chain member.
        chain: ChainIdentifier,
    },
    /// Alias-namespace query or allowlist requested on a handle forbidding alias-namespace reads.
    AliasNamespaceScopeDenied {
        /// Target chain member.
        chain: ChainIdentifier,
    },
    /// Input TLS 1.3 profile disagrees with pre-fold service-read `tls_profile_form()`.
    TlsTransportProfileDisagreement {
        /// Pre-fold service-declared TLS profile form.
        expected_profile: TlsProfileDescriptorFormDescriptor,
        /// Supplied input TLS profile form.
        actual_profile: TlsProfileDescriptorFormDescriptor,
    },
    /// Delegated `chain-forms-port/declaration` resolution failed, retaining its typed source.
    ChainFormsDeclaration {
        /// Slot where transcript resolution failed.
        slot: ChainAcceptanceSlot,
        /// Underlying `ChainFormsDeclarationError` surfaced intact via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// Delegated `chain-forms-port/acceptance` alignment failed, retaining its typed source.
    ChainFormsAlignmentRefused {
        /// Slot where delegated `accept_chain_forms` refused alignment.
        slot: ChainAcceptanceSlot,
        /// Underlying `ChainFormsCompositionRefusal` surfaced intact via `Error::source`.
        source: ChainFormsCompositionRefusal,
    },
    /// Input `ChainWordLayout` disagrees with chain's `256`-bit EVM or `512`-bit `QRVM` layout.
    WordLayoutConflict {
        /// Slot where word layout conflicted.
        slot: ChainAcceptanceSlot,
        /// Expected chain word layout.
        expected_layout: ChainWordLayout,
        /// Supplied word layout.
        actual_layout: ChainWordLayout,
    },
    /// Input `PrincipalIdFormDescriptor` disagrees with chain's `20`-byte or `64`-byte principal width.
    PrincipalWidthConflict {
        /// Slot where principal width conflicted.
        slot: ChainAcceptanceSlot,
        /// Expected principal width form.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Supplied principal width form.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Input `EntitlementIdFormDescriptor` disagrees with chain's `32`-byte or `64`-byte entitlement width.
    EntitlementWidthConflict {
        /// Slot where entitlement width conflicted.
        slot: ChainAcceptanceSlot,
        /// Expected entitlement width form.
        expected_entitlement_form: EntitlementIdFormDescriptor,
        /// Supplied entitlement width form.
        actual_entitlement_form: EntitlementIdFormDescriptor,
    },
    /// Priced deployment attempted `SettlementTierIdentifier::Included` below `Soft` finality.
    PricedDeploymentRequiresSoftOrHigherTier {
        /// Slot where pricing finality failed.
        slot: ChainAcceptanceSlot,
        /// Attempted settlement tier.
        attempted_tier: SettlementTierIdentifier,
    },
    /// Attempted settlement tier falls below the stage's declared `minimum_settlement_tier()` floor.
    InsufficientSettlementTier {
        /// Slot where settlement floor failed.
        slot: ChainAcceptanceSlot,
        /// Attempted settlement tier.
        attempted_tier: SettlementTierIdentifier,
        /// Stage's required minimum settlement tier.
        required_floor: SettlementTierIdentifier,
    },
    /// Deployment hash-card form violates chain catalog pricing or content-terms admission policy.
    InadmissibleHashCardPolicy {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Refused deployment hash-card form.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Whether the stage targets a priced deployment.
        is_priced: bool,
    },
    /// Pre-fold service capabilities do not admit the requested `ContentTermsFormDescriptor`.
    UnsupportedServiceContentTermsForm {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Unsupported content-terms form.
        content_terms_form: ContentTermsFormDescriptor,
    },
    /// Pre-fold service capabilities do not admit the requested `PaymentAssetIdFormDescriptor`.
    UnsupportedServicePaymentAssetForm {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Unsupported payment-asset form.
        payment_asset_form: PaymentAssetIdFormDescriptor,
    },
    /// Pre-fold service capabilities do not admit the requested `VerifierForm`.
    UnsupportedServiceVerifierForm {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Unsupported delivery verifier form.
        verifier_form: VerifierForm,
    },
    /// Pre-fold service capabilities admit no verifier supporting `statement_version`.
    UnsupportedDeliveryStatementVersion {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Unsupported delivery statement version.
        statement_version: DeliveryStatementVersion,
    },
    /// Compatibility-suite or cryptographic capability choice is inadmissible under `chain` or `release_form`.
    IncompatibleSuiteOrReleaseCapability {
        /// Slot where capability admission failed.
        slot: ChainAcceptanceSlot,
        /// Target chain member.
        chain: ChainIdentifier,
        /// Stage release compatibility-set form.
        release_form: ReleaseCompatibilitySetFormDescriptor,
        /// Refused compatibility-statement form.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Commitment scheme is inadmissible on `chain` (such as non-`CtMerkle512_4kV1` on `Chain_PQ`).
    InadmissibleCommitmentScheme {
        /// Slot where commitment scheme failed.
        slot: ChainAcceptanceSlot,
        /// Target chain member.
        chain: ChainIdentifier,
        /// Refused commitment scheme identifier.
        scheme_id: CommitmentSchemeId,
    },
    /// Asset Merkle-root commitment form violates plaintext/non-absent/`CtMerkle512_4kV1` rules.
    InadmissibleMerkleCommitmentForm {
        /// Slot where Merkle commitment form failed.
        slot: ChainAcceptanceSlot,
        /// Target chain member.
        chain: ChainIdentifier,
        /// Refused Merkle root form.
        root_form: MerkleRootForm,
    },
    /// Ciphertext or live-sidecar swarm locator violates scope, commitment-scheme, or codec coherence.
    InadmissibleSwarmLocatorForm {
        /// Slot where locator check failed.
        slot: ChainAcceptanceSlot,
        /// Expected swarm-locator scope (`DeploymentCiphertext` or `DeploymentSidecar`).
        expected_scope: SwarmLocatorScope,
        /// Supplied swarm-locator form.
        actual_form: SwarmLocatorForm,
    },
    /// Handshake signer, post-quantum anchor, or DID-document anchor commitment form is inadmissible.
    InadmissibleKeyOrAnchorCommitmentForm {
        /// Slot naming the failing key or anchor commitment.
        slot: ChainAcceptanceSlot,
    },
    /// Envelope public key, PoP statement, channel role, or envelope member acceptance is inadmissible.
    InadmissibleEnvelopeOrPopForm {
        /// Slot where envelope/PoP validation failed.
        slot: ChainAcceptanceSlot,
        /// Target chain member.
        chain: ChainIdentifier,
    },
    /// Delivery statement form disagrees with companion `VerifierForm` or `EnvelopePublicKeyFormDescriptor`.
    IncompatibleDeliveryStatementCollaborators {
        /// Supplied delivery statement form.
        statement_form: DeliveryStatementFormDescriptor,
        /// Supplied delivery verifier form.
        verifier_form: VerifierForm,
        /// Supplied recipient envelope public-key form.
        envelope_public_key_form: EnvelopePublicKeyFormDescriptor,
    },
    /// Proof-transport selection is empty or requests `CT-JMT-512` state proofs on `Base`.
    InadmissibleProofTransportOperation {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Slot where proof transport failed.
        slot: ChainAcceptanceSlot,
    },
    /// Archive envelope source kind or envelope product form is inadmissible for `chain`.
    InadmissibleArchiveEnvelopeSourceOrForm {
        /// Target chain member.
        chain: ChainIdentifier,
        /// Supplied archive storage source classification.
        source_kind: ArchiveEnvelopeSourceKind,
        /// Supplied envelope product form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
    },
    /// Input form disagrees with an explicit stage plan expectation or chain-locked form.
    PlanExpectationViolated {
        /// Slot where the stage plan expectation failed.
        slot: ChainAcceptanceSlot,
    },
    /// Borrowed single-use wrapper supplied on an operation or target form that does not borrow one.
    UnexpectedSingleUseWrapper {
        /// Operation that refused the unexpected single-use wrapper.
        operation: ChainOperation,
        /// Slot where single-use custody was refused.
        slot: ChainAcceptanceSlot,
    },
    /// Secret-backed `SingleUseWrapper` refused on a public chain estimation slot.
    SecretMaterialOnPublicChainSlot {
        /// Slot where secret material was refused.
        slot: ChainAcceptanceSlot,
        /// Carried secret material kind.
        material_kind: SecretMaterialKind,
        /// Carried secret custody class.
        custody_class: SecretCustodyClass,
    },
    /// Public single-use wrapper carries wrong material kind or out-of-range byte length.
    InadmissibleSingleUsePublicForm {
        /// Slot where public single-use form failed.
        slot: ChainAcceptanceSlot,
        /// Expected public single-use material kind.
        expected_material: PublicSingleUseMaterialKind,
        /// Supplied single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
        /// Inclusive minimum byte length.
        min_bytes: usize,
        /// Inclusive maximum byte length.
        max_bytes: usize,
    },
}
