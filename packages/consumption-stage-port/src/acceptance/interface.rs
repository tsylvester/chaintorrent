//! Closed freshness-window identifier, closed bounded input form-descriptor surface, acceptance function signature aliases, and uniquely owned secret-free composition-refusal error for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetFormDescriptor};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, EntitlementIdFormDescriptor, IntervalIndexFormDescriptor,
    ParameterSetDigestFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleOutboardForm, MerkleRootForm, MerkleVerificationSecretForm,
    MerkleVerifiedSliceForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};
use protocol_products::swarm_locators::SwarmLocatorForm;

use crate::declaration::{
    AttemptContextFormSummary, ConsumptionCrossSlotRelation, ConsumptionInnerFamilyKind,
    ConsumptionInputSlot, ConsumptionOperationKind, ConsumptionOutputFormDescriptor,
    ConsumptionStageMemberDeclaration, ConsumptionStagePlanParams,
};

/// Closed freshness-window discriminator typing `τ_soft` versus `τ_wallet` freshness-bound refusals without carrying closed-set names as text (`EC-04`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: EC-04, XA-06, BRANCH-CLOSED-SET-ORDER, BRANCH-FRESHNESS-WINDOW-KIND-SPELLING
/// // Contract: ConsumptionFreshnessWindowKind::ALL lists both freshness windows in strictly ascending Ord order with canonical snake-case names.
/// // Arrange: all variants from ConsumptionFreshnessWindowKind::ALL.
/// // Act: project name() across ALL and compare ordering.
/// // Assert: names match canonical spellings and StateViewTauSoft ranks before WalletAssertionTauWallet.
/// use consumption_stage_port::acceptance::ConsumptionFreshnessWindowKind;
///
/// // Arrange
/// let all = ConsumptionFreshnessWindowKind::ALL;
///
/// // Act
/// let names: Vec<&str> = all.iter().map(|kind| kind.name()).collect();
///
/// // Assert
/// assert_eq!(
///     names,
///     vec!["state_view_tau_soft", "wallet_assertion_tau_wallet"]
/// );
/// assert!(all[0] < all[1]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionFreshnessWindowKind {
    /// Quorum state-view staleness window `τ_soft` (`"state_view_tau_soft"`).
    StateViewTauSoft,
    /// Device-key wallet-control assertion freshness window `τ_wallet` (`"wallet_assertion_tau_wallet"`).
    WalletAssertionTauWallet,
}

/// Closed bounded input form descriptors for [`ConsumptionOperationKind::AuthorizeAttempt`], holding a non-empty order-independent set of distinct attempt context form summaries across single and paginated `EC-05` batches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuthorizeAttemptInputForms {
    /// Non-empty ordered set of distinct [`AttemptContextFormSummary`] values present in the authorization batch.
    pub attempt_context_forms: BTreeSet<AttemptContextFormSummary>,
}

/// Closed bounded input form descriptors for [`ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`], computed strictly from declarations, plan parameters, and product form descriptors without reading runtime payload bytes (`EC-01`, `EC-02`, `EC-06`, `EC-07`, `EC-08`, `CR-01`, `CR-04`, `CR-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnwrapAndDecryptGroupInputForms {
    /// Per-attempt authorization context form summary.
    pub attempt_context_form: AttemptContextFormSummary,
    /// Deployment hash-card product form descriptor.
    pub hash_card_form: DeploymentHashCardFormDescriptor,
    /// Compatibility-statement product form descriptor.
    pub compatibility_statement_form: CompatibilityStatementFormDescriptor,
    /// Release compatibility-set product form descriptor.
    pub release_set_form: ReleaseCompatibilitySetFormDescriptor,
    /// Piece-geometry product form descriptor.
    pub piece_geometry_form: PieceGeometryForm,
    /// Group-index product form descriptor.
    pub group_index_form: GroupIndexForm,
    /// Header-sidecar entry product form descriptor.
    pub sidecar_entry_form: SidecarEntryFormDescriptor,
    /// Sidecar Merkle root product form descriptor.
    pub sidecar_root_form: MerkleRootForm,
    /// Ciphertext Merkle verified-slice form descriptor.
    pub ciphertext_slice_form: MerkleVerifiedSliceForm,
    /// Sidecar Merkle verified-slice form descriptor.
    pub sidecar_slice_form: MerkleVerifiedSliceForm,
    /// Option C1 plaintext Merkle root form descriptor.
    pub plaintext_root_form: MerkleRootForm,
    /// Optional Option C1 plaintext Bao outboard form descriptor (`Some` on `Public`/`Keyed`; `None` on `Absent`).
    pub plaintext_outboard_form: Option<MerkleOutboardForm>,
    /// Optional keyed-disclosure Merkle verification-secret form descriptor (`Some` on `Keyed`; `None` on `Public`/`Absent`).
    pub verification_secret_form: Option<MerkleVerificationSecretForm>,
    /// Deployment ciphertext swarm-locator form descriptor.
    pub ciphertext_locator_form: SwarmLocatorForm,
    /// Deployment sidecar swarm-locator form descriptor.
    pub sidecar_locator_form: SwarmLocatorForm,
    /// Credential-KEM parameter-set form descriptor.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Recipient credential-envelope product form descriptor.
    pub envelope_form: EnvelopeProductFormDescriptor,
    /// Recipient envelope secret-key product form descriptor.
    pub envelope_secret_key_form: EnvelopeSecretKeyFormDescriptor,
    /// Distinct `MemoryOnly` single-use decrypt input forms (empty when no pre-derived single-use handle is supplied).
    pub single_use_decrypt_forms: BTreeSet<SingleUseFormDescriptor>,
}

/// Closed bounded input form descriptors for [`ConsumptionOperationKind::EvaluateIntervalZeroization`], admitting heterogeneous member-accepted `MemoryOnly` decrypt material forms awaiting `HARD`-tier destruction (`EC-04`, `EC-08`, `XA-06`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EvaluateIntervalZeroizationInputForms {
    /// Per-attempt authorization context form summary.
    pub attempt_context_form: AttemptContextFormSummary,
    /// Distinct `MemoryOnly` single-use decrypt forms active across live decrypt slots awaiting `HARD`-tier destruction.
    pub live_single_use_forms: BTreeSet<SingleUseFormDescriptor>,
}

/// Closed sum enumerating form-descriptor-only inputs for every [`ConsumptionOperationKind`] evaluated by [`super::admit_consumption_stage_composition`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, EC-03, BRANCH-INPUT-FORMS-OPERATION
/// // Contract: ConsumptionStageInputForms::operation projects AuthorizeAttempt input forms onto ConsumptionOperationKind::AuthorizeAttempt.
/// // Arrange: an AuthorizeAttemptInputForms value wrapped in ConsumptionStageInputForms::AuthorizeAttempt.
/// // Act: call operation() on the input form enum.
/// // Assert: operation() returns ConsumptionOperationKind::AuthorizeAttempt.
/// use std::collections::BTreeSet;
///
/// use consumption_stage_port::acceptance::{
///     AuthorizeAttemptInputForms, ConsumptionStageInputForms,
/// };
/// use consumption_stage_port::declaration::ConsumptionOperationKind;
///
/// // Arrange
/// let input_forms = ConsumptionStageInputForms::AuthorizeAttempt(AuthorizeAttemptInputForms {
///     attempt_context_forms: BTreeSet::new(),
/// });
///
/// // Act
/// let operation = input_forms.operation();
///
/// // Assert
/// assert_eq!(operation, ConsumptionOperationKind::AuthorizeAttempt);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageInputForms {
    /// Input forms for [`ConsumptionOperationKind::AuthorizeAttempt`].
    AuthorizeAttempt(AuthorizeAttemptInputForms),
    /// Input forms for [`ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup`].
    UnwrapCredentialAndDecryptGroup(UnwrapAndDecryptGroupInputForms),
    /// Input forms for [`ConsumptionOperationKind::EvaluateIntervalZeroization`].
    EvaluateIntervalZeroization(EvaluateIntervalZeroizationInputForms),
}

/// Direct two-arm return type of [`super::admit_consumption_stage_composition`] with zero per-function return wrapper struct.
pub type ConsumptionStageAcceptanceReturn =
    Result<ConsumptionOutputFormDescriptor, ConsumptionStageCompositionRefusal>;

/// Named function-pointer signature alias for [`super::admit_consumption_stage_composition`].
pub type AdmitConsumptionStageCompositionFn = fn(
    &ConsumptionStageMemberDeclaration,
    &ConsumptionStagePlanParams,
    &ConsumptionStageInputForms,
) -> ConsumptionStageAcceptanceReturn;

/// Distinct uniquely owned, secret-free, thread-safe pre-run and receipt composition-refusal error for `consumption-stage-port` (`IC-05`), strictly separate from runtime value refusals and `ConsumptionStageError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumptionStageCompositionRefusal {
    /// Planned operation is absent from the member declaration's admitted operations set.
    OperationNotAccepted {
        /// Unaccepted consumption operation kind.
        operation: ConsumptionOperationKind,
    },
    /// Input form-descriptor arm disagrees with the stage plan's selected operation kind.
    OperationInputFormMismatch {
        /// Operation declared by the stage plan parameters.
        expected_operation: ConsumptionOperationKind,
        /// Operation implied by the received input form descriptors.
        actual_operation: ConsumptionOperationKind,
    },
    /// Member declaration omits a fixed inner family collaborator required by the selected operation.
    RequiredInnerFamilyMissing {
        /// Planned operation requiring `inner_family`.
        operation: ConsumptionOperationKind,
        /// Lowest missing required inner family collaborator in ascending `Ord` order.
        inner_family: ConsumptionInnerFamilyKind,
    },
    /// Member declaration omits a cross-slot security invariant required by the selected operation.
    RequiredCrossSlotRelationMissing {
        /// Planned operation requiring `relation`.
        operation: ConsumptionOperationKind,
        /// Lowest missing required cross-slot relation in ascending `Ord` order.
        relation: ConsumptionCrossSlotRelation,
    },
    /// Plan configures fewer quorum nodes than the member declaration's minimum floor.
    QuorumConfiguredNodesBelowDeclarationMinimum {
        /// Quorum node count configured by the stage plan.
        configured_nodes: u8,
        /// Minimum configured quorum node floor declared by the member.
        declaration_min_nodes: u8,
    },
    /// Plan requires fewer agreeing quorum nodes than the member declaration's minimum floor.
    QuorumRequiredAgreementsBelowDeclarationMinimum {
        /// Agreeing node count required by the stage plan.
        required_agreements: u8,
        /// Minimum required agreement floor declared by the member.
        declaration_min_agreements: u8,
    },
    /// Plan widens `τ_soft` or `τ_wallet` freshness past the member declaration's maximum ceiling.
    FreshnessWindowExceedsDeclarationMaximum {
        /// Discriminator identifying `τ_soft` versus `τ_wallet`.
        window_kind: ConsumptionFreshnessWindowKind,
        /// Freshness window in seconds configured by the stage plan.
        actual_seconds: u32,
        /// Maximum freshness window in seconds admitted by the member declaration.
        declaration_max_seconds: u32,
    },
    /// Plan `PENDING_SETTLEMENT` retry attempt ceiling exceeds the member declaration's maximum.
    PendingSettlementAttemptsExceedDeclarationMaximum {
        /// Retry attempt ceiling configured by the stage plan.
        actual_attempts: u16,
        /// Maximum retry attempt ceiling admitted by the member declaration.
        declaration_max_attempts: u16,
    },
    /// Plan paginated attempt batch ceiling exceeds the member declaration's maximum.
    BatchSizeExceedsDeclarationMaximum {
        /// Batch size ceiling configured by the stage plan.
        actual_batch_size: u16,
        /// Maximum batch size ceiling admitted by the member declaration.
        declaration_max_batch_size: u16,
    },
    /// Planned deployment hash-card form is absent from the member declaration.
    HashCardFormNotAccepted {
        /// Unaccepted hash-card form descriptor.
        form: DeploymentHashCardFormDescriptor,
    },
    /// Planned compatibility-statement form is absent from the member declaration.
    CompatibilityStatementFormNotAccepted {
        /// Unaccepted compatibility-statement form descriptor.
        form: CompatibilityStatementFormDescriptor,
    },
    /// Planned release compatibility-set form is absent from the member declaration.
    ReleaseSetFormNotAccepted {
        /// Unaccepted release compatibility-set form descriptor.
        form: ReleaseCompatibilitySetFormDescriptor,
    },
    /// Planned piece-geometry form is absent from the member declaration.
    PieceGeometryFormNotAccepted {
        /// Unaccepted piece-geometry form descriptor.
        form: PieceGeometryForm,
    },
    /// Planned group-index form is absent from the member declaration.
    GroupIndexFormNotAccepted {
        /// Unaccepted group-index form descriptor.
        form: GroupIndexForm,
    },
    /// Planned Merkle commitment scheme is absent from the member declaration.
    CommitmentSchemeNotAccepted {
        /// Unaccepted Merkle commitment scheme identifier.
        scheme_id: CommitmentSchemeId,
    },
    /// Planned Option C1 plaintext-root disclosure mode is absent from the member declaration.
    DisclosureModeNotAccepted {
        /// Unaccepted Option C1 disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Planned Option C1 plaintext Bao outboard form is absent from the member declaration.
    PlaintextOutboardFormNotAccepted {
        /// Unaccepted plaintext Bao outboard form descriptor.
        form: MerkleOutboardForm,
    },
    /// Planned ciphertext or sidecar swarm-locator form is absent from the member declaration.
    SwarmLocatorFormNotAccepted {
        /// Offending input slot (`ConsumptionInputSlot::SwarmLocator`).
        slot: ConsumptionInputSlot,
        /// Unaccepted swarm-locator form descriptor.
        form: SwarmLocatorForm,
    },
    /// Planned credential-KEM form is absent from the member declaration.
    CredentialFormNotAccepted {
        /// Unaccepted credential-KEM form identifier.
        credential_form: CredentialForm,
    },
    /// Planned recipient-envelope algebra is absent from the member declaration.
    EnvelopeAlgebraNotAccepted {
        /// Unaccepted envelope algebra identifier.
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Planned sidecar key-wrapping suite is absent from the member declaration.
    WrapSuiteNotAccepted {
        /// Unaccepted sidecar wrap suite identifier.
        wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Planned settlement chain-forms profile is absent from the member declaration.
    ChainFormsNotAccepted {
        /// Unaccepted chain-forms profile identifier.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Planned handshake-key or device-key commitment form is absent from the member declaration.
    HandshakeKeyFormNotAccepted {
        /// Unaccepted handshake/device key-commitment form descriptor.
        form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Planned or received single-use decrypt input form is absent from the member declaration.
    SingleUseDecryptFormNotAccepted {
        /// Unaccepted single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Per-attempt authorization batch carries zero attempt context form summaries.
    EmptyAttemptContextFormSet,
    /// Attempt context `asset_root_scheme` disagrees with Option C1 `Public` decoupling or deployment `commitment_scheme`.
    AttemptContextAssetRootSchemeMismatch {
        /// Expected asset-root commitment scheme.
        expected_scheme_id: CommitmentSchemeId,
        /// Actual asset-root commitment scheme reported by the attempt context.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Attempt context `deployment_id_form` disagrees with canonical `bytes64`.
    AttemptContextDeploymentIdFormMismatch {
        /// Expected deployment-id form descriptor.
        expected_form: DeploymentIdFormDescriptor,
        /// Actual deployment-id form descriptor reported by the attempt context.
        actual_form: DeploymentIdFormDescriptor,
    },
    /// Attempt context `parameter_set_digest_form` disagrees with canonical `bytes64`.
    AttemptContextParameterSetDigestFormMismatch {
        /// Expected parameter-set-digest form descriptor.
        expected_form: ParameterSetDigestFormDescriptor,
        /// Actual parameter-set-digest form descriptor reported by the attempt context.
        actual_form: ParameterSetDigestFormDescriptor,
    },
    /// Attempt context entitlement contract or holder principal form disagrees with the planned chain principal width.
    AttemptContextPrincipalFormMismatch {
        /// Expected principal identifier form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal identifier form descriptor reported by the attempt context.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Attempt context `entitlement_id_form` disagrees with the planned chain entitlement width.
    AttemptContextEntitlementFormMismatch {
        /// Expected entitlement identifier form descriptor.
        expected_form: EntitlementIdFormDescriptor,
        /// Actual entitlement identifier form descriptor reported by the attempt context.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// Attempt context `bound_handshake_key_form` disagrees with the planned handshake-key form.
    AttemptContextHandshakeKeyFormMismatch {
        /// Expected handshake-key commitment form descriptor.
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Actual handshake-key commitment form descriptor reported by the attempt context.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Attempt context `device_key_commitment_form` disagrees with the planned device-key form.
    AttemptContextDeviceKeyFormMismatch {
        /// Expected device-key commitment form descriptor.
        expected_form: HandshakeKeyCommitmentFormDescriptor,
        /// Actual device-key commitment form descriptor reported by the attempt context.
        actual_form: HandshakeKeyCommitmentFormDescriptor,
    },
    /// Attempt context `interval_index_form` disagrees with the planned interval index form.
    AttemptContextIntervalFormMismatch {
        /// Expected interval index form descriptor.
        expected_form: IntervalIndexFormDescriptor,
        /// Actual interval index form descriptor reported by the attempt context.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// Attempt context `declared_tier` fails to satisfy the planned minimum settlement finality tier.
    AttemptContextTierBelowMinimum {
        /// Finality tier declared by the attempt context.
        declared_tier: SettlementTierIdentifier,
        /// Minimum settlement finality tier required by the stage plan.
        min_tier: SettlementTierIdentifier,
    },
    /// Received envelope or envelope secret key carries a `Q17g` pairwise device-pairing algebra refused on read-path receipt.
    PairwiseEnvelopeAlgebraRefused {
        /// Offending input slot (`Envelope` or `EnvelopeSecretKey`).
        slot: ConsumptionInputSlot,
        /// Refused pairwise device-pairing envelope algebra identifier.
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Received single-use decrypt form is public, custody-protected, or non-decrypt material rather than `MemoryOnly` `PieceGroupKey`/`DerivedKeyMaterial`.
    NonMemoryOnlySingleUseDecryptFormRefused {
        /// Refused single-use form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Received or fold-wired input slot form descriptor disagrees with the admitted stage plan.
    InputSlotFormMismatch {
        /// Offending consumption-stage input slot.
        slot: ConsumptionInputSlot,
    },
}
