//! Bounded policy constants, fifteen parameterless closed-set identifiers, and boundary admission return aliases for [`super`].

use super::interface_error::ClaimStageDeclarationError;

/// Inclusive minimum record count in one `CT-CLAIM-VOUCHER-V1` multi-record claim batch (`1_u32`, refusing empty zero-record claim batches, `PC-06`).
pub const MIN_CLAIM_SET_RECORD_COUNT: u32 = 1_u32;

/// Inclusive maximum record count in one `CT-CLAIM-VOUCHER-V1` multi-record claim batch under one `claim_set_root` (`1_024_u32`, `PC-06`).
pub const MAX_CLAIM_SET_RECORD_COUNT: u32 = 1_024_u32;

/// Inclusive minimum simultaneous live parameter sets at escrow claim and successor deployment publication (`2_u16`, keeping escrow-era and claimant parameter sets live together, `PC-05`, `CD-06`, `LC-09`).
pub const MIN_LIVE_PARAMETER_SETS_AT_CLAIM: u16 = 2_u16;

/// Inclusive maximum simultaneous live parameter sets per asset (`32_u16`, aligning with [`protocol_products::compatibility_suite::MAX_HASH_CARD_LIVE_PARAMETER_SETS`], `LC-09`).
pub const MAX_LIVE_PARAMETER_SETS_PER_ASSET: u16 = 32_u16;

/// Inclusive minimum `CT-CLAIM-VOUCHER-V1` voucher validity window in seconds (`1_u64`, refusing zero-duration or inverted windows, `PC-03`, `PC-07`).
pub const MIN_VOUCHER_VALIDITY_WINDOW_SECONDS: u64 = 1_u64;

/// Inclusive maximum `CT-CLAIM-VOUCHER-V1` voucher validity window in seconds (`86_400_u64`, one day, `PC-03`, `PC-07`).
pub const MAX_VOUCHER_VALIDITY_WINDOW_SECONDS: u64 = 86_400_u64;

/// Inclusive minimum explicit `VoucherNonce` value (`1_u64`, aligning with [`protocol_products::intent_and_voucher_forms::VoucherNonce`] so zero-initialized slots fail closed, `PC-03`, `X33`).
pub const MIN_VOUCHER_NONCE_VALUE: u64 = 1_u64;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-spelling and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageDeclarationDomain {
    /// Domain of [`ClaimStageDeclarationDomain`] itself (`"declaration_namespace"`, wire code `1_u8`).
    DeclarationNamespace,
    /// Domain of [`ClaimStageIdentifier`] (`"member"`, wire code `2_u8`).
    Member,
    /// Domain of [`ClaimStageOperation`] (`"operation"`, wire code `3_u8`).
    Operation,
    /// Domain of [`ClaimStageFinalityMode`] (`"finality"`, wire code `4_u8`).
    Finality,
    /// Domain of [`ClaimStageCrashRepetitionPolicy`] (`"crash_repetition"`, wire code `5_u8`).
    CrashRepetition,
    /// Domain of [`FirstFinderDependencyPolicy`] (`"first_finder_dependency"`, wire code `6_u8`).
    FirstFinderDependency,
    /// Domain of [`IssuanceHandoverPolicy`] (`"issuance_handover"`, wire code `7_u8`).
    IssuanceHandover,
    /// Domain of [`VerifierKeyStatusPolicy`] (`"verifier_key_status"`, wire code `8_u8`).
    VerifierKeyStatus,
    /// Domain of [`SidecarMutationPolicy`] (`"sidecar_mutation"`, wire code `9_u8`).
    SidecarMutation,
    /// Domain of [`ParameterSetLifecycleAction`] (`"parameter_set_lifecycle"`, wire code `10_u8`).
    ParameterSetLifecycle,
    /// Domain of [`ClaimStageInputSlot`] (`"input_slot"`, wire code `11_u8`).
    InputSlot,
    /// Domain of [`ClaimStageOutputSlot`] (`"output_slot"`, wire code `12_u8`).
    OutputSlot,
    /// Domain of [`ClaimStageCrossSlotRelation`] (`"cross_slot_relation"`, wire code `13_u8`).
    CrossSlotRelation,
    /// Domain of [`ClaimStageInnerCapability`] (`"inner_capability"`, wire code `14_u8`).
    InnerCapability,
    /// Domain of [`ClaimStageInheritedProperty`] (`"inherited_property"`, wire code `15_u8`).
    InheritedProperty,
}

/// Two-arm boundary admission return alias for [`ClaimStageDeclarationDomain`].
pub type ClaimStageDeclarationDomainAdmissionReturn =
    Result<ClaimStageDeclarationDomain, ClaimStageDeclarationError>;

/// Closed member identifier for the `claim-stage-port` family (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED
/// // Contract: ClaimStageIdentifier::EscrowClaim maps to spelling "escrow_claim" and wire code 1_u8 and round-trips boundary admission.
/// // Arrange: ClaimStageIdentifier::EscrowClaim.
/// // Act: inspect name(), wire_code(), try_from_name(), and try_from_wire_code().
/// // Assert: spelling is "escrow_claim", wire code is 1_u8, and both boundary admissions return Ok(EscrowClaim).
/// use claim_stage_port::declaration::{ClaimStageDeclarationError, ClaimStageIdentifier};
///
/// // Arrange
/// let member = ClaimStageIdentifier::EscrowClaim;
///
/// // Act
/// let spelling = member.name();
/// let code = member.wire_code();
/// let by_name = ClaimStageIdentifier::try_from_name(spelling)?;
/// let by_code = ClaimStageIdentifier::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(spelling, "escrow_claim");
/// assert_eq!(code, 1_u8);
/// assert_eq!(by_name, ClaimStageIdentifier::EscrowClaim);
/// assert_eq!(by_code, ClaimStageIdentifier::EscrowClaim);
/// # Ok::<(), ClaimStageDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageIdentifier {
    /// Sole production claim-stage family member (`"escrow_claim"`, wire code `1_u8`).
    EscrowClaim,
}

/// Two-arm boundary admission return alias for [`ClaimStageIdentifier`].
pub type ClaimStageIdentifierAdmissionReturn =
    Result<ClaimStageIdentifier, ClaimStageDeclarationError>;

/// Closed operation identifier classifying every claim-stage settlement and post-claim lifecycle transition (`PC-03`, `PC-05`, `CD-06`, `LC-09`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-05, CD-06, LC-09, BRANCH-OPERATION-PROJECTIONS
/// // Contract: ClaimStageOperation maps each variant to its primary IntentActionKind and exact voucher, handover, sidecar, and zero-re-encryption policy flags.
/// // Arrange: ClaimEscrow, AddSidecar, and PublishSuccessor variants of ClaimStageOperation.
/// // Act: read primary_intent_action and policy flags on each variant.
/// // Assert: ClaimEscrow requires a voucher and admits handover, AddSidecar preserves ciphertext without re-encryption, and PublishSuccessor requires full live-set sidecar coverage.
/// use claim_stage_port::declaration::ClaimStageOperation;
/// use protocol_products::intent_and_voucher_forms::IntentActionKind;
///
/// // Arrange
/// let claim = ClaimStageOperation::ClaimEscrow;
/// let sidecar = ClaimStageOperation::AddSidecar;
/// let successor = ClaimStageOperation::PublishSuccessor;
///
/// // Act
/// let claim_action = claim.primary_intent_action();
/// let sidecar_action = sidecar.primary_intent_action();
/// let successor_action = successor.primary_intent_action();
///
/// // Assert
/// assert_eq!(claim_action, IntentActionKind::ClaimEscrow);
/// assert!(claim.requires_claim_voucher());
/// assert!(claim.admits_optional_issuance_handover());
/// assert_eq!(sidecar_action, IntentActionKind::AddSidecar);
/// assert!(sidecar.preserves_ciphertext_without_reencryption());
/// assert_eq!(successor_action, IntentActionKind::RegisterDeployment);
/// assert!(successor.requires_all_live_sidecar_coverage());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageOperation {
    /// Voucher-backed escrow claim and claimant parameter-set registration (`"claim_escrow"`, wire code `1_u8`).
    ClaimEscrow,
    /// Zero-re-encryption sidecar append onto an existing live deployment (`"add_sidecar"`, wire code `2_u8`).
    AddSidecar,
    /// Successor deployment publication covering all live parameter sets (`"publish_successor"`, wire code `3_u8`).
    PublishSuccessor,
    /// Voluntary credential replacement migrating holders onto the claimant parameter set (`"replace_credential"`, wire code `4_u8`).
    ReplaceCredential,
    /// Parameter-set retirement once zero live entitlements remain (`"retire_parameter_set"`, wire code `5_u8`).
    RetireParameterSet,
}

/// Two-arm boundary admission return alias for [`ClaimStageOperation`].
pub type ClaimStageOperationAdmissionReturn =
    Result<ClaimStageOperation, ClaimStageDeclarationError>;

/// Closed irreversible-stage finality mode classifying compensable, resumable, and terminal claim stages.
///
/// # Examples
///
/// ```
/// // Covers: PC-03, BRANCH-FINALITY-MODE-PROJECTIONS
/// // Contract: Compensable requires finalizer/compensation and permits post-effect refusal, while Resumable and Terminal require strictly downstream placement after refusal stages.
/// // Arrange: all three closed ClaimStageFinalityMode variants.
/// // Act: evaluate requires_finalizer_and_compensation, permits_post_effect_refusal, and requires_strictly_downstream_of_refusal_stages on each variant.
/// // Assert: each variant projects its exact finality-ordering triple.
/// use claim_stage_port::declaration::ClaimStageFinalityMode;
///
/// // Arrange
/// let modes = ClaimStageFinalityMode::ALL;
///
/// // Act
/// let triples = modes.map(|mode| {
///     (
///         mode.requires_finalizer_and_compensation(),
///         mode.permits_post_effect_refusal(),
///         mode.requires_strictly_downstream_of_refusal_stages(),
///     )
/// });
///
/// // Assert
/// assert_eq!(
///     triples,
///     [
///         (true, true, false),
///         (false, false, true),
///         (false, false, true),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageFinalityMode {
    /// Compensable irreversible stage declaring idempotent finalizer and compensation (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Resumable irreversible stage placed strictly downstream of refusal stages (`"resumable"`, wire code `2_u8`).
    Resumable,
    /// Terminal irreversible stage placed strictly downstream of refusal stages (`"terminal"`, wire code `3_u8`).
    Terminal,
}

/// Two-arm boundary admission return alias for [`ClaimStageFinalityMode`].
pub type ClaimStageFinalityModeAdmissionReturn =
    Result<ClaimStageFinalityMode, ClaimStageDeclarationError>;

/// Closed crash-repetition recovery policy distinguishing lease-fenced custody replay from compensable finalizer/compensation child-key retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageCrashRepetitionPolicy {
    /// Lease-fenced single-use custody replay over `idempotency-store-port` (`"key_fenced_custody_replay"`, wire code `1_u8`).
    KeyFencedCustodyReplay,
    /// Compensable finalizer and compensation child-key retry (`"idempotent_finalizer_retry"`, wire code `2_u8`).
    IdempotentFinalizerRetry,
}

/// Two-arm boundary admission return alias for [`ClaimStageCrashRepetitionPolicy`].
pub type ClaimStageCrashRepetitionPolicyAdmissionReturn =
    Result<ClaimStageCrashRepetitionPolicy, ClaimStageDeclarationError>;

/// Closed policy statically enforcing `PC-04` First-Finder independence with zero dependency on First-Finder availability or stored commitments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstFinderDependencyPolicy {
    /// Zero dependency on First-Finder availability, portal components, or stored maintainer commitments or salts (`"independent"`, wire code `1_u8`).
    Independent,
}

/// Two-arm boundary admission return alias for [`FirstFinderDependencyPolicy`].
pub type FirstFinderDependencyPolicyAdmissionReturn =
    Result<FirstFinderDependencyPolicy, ClaimStageDeclarationError>;

/// Closed policy governing optional encrypted handover of the escrow `IssuanceSecretProduct` with a compatibility proof (`CD-06`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IssuanceHandoverPolicy {
    /// No escrow issuance-secret handover is performed (`"none"`, wire code `1_u8`).
    None,
    /// Optional encrypted escrow issuance-secret handover accompanied by a compatibility proof (`"encrypted_with_compatibility_proof"`, wire code `2_u8`).
    EncryptedWithCompatibilityProof,
}

/// Two-arm boundary admission return alias for [`IssuanceHandoverPolicy`].
pub type IssuanceHandoverPolicyAdmissionReturn =
    Result<IssuanceHandoverPolicy, ClaimStageDeclarationError>;

/// Closed policy requiring on-chain verifier attestation key active status and validity-window containment (`PC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifierKeyStatusPolicy {
    /// Verifier key must be active and valid within its declared validity window (`"active_within_window"`, wire code `1_u8`).
    ActiveWithinWindow,
}

/// Two-arm boundary admission return alias for [`VerifierKeyStatusPolicy`].
pub type VerifierKeyStatusPolicyAdmissionReturn =
    Result<VerifierKeyStatusPolicy, ClaimStageDeclarationError>;

/// Closed policy governing sidecar attachment and immutability across claim-stage operations (`LC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SidecarMutationPolicy {
    /// Zero-re-encryption sidecar append for a newly live parameter set (`"append_for_newly_live_set"`, wire code `1_u8`).
    AppendForNewlyLiveSet,
    /// Complete live parameter-set sidecar coverage on a successor deployment (`"full_live_set_coverage"`, wire code `2_u8`).
    FullLiveSetCoverage,
    /// Previously registered sidecars remain immutable (`"unchanged"`, wire code `3_u8`).
    Unchanged,
}

/// Two-arm boundary admission return alias for [`SidecarMutationPolicy`].
pub type SidecarMutationPolicyAdmissionReturn =
    Result<SidecarMutationPolicy, ClaimStageDeclarationError>;

/// Closed parameter-set lifecycle action tracking registration, escrow continuity, and zero-entitlement retirement (`PC-05`, `CD-06`, `LC-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParameterSetLifecycleAction {
    /// Register claimant parameter set and mark it live alongside existing escrow parameter set (`"register_and_mark_live"`, wire code `1_u8`).
    RegisterAndMarkLive,
    /// Preserve existing live parameter sets and escrow-era credential continuity (`"preserve_live"`, wire code `2_u8`).
    PreserveLive,
    /// Retire parameter set strictly when zero live entitlements remain (`"retire_when_zero_live_entitlements"`, wire code `3_u8`).
    RetireWhenZeroLiveEntitlements,
}

/// Two-arm boundary admission return alias for [`ParameterSetLifecycleAction`].
pub type ParameterSetLifecycleActionAdmissionReturn =
    Result<ParameterSetLifecycleAction, ClaimStageDeclarationError>;

/// Closed input-slot identifier naming every input slot accepted across claim-stage operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageInputSlot {
    /// Single-use `CT-CLAIM-VOUCHER-V1` voucher input slot (`"voucher"`, wire code `1_u8`).
    Voucher,
    /// Single-use signed account intent input slot (`"intent"`, wire code `2_u8`).
    Intent,
    /// Multi-use claimant parameter-set public metadata input slot (`"claimant_parameter_set"`, wire code `3_u8`).
    ClaimantParameterSet,
    /// Multi-use claimant post-quantum `ML-DSA-87` anchor input slot (`"claimant_pq_anchor"`, wire code `4_u8`).
    ClaimantPqAnchor,
    /// Multi-use on-chain verifier attestation key input slot (`"verifier_key"`, wire code `5_u8`).
    VerifierKey,
    /// Multi-use existing escrow deployment hash card input slot (`"escrow_hash_card"`, wire code `6_u8`).
    EscrowHashCard,
    /// Single-use encrypted escrow issuance-secret handover input slot (`"handover_secret"`, wire code `7_u8`).
    HandoverSecret,
    /// Multi-use handover compatibility-proof input slot (`"handover_proof"`, wire code `8_u8`).
    HandoverProof,
    /// Multi-use sidecar bundle input slot (`"sidecar_bundle"`, wire code `9_u8`).
    SidecarBundle,
    /// Single-use successor deployment allocation input slot (`"successor_deployment"`, wire code `10_u8`).
    SuccessorDeployment,
    /// Single-use voluntary replacement delivery input slot (`"replacement_delivery"`, wire code `11_u8`).
    ReplacementDelivery,
}

/// Two-arm boundary admission return alias for [`ClaimStageInputSlot`].
pub type ClaimStageInputSlotAdmissionReturn =
    Result<ClaimStageInputSlot, ClaimStageDeclarationError>;

/// Closed output-slot identifier naming every output slot emitted across claim-stage operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageOutputSlot {
    /// Settled escrow claim authority receipt output slot (`"authority_receipt"`, wire code `1_u8`).
    AuthorityReceipt,
    /// Optional `CD-06` encrypted issuance-secret handover acceptance output slot (`"handover_acceptance"`, wire code `2_u8`).
    HandoverAcceptance,
    /// Zero-re-encryption appended sidecar output slot (`"added_sidecar"`, wire code `3_u8`).
    AddedSidecar,
    /// Published successor deployment hash card output slot (`"successor_hash_card"`, wire code `4_u8`).
    SuccessorHashCard,
    /// Voluntarily migrated holder credential output slot (`"migrated_credential"`, wire code `5_u8`).
    MigratedCredential,
    /// Retired parameter-set settlement receipt output slot (`"retired_parameter_set"`, wire code `6_u8`).
    RetiredParameterSet,
}

/// Two-arm boundary admission return alias for [`ClaimStageOutputSlot`].
pub type ClaimStageOutputSlotAdmissionReturn =
    Result<ClaimStageOutputSlot, ClaimStageDeclarationError>;

/// Closed cross-slot invariant identifier enforced across claim-stage declarations, DAG fold, and acceptance (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageCrossSlotRelation {
    /// Voucher binds to the claimant's parameter set (`"voucher_matches_claimant_parameter_set"`, wire code `1_u8`).
    VoucherMatchesClaimantParameterSet,
    /// Voucher chain namespace aligns with the signed intent chain namespace (`"voucher_chain_matches_intent"`, wire code `2_u8`).
    VoucherChainMatchesIntent,
    /// Explicit `VoucherNonce` and `IntentNonce` anti-replay keying enforced (`"explicit_nonce_anti_replay"`, wire code `3_u8`).
    ExplicitNonceAntiReplay,
    /// On-chain verifier attestation key is active within its validity window and bound to voucher (`"verifier_key_active_and_bound"`, wire code `4_u8`).
    VerifierKeyActiveAndBound,
    /// Voucher claim-set root uses `CT-MERKLE-512-4K-V1` (`"claim_set_root_is_ct_merkle_512"`, wire code `5_u8`).
    ClaimSetRootIsCtMerkle512,
    /// Claim execution is strictly First-Finder-independent (`"first_finder_independent_execution"`, wire code `6_u8`).
    FirstFinderIndependentExecution,
    /// Optional encrypted escrow issuance-secret handover is paired with a compatibility proof (`"handover_paired_with_proof"`, wire code `7_u8`).
    HandoverPairedWithProof,
    /// Sidecar addition preserves existing ciphertext root without re-encryption (`"sidecar_addition_zero_reencryption"`, wire code `8_u8`).
    SidecarAdditionZeroReencryption,
    /// Successor deployment hash card covers every live parameter set (`"successor_covers_all_live_sets"`, wire code `9_u8`).
    SuccessorCoversAllLiveSets,
    /// Voluntary replacement delivery targets the claimant parameter set (`"replacement_targets_claimant_set"`, wire code `10_u8`).
    ReplacementTargetsClaimantSet,
    /// Parameter-set retirement requires zero live entitlements (`"retirement_requires_zero_entitlements"`, wire code `11_u8`).
    RetirementRequiresZeroEntitlements,
}

/// Two-arm boundary admission return alias for [`ClaimStageCrossSlotRelation`].
pub type ClaimStageCrossSlotRelationAdmissionReturn =
    Result<ClaimStageCrossSlotRelation, ClaimStageDeclarationError>;

/// Closed inner collaborator role identifier declared by claim-stage members without importing sibling family-port crates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageInnerCapability {
    /// Chain ledger read/settlement collaborator (`"chain_ledger"`, wire code `1_u8`).
    ChainLedger,
    /// Claim-voucher attestation verifier collaborator (`"claim_verifier"`, wire code `2_u8`).
    ClaimVerifier,
    /// Signed-intent submission collaborator (`"intent_submission"`, wire code `3_u8`).
    IntentSubmission,
    /// Sidecar verification and admission gate collaborator (`"sidecar_gate"`, wire code `4_u8`).
    SidecarGate,
    /// Durable idempotency-store custody collaborator (`"idempotency_store"`, wire code `5_u8`).
    IdempotencyStore,
    /// Verifiable delivery prover/verifier collaborator (`"delivery_prover"`, wire code `6_u8`).
    DeliveryProver,
}

/// Two-arm boundary admission return alias for [`ClaimStageInnerCapability`].
pub type ClaimStageInnerCapabilityAdmissionReturn =
    Result<ClaimStageInnerCapability, ClaimStageDeclarationError>;

/// Closed output-inheritance property identifier recorded for DAG fold provenance verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageInheritedProperty {
    /// Chain namespace and principal width preserved across input and output (`"chain_and_principal_form"`, wire code `1_u8`).
    ChainAndPrincipalForm,
    /// Claimant parameter-set digest preserved on emitted receipts or credentials (`"claimant_parameter_set_digest"`, wire code `2_u8`).
    ClaimantParameterSetDigest,
    /// Plaintext root and piece geometry preserved onto successor hash cards (`"plaintext_root_and_geometry"`, wire code `3_u8`).
    PlaintextRootAndGeometry,
    /// Existing ciphertext root preserved without re-encryption (`"unchanged_ciphertext_root"`, wire code `4_u8`).
    UnchangedCiphertextRoot,
    /// Complete live parameter-set sidecar coverage preserved (`"live_parameter_set_coverage"`, wire code `5_u8`).
    LiveParameterSetCoverage,
    /// Entitlement identity and post-genesis positive interval preserved on voluntary replacement (`"entitlement_and_post_genesis_interval"`, wire code `6_u8`).
    EntitlementAndPostGenesisInterval,
    /// Escrow-era credential continuity preserved across claim and handover (`"escrow_credential_continuity"`, wire code `7_u8`).
    EscrowCredentialContinuity,
}

/// Two-arm boundary admission return alias for [`ClaimStageInheritedProperty`].
pub type ClaimStageInheritedPropertyAdmissionReturn =
    Result<ClaimStageInheritedProperty, ClaimStageDeclarationError>;
