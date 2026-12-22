//! Bounded recovery constant, nine parameterless closed identifier and policy enums, narrowed subsets, slot union, refusal details, and boundary identifier error for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;

use crate::declaration::{
    ClaimStageIdentifier, ClaimStageInputSlot, ClaimStageOperation, ClaimStageOutputSlot,
};

/// Inclusive ceiling (`1_024`) on recovered [`protocol_products::capsule_and_key_forms::SingleUsePieceGroupKeyProduct`] wrappers held per `PublishSuccessor` pre-effect refusal, giving fourfold headroom over a `1 GiB` successor deployment partitioned at `4 MiB` (`256` piece groups) from [`protocol_products::piece_geometry`].
pub const MAX_RECOVERED_PIECE_GROUP_KEYS: usize = 1_024_usize;

/// Closed identifier naming every closed-set domain in [`super`] for typed unknown-spelling and invalid-wire-code refusals without storing closed-set names as free-form text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageErrorDomain {
    /// Domain of [`ClaimStageErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`ClaimStageDisposition`] (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`ClaimStagePreEffectDisposition`] (`"pre_effect_disposition"`, wire code `3_u8`).
    PreEffectDisposition,
    /// Domain of [`ClaimStagePostEffectDisposition`] (`"post_effect_disposition"`, wire code `4_u8`).
    PostEffectDisposition,
    /// Domain of [`ClaimStageFailedCapability`] (`"failed_capability"`, wire code `5_u8`).
    FailedCapability,
    /// Domain of [`ClaimStageRecoveryAction`] (`"recovery_action"`, wire code `6_u8`).
    RecoveryAction,
    /// Domain of [`ClaimStagePreEffectRecoveryAction`] (`"pre_effect_recovery_action"`, wire code `7_u8`).
    PreEffectRecoveryAction,
    /// Domain of [`ClaimStageSettledRecoveryAction`] (`"settled_recovery_action"`, wire code `8_u8`).
    SettledRecoveryAction,
    /// Domain of [`ClaimStageRefusalDetailKind`] (`"refusal_detail_kind"`, wire code `9_u8`).
    RefusalDetailKind,
}

/// Two-arm boundary admission return alias for [`ClaimStageErrorDomain`].
pub type ClaimStageErrorDomainAdmissionReturn =
    Result<ClaimStageErrorDomain, ClaimStageErrorIdentifierError>;

/// Closed concrete-independent failure disposition for `claim-stage-port` (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, XA-04, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERABLE, BRANCH-DISPOSITION-SETTLED-OR-IN-FLIGHT
/// // Contract: ClaimStageDisposition::ALL is strictly ascending with 1..=4 wire codes, round-trips boundary admission, and partitions pre-effect recovery eligibility losslessly via into_narrowing.
/// // Arrange: ClaimStageDisposition::ALL across all four closed variants.
/// // Act: read name, wire_code, try_from_name, try_from_wire_code, permits_unconsumed_input_recovery, and into_narrowing widening.
/// // Assert: ALL is strictly ascending, spellings and 1..=4 wire codes round-trip, pre-effect variants permit recovery, post-effect variants forbid recovery, and widening reproduces ALL.
/// use claim_stage_port::error::{
///     ClaimStageDisposition, ClaimStageDispositionNarrowing, ClaimStageErrorIdentifierError,
/// };
///
/// // Arrange
/// let all = ClaimStageDisposition::ALL;
///
/// // Act
/// let names = all.map(ClaimStageDisposition::name);
/// let codes = all.map(ClaimStageDisposition::wire_code);
/// let recovery_flags = all.map(ClaimStageDisposition::permits_unconsumed_input_recovery);
/// let widened = all.map(|disposition| match disposition.into_narrowing() {
///     ClaimStageDispositionNarrowing::BeforeCustody(pre) => pre.into_disposition(),
///     ClaimStageDispositionNarrowing::SettledOrInFlight(post) => post.into_disposition(),
/// });
///
/// // Assert
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(
///     names,
///     [
///         "value_refusal",
///         "pre_effect_failure",
///         "settled_post_effect_failure",
///         "ambiguous_in_flight_failure",
///     ]
/// );
/// assert_eq!(codes, [1_u8, 2_u8, 3_u8, 4_u8]);
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(widened, all);
/// for variant in all {
///     assert_eq!(ClaimStageDisposition::try_from_name(variant.name())?, variant);
///     assert_eq!(ClaimStageDisposition::try_from_wire_code(variant.wire_code())?, variant);
/// }
/// # Ok::<(), ClaimStageErrorIdentifierError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageDisposition {
    /// Receipt, form, or pre-custody input refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return alias for [`ClaimStageDisposition`].
pub type ClaimStageDispositionAdmissionReturn =
    Result<ClaimStageDisposition, ClaimStageErrorIdentifierError>;

/// Narrowed pre-effect subset of [`ClaimStageDisposition`] preserving derived [`Ord`] agreement and admitting move-only unconsumed single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStagePreEffectDisposition {
    /// Pre-custody value or receipt refusal (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Pre-custody operational failure (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Two-arm boundary admission return alias for [`ClaimStagePreEffectDisposition`].
pub type ClaimStagePreEffectDispositionAdmissionReturn =
    Result<ClaimStagePreEffectDisposition, ClaimStageErrorIdentifierError>;

/// Narrowed post-effect subset of [`ClaimStageDisposition`] preserving derived [`Ord`] agreement and fixing `ClaimStageUnconsumedInputs::None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStagePostEffectDisposition {
    /// Settled post-effect failure (`"settled_post_effect"`, wire code `1_u8`).
    SettledPostEffect,
    /// Ambiguous in-flight failure requiring reconciliation (`"ambiguous_in_flight"`, wire code `2_u8`).
    AmbiguousInFlight,
}

/// Two-arm boundary admission return alias for [`ClaimStagePostEffectDisposition`].
pub type ClaimStagePostEffectDispositionAdmissionReturn =
    Result<ClaimStagePostEffectDisposition, ClaimStageErrorIdentifierError>;

/// Closed consuming narrowing sum returned by [`ClaimStageDisposition::into_narrowing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageDispositionNarrowing {
    /// Pre-custody disposition admitting move-only single-use input recovery.
    BeforeCustody(ClaimStagePreEffectDisposition),
    /// Settled or in-flight disposition forbidding single-use input recovery.
    SettledOrInFlight(ClaimStagePostEffectDisposition),
}

/// Closed concrete-independent capability identifier classifying which claim-stage responsibility failed without naming any concrete or adapter package (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-05, CD-06, XA-04, BRANCH-FAILED-CAPABILITY-FROM-OPERATION
/// // Contract: ClaimStageFailedCapability::from_operation maps every closed ClaimStageOperation onto its primary concrete-independent capability.
/// // Arrange: all five ClaimStageOperation variants from claim_stage_port::declaration.
/// // Act: map each operation via ClaimStageFailedCapability::from_operation.
/// // Assert: the five operations map onto EscrowClaimSettlement, SidecarAddition, SuccessorDeploymentPublication, VoluntaryCredentialReplacement, and ParameterSetRetirement.
/// use claim_stage_port::declaration::ClaimStageOperation;
/// use claim_stage_port::error::ClaimStageFailedCapability;
///
/// // Arrange
/// let ops = ClaimStageOperation::ALL;
///
/// // Act
/// let capabilities = ops.map(ClaimStageFailedCapability::from_operation);
///
/// // Assert
/// assert_eq!(
///     capabilities,
///     [
///         ClaimStageFailedCapability::EscrowClaimSettlement,
///         ClaimStageFailedCapability::SidecarAddition,
///         ClaimStageFailedCapability::SuccessorDeploymentPublication,
///         ClaimStageFailedCapability::VoluntaryCredentialReplacement,
///         ClaimStageFailedCapability::ParameterSetRetirement,
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageFailedCapability {
    /// Family member selection or dispatch refusal (`"stage_dispatch"`, wire code `1_u8`).
    StageDispatch,
    /// Product receipt or form-conformance validation refusal (`"receipt_validation"`, wire code `2_u8`).
    ReceiptValidation,
    /// Durable idempotency-store custody, fingerprint, or lease fencing failure (`"idempotency_custody"`, wire code `3_u8`).
    IdempotencyCustody,
    /// `CT-CLAIM-VOUCHER-V1` dual/PQ verifier attestation or claim-set verification failure (`"claim_voucher_verification"`, wire code `4_u8`).
    ClaimVoucherVerification,
    /// Explicit `VoucherNonce` (`X33`) anti-replay spend failure (`"voucher_nonce_spend"`, wire code `5_u8`).
    VoucherNonceSpend,
    /// First-Finder-independent escrow claim settlement or claimant parameter-set registration failure (`"escrow_claim_settlement"`, wire code `6_u8`).
    EscrowClaimSettlement,
    /// Optional encrypted escrow issuance-secret handover or compatibility-proof failure (`"issuance_secret_handover"`, wire code `7_u8`).
    IssuanceSecretHandover,
    /// Zero-re-encryption sidecar append onto live deployments (`"sidecar_addition"`, wire code `8_u8`).
    SidecarAddition,
    /// Successor deployment publication and complete live-set sidecar coverage (`"successor_deployment_publication"`, wire code `9_u8`).
    SuccessorDeploymentPublication,
    /// Voluntary claimant-set credential replacement delivery (`"voluntary_credential_replacement"`, wire code `10_u8`).
    VoluntaryCredentialReplacement,
    /// Zero-live-entitlement parameter-set retirement (`"parameter_set_retirement"`, wire code `11_u8`).
    ParameterSetRetirement,
}

/// Two-arm boundary admission return alias for [`ClaimStageFailedCapability`].
pub type ClaimStageFailedCapabilityAdmissionReturn =
    Result<ClaimStageFailedCapability, ClaimStageErrorIdentifierError>;

/// Closed secret-free, bypass-free safe recovery action identifier for `claim-stage-port` (`PC-03` to `PC-07`, `CD-06`, `XA-04`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, XA-04, X33, BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING
/// // Contract: every ClaimStageRecoveryAction exposes non-empty safe guidance and both narrowed recovery subsets widen losslessly onto ClaimStageRecoveryAction in ascending order.
/// // Arrange: ClaimStageRecoveryAction::ALL, ClaimStagePreEffectRecoveryAction::ALL, and ClaimStageSettledRecoveryAction::ALL.
/// // Act: inspect guidance strings and widen both narrowed subsets via into_recovery_action.
/// // Assert: every guidance string is non-empty and distinct, and widened subsets remain strictly ascending within ClaimStageRecoveryAction.
/// use std::collections::BTreeSet;
/// use claim_stage_port::error::{
///     ClaimStagePreEffectRecoveryAction, ClaimStageRecoveryAction, ClaimStageSettledRecoveryAction,
/// };
///
/// // Arrange
/// let all = ClaimStageRecoveryAction::ALL;
/// let pre = ClaimStagePreEffectRecoveryAction::ALL;
/// let settled = ClaimStageSettledRecoveryAction::ALL;
///
/// // Act
/// let guidances: BTreeSet<&'static str> = all.iter().map(|action| action.guidance()).collect();
/// let widened_pre = pre.map(ClaimStagePreEffectRecoveryAction::into_recovery_action);
/// let widened_settled = settled.map(ClaimStageSettledRecoveryAction::into_recovery_action);
///
/// // Assert
/// assert_eq!(guidances.len(), all.len());
/// assert!(guidances.iter().all(|text| !text.is_empty()));
/// assert!(widened_pre.windows(2).all(|pair| pair[0] < pair[1]));
/// assert!(widened_settled.windows(2).all(|pair| pair[0] < pair[1]));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageRecoveryAction {
    /// Correct plan wiring, selected identifier, or product receipt form (`"fix_plan_or_receipt_form"`, wire code `1_u8`).
    FixPlanOrReceiptForm,
    /// Obtain a fresh `CT-CLAIM-VOUCHER-V1` attestation with a fresh `VoucherNonce` and active verifier key (`"request_fresh_claim_voucher"`, wire code `2_u8`).
    RequestFreshClaimVoucher,
    /// Verify the claimant `ML-DSA-87` anchor commitment and claimant parameter-set digest (`"verify_claimant_anchor_and_parameter_set"`, wire code `3_u8`).
    VerifyClaimantAnchorAndParameterSet,
    /// Re-verify the escrow handover compatibility proof or omit optional handover (`"reverify_handover_proof_or_omit_handover"`, wire code `4_u8`).
    ReverifyHandoverProofOrOmitHandover,
    /// Complete sidecar coverage across every live parameter set without re-encrypting existing ciphertexts (`"complete_live_set_sidecar_coverage"`, wire code `5_u8`).
    CompleteLiveSetSidecarCoverage,
    /// Verify post-genesis replacement delivery or zero live entitlements before retirement (`"verify_replacement_or_zero_entitlement_retirement"`, wire code `6_u8`).
    VerifyReplacementOrZeroEntitlementRetirement,
    /// Resolve the upstream operational dependency before retrying with the recovered inputs (`"retry_after_resolving_dependency"`, wire code `7_u8`).
    RetryAfterResolvingDependency,
    /// Reconcile the in-flight execution by idempotency key after lease expiry (`"reconcile_in_flight_claim"`, wire code `8_u8`).
    ReconcileInFlightClaim,
    /// Inspect the recorded data-only settled outcome and replan with a fresh execution key (`"inspect_settled_outcome_and_replan"`, wire code `9_u8`).
    InspectSettledOutcomeAndReplan,
    /// Consume the already-delivered single-use settled output rather than re-running (`"use_existing_settled_output"`, wire code `10_u8`).
    UseExistingSettledOutput,
}

/// Two-arm boundary admission return alias for [`ClaimStageRecoveryAction`].
pub type ClaimStageRecoveryActionAdmissionReturn =
    Result<ClaimStageRecoveryAction, ClaimStageErrorIdentifierError>;

/// Narrowed pre-effect subset of [`ClaimStageRecoveryAction`] preserving derived [`Ord`] agreement with [`ClaimStageRecoveryAction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStagePreEffectRecoveryAction {
    /// Correct plan wiring, selected identifier, or product receipt form (`"fix_plan_or_receipt_form"`, wire code `1_u8`).
    FixPlanOrReceiptForm,
    /// Obtain a fresh `CT-CLAIM-VOUCHER-V1` attestation with a fresh `VoucherNonce` (`"request_fresh_claim_voucher"`, wire code `2_u8`).
    RequestFreshClaimVoucher,
    /// Verify the claimant `ML-DSA-87` anchor commitment and claimant parameter-set digest (`"verify_claimant_anchor_and_parameter_set"`, wire code `3_u8`).
    VerifyClaimantAnchorAndParameterSet,
    /// Re-verify the escrow handover compatibility proof or omit optional handover (`"reverify_handover_proof_or_omit_handover"`, wire code `4_u8`).
    ReverifyHandoverProofOrOmitHandover,
    /// Complete sidecar coverage across every live parameter set (`"complete_live_set_sidecar_coverage"`, wire code `5_u8`).
    CompleteLiveSetSidecarCoverage,
    /// Verify replacement delivery or zero live entitlements before retirement (`"verify_replacement_or_zero_entitlement_retirement"`, wire code `6_u8`).
    VerifyReplacementOrZeroEntitlementRetirement,
    /// Resolve the upstream operational dependency before retrying (`"retry_after_resolving_dependency"`, wire code `7_u8`).
    RetryAfterResolvingDependency,
}

/// Two-arm boundary admission return alias for [`ClaimStagePreEffectRecoveryAction`].
pub type ClaimStagePreEffectRecoveryActionAdmissionReturn =
    Result<ClaimStagePreEffectRecoveryAction, ClaimStageErrorIdentifierError>;

/// Narrowed settled-post-effect subset of [`ClaimStageRecoveryAction`] preserving derived [`Ord`] agreement with [`ClaimStageRecoveryAction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageSettledRecoveryAction {
    /// Verify the claimant `ML-DSA-87` anchor commitment and claimant parameter-set digest (`"verify_claimant_anchor_and_parameter_set"`, wire code `1_u8`).
    VerifyClaimantAnchorAndParameterSet,
    /// Complete sidecar coverage across every live parameter set (`"complete_live_set_sidecar_coverage"`, wire code `2_u8`).
    CompleteLiveSetSidecarCoverage,
    /// Verify replacement delivery or zero live entitlements before retirement (`"verify_replacement_or_zero_entitlement_retirement"`, wire code `3_u8`).
    VerifyReplacementOrZeroEntitlementRetirement,
    /// Inspect the recorded data-only settled outcome and replan (`"inspect_settled_outcome_and_replan"`, wire code `4_u8`).
    InspectSettledOutcomeAndReplan,
    /// Consume the already-delivered single-use settled output (`"use_existing_settled_output"`, wire code `5_u8`).
    UseExistingSettledOutput,
}

/// Two-arm boundary admission return alias for [`ClaimStageSettledRecoveryAction`].
pub type ClaimStageSettledRecoveryActionAdmissionReturn =
    Result<ClaimStageSettledRecoveryAction, ClaimStageErrorIdentifierError>;

/// Closed discriminator identifying the arm of [`ClaimStageRefusalDetail`] without inspecting `Debug` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageRefusalDetailKind {
    /// Receipt form mismatch on a declared slot (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Unselected claim-stage member identifier (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Replayed data-only settled failure outcome (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Live idempotency lease conflict (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Idempotency key reused with a differing input fingerprint (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Single-use settled output was already claimed once (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return alias for [`ClaimStageRefusalDetailKind`].
pub type ClaimStageRefusalDetailKindAdmissionReturn =
    Result<ClaimStageRefusalDetailKind, ClaimStageErrorIdentifierError>;

/// Closed union of declared input and output slots from [`crate::declaration`] so receipt refusals name exact slots without free-form strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageSlot {
    /// Declared claim-stage input slot.
    Input(ClaimStageInputSlot),
    /// Declared claim-stage output slot.
    Output(ClaimStageOutputSlot),
}

/// Closed concrete-independent family-level refusal detail carrying zero concrete variants, zero stored error objects, and zero raw secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageRefusalDetail {
    /// Product receipt or form descriptor mismatch on a declared input or output slot.
    ReceiptFormRefusal {
        /// Claim-stage operation whose receipt check failed.
        operation: ClaimStageOperation,
        /// Exact declared input or output slot failing form conformance.
        expected_slot: ClaimStageSlot,
    },
    /// Call addressed a claim-stage identifier absent from the active plan selection.
    UnselectedIdentifier {
        /// Unselected claim-stage member identifier.
        identifier: ClaimStageIdentifier,
    },
    /// Replayed execution encountered a previously settled data-only failure record.
    ReplayedFailure {
        /// Narrowed lease-fenced data-only observed settlement record.
        outcome: ObservedSettlementOutcome,
    },
    /// Execution encountered an active live lease held by another worker.
    LiveLeaseConflict,
    /// Execution idempotency key collided with a differing input fingerprint.
    KeyPayloadMismatch,
    /// Claim-once single-use settled output was already delivered and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Narrowed closed pre-effect refusal detail admitted by [`super::ClaimStageError::pre_effect_refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStagePreEffectRefusalDetail {
    /// Product receipt or form descriptor mismatch on a declared slot (`ValueRefusal`).
    ReceiptFormRefusal {
        /// Claim-stage operation whose receipt check failed.
        operation: ClaimStageOperation,
        /// Exact declared input or output slot failing form conformance.
        expected_slot: ClaimStageSlot,
    },
    /// Call addressed an unselected claim-stage member identifier (`ValueRefusal`).
    UnselectedIdentifier {
        /// Unselected claim-stage member identifier.
        identifier: ClaimStageIdentifier,
    },
    /// Idempotency key collided with a differing input fingerprint (`ValueRefusal`).
    KeyPayloadMismatch,
    /// Pre-custody live lease conflict returning caller's unconsumed `Fresh` single-use inputs by move (`PreEffectFailure`).
    LiveLeaseConflictBeforeCustody,
}

/// Narrowed closed settled or in-flight refusal detail admitted by [`super::ClaimStageError::settled_or_in_flight_refusal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageSettledOrInFlightRefusalDetail {
    /// Replayed execution observed a prior settled data-only failure outcome (`SettledPostEffectFailure`).
    ReplayedFailure {
        /// Narrowed lease-fenced data-only observed settlement record.
        outcome: ObservedSettlementOutcome,
    },
    /// Claim-once single-use settled output was already claimed (`SettledPostEffectFailure`).
    AlreadyClaimedSingleUseOutput,
    /// In-flight live lease conflict during key-only `ResumeByKey` or reconciliation (`AmbiguousInFlightFailure`).
    LiveLeaseConflictInFlight,
}

/// Narrowed closed post-effect member failure outcome admitted by [`super::ClaimStageError::from_post_effect_member_source`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStagePostEffectMemberOutcome {
    /// Member failure observed after settlement with a narrowed settled recovery action.
    SettledPostEffect {
        /// Narrowed safe recovery action consistent with a settled failure.
        recovery_action: ClaimStageSettledRecoveryAction,
    },
    /// Member failure while an irreversible effect remains ambiguous in flight (fixing `ReconcileInFlightClaim`).
    AmbiguousInFlight,
}

/// Secret-free boundary admission error returned by `try_from_name` (`TryFrom<&str>`) and `try_from_wire_code` (`TryFrom<u8>`) across all closed identifier enums in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStageErrorIdentifierError {
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedName {
        /// Closed identifier domain rejecting `unrecognized_name`.
        domain: ClaimStageErrorDomain,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or matched no variant in `domain`.
    InvalidWireCode {
        /// Closed identifier domain rejecting `wire_code`.
        domain: ClaimStageErrorDomain,
        /// Rejected boundary wire code.
        wire_code: u8,
    },
}
