//! Closed-set error identifiers, narrowed disposition subsets, family-level refusal detail, and identifier admission error for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot,
};

pub use super::interface_error::{
    AlreadyClaimedSingleUseOutputErrorParams, AmbiguousInFlightMemberErrorParams,
    DeliveryStageError, DeliveryStageRecoveredInputForms, DeliveryStageRecoveredInputs,
    DeliveryStageRecoveredInputsParams, EntitlementScopeGrantRefusalErrorParams,
    KeyPayloadMismatchErrorParams, LiveLeaseConflictErrorParams, PreEffectMemberErrorParams,
    ReceiptFormRefusalErrorParams, ReplayedFailureErrorParams, SettledPostEffectMemberErrorParams,
    UnselectedIdentifierErrorParams,
};

/// Closed identifier domain typing unknown-spelling and invalid-wire-code refusals in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageErrorDomain {
    /// Domain of [`DeliveryStageErrorDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`DeliveryStageDisposition`] (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Domain of [`DeliveryStageCapabilityIdentifier`] (`"capability"`, wire code `3_u8`).
    Capability,
    /// Domain of [`DeliveryStageRecoveryAction`] (`"recovery_action"`, wire code `4_u8`).
    RecoveryAction,
    /// Domain of [`DeliveryStageRefusalKind`] (`"refusal_kind"`, wire code `5_u8`).
    RefusalKind,
}

/// Two-arm boundary admission return type for [`DeliveryStageErrorDomain`].
pub type DeliveryStageErrorDomainAdmissionReturn =
    Result<DeliveryStageErrorDomain, DeliveryStageErrorIdentifierError>;

/// Closed concrete-independent failure disposition for `delivery-stage-port` (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-DISPOSITION-PROJECTIONS, BRANCH-DISPOSITION-PHASE-NARROWING, BRANCH-DISPOSITION-SUBSET-WIDENING
/// // Contract: DeliveryStageDisposition orders canonically, round-trips spellings and nonzero wire codes, refuses unknown names and 0_u8, projects recovery/reconciliation flags, and narrows losslessly through into_phase().
/// // Arrange: DeliveryStageDisposition::ALL alongside an unknown spelling and reserved wire code 0_u8.
/// // Act: check ascending Ord, query name, wire_code, try_from_name, try_from_wire_code, projections, and into_phase round-trip.
/// // Assert: ALL is strictly ascending under Ord, all spellings and wire codes round-trip, unknown name returns UnrecognizedName, 0_u8 returns InvalidWireCode, narrowed phases widen back identically, ValueRefusal admits pre-effect recovery, and AmbiguousInFlightFailure requires reconciliation.
/// use delivery_stage_port::error::{
///     DeliveryStageDisposition, DeliveryStageDispositionPhase, DeliveryStageErrorDomain,
///     DeliveryStageErrorIdentifierError,
/// };
///
/// // Arrange
/// let all = DeliveryStageDisposition::ALL;
///
/// // Act
/// let is_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let names = all.map(DeliveryStageDisposition::name);
/// let admitted = names.map(DeliveryStageDisposition::try_from_name);
/// let unknown_name_refusal = DeliveryStageDisposition::try_from_name("unknown_disposition");
/// let codes = all.map(DeliveryStageDisposition::wire_code);
/// let admitted_codes = codes.map(DeliveryStageDisposition::try_from_wire_code);
/// let zero_refusal = DeliveryStageDisposition::try_from_wire_code(0_u8);
/// let widened = all.map(|d| match d.into_phase() {
///     DeliveryStageDispositionPhase::PreEffect(pre) => pre.into_disposition(),
///     DeliveryStageDispositionPhase::PostCustody(post) => post.into_disposition(),
/// });
/// let value_admits_recovery =
///     DeliveryStageDisposition::ValueRefusal.admits_pre_effect_single_use_recovery();
/// let ambiguous_requires_reconciliation =
///     DeliveryStageDisposition::AmbiguousInFlightFailure.requires_reconciliation();
///
/// // Assert
/// assert!(is_ascending);
/// assert_eq!(admitted, all.map(Ok));
/// assert_eq!(
///     unknown_name_refusal,
///     Err(DeliveryStageErrorIdentifierError::UnrecognizedName {
///         domain: DeliveryStageErrorDomain::Disposition,
///         unrecognized_name: String::from("unknown_disposition"),
///     })
/// );
/// assert_eq!(codes, [1, 2, 3, 4]);
/// assert_eq!(admitted_codes, all.map(Ok));
/// assert_eq!(
///     zero_refusal,
///     Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
///         domain: DeliveryStageErrorDomain::Disposition,
///         wire_code: 0_u8,
///     })
/// );
/// assert_eq!(widened, all);
/// assert!(value_admits_recovery);
/// assert!(ambiguous_requires_reconciliation);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageDisposition {
    /// Payload, receipt, scope, or policy refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to an irreversible effect entering durable custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an irreversible delivery effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible delivery effect is in flight under lease custody (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`DeliveryStageDisposition`].
pub type DeliveryStageDispositionAdmissionReturn =
    Result<DeliveryStageDisposition, DeliveryStageErrorIdentifierError>;

/// Narrowed pre-effect subset of [`DeliveryStageDisposition`] admitting move-only single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectDeliveryDisposition {
    /// Payload, receipt, scope, or policy refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to an irreversible effect entering durable custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
}

/// Narrowed post-custody subset of [`DeliveryStageDisposition`] forbidding move-only single-use input recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyDeliveryDisposition {
    /// Observed failure after an irreversible delivery effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffect,
    /// Failure while an irreversible delivery effect is in flight under lease custody (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlight,
}

/// Narrowed replayed-failure subset of [`DeliveryStageDisposition`] admissible on settled failure replays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReplayedFailureDisposition {
    /// Replayed pre-effect refusal settled without irreversible effect (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Replayed post-effect failure settled after irreversible effect observation (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
}

/// Closed consuming phase narrowing returned by [`DeliveryStageDisposition::into_phase`] via one exhaustive `match`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageDispositionPhase {
    /// Pre-effect disposition admitting move-only single-use input recovery.
    PreEffect(PreEffectDeliveryDisposition),
    /// Post-custody disposition forbidding move-only single-use input recovery.
    PostCustody(PostCustodyDeliveryDisposition),
}

/// Closed `XA-04` identifier naming the failed delivery-stage capability on every [`DeliveryStageError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageCapabilityIdentifier {
    /// Selecting or dispatching the delivery-stage member (`"stage_dispatch"`, wire code `1_u8`).
    StageDispatch,
    /// Validating delivery receipt forms or scope acceptance ahead of decode (`"receipt_acceptance"`, wire code `2_u8`).
    ReceiptAcceptance,
    /// Credential-KEM `issue` / `reissue` capability family (`"credential_kem"`, wire code `3_u8`).
    CredentialKem,
    /// Recipient credential-envelope wrap/unwrap capability family (`"recipient_envelope"`, wire code `4_u8`).
    RecipientEnvelope,
    /// Verifiable-delivery proof prover/verifier capability family (`"delivery_proof"`, wire code `5_u8`).
    DeliveryProof,
    /// On-chain ledger settlement and archive query family (`"ledger_chain"`, wire code `6_u8`).
    LedgerChain,
    /// Priced `CAIP-19` payment lock/settlement family (`"payment_settlement"`, wire code `7_u8`).
    PaymentSettlement,
    /// Signed account-intent submission family (`"intent_submission"`, wire code `8_u8`).
    IntentSubmission,
    /// Envelope storage and archive custody family (`"envelope_custody"`, wire code `9_u8`).
    EnvelopeCustody,
    /// Durable idempotency-store lease and single-use custody family (`"idempotency_custody"`, wire code `10_u8`).
    IdempotencyCustody,
}

/// Two-arm boundary admission return type for [`DeliveryStageCapabilityIdentifier`].
pub type DeliveryStageCapabilityIdentifierAdmissionReturn =
    Result<DeliveryStageCapabilityIdentifier, DeliveryStageErrorIdentifierError>;

/// Closed `XA-04` identifier naming safe, non-bypass operator or caller recovery actions across delivery surfaces (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageRecoveryAction {
    /// Align input slot descriptors with the declared accepted delivery form and retry (`"align_accepted_form_and_retry"`, wire code `1_u8`).
    AlignAcceptedFormAndRetry,
    /// Use an issuer-mint workflow or an asset-scoped compatibility suite for holder-assisted grants (`"use_issuer_mint_or_asset_scope_suite"`, wire code `2_u8`).
    UseIssuerMintOrAssetScopeSuite,
    /// Select a declared delivery-stage member wired into the composition root (`"select_declared_stage_member"`, wire code `3_u8`).
    SelectDeclaredStageMember,
    /// Retry after the active lease expires or reconcile the lapsed lease (`"retry_after_lease_expiry_or_reconcile"`, wire code `4_u8`).
    RetryAfterLeaseExpiryOrReconcile,
    /// Issue a fresh stage idempotency key for distinct input payloads (`"issue_fresh_idempotency_key"`, wire code `5_u8`).
    IssueFreshIdempotencyKey,
    /// Inspect the recorded settled outcome without replaying the irreversible delivery (`"inspect_settled_outcome_without_replay"`, wire code `6_u8`).
    InspectSettledOutcomeWithoutReplay,
    /// Reconcile the in-flight lease against external chain or custody state (`"reconcile_in_flight_lease"`, wire code `7_u8`).
    ReconcileInFlightLease,
    /// Verify recipient envelope keys, proof-of-possession, and delivery statement bindings (`"verify_recipient_keys_and_statement"`, wire code `8_u8`).
    VerifyRecipientKeysAndStatement,
    /// Recover the delivered credential envelope from the chain archive (`"recover_envelope_from_chain_archive"`, wire code `9_u8`).
    RecoverEnvelopeFromChainArchive,
    /// Verify the publisher claim voucher and parameter-set lineage state (`"verify_claim_voucher_and_lineage_state"`, wire code `10_u8`).
    VerifyClaimVoucherAndLineageState,
}

/// Two-arm boundary admission return type for [`DeliveryStageRecoveryAction`].
pub type DeliveryStageRecoveryActionAdmissionReturn =
    Result<DeliveryStageRecoveryAction, DeliveryStageErrorIdentifierError>;

/// Closed parameterless refusal-kind projection for structured `(disposition, refusal_kind)` caller diagnostics (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageRefusalKind {
    /// Input slot or operation form descriptor refused by receipt acceptance (`"receipt_form"`, wire code `1_u8`).
    ReceiptForm,
    /// Holder-assisted grant refused on an entitlement-scoped credential form (`"entitlement_scope_grant"`, wire code `2_u8`).
    EntitlementScopeGrant,
    /// Requested delivery-stage member identifier absent from wired dependencies (`"unselected_identifier"`, wire code `3_u8`).
    UnselectedIdentifier,
    /// Retry of an already-settled failed stage key (`"replayed_failure"`, wire code `4_u8`).
    ReplayedFailure,
    /// Active non-lapsed lease conflict held by another caller (`"live_lease_conflict"`, wire code `5_u8`).
    LiveLeaseConflict,
    /// Reused stage idempotency key with mismatched input fingerprint (`"key_payload_mismatch"`, wire code `6_u8`).
    KeyPayloadMismatch,
    /// Claim-once single-use output slot already delivered by move (`"already_claimed_single_use_output"`, wire code `7_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`DeliveryStageRefusalKind`].
pub type DeliveryStageRefusalKindAdmissionReturn =
    Result<DeliveryStageRefusalKind, DeliveryStageErrorIdentifierError>;

/// Closed family-level refusal detail carrying zero raw secret bytes and zero concrete-specific variants (`CD-01` to `CD-06`, `CD-08`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageRefusalDetail {
    /// Input slot or operation form descriptor refused ahead of decode and single-use consumption (`CD-01` to `CD-06`).
    ReceiptFormRefusal {
        /// Delivery operation kind whose receipt was refused.
        operation_kind: DeliveryStageOperationKind,
        /// Named input slot expected to satisfy the declared form.
        expected_slot: DeliveryStageInputSlot,
        /// Rejected delivery form descriptor, if a specific form was presented.
        rejected_form: Option<DeliveryStageFormDescriptor>,
    },
    /// Holder-assisted grant authorship refused because `credential_form` carries `IdentityScope::Entitlement` rather than `IdentityScope::Asset` (`CD-08`).
    HolderAssistedGrantEntitlementScopeRefusal {
        /// Entitlement-scoped [`CredentialForm`] refused for holder-assisted grant authorship.
        credential_form: CredentialForm,
    },
    /// Call requested a [`DeliveryStageIdentifier`] absent from `DeliveryStageCallDeps`.
    UnselectedIdentifier {
        /// Closed member identifier not present in wired stage call dependencies.
        identifier: DeliveryStageIdentifier,
    },
    /// Retry of an already-settled failed stage key carrying narrowed data-only [`ObservedSettlementOutcome`].
    ReplayedFailure {
        /// Strictly data-only settled failure outcome record carrying zero error objects or single-use wrappers.
        outcome: ObservedSettlementOutcome,
    },
    /// Active non-lapsed `FencingToken` lease held by another caller ahead of this attempt taking custody.
    LiveLeaseConflict,
    /// Reused `ExecutionStageIdempotencyKey` whose `InputFingerprint` disagrees with the stored attempt ahead of effect custody.
    KeyPayloadMismatch,
    /// Retry of a committed delivery stage whose claim-once single-use output slot was already delivered by move (`CD-06`).
    AlreadyClaimedSingleUseOutput {
        /// Single-use output slot already claimed by an earlier caller.
        output_slot: DeliveryStageOutputSlot,
    },
}

/// Secret-free boundary admission error for unknown spellings and invalid wire codes on closed error identifiers in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageErrorIdentifierError {
    /// Boundary text matched no declared canonical spelling for `domain`.
    UnrecognizedName {
        /// Closed identifier domain whose spelling admission failed.
        domain: DeliveryStageErrorDomain,
        /// Unrecognized boundary text presented for admission.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or outside the declared nonzero range for `domain`.
    InvalidWireCode {
        /// Closed identifier domain whose wire-code admission failed.
        domain: DeliveryStageErrorDomain,
        /// Invalid wire code presented for admission.
        wire_code: u8,
    },
}
