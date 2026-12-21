//! Boxed `< 128`-byte reconciliation error hierarchy, codec/retry/record-violation sub-errors, settled/unresolved failure structs, and single-use recovery split for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, IdempotencyPrimitiveError,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperError,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::merkle_commitment::{CtMerkle512Root, MerkleCommitmentError};

use crate::acceptance::CasCompositionRefusal;
use crate::declaration::{
    CasDeclarationError, CasIdentifier, CasInputSlotForms, CasOperationKind, CasOutputSlotForms,
    CasReadOnlyOperationKind,
};
use crate::error::{CasError, CasTicketEligibleRefusalDetail};
use crate::port::CasPortValidationError;

use super::interface_identifiers::CasReconcileExecutionPath;

/// Secret-free uniquely owned codec error returned by [`super::CasOutcomeSlotFrame::try_new`] and [`super::CasObservedFactFrame::try_new`].
pub(super) type InternalCodecReturn<T> = Result<T, CasReconcileOutcomeCodecError>;

/// Secret-free uniquely owned codec error returned by [`super::CasOutcomeSlotFrame::try_new`] and [`super::CasObservedFactFrame::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasReconcileOutcomeCodecError {
    /// Side-effect-free read-only CAS operation cannot be persisted in a durable settlement outcome record.
    ReadOnlyOperationNotPersistable {
        /// Rejected read-only CAS operation kind.
        operation: CasReadOnlyOperationKind,
    },
    /// Persisted outcome-slot or observed-fact byte slice was empty.
    EmptyOutcomeSlotPayload,
    /// Persisted outcome-slot or observed-fact byte slice exceeded the bounded pre-parse ceiling.
    OutcomeSlotPayloadExceedsMaximum {
        /// Actual byte length encountered.
        actual_bytes: usize,
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
    },
    /// Leading additive encoding-version wire tag was zero or unrecognized.
    UnsupportedOutcomeEncodingVersion {
        /// Rejected version wire-code byte.
        unsupported_wire_code: u8,
    },
    /// Encoded frame terminated before supplying a required header or field.
    TruncatedOutcomeFrame,
    /// Encoded frame contained unparsed trailing bytes beyond the decoded payload.
    TrailingOutcomeBytes {
        /// Number of unconsumed trailing bytes.
        remaining_bytes: usize,
    },
    /// Encoded boolean flag byte was neither `0_u8` nor `1_u8`.
    InvalidBooleanFlag {
        /// Rejected non-boolean byte.
        raw_byte: u8,
    },
    /// Decoded CAS operation kind disagreed with the stage's expected mutating operation.
    OperationMismatch {
        /// Expected mutating CAS operation kind.
        expected_operation: CasOperationKind,
        /// Operation kind decoded from the frame header.
        decoded_operation: CasOperationKind,
    },
    /// Observed-fact frame for rootless `EnforceQuotaEviction` asserted `has_target_root == 1_u8`.
    UnexpectedTargetRootOnRootlessOperation,
    /// `PinProject` or `UnpinProject` `resolving_projects` count exceeded [`super::MAX_CAS_RECONCILE_PINNED_PROJECTS`].
    PinnedProjectCountExceedsMaximum {
        /// Actual live-project pin count.
        actual_count: usize,
        /// Inclusive maximum admitted live-project pin count.
        max_count: usize,
    },
    /// Decoded `resolving_projects` sequence contained duplicate or non-ascending `CasProjectPinId` entries.
    NonCanonicalPinnedProjectOrder,
    /// Decoded `eviction_warnings` count exceeded `MAX_CAS_EVICTION_WARNING_RECORDS`.
    EvictionWarningCountExceedsMaximum {
        /// Actual eviction warning count.
        actual_count: usize,
        /// Inclusive maximum admitted eviction warning count.
        max_count: usize,
    },
    /// Boxed upstream [`CasDeclarationError`] carried unchanged.
    Declaration(Box<CasDeclarationError>),
    /// Boxed upstream [`CasPortValidationError`] carried unchanged.
    PortValidation(Box<CasPortValidationError>),
    /// Boxed upstream [`IdempotencyPrimitiveError`] carried unchanged.
    IdempotencyPrimitive(Box<IdempotencyPrimitiveError>),
    /// Boxed upstream [`MerkleCommitmentError`] carried unchanged.
    MerkleCommitment(Box<MerkleCommitmentError>),
}

/// Secret-free pre-store refusal explaining why `RerunOnUnknownKey` input or rootless `expected_target_root` was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasReconcileRetryInputRefusal {
    /// Supplied `RerunOnUnknownKey` operation input disagreed with `params.cas_plan_params.operation`.
    OperationMismatch {
        /// Expected CAS operation kind from stage plan parameters.
        expected_operation: CasOperationKind,
        /// Actual CAS operation kind carried by the retry input.
        actual_operation: CasOperationKind,
    },
    /// Supplied retry input or unexpected rootless target root failed pre-decode receipt validation.
    PreDecodeRefusal(Box<CasTicketEligibleRefusalDetail>),
    /// Projected slot forms from `RerunOnUnknownKey` disagreed with `payload.input_forms`.
    SlotFormsMismatch {
        /// Declared `payload.input_forms`.
        declared_forms: Box<CasInputSlotForms>,
        /// Slot forms projected from `RerunOnUnknownKey` retaining `single_use_ticket_form`.
        projected_forms: Box<CasInputSlotForms>,
    },
    /// Decoding `target_root` on `RerunOnUnknownKey` failed canonical `MerkleRootProduct::decode_receipt`.
    TargetRootDecode(Box<MerkleCommitmentError>),
    /// Decoded `target_root` on `RerunOnUnknownKey` disagreed with `payload.expected_target_root`.
    TargetRootMismatch {
        /// Expected `CT-MERKLE-512-4K-V1` target root declared on the payload.
        expected_root: Box<CtMerkle512Root>,
        /// Actual `CT-MERKLE-512-4K-V1` target root decoded from the retry input.
        actual_root: Box<CtMerkle512Root>,
    },
}

/// Secret-free invariant violation detected on a reclaimed in-flight lease or settled replay record from the idempotency store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasReconcileRecordViolation {
    /// Store returned a stage record whose `StageIdempotencyKey` disagreed with `payload.stage_key`.
    StageKeyMismatch {
        /// Expected stage idempotency key.
        expected_key: Box<StageIdempotencyKey>,
        /// Actual stage idempotency key returned by the store.
        actual_key: Box<StageIdempotencyKey>,
    },
    /// Store granted an active `FencingToken` that did not strictly advance past `previous_lapsed_token`, or replayed an output whose token disagreed with the record.
    NonMonotonicFencingGrant {
        /// Prior lapsed or mismatched fencing token.
        previous_lapsed_token: FencingToken,
        /// Authoritative active or record fencing token.
        active_fencing_token: FencingToken,
    },
    /// Recorded deduplication identity or replayed output root violated `CT-MERKLE-512-4K-V1` scheme or target-root agreement.
    DeduplicationSchemeOrRootMismatch {
        /// Optional expected `CT-MERKLE-512-4K-V1` target root.
        expected_root: Option<Box<CtMerkle512Root>>,
    },
    /// Rootless `EnforceQuotaEviction` reclaimed a lease carrying an unexpected `ServiceDeduplicationIdentity`.
    UnexpectedDeduplicationOnRootlessOperation,
    /// Reclaimed custody slot count disagreed with whether `payload.input_forms.single_use_ticket_form` was declared.
    CustodySlotCountMismatch {
        /// Expected custody slot count (`0` or `1`).
        expected_count: usize,
        /// Actual custody slot count reconstructed by the store.
        actual_count: usize,
    },
    /// Reclaimed custody slot carried a non-`RawWrapper` protocol product.
    NonRawWrapperCustodyProduct {
        /// Rejected non-`RawWrapper` custody slot form descriptor.
        actual_form: Box<SingleUseCustodySlotForm>,
    },
    /// Reclaimed `RawWrapper` custody slot carried a `Secret` payload forbidden in plaintext CAS (`PR-04`).
    SecretCustodyForbiddenInPlaintextCas {
        /// Rejected secret form descriptor without exposing raw secret bytes.
        secret_form: SecretFormDescriptor,
    },
    /// Reclaimed `RawWrapper` custody slot form descriptor disagreed with `payload.input_forms.single_use_ticket_form`.
    CustodyTicketFormMismatch {
        /// Expected public single-use form descriptor.
        expected_form: Box<SingleUseFormDescriptor>,
        /// Actual reconstructed single-use form descriptor.
        actual_form: Box<SingleUseFormDescriptor>,
    },
    /// Reclaimed `RawWrapper` failed borrow-only `SingleUseWrapper::inspect_for_receipt`.
    CustodyTicketInspection(SingleUseWrapperError),
    /// Settled replay record carried a `SettlementOutcomeRecordVersion` disagreeing with `cas_member.declaration.outcome_record_version()`.
    OutcomeRecordVersionMismatch {
        /// Expected settlement outcome record version.
        expected_version: SettlementOutcomeRecordVersion,
        /// Actual settlement outcome record version on the replayed record.
        actual_version: SettlementOutcomeRecordVersion,
    },
    /// Settled replay record violated the single `CAS_RECONCILE_OUTCOME_SLOT_INDEX` `PublicMultiUse` slot layout or expected output slot forms.
    OutcomeSlotLayoutInvalid {
        /// Observed settled output slot count (`0` on `ObservedSettlement`).
        slot_count: usize,
    },
    /// Settled replay outcome-slot bytes failed canonical [`super::CasOutcomeSlotFrame::try_new`] decoding.
    SettledReplayDecode(Box<CasReconcileOutcomeCodecError>),
}

/// Move-only settled CAS failure record carrying the definitive `CasError` (with opaque member source preserved and inner ticket stripped) alongside any single-use ticket released once by move on `NoEffectObserved`.
pub struct CasReconcileSettledFailure {
    /// Narrowed execution stage idempotency key that settled as an observed service failure.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Authoritative fencing token under which the observed failure settled.
    pub active_fencing_token: FencingToken,
    /// Recorded data-only [`ObservedSettlementFactKind`] (`NoEffectObserved` or `RevertedOnServiceState`).
    pub observed_fact_kind: ObservedSettlementFactKind,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Definitive `CasError` preserving `disposition`, `operation`, and opaque `CasMemberErrorSource` with `None` residual inner ticket.
    pub cas_error: CasError,
    /// Single authoritative `Option<SingleUseWrapper>` released once by move from `SettleStageOutcome` on `NoEffectObserved` (`None` on `RevertedOnServiceState`).
    pub released_single_use_ticket: Option<SingleUseWrapper>,
}

/// Move-only cause explaining why a reclaimed CAS stage lease remained unsettled in flight.
pub enum CasReconcileUnresolvedCause {
    /// `ICasPort::invoke` returned a pre-effect, live-lease, or ambiguous in-flight `CasError` (inner transient ticket stripped; durable store custody remains authoritative).
    CasExecution(Box<CasError>),
    /// `ICasPort::invoke` emitted a `CasOutput` whose operation kind disagreed with `params.cas_plan_params.operation`.
    EmittedOperationMismatch {
        /// Expected mutating CAS operation kind.
        expected_operation: CasOperationKind,
        /// Actual operation kind emitted by the CAS port.
        actual_operation: CasOperationKind,
    },
    /// `ICasPort::invoke` emitted a `CasOutput` whose projected slot forms disagreed with `accept_cas_forms`'s expected output slot forms.
    EmittedOutputSlotFormsMismatch {
        /// Expected output slot forms computed by `accept_cas_forms`.
        expected_forms: Box<CasOutputSlotForms>,
        /// Actual output slot forms projected from the emitted `CasOutput`.
        actual_forms: Box<CasOutputSlotForms>,
    },
    /// `ICasPort::invoke` emitted a `CasOutput` whose `settled_fencing_token()` disagreed with `Some(active_fencing_token)`.
    SettledFencingTokenMismatch {
        /// Authoritative active fencing token held by reconciliation.
        expected_token: FencingToken,
        /// Actual optional fencing token reported on the emitted `CasOutput`.
        actual_token: Option<FencingToken>,
    },
    /// `CommitArtifact` under `CasFinalityMode::Resumable` emitted `ProvisionalAwaitingFinalizer` instead of `ServeableFinalized` (`PR-04`).
    ResumableCommitRemainsProvisional,
    /// Emitted `CasOutput`'s verified `CT-MERKLE-512-4K-V1` root disagreed with the expected or recorded target root (`PR-04`).
    EmittedRootMismatch {
        /// Expected or recorded `CT-MERKLE-512-4K-V1` target root.
        expected_root: Box<CtMerkle512Root>,
        /// Actual `CT-MERKLE-512-4K-V1` root reported on the emitted `CasOutput`.
        actual_root: Box<CtMerkle512Root>,
    },
    /// Emitted `CasOutput` failed `CasOutput::validate_receipt()` (`PR-04`, `PR-05`).
    EmittedReceiptValidation(Box<CasPortValidationError>),
    /// Encoding the validated `CasOutput` into `CasOutcomeSlotFrame` failed.
    OutcomeEncoding(Box<CasReconcileOutcomeCodecError>),
    /// Assembling `IdempotencyOutcomeRecord` failed store-declaration validation.
    OutcomeRecordBuild(Box<IdempotencyStoreDeclarationError>),
    /// Assembling `SettledOutputSlot`, `ObservedServiceSettlement`, or `SettlementOutcomeEnvelope` failed primitive validation.
    OutcomeEnvelopeBuild(Box<IdempotencyPrimitiveError>),
    /// `call_idempotency_store` (`SettleStageOutcome`) returned a family or opaque store member error.
    SettlementStoreCall(Box<IdempotencyStoreError>),
    /// `call_idempotency_store` (`SettleStageOutcome`) returned an unexpected `IdempotencyStoreOutput` arm.
    SettlementUnexpectedStoreArm {
        /// Unexpected store operation kind returned instead of `SettleStageOutcome`.
        actual_operation: IdempotencyStoreOperationKind,
    },
}

/// Move-only unsettled in-flight failure record carrying stage key, active fencing token, execution path, and unresolved cause.
pub struct CasReconcileUnresolvedFailure {
    /// Narrowed execution stage idempotency key that remained unsettled in flight.
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Authoritative fencing token held during the unsettled attempt.
    pub active_fencing_token: FencingToken,
    /// Whether the unsettled attempt executed via `DirectResume` or `ReranAfterUnknownKey`.
    pub execution_path: CasReconcileExecutionPath,
    /// Underlying execution, conformance, framing, or store-settlement cause.
    pub cause: CasReconcileUnresolvedCause,
}

/// Primary boxed `< 128`-byte move-only error returned by [`super::reconcile_cas`] preserving opaque CAS and store member sources and `NoEffectObserved` single-use ticket recovery (`XA-03`, `PR-04`, `PR-05`).
pub enum CasReconcileError {
    /// Requested `CasIdentifier` was unregistered or miskeyed in `deps.cas_members`.
    UnselectedCasMember {
        /// Unselected CAS member identifier.
        identifier: CasIdentifier,
    },
    /// Requested `IdempotencyStoreIdentifier` was unregistered or miskeyed in `deps.store_call_deps.members`.
    UnselectedStoreMember {
        /// Unselected idempotency-store member identifier.
        identifier: IdempotencyStoreIdentifier,
    },
    /// Caller supplied a zero `observed_at_unix_millis` timestamp below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroObservationTimestamp,
    /// Caller supplied an `IdempotencyScopeKind::SagaRun` key instead of a narrowed execution stage key.
    SagaRunScopeRejected,
    /// Caller requested reconciliation for a side-effect-free read-only CAS operation (`ServeHit` or `InspectCachePolicy`).
    ReadOnlyOperationRejected {
        /// Rejected read-only CAS operation kind.
        operation: CasReadOnlyOperationKind,
    },
    /// Pre-store `accept_cas_forms` refused the CAS stage plan, policy guarantees, finality, or input slot forms.
    CasAcceptance(Box<CasCompositionRefusal>),
    /// Holder `store_plan_params` lacked `StageLeasesAndOutcomes` table or `ResumeStageByKey` / `SettleStageOutcome` operation authority.
    StoreHolderPermissionMissing {
        /// First missing required store operation kind.
        missing_operation: IdempotencyStoreOperationKind,
    },
    /// Selected store member did not support `cas_member.declaration.outcome_record_version()`.
    UnsupportedStoreRecordVersion {
        /// Required settlement outcome record version unsupported by the store member.
        required_version: SettlementOutcomeRecordVersion,
    },
    /// `RerunOnUnknownKey` input or unexpected rootless `expected_target_root` failed pre-store validation.
    RetryInputMismatch(Box<CasReconcileRetryInputRefusal>),
    /// `call_idempotency_store` (`ResumeStageByKey`) returned a family or opaque store member error.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// `call_idempotency_store` returned an unexpected `IdempotencyStoreOutput` arm for `expected_operation`.
    UnexpectedStoreOutputArm {
        /// Store operation kind invoked by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation kind returned by the store output arm.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Reclaimed in-flight or settled store record violated reconciliation key, fencing, deduplication, custody, version, or decoding invariants.
    ReclaimedRecordViolation(Box<CasReconcileRecordViolation>),
    /// Definitive CAS refusal or post-effect failure settled as data-only `ObservedServiceSettlement`.
    SettledCasFailure(Box<CasReconcileSettledFailure>),
    /// Reclaimed CAS stage remained unsettled in flight due to pre-effect/ambiguous CAS failure, non-conformant output, or settlement failure.
    UnresolvedInFlight(Box<CasReconcileUnresolvedFailure>),
}

/// Consuming recovery split returned by [`CasReconcileError::into_recovery_split`], transferring any `NoEffectObserved` single-use ticket out by move while keeping `error` and opaque member sources intact.
#[derive(Debug)]
pub struct CasReconcileErrorRecoverySplit {
    /// Original [`CasReconcileError`] with any `released_single_use_ticket` set to `None` and opaque CAS/store member sources preserved intact.
    pub error: CasReconcileError,
    /// Moved optional unconsumed [`SingleUseWrapper`] released on `NoEffectObserved` settlement.
    pub unconsumed_single_use_ticket: Option<SingleUseWrapper>,
}
