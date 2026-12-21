//! Uniquely owned thread-safe codec, construction, and reconciliation error types and detail context records for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, IdempotencyPrimitiveError, InputFingerprint,
    ObservedSettlementFactKind, OutputSlotCustodyMode, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::DeploymentIdentityError;

use crate::acceptance::FirewallCompositionRefusal;
use crate::declaration::{
    FirewallDeclarationError, FirewallFinalityMode, FirewallIdentifier, FirewallOperationKind,
    FirewallPortRange, FirewallRuleAppliedStatus, FirewallRuleFormDescriptor, FirewallRuleLabel,
};
use crate::error::FirewallError;
use crate::port::FirewallPortConstructionError;

use super::interface::{FirewallEscalationDisposition, FirewallReconcileDomain};

/// Uniquely owned thread-safe codec and closed-identifier admission error for [`super`] (`< 128` bytes, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallOutcomeCodecError {
    /// Upstream [`FirewallDeclarationError`] surfaced unchanged (`Error::source` delegates).
    Declaration(Box<FirewallDeclarationError>),
    /// Upstream [`FirewallPortConstructionError`] surfaced unchanged (`Error::source` delegates).
    PortConstruction(Box<FirewallPortConstructionError>),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged (`Error::source` delegates).
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged (`Error::source` delegates).
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`IdempotencyStoreDeclarationError`] surfaced unchanged (`Error::source` delegates).
    IdempotencyStoreDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Unrecognized boundary spelling for a closed identifier in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: FirewallReconcileDomain,
        /// Unrecognized boundary text spelling.
        unrecognized_name: String,
    },
    /// Unrecognized or reserved `0_u8` wire code for a closed identifier in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that rejected `wire_code`.
        domain: FirewallReconcileDomain,
        /// Unrecognized or reserved wire code byte.
        wire_code: u8,
    },
    /// Unsupported or reserved `0_u8` additive wire encoding version byte.
    UnsupportedEncodingVersion {
        /// Unsupported leading encoding version byte.
        wire_code: u8,
    },
    /// Persisted [`boundary_wrappers::idempotency_primitives::SettledOutputSlot`] targeted a slot index other than [`crate::port::FIREWALL_RULE_OUTCOME_SLOT_INDEX`].
    UnexpectedOutputSlotIndex {
        /// Expected canonical output slot index (`0_u16`).
        expected_slot_index: u16,
        /// Actual slot index encountered on the persisted slot.
        actual_slot_index: u16,
    },
    /// Persisted [`boundary_wrappers::idempotency_primitives::SettledOutputSlot`] carried a custody mode other than [`crate::port::FIREWALL_RULE_OUTCOME_CUSTODY_MODE`].
    UnexpectedOutputCustodyMode {
        /// Expected canonical output custody mode (`PublicMultiUse`).
        expected_mode: OutputSlotCustodyMode,
        /// Actual custody mode encountered on the persisted slot.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Settled `OutputProducts` outcome record carried a slot count other than `1`.
    UnexpectedSlotCount {
        /// Actual number of output slots encountered in the settled record.
        actual_count: usize,
    },
    /// Settled [`idempotency_store_port::declaration::IdempotencyOutcomeRecord`] held an `ObservedSettlement` rather than `OutputProducts`.
    ObservedSettlementCannotDecodeAsOutput {
        /// Observed outside-service settlement fact classification carried by the record.
        fact_kind: ObservedSettlementFactKind,
    },
    /// Encoded outcome frame byte length lay outside declared `[min_bytes, max_bytes]` bounds or truncated a variable field.
    EncodedFrameLengthOutOfBounds {
        /// Actual frame byte length encountered.
        actual_bytes: usize,
        /// Inclusive minimum valid byte length required.
        min_bytes: usize,
        /// Inclusive maximum valid byte length permitted.
        max_bytes: usize,
    },
    /// Validated V1 outcome frame left unconsumed trailing bytes past its canonical end.
    TrailingEncodedBytes {
        /// Exact canonical byte count consumed.
        consumed_bytes: usize,
        /// Total byte length supplied in the slot.
        total_bytes: usize,
    },
    /// Rule label bytes inside a V1 outcome frame were not valid UTF-8.
    InvalidUtf8RuleLabel,
    /// Decoded [`crate::port::FirewallOutput`] failed byte-for-byte canonical V1 re-encoding parity.
    NonCanonicalReencoding,
    /// Read-only `QueryRule` or `ObservedRuleStatus` output is forbidden in durable mutation settlement records.
    ReadOnlyOutputForbiddenInSettlement,
}

/// Uniquely owned thread-safe collaborator construction error returned by [`super::ReconcileFirewallDeps::try_new`] (`< 128` bytes, zero `Arc`/`Rc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallReconcileConstructionError {
    /// Firewall member registry map contained zero operating-system firewall adapter entries.
    EmptyFirewallMembers,
    /// Firewall member map key `map_key` disagreed with `declared_identifier`.
    FirewallMemberKeyMismatch {
        /// Map key under which the firewall member was inserted.
        map_key: FirewallIdentifier,
        /// Declared member identifier sealed inside [`super::FirewallReconcileMember`].
        declared_identifier: FirewallIdentifier,
    },
    /// Durable idempotency-store collaborator map contained zero store adapter entries.
    EmptyIdempotencyStoreMembers,
    /// Durable idempotency-store map key `map_key` disagreed with `declared_identifier`.
    IdempotencyStoreMemberKeyMismatch {
        /// Map key under which the idempotency-store member was inserted.
        map_key: IdempotencyStoreIdentifier,
        /// Declared store identifier inside [`idempotency_store_port::call::IdempotencyStoreRegisteredMember`].
        declared_identifier: IdempotencyStoreIdentifier,
    },
}

/// Diagnostic detail recording form or port-range disagreement between [`crate::declaration::FirewallRuleSpec`] and [`crate::declaration::FirewallStagePlanParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRuleSpecMismatchDetail {
    /// Expected [`FirewallRuleFormDescriptor`] derived from `(firewall_identifier, firewall_plan_params, principal_form)`.
    pub expected_form: FirewallRuleFormDescriptor,
    /// Actual [`FirewallRuleFormDescriptor`] carried by `payload.rule_spec`.
    pub actual_form: FirewallRuleFormDescriptor,
    /// Planned listening-port range on `params.firewall_plan_params`.
    pub planned_range: FirewallPortRange,
    /// Target listening-port range carried by `payload.rule_spec`.
    pub spec_range: FirewallPortRange,
}

/// Move-only settled host firewall port failure pairing [`FirewallError`] with its durable `ObservedServiceSettlement` metadata.
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallSettledPortFailure {
    /// Underlying [`FirewallError`] preserving opaque member source and any recovered [`crate::declaration::FirewallPresenceNonce`].
    pub port_error: FirewallError,
    /// Data-only [`ObservedSettlementFactKind`] recorded in durable store settlement.
    pub observed_fact_kind: ObservedSettlementFactKind,
    /// Authoritative [`FencingToken`] under which the observed settlement committed.
    pub settled_fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Move-only unsettled host firewall port failure preserving durable store custody for retry or operator escalation.
#[derive(Debug, PartialEq, Eq)]
pub struct FirewallUnsettledPortFailure {
    /// Underlying [`FirewallError`] surfaced unchanged from [`crate::port::IFirewallPort::invoke`].
    pub port_error: FirewallError,
    /// Reclaimed [`FencingToken`] under which the unsettled port invocation ran.
    pub reclaimed_fencing_token: FencingToken,
    /// Deterministic escalation classification (`RetryAfterLapse` on `PreEffectFailure`, `EscalateToOperator` on `AmbiguousInFlightFailure`).
    pub escalation_disposition: FirewallEscalationDisposition,
}

/// Diagnostic detail recording divergence between persisted and freshly computed composite [`InputFingerprint`] digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirewallFingerprintMismatchDetail {
    /// Composite [`InputFingerprint`] persisted in the durable idempotency store record.
    pub recorded: InputFingerprint,
    /// Composite [`InputFingerprint`] freshly computed from `payload.rule_spec` and the custodied presence nonce.
    pub computed: InputFingerprint,
}

/// Diagnostic detail recording contradictory host firewall rule state settled as an `ObservedServiceSettlement` for operator escalation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallContradictoryStateDetail {
    /// Planned irreversible [`FirewallOperationKind`].
    pub planned_operation: FirewallOperationKind,
    /// Planned [`FirewallFinalityMode`] governing the stage.
    pub finality_mode: FirewallFinalityMode,
    /// Expected post-operation [`FirewallRuleAppliedStatus`].
    pub expected_status: FirewallRuleAppliedStatus,
    /// Contradictory [`FirewallRuleAppliedStatus`] observed on the host firewall.
    pub observed_status: FirewallRuleAppliedStatus,
    /// Data-only [`ObservedSettlementFactKind`] committed to the durable store.
    pub fact_kind: ObservedSettlementFactKind,
    /// Authoritative [`FencingToken`] under which the contradictory state settled.
    pub settled_fencing_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Move-only, uniquely owned thread-safe reconciliation error returned directly by [`super::reconcile_firewall`] (`< 128` bytes, zero `Arc`/`Rc`, zero raw secrets).
#[derive(Debug, PartialEq, Eq)]
pub enum FirewallReconcileError {
    /// Upstream [`FirewallDeclarationError`] (`Error::source` delegates).
    Declaration(Box<FirewallDeclarationError>),
    /// Upstream [`FirewallPortConstructionError`] (`Error::source` delegates).
    PortConstruction(Box<FirewallPortConstructionError>),
    /// Upstream [`FirewallCompositionRefusal`] (`Error::source` delegates).
    FirewallComposition(Box<FirewallCompositionRefusal>),
    /// Upstream [`DeploymentIdentityError`] (`Error::source` delegates).
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Upstream [`IdempotencyPrimitiveError`] (`Error::source` delegates).
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`IdempotencyStoreDeclarationError`] (`Error::source` delegates).
    IdempotencyStoreDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Upstream [`IdempotencyStoreError`] surfaced unchanged (`Error::source` delegates).
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Upstream [`SingleUseWrapperError`] (`Error::source` delegates).
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`FirewallOutcomeCodecError`] (`Error::source` delegates).
    OutcomeCodec(FirewallOutcomeCodecError),
    /// Read-only `QueryRule` host inspection failure surfaced unchanged (`Error::source` delegates).
    FirewallQuery(FirewallError),
    /// Definitive `ValueRefusal` during reclaimed re-execution settled as `NoEffectObserved` with recovered presence nonce (`Error::source` delegates to `port_error`).
    DefinitiveRefusalSettled(Box<FirewallSettledPortFailure>),
    /// `SettledPostEffectFailure` during reclaimed re-execution settled as `RevertedOnServiceState` (`Error::source` delegates to `port_error`).
    PostEffectFailureSettled(Box<FirewallSettledPortFailure>),
    /// Unsettled `PreEffectFailure` or `AmbiguousInFlightFailure` during reclaimed re-execution leaving durable custody intact (`Error::source` delegates to `port_error`).
    UnsettledPortFailure(Box<FirewallUnsettledPortFailure>),
    /// Target [`FirewallIdentifier`] is not registered in [`super::ReconcileFirewallDeps`].
    UnregisteredFirewallMember {
        /// Unregistered host firewall adapter identifier.
        identifier: FirewallIdentifier,
    },
    /// Read-only stage operation acquires zero durable lease and cannot reconcile.
    ReadOnlyStageCannotReconcile {
        /// Rejected read-only operation kind.
        operation: FirewallOperationKind,
    },
    /// Caller clock timestamp `call_started_at_unix_millis` was `0_u64` (below [`boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS`]).
    ZeroCallStartTimestamp,
    /// Run-level `SagaRun` key supplied where a non-`SagaRun` stage execution key was required.
    SagaRunKeyNotStageExecution {
        /// Rejected `SagaRun` [`StageIdempotencyKey`].
        stage_key: StageIdempotencyKey,
    },
    /// Narrowed [`ExecutionIdempotencyScopeKind`] was incompatible with `operation`.
    IncompatibleExecutionScope {
        /// Planned [`FirewallOperationKind`].
        operation: FirewallOperationKind,
        /// Incompatible narrowed execution scope kind.
        scope: ExecutionIdempotencyScopeKind,
    },
    /// Target [`crate::declaration::FirewallRuleSpec`] disagreed with `(firewall_identifier, firewall_plan_params)`.
    RuleSpecPlanMismatch(Box<FirewallRuleSpecMismatchDetail>),
    /// Selected member declaration omits the companion read-only `QueryRuleState` form or `AbsentForReadOnlyQuery` presence form.
    QueryFormUnsupportedByMember {
        /// Selected host firewall adapter identifier.
        identifier: FirewallIdentifier,
        /// Required companion `QueryRuleState` [`FirewallRuleFormDescriptor`].
        required_query_form: FirewallRuleFormDescriptor,
    },
    /// `call_idempotency_store` returned an [`idempotency_store_port::port::IdempotencyStoreOutput`] variant for a different operation.
    UnexpectedStoreOutput {
        /// Expected store operation kind.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation kind returned.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Reclaimed lease failed strict monotonic advancement (`active_fencing_token <= previous_lapsed_token`).
    NonMonotonicReclaimedToken {
        /// Prior lapsed [`FencingToken`] reported by the store.
        previous_lapsed_token: FencingToken,
        /// Non-advancing active [`FencingToken`] reported by the store.
        active_fencing_token: FencingToken,
    },
    /// Recorded `ServiceDeduplicationIdentity` disagreed with `HostResource` for `expected_rule_label`.
    RecordedDeduplicationMismatch {
        /// Expected [`FirewallRuleLabel`] from `payload.rule_spec`.
        expected_rule_label: FirewallRuleLabel,
    },
    /// Reclaimed or released single-use custody slot list did not contain exactly `1` presence slot.
    InvalidCustodiedPresenceSlots {
        /// Actual custody slot count encountered.
        actual_slot_count: usize,
    },
    /// Custodied or released presence slot carried a `slot_index` other than [`super::FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX`].
    CustodiedSlotIndexMismatch {
        /// Actual slot index encountered.
        actual_slot_index: u16,
    },
    /// Custodied or released presence slot carried a [`SingleUseCustodySlotForm`] disagreeing with `payload.custodied_presence_form`.
    CustodiedSlotFormMismatch {
        /// Expected `RawWrapper(PresenceConfirmationNonce)` slot form.
        expected_form: SingleUseCustodySlotForm,
        /// Actual custody slot form encountered.
        actual_form: SingleUseCustodySlotForm,
    },
    /// Recomputed composite [`InputFingerprint`] disagreed with the persisted store fingerprint.
    RecordedFingerprintMismatch(Box<FirewallFingerprintMismatchDetail>),
    /// Re-executed adapter [`crate::port::FirewallOutput`] reported a `settled_fencing_token` other than `Some(expected_token)`.
    SettledFencingTokenMismatch {
        /// Authoritative reclaimed [`FencingToken`] handed to the adapter.
        expected_token: FencingToken,
        /// Actual `settled_fencing_token` emitted by the adapter.
        actual_token: Option<FencingToken>,
    },
    /// Host firewall observation contradicted the planned transition and settled as an `ObservedServiceSettlement` for operator escalation.
    ContradictoryObservedRuleState(Box<FirewallContradictoryStateDetail>),
}
