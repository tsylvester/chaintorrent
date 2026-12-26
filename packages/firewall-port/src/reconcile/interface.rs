//! Public constants, closed domain/version/resolution/escalation identifiers, additive outcome-slot codec types, collaborator registries, execution payload, resolution record, and four-slot reconciliation aliases for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, SettledOutputSlot,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
};
use idempotency_store_port::port::{StageOutcomeSettledResponse, StageResumedOrReplayResponse};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    FirewallActivePresenceForm, FirewallDeclarationError, FirewallFinalityMode, FirewallIdentifier,
    FirewallMemberDeclaration, FirewallOperationKind, FirewallOutputFormDescriptor,
    FirewallPortRange, FirewallPresenceNonce, FirewallRuleAppliedStatus, FirewallRuleLabel,
    FirewallRuleSpec, FirewallStagePlanParams,
};
use crate::port::{FirewallOutput, IFirewallPort};

pub use super::interface_error::{
    FirewallContradictoryStateDetail, FirewallFingerprintMismatchDetail, FirewallOutcomeCodecError,
    FirewallReconcileConstructionError, FirewallReconcileError, FirewallRuleSpecMismatchDetail,
    FirewallSettledPortFailure, FirewallUnsettledPortFailure,
};

/// Canonical [`idempotency_store_port::declaration::SingleUseCustodySlot`] index holding the raw `PresenceConfirmationNonce` wrapper during durable store custody (`0_u16`).
pub const FIREWALL_RECONCILE_PRESENCE_CUSTODY_SLOT_INDEX: u16 = 0_u16;

/// Non-empty `32`-byte child derivation label passed to [`StageIdempotencyKey::derive_child`] for read-only `QueryRule` host inspection under `InnerFamilyCall`.
pub const FIREWALL_RECONCILE_QUERY_CHILD_LABEL: &[u8] = b"firewall-port.reconcile.query.v1";

/// Exact `V1` minimum encoded byte length of a [`FirewallSettledOutcomeSlot`] (`49`).
pub const MIN_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES: usize = 49;

/// Maximum admitted encoded byte length of a [`FirewallSettledOutcomeSlot`] enclosing `V1` worst-case `238` bytes with additive `V2+` headroom (`256`).
pub const MAX_FIREWALL_OUTCOME_SLOT_ENCODED_BYTES: usize = 256;

/// Exact `V1` minimum encoded byte length of a data-only observed host firewall settlement fact (`11`).
pub const MIN_FIREWALL_OBSERVED_FACT_BYTES: usize = 11;

/// Maximum admitted encoded byte length of a data-only observed host firewall settlement fact enclosing `V1` worst-case `138` bytes with headroom (`160`).
pub const MAX_FIREWALL_OBSERVED_FACT_BYTES: usize = 160;

/// Closed identifier naming every unit identifier domain in [`super`] for typed unknown-spelling and unknown-wire-code refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallReconcileDomain {
    /// Closed domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Additive outcome encoding version set (`"outcome_encoding_version"`, wire code `2_u8`).
    OutcomeEncodingVersion,
    /// Reconciliation resolution classification set (`"resolution_kind"`, wire code `3_u8`).
    ResolutionKind,
    /// Reconciliation escalation disposition set (`"escalation_disposition"`, wire code `4_u8`).
    EscalationDisposition,
}

/// Two-arm boundary admission return type for [`FirewallReconcileDomain`].
pub type FirewallReconcileDomainAdmissionReturn =
    Result<FirewallReconcileDomain, FirewallOutcomeCodecError>;

/// Closed additive canonical wire encoding version prepended ahead of `SettledOutputSlot` and `ObservedServiceSettlement` frames (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// // Contract: FirewallOutcomeEncodingVersion::V1 maps to "v1" and wire code 1_u8, round-trips name and wire-code admission, and rejects reserved 0_u8 with UnsupportedEncodingVersion.
/// // Arrange: FirewallOutcomeEncodingVersion::V1 and reserved wire code 0_u8.
/// // Act: read name() and wire_code(), admit both back, and attempt admission of 0_u8.
/// // Assert: "v1" and 1_u8 admit V1, and 0_u8 returns Err(UnsupportedEncodingVersion { wire_code: 0 }).
/// use firewall_port::reconcile::{FirewallOutcomeCodecError, FirewallOutcomeEncodingVersion};
///
/// // Arrange
/// let v1 = FirewallOutcomeEncodingVersion::V1;
///
/// // Act
/// let spelling = v1.name();
/// let code = v1.wire_code();
/// let from_name = FirewallOutcomeEncodingVersion::try_from_name(spelling)?;
/// let from_code = FirewallOutcomeEncodingVersion::try_from_wire_code(code)?;
/// let zero_refused = FirewallOutcomeEncodingVersion::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(spelling, "v1");
/// assert_eq!(code, 1_u8);
/// assert_eq!(from_name, FirewallOutcomeEncodingVersion::V1);
/// assert_eq!(from_code, FirewallOutcomeEncodingVersion::V1);
/// assert_eq!(
///     zero_refused,
///     Err(FirewallOutcomeCodecError::UnsupportedEncodingVersion { wire_code: 0_u8 })
/// );
/// # Ok::<(), FirewallOutcomeCodecError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallOutcomeEncodingVersion {
    /// Additive version-1 canonical framing (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`FirewallOutcomeEncodingVersion`].
pub type FirewallOutcomeEncodingVersionAdmissionReturn =
    Result<FirewallOutcomeEncodingVersion, FirewallOutcomeCodecError>;

/// Closed identifier classifying how [`super::reconcile_firewall`] resolved a lapsed stage record (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallReconciliationResolutionKind {
    /// Returned an already-settled durable outcome record without calling `IFirewallPort` (`"settled_replay"`, wire code `1_u8`).
    SettledReplay,
    /// Settled from read-only host firewall inspection without re-mutating OS rules (`"observed_on_host"`, wire code `2_u8`).
    ObservedOnHost,
    /// Re-executed the incomplete host firewall mutation under the reclaimed `FencingToken` (`"reexecuted_under_lease"`, wire code `3_u8`).
    ReexecutedUnderLease,
}

/// Two-arm boundary admission return type for [`FirewallReconciliationResolutionKind`].
pub type FirewallReconciliationResolutionKindAdmissionReturn =
    Result<FirewallReconciliationResolutionKind, FirewallOutcomeCodecError>;

/// Closed escalation classification guiding `plan-orchestrator` completers on reconciliation failures (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirewallEscalationDisposition {
    /// Pre-run refusal, settled definitive refusal, or replayed failure needing zero escalation (`"clear"`, wire code `1_u8`).
    Clear,
    /// Transient pre-effect failure or live-lease contention eligible for retry after lease expiry (`"retry_after_lapse"`, wire code `2_u8`).
    RetryAfterLapse,
    /// Contradictory host drift, post-effect failure, corrupt record, or ambiguous in-flight failure routing to operator escalation (`"escalate_to_operator"`, wire code `3_u8`).
    EscalateToOperator,
}

/// Two-arm boundary admission return type for [`FirewallEscalationDisposition`].
pub type FirewallEscalationDispositionAdmissionReturn =
    Result<FirewallEscalationDisposition, FirewallOutcomeCodecError>;

/// Constructor input parameters for [`FirewallSettledOutcomeSlot::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallSettledOutcomeSlotConstructorParams {
    /// Validated mutating [`FirewallOutput`] to encode into a canonical `V1` durable [`SettledOutputSlot`].
    pub output: FirewallOutput,
}

/// Decode parameters for [`FirewallSettledOutcomeSlot::decode_slot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirewallSettledSlotDecodeParams<'a> {
    /// Borrowed persisted [`SettledOutputSlot`] to validate and decode.
    pub slot: &'a SettledOutputSlot,
    /// Expected closed [`FirewallOutputFormDescriptor`] enforced against the decoded [`FirewallOutput`].
    pub expected_output_form: FirewallOutputFormDescriptor,
}

/// Decode parameters for [`FirewallSettledOutcomeSlot::decode_outcome_record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FirewallSettledRecordDecodeParams<'a> {
    /// Borrowed persisted [`IdempotencyOutcomeRecord`] narrowed via [`idempotency_store_port::declaration::ObservedSettlementOutcomeRecord::classify`].
    pub outcome_record: &'a IdempotencyOutcomeRecord,
    /// Expected closed [`FirewallOutputFormDescriptor`] enforced against the decoded [`FirewallOutput`].
    pub expected_output_form: FirewallOutputFormDescriptor,
}

/// Data-only service-observation encoding parameters for [`FirewallSettledOutcomeSlot::encode_observed_fact`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallObservedFactEncodeParams {
    /// Planned irreversible [`FirewallOperationKind`] (`QueryRule` refused).
    pub planned_operation: FirewallOperationKind,
    /// Planned [`FirewallFinalityMode`] governing the stage.
    pub finality_mode: FirewallFinalityMode,
    /// Observed host firewall [`FirewallRuleAppliedStatus`].
    pub observed_status: FirewallRuleAppliedStatus,
    /// Effective or planned listening-port range observed on the host.
    pub port_range: FirewallPortRange,
    /// Owned host firewall [`FirewallRuleLabel`] identity.
    pub rule_label: FirewallRuleLabel,
}

/// Two-arm encode return type for [`FirewallSettledOutcomeSlot::try_new`].
pub type FirewallSettledSlotEncodeReturn =
    Result<FirewallSettledOutcomeSlot, FirewallOutcomeCodecError>;

/// Two-arm decode return type for [`FirewallSettledOutcomeSlot::decode_slot`] and [`FirewallSettledOutcomeSlot::decode_outcome_record`].
pub type FirewallSettledSlotDecodeReturn = Result<FirewallOutput, FirewallOutcomeCodecError>;

/// Two-arm data-only observed-fact encoding return type for [`FirewallSettledOutcomeSlot::encode_observed_fact`].
pub type FirewallObservedFactEncodeReturn = Result<Vec<u8>, FirewallOutcomeCodecError>;

/// Additive-versioned canonical durable outcome-slot wrapper over [`SettledOutputSlot`] (`XA-03`, `SI-19`, `ST-06`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, SI-19@v2, ST-06@v2, BRANCH-OUTCOME-ENCODE-VALID-AND-INSPECT, BRANCH-OUTCOME-DECODE-VALID
/// // Contract: FirewallSettledOutcomeSlot::try_new encodes a mutating FirewallOutput into a V1 SettledOutputSlot and decode_slot round-trips it identically.
/// // Arrange: a valid ProvisionalRuleApplied FirewallOutput carrying a FencingToken and EvmBytes20 PrincipalId.
/// // Act: encode via FirewallSettledOutcomeSlot::try_new, inspect encoding_version(), and decode via decode_slot.
/// // Assert: encoding_version() is V1 and decode_slot reproduces the exact original FirewallOutput.
/// use boundary_wrappers::idempotency_primitives::FencingToken;
/// use firewall_port::declaration::{
///     FirewallActiveConsentPolicy, FirewallIdentifier, FirewallInterfaceScope,
///     FirewallInterfaceTarget, FirewallInterfaceTargetConstructorParams,
///     FirewallInterfaceTargetKind, FirewallOutputFormDescriptor, FirewallPortMappingPolicy,
///     FirewallPortRange, FirewallPortRangeConstructorParams, FirewallPortSelectionMode,
///     FirewallPrivilegeScope, FirewallRuleAppliedStatus, FirewallRuleBaseForm, FirewallRuleLabel,
///     FirewallRuleLabelConstructorParams, FirewallTransportProtocol,
/// };
/// use firewall_port::port::{
///     FirewallConsentTraceDisposition, FirewallOutput, FirewallOutputConstructorParams,
///     FirewallPortMappingStatus,
/// };
/// use firewall_port::reconcile::{
///     FirewallOutcomeEncodingVersion, FirewallSettledOutcomeSlot,
///     FirewallSettledOutcomeSlotConstructorParams, FirewallSettledSlotDecodeParams,
/// };
/// use protocol_products::deployment_identity::{
///     EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let output_form = FirewallOutputFormDescriptor::ProvisionalRuleApplied {
///     base: FirewallRuleBaseForm {
///         platform: FirewallIdentifier::Linux,
///         protocol: FirewallTransportProtocol::TcpAndUdp,
///         port_selection_mode: FirewallPortSelectionMode::ExplicitPort,
///         interface_scope: FirewallInterfaceScope::All,
///         port_mapping: FirewallPortMappingPolicy::On,
///         privilege_scope: FirewallPrivilegeScope::UnprivilegedApplicationPrompt,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     },
///     consent_policy: FirewallActiveConsentPolicy::Prompt,
/// };
/// let output = FirewallOutput::try_new(FirewallOutputConstructorParams {
///     rule_label: FirewallRuleLabel::try_new(FirewallRuleLabelConstructorParams {
///         label: "chaintorrent.reconcile.doc_1".to_owned(),
///     })?,
///     output_form,
///     applied_status: FirewallRuleAppliedStatus::Provisional,
///     effective_port_range: FirewallPortRange::try_new(FirewallPortRangeConstructorParams {
///         start_port: 6_881,
///         end_port: 6_881,
///     })?,
///     effective_interface_target: FirewallInterfaceTarget::try_new(
///         FirewallInterfaceTargetConstructorParams {
///             target: FirewallInterfaceTargetKind::AllInterfaces,
///         },
///     )?,
///     port_mapping_status: FirewallPortMappingStatus::MappedActive,
///     consent_trace_disposition: FirewallConsentTraceDisposition::PromptShownAndApproved,
///     authorizing_principal: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x2A_u8; 20],
///         }),
///     })?,
///     settled_fencing_token: Some(FencingToken::initial()),
/// })?;
///
/// // Act
/// let encoded = FirewallSettledOutcomeSlot::try_new(FirewallSettledOutcomeSlotConstructorParams {
///     output: output.clone(),
/// })?;
/// let version = encoded.encoding_version();
/// let decoded = FirewallSettledOutcomeSlot::decode_slot(FirewallSettledSlotDecodeParams {
///     slot: encoded.slot(),
///     expected_output_form: output_form,
/// })?;
///
/// // Assert
/// assert_eq!(version, FirewallOutcomeEncodingVersion::V1);
/// assert_eq!(decoded, output);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallSettledOutcomeSlot {
    pub(super) encoding_version: FirewallOutcomeEncodingVersion,
    pub(super) slot: SettledOutputSlot,
}

/// Shared dynamically dispatchable handle to a constructed host firewall adapter port.
pub type FirewallReconcilePortHandle = Arc<dyn IFirewallPort>;

/// Deterministic ordered registry mapping [`FirewallIdentifier`] to its [`FirewallReconcileMember`].
pub type FirewallReconcileMemberMap = BTreeMap<FirewallIdentifier, FirewallReconcileMember>;

/// Two-arm construction return type for [`ReconcileFirewallDeps::try_new`].
pub type ReconcileFirewallDepsReturn =
    Result<ReconcileFirewallDeps, FirewallReconcileConstructionError>;

/// Two-arm construction return type for [`FirewallReconcileFingerprintContext::try_new`].
pub type FirewallReconcileFingerprintContextReturn =
    Result<FirewallReconcileFingerprintContext, FirewallDeclarationError>;

/// Direct two-arm reconciliation return type carrying [`ReconcileFirewallSuccessReturn`] or [`FirewallReconcileError`].
pub type ReconcileFirewallReturn = Result<ReconcileFirewallSuccessReturn, FirewallReconcileError>;

/// Heap-allocated sendable future returned by [`super::reconcile_firewall`].
pub type ReconcileFirewallFuture<'a> =
    Pin<Box<dyn Future<Output = ReconcileFirewallReturn> + Send + 'a>>;

/// Function-pointer signature implemented by [`super::reconcile_firewall`].
pub type ReconcileFirewallFn = for<'a> fn(
    &'a ReconcileFirewallDeps,
    ReconcileFirewallParams,
    ReconcileFirewallPayload,
) -> ReconcileFirewallFuture<'a>;

/// Constructor parameters pairing a validated [`FirewallMemberDeclaration`] with its constructed [`FirewallReconcilePortHandle`].
#[derive(Clone)]
pub struct FirewallReconcileMemberParams {
    /// Validated host firewall adapter member declaration governing reconciliation acceptance and query inspection.
    pub declaration: FirewallMemberDeclaration,
    /// Shared dynamically dispatchable [`IFirewallPort`] handle for this member.
    pub port: FirewallReconcilePortHandle,
}

/// Validated member registry entry pairing a [`FirewallMemberDeclaration`] with its constructed [`FirewallReconcilePortHandle`].
#[derive(Clone)]
pub struct FirewallReconcileMember {
    pub(super) declaration: FirewallMemberDeclaration,
    pub(super) port: FirewallReconcilePortHandle,
}

/// Constructor parameters for [`ReconcileFirewallDeps::try_new`].
#[derive(Clone)]
pub struct ReconcileFirewallDepsConstructorParams {
    /// Durable idempotency-store collaborator map backing `call_idempotency_store`.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Non-empty ordered map keyed by each registered member's declared [`FirewallIdentifier`].
    pub firewall_members: FirewallReconcileMemberMap,
}

/// Validated non-empty collaborator registry pairing [`IdempotencyStoreCallDeps`] with [`FirewallReconcileMemberMap`].
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v2, BRANCH-RECONCILE-DEPS-EMPTY-FIREWALL-REFUSED, BRANCH-CODEC-AND-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: ReconcileFirewallDeps::try_new refuses an empty firewall member map with EmptyFirewallMembers carrying non-empty Display and None source().
/// // Arrange: an empty FirewallReconcileMemberMap paired with empty IdempotencyStoreCallDeps.
/// // Act: invoke ReconcileFirewallDeps::try_new and inspect Display and std::error::Error::source.
/// // Assert: returns Err(EmptyFirewallMembers), Display is non-empty, and source() is None.
/// use std::collections::BTreeMap;
/// use std::error::Error;
/// use firewall_port::reconcile::{
///     FirewallReconcileConstructionError, ReconcileFirewallDeps,
///     ReconcileFirewallDepsConstructorParams,
/// };
/// use idempotency_store_port::call::IdempotencyStoreCallDeps;
///
/// // Arrange
/// let params = ReconcileFirewallDepsConstructorParams {
///     idempotency_store: IdempotencyStoreCallDeps {
///         members: BTreeMap::new(),
///     },
///     firewall_members: BTreeMap::new(),
/// };
///
/// // Act
/// let result = ReconcileFirewallDeps::try_new(params);
///
/// // Assert
/// assert_eq!(
///     result.as_ref().err(),
///     Some(&FirewallReconcileConstructionError::EmptyFirewallMembers)
/// );
/// if let Err(err) = result {
///     assert!(!err.to_string().is_empty());
///     assert!(err.source().is_none());
/// }
/// ```
#[derive(Clone)]
pub struct ReconcileFirewallDeps {
    pub(super) idempotency_store: IdempotencyStoreCallDeps,
    pub(super) firewall_members: FirewallReconcileMemberMap,
}

/// Constructor parameters for [`FirewallReconcileFingerprintContext::try_new`].
#[derive(Clone)]
pub struct FirewallReconcileFingerprintContextConstructorParams {
    /// Zeroize-on-drop [`SecretWrapper`] delegating keyed `KMAC256` fingerprinting.
    pub secret: SecretWrapper,
    /// `KMAC256` digest key bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: Vec<u8>,
    /// Domain customization string bounded to `1..=MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH`.
    pub customization: Vec<u8>,
}

/// Validated `KMAC256` fingerprinting context for input-fingerprint verification and output digesting, rendering descriptor-only `Debug`.
#[derive(Clone)]
pub struct FirewallReconcileFingerprintContext {
    pub(super) secret: SecretWrapper,
    pub(super) digest_key: Vec<u8>,
    pub(super) customization: Vec<u8>,
}

/// Fixed stage parameters selecting the target firewall member, firewall stage plan, durable store member, and store plan for [`super::reconcile_firewall`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReconcileFirewallParams {
    /// Selected operating-system host firewall adapter member identifier.
    pub firewall_identifier: FirewallIdentifier,
    /// Validated irreversible firewall stage plan parameters.
    pub firewall_plan_params: FirewallStagePlanParams,
    /// Selected durable idempotency-store adapter member identifier.
    pub store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped least-authority durable idempotency-store plan parameters.
    pub store_plan_params: IdempotencyStorePlanParams,
}

/// Per-reconciliation invocation payload carrying run/stage keys, caller clock start timestamp, target rule spec, custodied presence form, and optional fingerprint verification inputs.
#[derive(Clone)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ReconcileFirewallPayload {
    /// Enclosing run [`StageIdempotencyKey`] supplying store attribution.
    pub run_key: StageIdempotencyKey,
    /// Stage [`StageIdempotencyKey`] targeting the lapsed `StageLeasesAndOutcomes` record.
    pub stage_key: StageIdempotencyKey,
    /// Caller's `clock-port`-issued start timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub call_started_at_unix_millis: u64,
    /// Target host firewall rule specification governing conformity and query inspection.
    pub rule_spec: FirewallRuleSpec,
    /// Active single-use presence form expected in durable store custody.
    pub custodied_presence_form: FirewallActivePresenceForm,
    /// Optional expected composite [`InputFingerprint`] checked by the store during `ResumeStageByKey`.
    pub expected_fingerprint: Option<InputFingerprint>,
    /// Optional `KMAC256` context verifying the reclaimed stage fingerprint and computing `output_digest`.
    pub fingerprint_context: Option<FirewallReconcileFingerprintContext>,
}

/// Closed reconciliation outcome distinguishing durable replay, host-state observation settlement, and reclaimed-lease re-execution (`XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirewallReconciliationResolution {
    /// Durable stage record was already settled; returned decoded output without invoking `IFirewallPort`.
    SettledReplay {
        /// Validated settled [`FirewallOutput`].
        output: Box<FirewallOutput>,
        /// Authoritative [`FencingToken`] under which the record originally settled.
        settled_fencing_token: FencingToken,
        /// Durable retention expiry deadline in Unix milliseconds.
        retention_expires_at_unix_millis: u64,
    },
    /// Read-only `QueryRule` confirmed the target state already held on the host; settled without re-mutating OS rules.
    ObservedOnHost {
        /// Validated settled [`FirewallOutput`] synthesized from live host observation.
        output: Box<FirewallOutput>,
        /// Authoritative reclaimed [`FencingToken`] under which settlement committed.
        reclaimed_fencing_token: FencingToken,
        /// Store settlement Unix timestamp in milliseconds.
        settled_at_unix_millis: u64,
        /// Durable retention expiry deadline in Unix milliseconds.
        retention_expires_at_unix_millis: u64,
    },
    /// Re-executed the incomplete host firewall mutation under `ReclaimedLease` and settled the outcome.
    ReexecutedUnderLease {
        /// Validated [`FirewallOutput`] emitted by [`IFirewallPort::invoke`] under `ReclaimedLease`.
        output: Box<FirewallOutput>,
        /// Authoritative reclaimed [`FencingToken`] under which execution and settlement committed.
        reclaimed_fencing_token: FencingToken,
        /// Store settlement Unix timestamp in milliseconds.
        settled_at_unix_millis: u64,
        /// Durable retention expiry deadline in Unix milliseconds.
        retention_expires_at_unix_millis: u64,
    },
}

/// Success return record emitted by [`super::reconcile_firewall`] carrying resolved member, narrowed execution key, resolution arm, and optional keyed output digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileFirewallSuccessReturn {
    /// Reconciled operating-system host firewall adapter identifier.
    pub identifier: FirewallIdentifier,
    /// Narrowed non-`SagaRun` execution [`ExecutionStageIdempotencyKey`].
    pub stage_key: ExecutionStageIdempotencyKey,
    /// Closed reconciliation resolution carrying the settled [`FirewallOutput`] and fencing metadata.
    pub resolution: FirewallReconciliationResolution,
    /// Optional `64`-byte `KMAC256` [`KeyedDigest`] over the settled [`FirewallOutput`] when `fingerprint_context` was supplied.
    pub output_digest: Option<KeyedDigest>,
}

pub(super) struct AdmittedReconcilePreconditions<'a> {
    pub(super) registered: &'a FirewallReconcileMember,
    pub(super) operation: FirewallOperationKind,
    pub(super) finality_mode: FirewallFinalityMode,
    pub(super) execution_key: ExecutionStageIdempotencyKey,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) expected_output_form: FirewallOutputFormDescriptor,
}

pub(super) type AdmittedReconcilePreconditionsReturn<'a> =
    Result<AdmittedReconcilePreconditions<'a>, FirewallReconcileError>;
pub(super) type InspectHostRuleStateReturn = Result<FirewallOutput, FirewallReconcileError>;
pub(super) type InternalUnitReturn = Result<(), FirewallReconcileError>;
pub(super) type InternalOutcomeDecodeReturn<T> = Result<T, FirewallOutcomeCodecError>;
pub(super) type EncodedOutcomeFrameReturn = Result<Vec<u8>, FirewallOutcomeCodecError>;
pub(super) type OptionalOutputDigestReturn = Result<Option<KeyedDigest>, FirewallReconcileError>;
pub(super) type BoxedStageResumedOrReplayReturn =
    Result<Box<StageResumedOrReplayResponse>, FirewallReconcileError>;
pub(super) type BoxedStageOutcomeSettledReturn =
    Result<Box<StageOutcomeSettledResponse>, FirewallReconcileError>;
pub(super) type RehydratePresenceNonceReturn =
    Result<FirewallPresenceNonce, FirewallReconcileError>;
