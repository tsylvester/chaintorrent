//! Public framing, bound, ceiling, and domain-customization constants and closed domain, encoding-version, member, slot, finality, crash-repetition, incident, protocol-profile, inherited-property, capability, dependency, compatibility, durable-job-state, recovery-action, record-disposition, and inner-dependency identifiers for [`super`].

use super::interface_error::OperatorEscalationDeclarationError;

/// Single leading `u8` encoding-version wire discriminant byte prepended ahead of every canonical frame (`1`).
pub const ENCODING_VERSION_TAG_BYTES: usize =
    protocol_products::deployment_identity::ENCODING_VERSION_TAG_BYTES;

/// Canonical byte width of `bytes64` identifiers and digests (`64`).
pub const BYTES64_IDENTIFIER_BYTES: usize =
    protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

/// Canonical byte width of an EVM `bytes20` principal address (`20`).
pub const EVM_PRINCIPAL_ID_BYTES: usize =
    protocol_products::deployment_identity::EVM_PRINCIPAL_ID_BYTES;

/// Canonical byte width of a [`protocol_products::merkle_commitment::MerkleRoot`] commitment (`64`).
pub const MERKLE_ROOT_BYTE_LENGTH: usize =
    protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

/// Fixed byte length of [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] correlation identifiers (`32`).
pub const CORRELATION_ID_BYTE_LENGTH: usize =
    boundary_wrappers::idempotency_primitives::CORRELATION_ID_BYTE_LENGTH;

/// Fixed byte length of [`boundary_wrappers::idempotency_primitives::StageIdempotencyKey`] stage or call identity digests (`64`).
pub const STAGE_IDENTITY_DIGEST_BYTE_LENGTH: usize =
    boundary_wrappers::idempotency_primitives::STAGE_IDENTITY_DIGEST_BYTE_LENGTH;

/// Minimum admitted clock-issued, escalation, and acknowledgement Unix timestamp in milliseconds (`1`).
pub const MIN_ISSUED_AT_UNIX_MILLIS: u64 =
    boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;

/// Minimum declared secret payload length in bytes (`1`).
pub const MIN_SECRET_BYTE_LENGTH: usize = boundary_wrappers::secret_wrapper::MIN_SECRET_BYTE_LENGTH;

/// Maximum declared secret payload length in bytes (`8_388_608`, 8 MiB).
pub const MAX_SECRET_BYTE_LENGTH: usize = boundary_wrappers::secret_wrapper::MAX_SECRET_BYTE_LENGTH;

/// Minimum declared single-use payload length in bytes (`1`).
pub const MIN_SINGLE_USE_BYTE_LENGTH: usize =
    boundary_wrappers::single_use_wrapper::MIN_SINGLE_USE_BYTE_LENGTH;

/// Maximum declared single-use payload length in bytes (`8_388_608`, 8 MiB).
pub const MAX_SINGLE_USE_BYTE_LENGTH: usize =
    boundary_wrappers::single_use_wrapper::MAX_SINGLE_USE_BYTE_LENGTH;

/// Header byte width `[product_tag, form_descriptor.wire_code()]` in keyed-digest transcripts (`2`).
pub const PRODUCT_DIGEST_HEADER_BYTES: usize =
    protocol_products::deployment_identity::PRODUCT_DIGEST_HEADER_BYTES;

/// Little-endian `u32` length-prefix byte width in keyed-digest transcripts (`4`).
pub const PRODUCT_DIGEST_LENGTH_PREFIX_BYTES: usize =
    protocol_products::deployment_identity::PRODUCT_DIGEST_LENGTH_PREFIX_BYTES;

/// Maximum caller-supplied `context` byte length accepted by `<Product>::keyed_digest` (`32_768`).
pub const MAX_PRODUCT_DIGEST_CONTEXT_BYTES: usize =
    protocol_products::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES;

/// Non-empty `42`-byte `NIST SP 800-185` `KMAC256` customization string `S` isolating operator-escalation product fingerprints from sibling domains.
pub const OPERATOR_ESCALATION_KEYED_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.operator-escalation.digest.v1";

/// Distinct nonzero per-product `KMAC256` transcript tag for [`super::OperatorEscalationAlertProduct`] (`1_u8`).
pub const ALERT_PRODUCT_DIGEST_TAG: u8 = 1_u8;

/// Distinct nonzero per-product `KMAC256` transcript tag for [`super::OperatorEscalationReceiptProduct`] (`2_u8`).
pub const RECEIPT_PRODUCT_DIGEST_TAG: u8 = 2_u8;

/// Minimum admitted reconciliation or compensation attempt counter (`1_u32`).
pub const MIN_ESCALATION_ATTEMPT_COUNT: u32 = 1_u32;

/// Maximum admitted reconciliation or compensation attempt counter (`65_535_u32`).
pub const MAX_ESCALATION_ATTEMPT_COUNT: u32 = 65_535_u32;

/// Minimum number of compensation steps carried on a compensation-failure alert (`1`).
pub const MIN_COMPENSATION_TRAIL_STEPS: usize = 1;

/// Maximum number of compensation steps carried on a compensation-failure alert (`32`).
pub const MAX_COMPENSATION_TRAIL_STEPS: usize = 32;

/// Pre-parse byte ceiling for canonical [`super::OperatorEscalationAlertProduct`] encodings (`8_192`, 8 KiB).
pub const MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES: usize = 8_192;

/// Exact fixed byte width of a `V1` canonical [`super::OperatorEscalationReceiptProduct`] frame (`193`).
pub const OPERATOR_ESCALATION_RECEIPT_V1_ENCODED_BYTES: usize = 193;

/// Pre-parse byte ceiling for canonical [`super::OperatorEscalationReceiptProduct`] encodings (`256`).
pub const MAX_OPERATOR_ESCALATION_RECEIPT_ENCODED_BYTES: usize = 256;

/// Closed identifier naming every identifier and form-descriptor domain in [`super`] for typed boundary refusals (`1_u8..=18_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationDomain {
    /// Domain of [`OperatorEscalationDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`OperatorEscalationEncodingVersion`] (`"encoding_version"`, wire code `2_u8`).
    EncodingVersion,
    /// Domain of [`OperatorEscalationIdentifier`] (`"member_identifier"`, wire code `3_u8`).
    MemberIdentifier,
    /// Domain of [`OperatorEscalationInputSlot`] (`"input_slot"`, wire code `4_u8`).
    InputSlot,
    /// Domain of [`OperatorEscalationFinalityMode`] (`"finality_mode"`, wire code `5_u8`).
    FinalityMode,
    /// Domain of [`EscalationCrashRepetition`] (`"crash_repetition"`, wire code `6_u8`).
    CrashRepetition,
    /// Domain of [`OperatorEscalationIncidentKind`] (`"incident_kind"`, wire code `7_u8`).
    IncidentKind,
    /// Domain of [`EscalationProtocolProfile`] (`"protocol_profile"`, wire code `8_u8`).
    ProtocolProfile,
    /// Domain of [`EscalationInheritedProperty`] (`"inherited_property"`, wire code `9_u8`).
    InheritedProperty,
    /// Domain of [`EscalatedCapabilityKind`] (`"escalated_capability"`, wire code `10_u8`).
    EscalatedCapability,
    /// Domain of [`DegradedDependencyKind`] (`"degraded_dependency"`, wire code `11_u8`).
    DegradedDependency,
    /// Domain of [`EscalationCompatibilityStatus`] (`"compatibility_status"`, wire code `12_u8`).
    CompatibilityStatus,
    /// Domain of [`EscalatedDurableJobState`] (`"durable_job_state"`, wire code `13_u8`).
    DurableJobState,
    /// Domain of [`OperatorRecoveryAction`] (`"recovery_action"`, wire code `14_u8`).
    RecoveryAction,
    /// Domain of [`EscalationRecordDisposition`] (`"record_disposition"`, wire code `15_u8`).
    RecordDisposition,
    /// Domain of [`super::OperatorEscalationAlertFormDescriptor`] (`"alert_form"`, wire code `16_u8`).
    AlertForm,
    /// Domain of [`super::OperatorEscalationReceiptFormDescriptor`] (`"receipt_form"`, wire code `17_u8`).
    ReceiptForm,
    /// Domain of [`OperatorEscalationInnerDependencyKind`] (`"inner_dependency"`, wire code `18_u8`).
    InnerDependency,
}

/// Two-arm boundary admission return type for [`OperatorEscalationDomain`].
pub type OperatorEscalationDomainAdmissionReturn =
    Result<OperatorEscalationDomain, OperatorEscalationDeclarationError>;

/// Closed additive canonical encoding-version identifier prepended ahead of every alert and receipt product frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationEncodingVersion {
    /// Initial `1`-byte versioned little-endian canonical frame (`"v1"`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`OperatorEscalationEncodingVersion`].
pub type OperatorEscalationEncodingVersionAdmissionReturn =
    Result<OperatorEscalationEncodingVersion, OperatorEscalationDeclarationError>;

/// Closed selectable member identifier for `operator-escalation-port` (carrying zero mock or substitute variants).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-CLOSED-ENUM-NAME-SPELLING@v2, BRANCH-CLOSED-ENUM-WIRE-CODE@v2, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED@v2, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED@v2
/// // Contract: OperatorEscalationIdentifier::Ipc maps to canonical spelling "operator_escalation_ipc" and wire code 1_u8 and round-trips through boundary admissions.
/// // Arrange: OperatorEscalationIdentifier::Ipc.
/// // Act: inspect name() and wire_code() and admit both back via try_from_name and try_from_wire_code.
/// // Assert: spelling equals "operator_escalation_ipc", wire_code equals 1_u8, and both admissions return Ok(Ipc).
/// use operator_escalation_port::declaration::{
///     OperatorEscalationDeclarationError, OperatorEscalationIdentifier,
/// };
///
/// // Arrange
/// let id = OperatorEscalationIdentifier::Ipc;
///
/// // Act
/// let by_name = OperatorEscalationIdentifier::try_from_name(id.name())?;
/// let by_code = OperatorEscalationIdentifier::try_from_wire_code(id.wire_code())?;
///
/// // Assert
/// assert_eq!(id.name(), "operator_escalation_ipc");
/// assert_eq!(id.wire_code(), 1_u8);
/// assert_eq!(by_name, id);
/// assert_eq!(by_code, id);
/// # Ok::<(), OperatorEscalationDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationIdentifier {
    /// Driven host-IPC operator escalation adapter identifier (`"operator_escalation_ipc"`, wire code `1_u8`).
    Ipc,
}

/// Two-arm boundary admission return type for [`OperatorEscalationIdentifier`].
pub type OperatorEscalationIdentifierAdmissionReturn =
    Result<OperatorEscalationIdentifier, OperatorEscalationDeclarationError>;

/// Closed identifier naming the sole boundary input slot of `operator-escalation-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationInputSlot {
    /// Secret-free incident-alert input slot (`"incident_alert"`, wire code `1_u8`).
    IncidentAlert,
}

/// Two-arm boundary admission return type for [`OperatorEscalationInputSlot`].
pub type OperatorEscalationInputSlotAdmissionReturn =
    Result<OperatorEscalationInputSlot, OperatorEscalationDeclarationError>;

/// Closed irreversible-stage finality mode identifier (`1_u8..=3_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationFinalityMode {
    /// Reversible via paired compensation stage (`"compensable"`, wire code `1_u8`).
    Compensable,
    /// Retries idempotently to completion without post-effect refusal (`"resumable"`, wire code `2_u8`).
    Resumable,
    /// Final once reached (`"terminal"`, wire code `3_u8`).
    Terminal,
}

/// Two-arm boundary admission return type for [`OperatorEscalationFinalityMode`].
pub type OperatorEscalationFinalityModeAdmissionReturn =
    Result<OperatorEscalationFinalityMode, OperatorEscalationDeclarationError>;

/// Closed crash-repetition behavior classification (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationCrashRepetition {
    /// Deduplicated on the driven channel by idempotency key (`"key_deduplicated"`, wire code `1_u8`).
    KeyDeduplicated,
    /// External delivery may repeat across crash recovery (`"may_repeat_after_crash"`, wire code `2_u8`).
    MayRepeatAfterCrash,
}

/// Two-arm boundary admission return type for [`EscalationCrashRepetition`].
pub type EscalationCrashRepetitionAdmissionReturn =
    Result<EscalationCrashRepetition, OperatorEscalationDeclarationError>;

/// Closed escalated-incident classification distinguishing unresolvable forward/finalizer leases from halted compensations (`1_u8..=2_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, BRANCH-INCIDENT-SCOPE-UNRESOLVABLE-LEASE-ADMITTED, BRANCH-INCIDENT-SCOPE-UNRESOLVABLE-LEASE-REFUSED, BRANCH-INCIDENT-SCOPE-COMPENSATION-FAILURE-ADMITTED, BRANCH-INCIDENT-SCOPE-COMPENSATION-FAILURE-REFUSED
/// // Contract: admits_idempotency_scope isolates forward/finalizer scopes under UnresolvableLease and compensation/run scopes under CompensationFailure.
/// // Arrange: UnresolvableLease and CompensationFailure paired with StageExecution and SagaCompensation.
/// // Act: evaluate admits_idempotency_scope across all four pairs.
/// // Assert: UnresolvableLease admits StageExecution and refuses SagaCompensation; CompensationFailure admits SagaCompensation and refuses StageExecution.
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use operator_escalation_port::declaration::OperatorEscalationIncidentKind;
///
/// // Arrange
/// let lease = OperatorEscalationIncidentKind::UnresolvableLease;
/// let comp = OperatorEscalationIncidentKind::CompensationFailure;
///
/// // Act
/// let lease_stage = lease.admits_idempotency_scope(IdempotencyScopeKind::StageExecution);
/// let lease_comp = lease.admits_idempotency_scope(IdempotencyScopeKind::SagaCompensation);
/// let comp_comp = comp.admits_idempotency_scope(IdempotencyScopeKind::SagaCompensation);
/// let comp_stage = comp.admits_idempotency_scope(IdempotencyScopeKind::StageExecution);
///
/// // Assert
/// assert!(lease_stage);
/// assert!(!lease_comp);
/// assert!(comp_comp);
/// assert!(!comp_stage);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationIncidentKind {
    /// Lapsed in-flight forward or finalizer lease that automatic reconciliation could not settle (`"unresolvable_lease"`, wire code `1_u8`).
    UnresolvableLease,
    /// Reverse-topological saga compensation pass that halted on unrecoverable failure (`"compensation_failure"`, wire code `2_u8`).
    CompensationFailure,
}

/// Two-arm boundary admission return type for [`OperatorEscalationIncidentKind`].
pub type OperatorEscalationIncidentKindAdmissionReturn =
    Result<OperatorEscalationIncidentKind, OperatorEscalationDeclarationError>;

/// Closed protocol-anchor profile classification (`1_u8..=3_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-PROFILE-HOST-ONLY-NO-CHAIN-ANCHORS, BRANCH-PROFILE-BASE-EVM-CHAIN-ANCHORS, BRANCH-PROFILE-CHAIN-PQ-CHAIN-ANCHORS
/// // Contract: EscalationProtocolProfile projects HostOnly to None and BaseEvm/ChainPq to their exact CAIP-2 namespace, principal form, and entitlement form.
/// // Arrange: HostOnly, BaseEvm, and ChainPq.
/// // Act: query expected_caip2_namespace, expected_principal_form, and expected_entitlement_form.
/// // Assert: HostOnly yields None, BaseEvm yields (Eip155, EvmBytes20, EvmUint256), and ChainPq yields (ChainPq, ProtocolBytes64, ProtocolBytes64).
/// use operator_escalation_port::declaration::EscalationProtocolProfile;
/// use protocol_products::deployment_identity::{
///     EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
/// };
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
///
/// // Arrange
/// let host = EscalationProtocolProfile::HostOnly;
/// let evm = EscalationProtocolProfile::BaseEvm;
/// let pq = EscalationProtocolProfile::ChainPq;
///
/// // Act & Assert
/// assert_eq!(host.expected_caip2_namespace(), None);
/// assert_eq!(evm.expected_caip2_namespace(), Some(Caip2ChainNamespace::Eip155));
/// assert_eq!(evm.expected_principal_form(), Some(PrincipalIdFormDescriptor::EvmBytes20));
/// assert_eq!(evm.expected_entitlement_form(), Some(EntitlementIdFormDescriptor::EvmUint256));
/// assert_eq!(pq.expected_caip2_namespace(), Some(Caip2ChainNamespace::ChainPq));
/// assert_eq!(pq.expected_principal_form(), Some(PrincipalIdFormDescriptor::ProtocolBytes64));
/// assert_eq!(pq.expected_entitlement_form(), Some(EntitlementIdFormDescriptor::ProtocolBytes64));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationProtocolProfile {
    /// Pure host-process escalation carrying zero chain protocol anchors (`"host_only"`, wire code `1_u8`).
    HostOnly,
    /// `Base` EVM protocol escalation carrying `eip155` `20`-byte principal / `uint256` entitlement anchors (`"base_evm"`, wire code `2_u8`).
    BaseEvm,
    /// `Chain_PQ` post-quantum protocol escalation carrying `chainpq` `64`-byte principal and entitlement anchors (`"chain_pq"`, wire code `3_u8`).
    ChainPq,
}

/// Two-arm boundary admission return type for [`EscalationProtocolProfile`].
pub type EscalationProtocolProfileAdmissionReturn =
    Result<EscalationProtocolProfile, OperatorEscalationDeclarationError>;

/// Closed form-property identifier inherited by [`super::OperatorEscalationReceiptFormDescriptor`] from [`OperatorEscalationInputSlot::IncidentAlert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationInheritedProperty {
    /// Inherited [`OperatorEscalationIncidentKind`] property (`"incident_kind"`, wire code `1_u8`).
    IncidentKind,
    /// Inherited [`EscalationProtocolProfile`] property (`"protocol_profile"`, wire code `2_u8`).
    ProtocolProfile,
}

/// Two-arm boundary admission return type for [`EscalationInheritedProperty`].
pub type EscalationInheritedPropertyAdmissionReturn =
    Result<EscalationInheritedProperty, OperatorEscalationDeclarationError>;

/// Closed identifier enumerating every irreversible capability and stage reconciled by the background completer (`1_u8..=18_u8`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalatedCapabilityKind {
    /// Atomic or staged host filesystem commit (`"filesystem_commit"`, wire code `1_u8`).
    FilesystemCommit,
    /// Durable idempotency-store record or custody operation (`"idempotency_custody"`, wire code `2_u8`).
    IdempotencyCustody,
    /// Host OS service-manager registration or lifecycle transition (`"service_lifecycle"`, wire code `3_u8`).
    ServiceLifecycle,
    /// Host OS credential-store or keyring entry mutation (`"os_credential_store"`, wire code `4_u8`).
    OsCredentialStore,
    /// Host firewall rule installation or rollback (`"host_firewall"`, wire code `5_u8`).
    HostFirewall,
    /// Package-manager registry redirect installation or revert (`"package_manager_redirect"`, wire code `6_u8`).
    PackageManagerRedirect,
    /// Content-addressed local CAS object commit (`"content_addressed_cas"`, wire code `7_u8`).
    ContentAddressedCas,
    /// Seed-host pinning or swarm holding reservation (`"seed_host_holding"`, wire code `8_u8`).
    SeedHostHolding,
    /// Cryptographic keyring custody persistence (`"keyring_custody"`, wire code `9_u8`).
    KeyringCustody,
    /// On-chain delivery payment lock settlement (`"payment_lock"`, wire code `10_u8`).
    PaymentLock,
    /// Signed account intent submission (`"intent_submission"`, wire code `11_u8`).
    IntentSubmission,
    /// Verified delivery saga stage (`"delivery_stage"`, wire code `12_u8`).
    DeliveryStage,
    /// Identity registration or rotation saga stage (`"identity_stage"`, wire code `13_u8`).
    IdentityStage,
    /// First-finder discovery or registration saga stage (`"first_finder_stage"`, wire code `14_u8`).
    FirstFinderStage,
    /// Manifest or package resolution saga stage (`"resolution_stage"`, wire code `15_u8`).
    ResolutionStage,
    /// Local package installation saga stage (`"install_stage"`, wire code `16_u8`).
    InstallStage,
    /// Asset or deployment publication saga stage (`"publish_stage"`, wire code `17_u8`).
    PublishStage,
    /// Publisher escrow voucher claim saga stage (`"claim_stage"`, wire code `18_u8`).
    ClaimStage,
}

/// Two-arm boundary admission return type for [`EscalatedCapabilityKind`].
pub type EscalatedCapabilityKindAdmissionReturn =
    Result<EscalatedCapabilityKind, OperatorEscalationDeclarationError>;

/// Closed identifier classifying degraded outside dependencies surfaced to the operator (`1_u8..=11_u8`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DegradedDependencyKind {
    /// Local host filesystem or volume (`"local_filesystem"`, wire code `1_u8`).
    LocalFilesystem,
    /// Durable idempotency store backend (`"durable_store"`, wire code `2_u8`).
    DurableStore,
    /// Host OS service-manager daemon (`"os_service_manager"`, wire code `3_u8`).
    OsServiceManager,
    /// Host OS secret keyring backend (`"os_keyring"`, wire code `4_u8`).
    OsKeyring,
    /// Host firewall subsystem (`"firewall_subsystem"`, wire code `5_u8`).
    FirewallSubsystem,
    /// External package-manager toolchain (`"package_toolchain"`, wire code `6_u8`).
    PackageToolchain,
    /// Swarm seed-host peer endpoint (`"swarm_seed_peer"`, wire code `7_u8`).
    SwarmSeedPeer,
    /// On-chain RPC provider quorum (`"chain_rpc_quorum"`, wire code `8_u8`).
    ChainRpcQuorum,
    /// Sponsored transaction relayer endpoint (`"sponsored_relayer"`, wire code `9_u8`).
    SponsoredRelayer,
    /// Publisher claim-verifier attestation service (`"claim_verifier_service"`, wire code `10_u8`).
    ClaimVerifierService,
    /// Local operator IPC transport channel (`"local_ipc_channel"`, wire code `11_u8`).
    LocalIpcChannel,
}

/// Two-arm boundary admission return type for [`DegradedDependencyKind`].
pub type DegradedDependencyKindAdmissionReturn =
    Result<DegradedDependencyKind, OperatorEscalationDeclarationError>;

/// Closed compatibility decision active at incident escalation time (`1_u8..=4_u8`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationCompatibilityStatus {
    /// Cryptographic suite and schema version are admitted (`"suite_admitted"`, wire code `1_u8`).
    SuiteAdmitted,
    /// Referenced cryptographic parameter set has been retired (`"parameter_set_retired"`, wire code `2_u8`).
    ParameterSetRetired,
    /// Target chain namespace or contract deployment is frozen for migration (`"chain_migration_frozen"`, wire code `3_u8`).
    ChainMigrationFrozen,
    /// Observed durable or wire schema version is unsupported (`"schema_version_unsupported"`, wire code `4_u8`).
    SchemaVersionUnsupported,
}

/// Two-arm boundary admission return type for [`EscalationCompatibilityStatus`].
pub type EscalationCompatibilityStatusAdmissionReturn =
    Result<EscalationCompatibilityStatus, OperatorEscalationDeclarationError>;

/// Closed durable job state classification paired with an [`OperatorEscalationIncidentKind`] (`1_u8..=5_u8`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: RO-05@v2, BRANCH-JOB-STATE-ADMITTED-FOR-UNRESOLVABLE-LEASE, BRANCH-JOB-STATE-ADMITTED-FOR-COMPENSATION-FAILURE, BRANCH-JOB-STATE-REFUSED-CROSS-INCIDENT
/// // Contract: EscalatedDurableJobState::is_admitted_for_incident partitions forward/finalizer states under UnresolvableLease and CompensationHalted under CompensationFailure.
/// // Arrange: LapsedInFlightUnresolvable and CompensationHalted paired with both incident kinds.
/// // Act: evaluate is_admitted_for_incident across all four pairs.
/// // Assert: LapsedInFlightUnresolvable is admitted only for UnresolvableLease; CompensationHalted is admitted only for CompensationFailure.
/// use operator_escalation_port::declaration::{
///     EscalatedDurableJobState, OperatorEscalationIncidentKind,
/// };
///
/// // Arrange
/// let lapsed = EscalatedDurableJobState::LapsedInFlightUnresolvable;
/// let halted = EscalatedDurableJobState::CompensationHalted;
///
/// // Act & Assert
/// assert!(lapsed.is_admitted_for_incident(OperatorEscalationIncidentKind::UnresolvableLease));
/// assert!(!lapsed.is_admitted_for_incident(OperatorEscalationIncidentKind::CompensationFailure));
/// assert!(halted.is_admitted_for_incident(OperatorEscalationIncidentKind::CompensationFailure));
/// assert!(!halted.is_admitted_for_incident(OperatorEscalationIncidentKind::UnresolvableLease));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalatedDurableJobState {
    /// In-flight lease elapsed without deterministic service settlement proof (`"lapsed_in_flight_unresolvable"`, wire code `1_u8`).
    LapsedInFlightUnresolvable,
    /// Stale lease holder observed a newer [`boundary_wrappers::idempotency_primitives::FencingToken`] (`"superseded_token_observed"`, wire code `2_u8`).
    SupersededTokenObserved,
    /// Replayed key presented a diverging [`boundary_wrappers::idempotency_primitives::InputFingerprint`] (`"custody_fingerprint_diverged"`, wire code `3_u8`).
    CustodyFingerprintDiverged,
    /// Reverse-topological compensation pass halted before completion (`"compensation_halted"`, wire code `4_u8`).
    CompensationHalted,
    /// Post-refusal-window saga finalizer remained blocked across retry bounds (`"finalizer_blocked"`, wire code `5_u8`).
    FinalizerBlocked,
}

/// Two-arm boundary admission return type for [`EscalatedDurableJobState`].
pub type EscalatedDurableJobStateAdmissionReturn =
    Result<EscalatedDurableJobState, OperatorEscalationDeclarationError>;

/// Closed non-bypass recovery action recommended to the operator (`1_u8..=7_u8`, `XA-04`, `RO-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorRecoveryAction {
    /// Execute the guided non-bypass repair workflow (`"run_guided_repair"`, wire code `1_u8`).
    RunGuidedRepair,
    /// Inspect local filesystem and durable-store directory permissions (`"inspect_store_root_permissions"`, wire code `2_u8`).
    InspectStoreRootPermissions,
    /// Restore connectivity to the configured RPC provider quorum (`"restore_quorum_rpc_connectivity"`, wire code `3_u8`).
    RestoreQuorumRpcConnectivity,
    /// Verify availability and unlock state of the custody root keyring device (`"verify_custody_root_device"`, wire code `4_u8`).
    VerifyCustodyRootDevice,
    /// Reconcile pending on-chain settlement finality (`"reconcile_pending_chain_settlement"`, wire code `5_u8`).
    ReconcilePendingChainSettlement,
    /// Revert package-manager redirect configuration cleanly (`"revert_package_redirect_cleanly"`, wire code `6_u8`).
    RevertPackageRedirectCleanly,
    /// Upgrade to a compatible application release supporting the retired suite or schema (`"upgrade_compatible_release"`, wire code `7_u8`).
    UpgradeCompatibleRelease,
}

/// Two-arm boundary admission return type for [`OperatorRecoveryAction`].
pub type OperatorRecoveryActionAdmissionReturn =
    Result<OperatorRecoveryAction, OperatorEscalationDeclarationError>;

/// Closed acknowledgement record disposition distinguishing first-time recording from idempotent deduplicated replay (`1_u8..=2_u8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EscalationRecordDisposition {
    /// Incident was newly recorded under its idempotency key (`"newly_recorded"`, wire code `1_u8`).
    NewlyRecorded,
    /// Matching incident was already recorded under its idempotency key (`"deduplicated_replay"`, wire code `2_u8`).
    DeduplicatedReplay,
}

/// Two-arm boundary admission return type for [`EscalationRecordDisposition`].
pub type EscalationRecordDispositionAdmissionReturn =
    Result<EscalationRecordDisposition, OperatorEscalationDeclarationError>;

/// Closed inner family or port dependency identifier declared on an `operator-escalation-port` member (`1_u8..=2_u8`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-CLOSED-ENUM-NAME-SPELLING@v2, BRANCH-CLOSED-ENUM-WIRE-CODE@v2, BRANCH-CLOSED-ENUM-TRY-FROM-NAME-ADMITTED@v2, BRANCH-CLOSED-ENUM-TRY-FROM-WIRE-CODE-ADMITTED@v2
/// // Contract: OperatorEscalationInnerDependencyKind maps IdempotencyStore and ProcessClock to distinct snake-case spellings and nonzero wire codes and round-trips via boundary admissions.
/// // Arrange: OperatorEscalationInnerDependencyKind::ALL.
/// // Act: inspect name() and wire_code() and admit each variant back via try_from_name and try_from_wire_code.
/// // Assert: spellings equal ["idempotency_store", "process_clock"], wire codes equal [1, 2], and both admissions return each variant unchanged.
/// use operator_escalation_port::declaration::{
///     OperatorEscalationDeclarationError, OperatorEscalationInnerDependencyKind,
/// };
///
/// // Arrange
/// let all = OperatorEscalationInnerDependencyKind::ALL;
///
/// // Act & Assert
/// assert_eq!(
///     all.map(OperatorEscalationInnerDependencyKind::name),
///     ["idempotency_store", "process_clock"]
/// );
/// assert_eq!(
///     all.map(OperatorEscalationInnerDependencyKind::wire_code),
///     [1_u8, 2_u8]
/// );
/// for dep in all {
///     assert_eq!(OperatorEscalationInnerDependencyKind::try_from_name(dep.name())?, dep);
///     assert_eq!(OperatorEscalationInnerDependencyKind::try_from_wire_code(dep.wire_code())?, dep);
/// }
/// # Ok::<(), OperatorEscalationDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OperatorEscalationInnerDependencyKind {
    /// Injected `idempotency-store-port/call` dependency for lease acquisition, fencing, and settled replay (`"idempotency_store"`, wire code `1_u8`).
    IdempotencyStore,
    /// Injected `clock-port/call` dependency for monotonic Unix millisecond recording timestamps (`"process_clock"`, wire code `2_u8`).
    ProcessClock,
}

/// Two-arm boundary admission return type for [`OperatorEscalationInnerDependencyKind`].
pub type OperatorEscalationInnerDependencyKindAdmissionReturn =
    Result<OperatorEscalationInnerDependencyKind, OperatorEscalationDeclarationError>;
