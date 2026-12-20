//! Closed domain, disposition, capability, recovery-action, and boundary-slot identifiers and admission return aliases for [`super`].

use crate::declaration::{IngestInputSlot, IngestOutputSlot};

use super::interface_error::IngestErrorValidationError;

/// Closed domain identifier typing unknown-spelling and unknown-wire-code refusals without holding domain names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestErrorDomain {
    /// Domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Concrete-independent disposition set (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Failed ingest capability set (`"failed_capability"`, wire code `3_u8`).
    FailedCapability,
    /// Fail-closed safe recovery action set (`"recovery_action"`, wire code `4_u8`).
    RecoveryAction,
}

/// Two-arm boundary admission return type for [`IngestErrorDomain`].
pub type IngestErrorDomainAdmissionReturn = Result<IngestErrorDomain, IngestErrorValidationError>;

/// Closed four-arm concrete-independent failure disposition for `ingest-port` (`FF-01`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, XA-04, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME-AND-WIRE-CODE, BRANCH-DISPOSITION-NARROWING-AND-POSTURE-GATES
/// // Contract: IngestDisposition exposes strictly ascending ALL with canonical names, nonzero wire codes, boundary admissions, read-only posture gating, and lossless narrowing.
/// // Arrange: all four closed IngestDisposition variants and IngestEffectPosture::ReadOnlyNonIrreversible.
/// // Act: inspect names, wire codes, boundary admissions, posture/recovery gates, and into_narrowing round-trips.
/// // Assert: ALL is strictly ascending, spellings and wire codes round-trip, only ValueRefusal and PreEffectFailure admit single-use recovery and read-only posture, and narrowing widens identically.
/// use ingest_port::declaration::IngestEffectPosture;
/// use ingest_port::error::{
///     IngestDisposition, IngestDispositionNarrowing, IngestErrorValidationError,
///     PostCustodyIngestDisposition, PreEffectIngestDisposition,
/// };
///
/// // Arrange
/// let all = IngestDisposition::ALL;
/// let posture = IngestEffectPosture::ReadOnlyNonIrreversible;
///
/// // Act
/// let names = all.map(IngestDisposition::name);
/// let codes = all.map(IngestDisposition::wire_code);
/// let admitted_name = IngestDisposition::try_from_name("pre_effect_failure")?;
/// let admitted_code = IngestDisposition::try_from_wire_code(3_u8)?;
/// let recovery_flags = all.map(IngestDisposition::admits_single_use_recovery);
/// let posture_flags = all.map(|disposition| disposition.is_admitted_for_effect_posture(posture));
/// let narrowed_pre = IngestDisposition::PreEffectFailure.into_narrowing();
/// let narrowed_post = IngestDisposition::SettledPostEffectFailure.into_narrowing();
/// let widened = all.map(|disposition| match disposition.into_narrowing() {
///     IngestDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
///     IngestDispositionNarrowing::PostCustody(post) => post.into_disposition(),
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
/// assert_eq!(admitted_name, IngestDisposition::PreEffectFailure);
/// assert_eq!(admitted_code, IngestDisposition::SettledPostEffectFailure);
/// assert_eq!(recovery_flags, [true, true, false, false]);
/// assert_eq!(posture_flags, [true, true, false, false]);
/// assert_eq!(
///     narrowed_pre,
///     IngestDispositionNarrowing::PreEffect(PreEffectIngestDisposition::PreEffectFailure)
/// );
/// assert_eq!(
///     narrowed_post,
///     IngestDispositionNarrowing::PostCustody(
///         PostCustodyIngestDisposition::SettledPostEffectFailure
///     )
/// );
/// assert_eq!(widened, all);
/// # Ok::<(), IngestErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestDisposition {
    /// Payload, receipt, tarball, attestation, or escrow refusal with zero irreversible effect performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`IngestDisposition`].
pub type IngestDispositionAdmissionReturn = Result<IngestDisposition, IngestErrorValidationError>;

/// Narrowed pre-effect [`IngestDisposition`] subset admitting single-use input recovery by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PreEffectIngestDisposition {
    /// Value refusal disposition (`"value_refusal"`).
    ValueRefusal,
    /// Pre-effect failure disposition (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Narrowed post-custody [`IngestDisposition`] subset forbidding single-use input attachment by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PostCustodyIngestDisposition {
    /// Settled post-effect failure disposition (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Ambiguous in-flight failure disposition (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed consuming narrowing sum partitioning [`IngestDisposition`] into pre-effect versus post-custody subsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestDispositionNarrowing {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    PreEffect(PreEffectIngestDisposition),
    /// Narrowed post-custody disposition forbidding single-use input attachment.
    PostCustody(PostCustodyIngestDisposition),
}

/// Closed identifier naming the failed `ingest-port` capability without parsing diagnostic text (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestFailedCapability {
    /// Family dispatch, member selection, or idempotency guard (`"family_dispatch"`, wire code `1_u8`).
    FamilyDispatch,
    /// Boundary receipt framing, form descriptor, or declaration validation (`"receipt_validation"`, wire code `2_u8`).
    ReceiptValidation,
    /// Bounded upstream HTTP/TLS 1.3 transport fetch (`"upstream_transport"`, wire code `3_u8`).
    UpstreamTransport,
    /// Immutable tarball byte bounds, SRI digest, and `CT-MERKLE-512-4K-V1` integrity (`"tarball_integrity"`, wire code `4_u8`).
    TarballIntegrity,
    /// Upstream `ECDSA P-256` / `P-384` release-attestation verification (`"attestation_verification"`, wire code `5_u8`).
    AttestationVerification,
    /// First Finder zero-maintainer-commitment escrow provenance binding (`"escrow_provenance_binding"`, wire code `6_u8`).
    EscrowProvenanceBinding,
}

/// Two-arm boundary admission return type for [`IngestFailedCapability`].
pub type IngestFailedCapabilityAdmissionReturn =
    Result<IngestFailedCapability, IngestErrorValidationError>;

/// Closed identifier naming a fail-closed safe recovery action with zero insecure TLS, digest, or attestation bypasses (`FF-01`, `PC-02`, `XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestRecoveryAction {
    /// Fall back to verified swarm grants or cached immutable objects (`"fallback_to_swarm_grant_or_cache"`, wire code `1_u8`).
    FallbackToSwarmGrantOrCache,
    /// Mark the corrupted or conflicting root dead and bootstrap a fresh alias (`"mark_root_dead_and_bootstrap_fresh_alias"`, wire code `2_u8`).
    MarkRootDeadAndBootstrapFreshAlias,
    /// Inspect the requested package specifier, lockfile integrity, and attestation statement (`"inspect_package_specifier_and_lockfile"`, wire code `3_u8`).
    InspectPackageSpecifierAndLockfile,
    /// Refresh governance-published upstream `SourceKey` records (`"refresh_governance_source_keys"`, wire code `4_u8`).
    RefreshGovernanceSourceKeys,
    /// Reconcile settled execution state or escalate the in-flight idempotency key (`"reconcile_or_escalate_in_flight_key"`, wire code `5_u8`).
    ReconcileOrEscalateInFlightKey,
    /// Correct the admitted plan selection, member wiring, or form descriptors (`"correct_admitted_plan_selection"`, wire code `6_u8`).
    CorrectAdmittedPlanSelection,
}

/// Two-arm boundary admission return type for [`IngestRecoveryAction`].
pub type IngestRecoveryActionAdmissionReturn =
    Result<IngestRecoveryAction, IngestErrorValidationError>;

/// Closed boundary slot identifier typing receipt form refusals without holding slot names as raw strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestBoundarySlot {
    /// Pre-invocation ingest input slot from [`crate::declaration::IngestInputSlot`].
    Input(IngestInputSlot),
    /// Post-invocation ingest output slot from [`crate::declaration::IngestOutputSlot`].
    Output(IngestOutputSlot),
}
