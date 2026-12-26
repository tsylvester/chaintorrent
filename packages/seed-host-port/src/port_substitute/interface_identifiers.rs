//! Key-width, slot-index, namespace, and `KMAC256` customization constants, closed-set identifiers, and [`ChallengeSimulationTarget`] for [`super`].

use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::SeedHostObjectRole;

use super::interface_errors::SeedHostSubstituteSetupError;

/// Non-zero `256`-bit `SecretFormDescriptor::WrappingKey` byte width driving `KMAC256` input fingerprinting, at-rest store custody encryption, and deterministic Bao authentication.
pub const SUBSTITUTE_DIGEST_SECRET_BYTES: usize = 32;

/// Canonical lowercase ASCII holder namespace admitted by [`idempotency_store_port::declaration::IdempotencyNamespace::try_new`].
pub const SUBSTITUTE_DEFAULT_STORE_NAMESPACE: &str = "seed_host_port.substitute";

/// Single public multi-use [`boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode::PublicMultiUse`] output slot index recorded in settled outcomes and matched by [`crate::reconcile::reconcile_seed_host`].
pub const SUBSTITUTE_SETTLED_OUTPUT_SLOT_INDEX: u16 = 0;

/// Single positional [`idempotency_store_port::declaration::SingleUseCustodySlot`] index used whenever `SeedHostInputForm::single_use_ticket_form` is `Some`.
pub const SUBSTITUTE_SINGLE_USE_TICKET_SLOT_INDEX: u16 = 0;

/// `NIST SP 800-185` `KMAC256` customization tag isolating input-fingerprint key derivation.
pub const SUBSTITUTE_FINGERPRINT_KEY_CUSTOMIZATION: &[u8] =
    b"chaintorrent.seed-host-substitute.fingerprint-key.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating deterministic nonce custody derivation.
pub const SUBSTITUTE_NONCE_CUSTODY_CUSTOMIZATION: &[u8] =
    b"chaintorrent.seed-host-substitute.nonce-custody.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating deterministic Bao path and leaf authentication bytes.
pub const SUBSTITUTE_BAO_AUTHENTICATION_CUSTOMIZATION: &[u8] =
    b"chaintorrent.seed-host-substitute.bao-auth.v1";

/// `NIST SP 800-185` `KMAC256` customization tag isolating settled public output-slot digest derivation.
pub const SUBSTITUTE_OUTCOME_SLOT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.seed-host-substitute.outcome-slot.v1";

/// Closed identifier classifying every closed-set identifier domain in [`super`] so boundary refusals never hold domain names as raw text.
///
/// # Examples
///
/// ```
/// // Covers: SW-04@v3, SW-05@v3, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-AND-PARAM-ORDER
/// // Contract: SeedHostSubstituteDomain maps every closed variant to its canonical snake-case spelling and nonzero ascending wire code, round-trips known boundary inputs, and fails closed on unknown names and wire code 0.
/// // Arrange: all variants of SeedHostSubstituteDomain::ALL reversed for ordering verification.
/// // Act: sort through BTreeSet, round-trip name() and wire_code(), and probe unknown text and 0_u8.
/// // Assert: BTreeSet reproduces ALL verbatim, round-trips succeed, and unknown inputs return UnknownIdentifierName and UnknownWireCode under Domain.
/// use std::collections::BTreeSet;
///
/// use seed_host_port::port_substitute::{
///     SeedHostSubstituteDomain, SeedHostSubstituteSetupError,
/// };
///
/// // Arrange
/// let mut reversed = SeedHostSubstituteDomain::ALL.to_vec();
/// reversed.reverse();
///
/// // Act
/// let ordered: Vec<SeedHostSubstituteDomain> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let by_name = SeedHostSubstituteDomain::try_from_name("contract_check")?;
/// let by_code = SeedHostSubstituteDomain::try_from_wire_code(5_u8)?;
/// let bad_name = SeedHostSubstituteDomain::try_from_name("unknown_domain");
/// let bad_code = SeedHostSubstituteDomain::try_from_wire_code(0_u8);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), SeedHostSubstituteDomain::ALL.as_slice());
/// assert_eq!(by_name, SeedHostSubstituteDomain::ContractCheck);
/// assert_eq!(by_code, SeedHostSubstituteDomain::ContractCheck);
/// assert_eq!(
///     bad_name,
///     Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
///         domain: SeedHostSubstituteDomain::Domain,
///         unrecognized_name: String::from("unknown_domain"),
///     })
/// );
/// assert_eq!(
///     bad_code,
///     Err(SeedHostSubstituteSetupError::UnknownWireCode {
///         domain: SeedHostSubstituteDomain::Domain,
///         wire_code: 0_u8,
///     })
/// );
/// # Ok::<(), SeedHostSubstituteSetupError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostSubstituteDomain {
    /// Closed [`SeedHostSubstituteDomain`] domain (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed [`SeedHostSubstituteState`] domain (`"service_state"`, wire code `2_u8`).
    ServiceState,
    /// Closed [`SeedHostChallengeSimulationMode`] domain (`"challenge_mode"`, wire code `3_u8`).
    ChallengeMode,
    /// Closed [`SeedHostPortContractProfile`] domain (`"execution_profile"`, wire code `4_u8`).
    ExecutionProfile,
    /// Closed [`SeedHostPortContractCheck`] domain (`"contract_check"`, wire code `5_u8`).
    ContractCheck,
}

/// Two-arm boundary admission return alias for [`SeedHostSubstituteDomain`].
pub type SeedHostSubstituteDomainAdmissionReturn =
    Result<SeedHostSubstituteDomain, SeedHostSubstituteSetupError>;

/// Closed explicit outer-edge refusal, crash-after-lease, lost-response, and observed-no-effect operational state set for [`super::SeedHostPortSubstitute`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostSubstituteState {
    /// Normal operational state serving all admitted seed-host operations (`"healthy"`, wire code `1_u8`).
    Healthy,
    /// Outer-edge backend offline state returning `PreEffectFailure` with pre-custody ticket recovery (`"pre_effect_unavailable"`, wire code `2_u8`).
    PreEffectUnavailable,
    /// Outer-edge policy rejection state returning `ValueRefusal` with pre-custody ticket recovery (`"pre_effect_value_rejected"`, wire code `3_u8`).
    PreEffectValueRejected,
    /// Post-lease interruption state persisting unsettled lease and custody before returning `AmbiguousInFlightFailure` (`"ambiguous_in_flight_after_lease_grant"`, wire code `4_u8`).
    AmbiguousInFlightAfterLeaseGrant,
    /// Post-settlement lost-response state committing holdings and settlement before returning `SettledPostEffectFailure` (`"post_settlement_response_dropped"`, wire code `5_u8`).
    PostSettlementResponseDropped,
    /// Observed no-effect refusal settling a data-only `NoEffectObserved` outcome under the active lease (`"observed_no_effect_refusal"`, wire code `6_u8`).
    ObservedNoEffectRefusal,
}

/// Two-arm boundary admission return alias for [`SeedHostSubstituteState`].
pub type SeedHostSubstituteStateAdmissionReturn =
    Result<SeedHostSubstituteState, SeedHostSubstituteSetupError>;

/// Closed deterministic Option C1 verified-streaming Merkle custody-challenge fault-injection mode (`SW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostChallengeSimulationMode {
    /// Authentic verified-streaming Merkle custody response (`"authentic_custody"`, wire code `1_u8`).
    AuthenticCustody,
    /// Simulated false possession where challenged bytes are missing (`"false_possession_missing_bytes"`, wire code `2_u8`).
    FalsePossessionMissingBytes,
    /// Simulated missing external swarm locator mapping (`"unmapped_external_locator"`, wire code `3_u8`).
    UnmappedExternalLocator,
    /// Simulated audit-packet relation mismatch against the challenge request (`"mismatched_audit_relation"`, wire code `4_u8`).
    MismatchedAuditRelation,
    /// Simulated corrupted Bao authentication path or leaf bytes (`"corrupted_merkle_path_or_leaf"`, wire code `5_u8`).
    CorruptedMerklePathOrLeaf,
}

/// Two-arm boundary admission return alias for [`SeedHostChallengeSimulationMode`].
pub type SeedHostChallengeSimulationModeAdmissionReturn =
    Result<SeedHostChallengeSimulationMode, SeedHostSubstituteSetupError>;

/// Closed challenge fault-injection target making partial `(object_role, target_root)` combinations unrepresentable by construction (`SW-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChallengeSimulationTarget {
    /// Substitute-wide default challenge simulation mode applied when no per-holding override exists.
    SubstituteDefault,
    /// Per-holding challenge simulation override keyed by `(object_role, target_root)`.
    Holding {
        /// Ciphertext or header-sidecar object role of the targeted holding.
        object_role: SeedHostObjectRole,
        /// Canonical `64`-byte Merkle root of the targeted holding.
        target_root: MerkleRoot,
    },
}

/// Closed execution profile distinguishing deterministic package checks from out-of-band live-service verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostPortContractProfile {
    /// Deterministic substitute or recorded-fixture package check requiring `fault_injector: Some(_)` (`"deterministic_package_check"`, wire code `1_u8`).
    DeterministicPackageCheck,
    /// Out-of-band live-service verification where `fault_injector: None` cleanly skips fault-injection substeps (`"live_service_verification"`, wire code `2_u8`).
    LiveServiceVerification,
}

/// Two-arm boundary admission return alias for [`SeedHostPortContractProfile`].
pub type SeedHostPortContractProfileAdmissionReturn =
    Result<SeedHostPortContractProfile, SeedHostSubstituteSetupError>;

/// Closed identifier enumerating all seven port-contract checks executed by [`super::run_seed_host_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SeedHostPortContractCheck {
    /// Delegated `crate::call` producer and consumer baseline contract suites (`"baseline_producer_and_consumer_contracts"`, wire code `1_u8`).
    BaselineProducerAndConsumerContracts,
    /// Multi-homed `bytes64`-root sharing and monotonic `Obligated` retention checks (`"multi_homed_root_sharing_and_monotonic_obligated_retention"`, wire code `2_u8`).
    MultiHomedRootSharingAndMonotonicObligatedRetention,
    /// Deterministic `EvictVoluntaryLru` reclamation and `RefuseOverQuota` capacity enforcement (`"voluntary_lru_eviction_and_over_quota_refusal"`, wire code `3_u8`).
    VoluntaryLruEvictionAndOverQuotaRefusal,
    /// `Compensable` provisional saga visibility, `InspectArchive` parity, finalize, and compensate (`"compensable_saga_visibility_and_archive_parity"`, wire code `4_u8`).
    CompensableSagaVisibilityAndArchiveParity,
    /// Option C1 verified-streaming Merkle custody challenges across authentic and fault-injected responses (`"option_c1_streaming_merkle_custody_challenges"`, wire code `5_u8`).
    OptionC1StreamingMerkleCustodyChallenges,
    /// Monotonic fencing tokens, live-lease conflicts, and key-payload mismatch refusals (`"monotonic_fencing_live_lease_and_key_payload_mismatch"`, wire code `6_u8`).
    MonotonicFencingLiveLeaseAndKeyPayloadMismatch,
    /// Lapsed-lease reconciliation and crash-retry continuity through [`crate::reconcile::reconcile_seed_host`] (`"lapsed_lease_reconciliation_and_crash_continuity"`, wire code `7_u8`).
    LapsedLeaseReconciliationAndCrashContinuity,
}

/// Two-arm boundary admission return alias for [`SeedHostPortContractCheck`].
pub type SeedHostPortContractCheckAdmissionReturn =
    Result<SeedHostPortContractCheck, SeedHostSubstituteSetupError>;
