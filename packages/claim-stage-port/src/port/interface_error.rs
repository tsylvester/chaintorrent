//! Bounds constants, closed [`ClaimStageObservationKind`] identifier, and non-single-use value and output validation error [`ClaimStagePortValidationError`] for [`super`].

use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};
use protocol_products::swarm_locators::SwarmLocatorScope;

use crate::declaration::{
    ClaimStageOperation, IssuanceHandoverPolicy, ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::error::MAX_RECOVERED_PIECE_GROUP_KEYS;

/// Maximum `SidecarEntryProduct` count admitted per [`super::ClaimStageSidecarBundle`], reusing [`MAX_RECOVERED_PIECE_GROUP_KEYS`] (`1_024_usize`, `LC-09`).
pub const MAX_SIDECAR_ENTRIES_PER_BUNDLE: usize = MAX_RECOVERED_PIECE_GROUP_KEYS;

/// Maximum total reported sidecar locators on [`super::SuccessorHashCardOutput`], matching `MAX_LIVE_PARAMETER_SETS_PER_ASSET * MAX_LOCATORS_PER_SWARM_OBJECT` (`32 * 8 = 256`, `PC-05`, `CD-06`, `LC-09`).
pub const MAX_SUCCESSOR_SIDECAR_LOCATORS: usize = 256_usize;

/// Two-arm boundary admission return alias for [`ClaimStageObservationKind::try_from_name`] and [`ClaimStageObservationKind::try_from_wire_code`].
pub type ClaimStageObservationKindAdmissionReturn =
    Result<ClaimStageObservationKind, ClaimStagePortValidationError>;

/// Closed identifier classifying a [`super::ClaimStageSettlementObservation`] outcome in strictly ascending derived `Ord` and nonzero `wire_code` order (`1_u8..=3_u8`, reserving `0_u8` outside `ALL`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, X33, BRANCH-OBSERVATION-KIND-ORDER-AND-PROJECTIONS, BRANCH-OBSERVATION-KIND-ADMIT-NAME, BRANCH-OBSERVATION-KIND-ADMIT-WIRE-CODE
/// // Contract: ClaimStageObservationKind::ALL is ordered in strictly ascending Ord and 1..=3 wire_code order, and every variant round-trips through try_from_name and try_from_wire_code.
/// // Arrange: iterate over ClaimStageObservationKind::ALL.
/// // Act: query name and wire_code and admit back via try_from_name and try_from_wire_code.
/// // Assert: every variant round-trips identically and wire codes are 1, 2, 3.
/// use claim_stage_port::port::{ClaimStageObservationKind, ClaimStagePortValidationError};
///
/// // Arrange
/// let all = ClaimStageObservationKind::ALL;
///
/// // Act
/// let codes: Vec<u8> = all.iter().map(|kind| kind.wire_code()).collect();
/// for kind in all {
///     let by_name = ClaimStageObservationKind::try_from_name(kind.name())?;
///     let by_code = ClaimStageObservationKind::try_from_wire_code(kind.wire_code())?;
///     assert_eq!(by_name, kind);
///     assert_eq!(by_code, kind);
/// }
///
/// // Assert
/// assert_eq!(codes, vec![1_u8, 2_u8, 3_u8]);
/// # Ok::<(), ClaimStagePortValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimStageObservationKind {
    /// No prior settled output or refused outcome is recorded for the queried key and deduplication identity.
    Unrecorded,
    /// A settled [`super::ClaimStageOutput`] was observed for the queried key and deduplication identity.
    SettledOutput,
    /// A settled data-only refused [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] was observed.
    RefusedOutcome,
}

/// Concrete-independent, secret-free validation error returned by non-single-use value, observation-kind, and output constructors in [`super`] (`PC-03` to `PC-07`, `CD-06`, `LC-09`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: PC-07, X33, BRANCH-OBSERVATION-KIND-REFUSE-INVALID-WIRE-CODE, BRANCH-PORT-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: ClaimStageObservationKind::try_from_wire_code(0) fails closed with InvalidObservationKindWireCode whose Display is secret-free and source() is None.
/// // Arrange: reserved zero wire code 0_u8.
/// // Act: call ClaimStageObservationKind::try_from_wire_code(0_u8) and inspect Display and source().
/// // Assert: returns Err(InvalidObservationKindWireCode { wire_code: 0 }) with non-empty Display mentioning 0 and source() == None.
/// use std::error::Error;
/// use claim_stage_port::port::{ClaimStageObservationKind, ClaimStagePortValidationError};
///
/// // Arrange
/// let reserved_code = 0_u8;
///
/// // Act
/// let error = ClaimStageObservationKind::try_from_wire_code(reserved_code).unwrap_err();
/// let rendered = error.to_string();
///
/// // Assert
/// assert_eq!(error, ClaimStagePortValidationError::InvalidObservationKindWireCode { wire_code: 0 });
/// assert!(rendered.contains('0'));
/// assert!(error.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimStagePortValidationError {
    /// Boundary text matched no canonical spelling in [`ClaimStageObservationKind::ALL`].
    UnrecognizedObservationKindName {
        /// The unrecognized input text supplied at the boundary.
        unrecognized_name: String,
    },
    /// Boundary wire code was `0_u8` or matched no code in [`ClaimStageObservationKind::ALL`].
    InvalidObservationKindWireCode {
        /// The invalid wire code byte supplied at the boundary.
        wire_code: u8,
    },
    /// Verifier key identifier was all-zero (`[0_u8; 64]`).
    ZeroVerifierKeyId,
    /// Verifier signature scheme was disallowed by the verifier [`protocol_products::key_commitment::HandshakeKeyCommitment`] form descriptor.
    DisallowedVerifierKeyScheme {
        /// Form descriptor of the supplied handshake key commitment.
        form_descriptor: HandshakeKeyCommitmentFormDescriptor,
        /// Disallowed verifier signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Verifier key validity window had zero start or non-positive duration (`valid_from == 0 || valid_until <= valid_from`).
    InvalidVerifierKeyValidityWindow {
        /// Supplied validity window start timestamp in Unix seconds.
        valid_from_unix_seconds: u64,
        /// Supplied validity window end timestamp in Unix seconds.
        valid_until_unix_seconds: u64,
    },
    /// Principal identifier form disagreed with the `CAIP-2` chain namespace (`Eip155 <-> EvmBytes20`, `ChainPq <-> ProtocolBytes64`).
    PrincipalNamespaceMismatch {
        /// Expected `CAIP-2` chain namespace.
        caip2_namespace: Caip2ChainNamespace,
        /// Actual principal identifier form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Explicit `(verifier_key_id, voucher_nonce)` spend key was omitted on an operation requiring a claim voucher.
    MissingVoucherSpendKey,
    /// Explicit voucher spend key was supplied on an operation that does not consume a claim voucher.
    UnexpectedVoucherSpendKey {
        /// Claim-stage operation disallowing a voucher spend key.
        operation: ClaimStageOperation,
    },
    /// Sidecar Merkle root product did not carry [`MerkleObjectRole::Sidecar`].
    InvalidSidecarRootRole {
        /// Actual Merkle object role on the supplied sidecar root.
        actual_role: MerkleObjectRole,
    },
    /// Swarm locator slice count fell outside the admitted inclusive bounds.
    LocatorCountOutOfBounds {
        /// Minimum admitted locator count.
        min_count: usize,
        /// Maximum admitted locator count.
        max_count: usize,
        /// Actual supplied locator count.
        actual_count: usize,
    },
    /// A swarm locator carried a scope disagreeing with the expected target scope.
    InvalidLocatorScope {
        /// Expected swarm locator scope.
        expected_scope: SwarmLocatorScope,
        /// Actual swarm locator scope encountered.
        actual_scope: SwarmLocatorScope,
    },
    /// Swarm locators in one bundle mixed distinct [`protocol_products::swarm_locators::SwarmLocatorForm`] descriptors.
    MixedSwarmLocatorForms,
    /// Duplicate [`protocol_products::swarm_locators::SwarmLocatorProduct`] entries appeared in one locator list.
    DuplicateSwarmLocator,
    /// Sidecar entry slice count fell outside `1..=MAX_SIDECAR_ENTRIES_PER_BUNDLE`.
    SidecarEntryCountOutOfBounds {
        /// Minimum admitted sidecar entry count.
        min_count: usize,
        /// Maximum admitted sidecar entry count.
        max_count: usize,
        /// Actual supplied sidecar entry count.
        actual_count: usize,
    },
    /// Sidecar entries in one bundle mixed distinct [`protocol_products::capsule_and_key_forms::SidecarEntryFormDescriptor`] values.
    MixedSidecarEntryForms,
    /// Option C1 plaintext-root disclosure mode was disallowed by the deployment hash-card form descriptor.
    HashCardDisclosureDisallowed {
        /// Closed form descriptor of the deployment hash card.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Disallowed plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
    },
    /// Settlement timestamp was below `MIN_ISSUED_AT_UNIX_MILLIS` (`0`).
    ZeroSettlementTimestamp,
    /// Claimed deployment identifier list count fell outside `1..=MAX_CLAIM_SET_RECORD_COUNT`.
    ClaimedDeploymentCountOutOfBounds {
        /// Minimum admitted claimed deployment count.
        min_count: usize,
        /// Maximum admitted claimed deployment count.
        max_count: usize,
        /// Actual supplied claimed deployment count.
        actual_count: usize,
    },
    /// Duplicate [`protocol_products::deployment_identity::DeploymentId`] appeared in `claimed_deployment_ids`.
    DuplicateClaimedDeploymentId,
    /// Claim-set Merkle root product did not carry [`MerkleObjectRole::ClaimSet`].
    InvalidClaimSetRootRole {
        /// Actual Merkle object role on the supplied claim-set root.
        actual_role: MerkleObjectRole,
    },
    /// Live parameter-set count fell outside `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET`.
    LiveParameterSetCountOutOfBounds {
        /// Actual supplied live parameter-set count.
        actual_count: u16,
        /// Minimum admitted live parameter-set count.
        min_count: u16,
        /// Maximum admitted live parameter-set count.
        max_count: u16,
    },
    /// Handover acceptance output did not carry [`IssuanceHandoverPolicy::EncryptedWithCompatibilityProof`].
    InvalidHandoverAcceptancePolicy {
        /// Actual supplied handover policy.
        actual_policy: IssuanceHandoverPolicy,
    },
    /// Handover acceptance output did not carry [`OutputSlotCustodyMode::EncryptedSingleUseClaimOnce`].
    InvalidHandoverAcceptanceCustodyMode {
        /// Actual supplied output custody mode.
        actual_mode: OutputSlotCustodyMode,
    },
    /// Delivery statement form's `expected_proof_form()` disagreed with the supplied delivery proof form.
    StatementProofMismatch,
    /// Envelope product form or algebra disagreed with the declared envelope algebra or statement envelope form.
    EnvelopeMismatch,
    /// Added-sidecar output did not carry [`SidecarMutationPolicy::AppendForNewlyLiveSet`].
    InvalidAddedSidecarMutationPolicy {
        /// Actual supplied sidecar mutation policy.
        actual_policy: SidecarMutationPolicy,
    },
    /// Plaintext Merkle root product did not carry [`MerkleObjectRole::Plaintext`].
    InvalidPlaintextRootRole {
        /// Actual Merkle object role on the supplied plaintext root.
        actual_role: MerkleObjectRole,
    },
    /// Ciphertext Merkle root product did not carry [`MerkleObjectRole::Ciphertext`].
    InvalidCiphertextRootRole {
        /// Actual Merkle object role on the supplied ciphertext root.
        actual_role: MerkleObjectRole,
    },
    /// Covered live parameter-set digest count fell outside `MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET`.
    CoveredParameterSetCountOutOfBounds {
        /// Minimum admitted covered parameter-set count.
        min_count: usize,
        /// Maximum admitted covered parameter-set count.
        max_count: usize,
        /// Actual supplied covered parameter-set count.
        actual_count: usize,
    },
    /// Duplicate [`protocol_products::deployment_identity::ParameterSetDigest`] appeared in `covered_parameter_set_digests`.
    DuplicateCoveredParameterSetDigest,
    /// Voluntary replacement output did not use or admit [`DeliveryPurpose::Replacement`].
    InvalidReplacementDeliveryPurpose {
        /// Actual supplied or disallowed delivery purpose.
        actual_purpose: DeliveryPurpose,
    },
    /// Voluntary replacement output target interval did not carry [`IntervalIndexFormDescriptor::PostGenesisPositive`].
    InvalidReplacementIntervalForm {
        /// Actual interval index form descriptor.
        actual_form: IntervalIndexFormDescriptor,
    },
    /// Parameter-set retirement output did not carry [`ParameterSetLifecycleAction::RetireWhenZeroLiveEntitlements`].
    InvalidRetirementLifecycleAction {
        /// Actual supplied parameter-set lifecycle action.
        actual_action: ParameterSetLifecycleAction,
    },
    /// Parameter-set retirement output reported a non-zero remaining live entitlement count.
    NonZeroRemainingLiveEntitlements {
        /// Non-zero remaining live entitlement count.
        remaining_live_entitlement_count: u64,
    },
}
