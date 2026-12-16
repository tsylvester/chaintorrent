//! Secret-free uniquely owned thread-safe [`SeedHostDeclarationError`] enum declaration for [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseWrapperError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError, MerkleObjectRole,
};
use protocol_products::piece_geometry::PieceGeometryError;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorScope, SwarmLocatorsError};

use super::interface_identifiers::{
    SeedHostCustodyState, SeedHostDomain, SeedHostFinalityMode, SeedHostIdentifier,
    SeedHostInputSlot, SeedHostObjectRole, SeedHostOperationKind,
};

/// Secret-free uniquely owned thread-safe error surface for [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostDeclarationError {
    /// Upstream [`SecretWrapperError`] surfaced unchanged.
    SecretWrapper(SecretWrapperError),
    /// Upstream [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Upstream [`IdempotencyPrimitiveError`] surfaced unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Upstream [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Upstream [`PieceGeometryError`] surfaced unchanged.
    PieceGeometry(PieceGeometryError),
    /// Upstream [`MerkleCommitmentError`] surfaced unchanged.
    MerkleCommitment(MerkleCommitmentError),
    /// Upstream [`SwarmLocatorsError`] surfaced unchanged.
    SwarmLocators(SwarmLocatorsError),
    /// Boundary text matched no canonical identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: SeedHostDomain,
        /// Unrecognized boundary text.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no variant in `domain`.
    UnknownWireCode {
        /// Closed identifier domain that rejected `wire_code`.
        domain: SeedHostDomain,
        /// Unrecognized `u8` wire code.
        wire_code: u8,
    },
    /// `Plaintext` or `ClaimSet` [`MerkleObjectRole`] was presented to the ciphertext store.
    ForbiddenMerkleObjectRole {
        /// Refused Merkle object role.
        role: MerkleObjectRole,
    },
    /// [`super::SeedHostQuotaMode::Unbounded`] was paired with `Some(unexpected_max_bytes)`.
    UnboundedQuotaCarriesByteLimit {
        /// Unexpected byte ceiling supplied under `Unbounded`.
        unexpected_max_bytes: u64,
    },
    /// [`super::SeedHostQuotaMode::BoundedBytes`] omitted `max_bytes` or supplied `< MIN_BOUNDED_QUOTA_BYTES`.
    BoundedQuotaMissingOrZeroByteLimit,
    /// `u64` byte addition overflowed during quota or capacity accounting.
    CapacityByteArithmeticOverflow {
        /// Left byte addend.
        current_total_bytes: u64,
        /// Right byte addend.
        additional_bytes: u64,
    },
    /// [`super::SeedHostAuthorityScope`] carried an empty `admitted_operations` set.
    EmptyAdmittedOperations,
    /// [`super::SeedHostAuthorityScope`] carried an empty `admitted_object_roles` set.
    EmptyAdmittedObjectRoles,
    /// [`super::SeedHostAuthorityScope`] carried an empty `admitted_commitment_schemes` set.
    EmptyAdmittedCommitmentSchemes,
    /// [`super::SeedHostAuthorityScope`] admitted a custody mutation with an empty `admitted_holding_kinds` set.
    CustodyMutationRequiresAdmittedHoldingKind,
    /// [`super::SeedHostAuthorityScope`] admitted `EvictVoluntary` without `Voluntary` holding authority.
    VoluntaryEvictionRequiresVoluntaryHoldingAuthority,
    /// [`super::SeedHostFinalityDeclaration`] carried an empty `admitted_custody_finality_modes` set.
    EmptyAdmittedFinalityModes,
    /// [`super::SeedHostFinalityDeclaration`] set `can_refuse_after_own_effect` while `can_refuse_after_admission` was `false`.
    RefusalAfterOwnEffectRequiresPostAdmissionRefusalFlag,
    /// [`super::SeedHostFinalityDeclaration`] set `can_refuse_after_own_effect` without admitting `Compensable` finality.
    RefusalAfterOwnEffectRequiresCompensableFinality,
    /// [`super::SeedHostDeclaration`] carried an empty `accepted_merkle_codecs` set.
    EmptyAcceptedMerkleCodecs,
    /// [`super::SeedHostDeclaration`] carried an empty `accepted_swarm_codecs` set.
    EmptyAcceptedSwarmCodecs,
    /// [`super::SeedHostDeclaration`] carried an empty `accepted_locator_kinds` set.
    EmptyAcceptedLocatorKinds,
    /// [`super::SeedHostDeclaration`] admitted `Ciphertext` `PinCustody` with an empty `accepted_piece_geometry_forms` set.
    CiphertextPinRequiresAcceptedPieceGeometryForms,
    /// Delegated external member omitted `requires_delegated_custody_challenge == true`.
    DelegatedMemberRequiresCustodyChallenge {
        /// Delegated member identifier (`Rqbit`).
        member_id: SeedHostIdentifier,
    },
    /// Single-object stage parameters omitted `object_role`.
    MissingObjectRoleForOperation {
        /// Stage operation requiring an explicit `SeedHostObjectRole`.
        operation: SeedHostOperationKind,
    },
    /// Custody-mutation stage parameters omitted `holding_kind`.
    MissingHoldingKindForOperation {
        /// Stage operation requiring an explicit `SeedHostHoldingKind`.
        operation: SeedHostOperationKind,
    },
    /// Settlement or challenge stage parameters carried an unexpected `holding_kind`.
    UnexpectedHoldingKindForOperation {
        /// Stage operation forbidding `holding_kind`.
        operation: SeedHostOperationKind,
    },
    /// `EvictVoluntary` targeted non-evictable `Obligated` holdings.
    ObligatedHoldingEvictionForbidden,
    /// Irreversible stage parameters omitted `requested_finality`.
    MissingFinalityForIrreversibleOperation {
        /// Irreversible stage operation requiring a finality mode.
        operation: SeedHostOperationKind,
    },
    /// Saga settlement step (`FinalizeCustody` or `CompensateCustody`) requested non-`Resumable` finality.
    SagaSettlementRequiresResumableFinality {
        /// Saga settlement operation requiring `Resumable` finality.
        operation: SeedHostOperationKind,
    },
    /// Read-only operation (`ChallengeCustody` or `InspectArchive`) carried `Some` `requested_finality`.
    UnexpectedFinalityForReadOnlyOperation {
        /// Read-only operation forbidding `requested_finality`.
        operation: SeedHostOperationKind,
    },
    /// Read-only operation (`ChallengeCustody` or `InspectArchive`) set `admits_crash_repetition == true`.
    UnexpectedCrashRepetitionForReadOnlyOperation {
        /// Read-only operation forbidding crash repetition.
        operation: SeedHostOperationKind,
    },
    /// Challenge-request input slot carried an `AuditPacket` form descriptor.
    ChallengeRequestSlotCarriesAuditPacketForm,
    /// Challenge audit-packet output slot carried a `Request` form descriptor.
    AuditPacketOutputCarriesRequestForm,
    /// Input carried both a multi-use `DeploymentId` and a single-use `DeploymentId` allocation ticket.
    ConflictingDeploymentIdAndSingleUseAllocationSlots,
    /// Stage input omitted a slot required by `operation`.
    MissingRequiredInputSlot {
        /// Stage operation requiring `slot`.
        operation: SeedHostOperationKind,
        /// Missing required input slot.
        slot: SeedHostInputSlot,
    },
    /// Stage input populated a slot forbidden by `operation` or its `object_role`.
    UnexpectedInputSlotForOperation {
        /// Stage operation forbidding `slot`.
        operation: SeedHostOperationKind,
        /// Unexpected populated input slot.
        slot: SeedHostInputSlot,
    },
    /// Populated product slot disagreed with expected [`SeedHostObjectRole`].
    ObjectRoleMismatch {
        /// Expected object role.
        expected_role: SeedHostObjectRole,
        /// Actual object role carried by the product descriptor.
        actual_role: SeedHostObjectRole,
    },
    /// Populated product slot disagreed with expected [`CommitmentSchemeId`].
    CommitmentSchemeMismatch {
        /// Expected commitment scheme.
        expected_scheme_id: CommitmentSchemeId,
        /// Actual commitment scheme carried by the product descriptor.
        actual_scheme_id: CommitmentSchemeId,
    },
    /// Populated Merkle slot disagreed with expected [`MerkleCodecKind`].
    MerkleCodecMismatch {
        /// Expected Merkle canonical wire codec.
        expected_codec: MerkleCodecKind,
        /// Actual Merkle canonical wire codec.
        actual_codec: MerkleCodecKind,
    },
    /// Populated swarm-locator slot disagreed with expected [`SwarmCodecKind`].
    SwarmCodecMismatch {
        /// Expected swarm-locator canonical wire codec.
        expected_codec: SwarmCodecKind,
        /// Actual swarm-locator canonical wire codec.
        actual_codec: SwarmCodecKind,
    },
    /// Populated swarm-locator slot disagreed with expected [`SwarmLocatorScope`].
    LocatorScopeMismatch {
        /// Expected swarm-locator target-binding scope.
        expected_scope: SwarmLocatorScope,
        /// Actual swarm-locator target-binding scope.
        actual_scope: SwarmLocatorScope,
    },
    /// [`super::SeedHostOutputForm`] carried duplicate or unpopulated `output_slot` entries in `inherited_slots`.
    InvalidOutputFormInheritance,
    /// [`super::SeedHostOutputForm`] `provisional_on_return` disagreed with `(operation, effective_finality)`.
    ProvisionalFlagFinalityMismatch {
        /// Stage operation.
        operation: SeedHostOperationKind,
        /// Effective finality mode.
        effective_finality: Option<SeedHostFinalityMode>,
        /// Supplied inconsistent `provisional_on_return` flag.
        provisional_on_return: bool,
    },
    /// Secret-backed [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor`] was presented as a seed-host stage ticket.
    SecretSingleUseTicketForbidden,
    /// Public single-use material kind other than `DeploymentId` or `PresenceConfirmationNonce` was presented as a seed-host ticket.
    UnsupportedSingleUseTicketMaterial {
        /// Unsupported public single-use material kind.
        material_kind: PublicSingleUseMaterialKind,
    },
    /// [`SingleUseCommitMode::HolderAssistedGrantEmission`] was requested on a seed-host stage ticket.
    UnsupportedSingleUseCommitMode {
        /// Unsupported commit mode.
        mode: SingleUseCommitMode,
    },
    /// Pre-effect `64`-byte deduplication identity was all zeros.
    ZeroDeduplicationIdentity,
    /// `PinCustody` carried neither an outboard product nor any verified slice product.
    MissingOutboardAndVerifiedSlices,
    /// `PinCustody` carried more than [`super::MAX_PIN_VERIFIED_SLICES`] verified slices.
    VerifiedSliceCountExceedsMaximum {
        /// Actual verified slice count supplied.
        actual_count: usize,
        /// Maximum permitted verified slice count ([`super::MAX_PIN_VERIFIED_SLICES`]).
        max_count: usize,
    },
    /// Request or holding record carried more than [`super::MAX_OBJECT_SWARM_LOCATORS`] swarm locators.
    LocatorCountExceedsMaximum {
        /// Actual swarm locator count supplied.
        actual_count: usize,
        /// Maximum permitted swarm locator count ([`super::MAX_OBJECT_SWARM_LOCATORS`]).
        max_count: usize,
    },
    /// `VoluntaryEvicted` output carried more than [`super::MAX_EVICTED_ROOTS_PER_CALL`] roots.
    EvictedRootCountExceedsMaximum {
        /// Actual evicted root count supplied.
        actual_count: usize,
        /// Maximum permitted evicted root count ([`super::MAX_EVICTED_ROOTS_PER_CALL`]).
        max_count: usize,
    },
    /// `ArchiveSnapshot` output carried more than [`super::MAX_ARCHIVE_HOLDING_RECORDS`] holding records.
    ArchiveRecordCountExceedsMaximum {
        /// Actual holding record count supplied.
        actual_count: usize,
        /// Maximum permitted holding record count ([`super::MAX_ARCHIVE_HOLDING_RECORDS`]).
        max_count: usize,
    },
    /// Decoded `PieceGeometryProduct` `total_bytes` disagreed with Merkle `total_byte_length`.
    CiphertextGeometryTotalBytesMismatch {
        /// Decoded `PieceGeometry` addressable byte extent.
        geometry_total_bytes: u128,
        /// Merkle object `total_byte_length`.
        merkle_total_bytes: u64,
    },
    /// `audit_status.is_some()` disagreed with `custody_state.is_visible_in_archive()`.
    AuditStatusInconsistentWithCustodyState {
        /// Holding custody state.
        custody_state: SeedHostCustodyState,
        /// Whether `audit_status` was `Some`.
        has_audit_status: bool,
    },
    /// `obligated_bytes + voluntary_bytes` disagreed with `total_held_bytes` in [`super::SeedHostCapacitySnapshot`].
    TotalHeldBytesMismatch {
        /// Declared obligated byte total.
        obligated_bytes: u64,
        /// Declared voluntary byte total.
        voluntary_bytes: u64,
        /// Mismatched declared `total_held_bytes`.
        declared_total_bytes: u64,
    },
    /// [`super::SeedHostSettlementRequest`] received an operation other than `FinalizeCustody` or `CompensateCustody`.
    InvalidSettlementOperation {
        /// Non-settlement operation supplied.
        operation: SeedHostOperationKind,
    },
    /// `CustodyFinalized` output carried a holding record still in [`SeedHostCustodyState::Provisional`].
    FinalizedHoldingRemainsProvisional,
    /// `ArchiveSnapshot` output carried a hidden `Provisional` or `ResumingTransfer` holding record.
    HiddenHoldingInArchiveSnapshot {
        /// Hidden custody state encountered inside `ArchiveSnapshot`.
        custody_state: SeedHostCustodyState,
    },
}
