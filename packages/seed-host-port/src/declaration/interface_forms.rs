//! Capacity quota, holder-scoped least-authority capability bounds, stage plan parameters, closed input/output form descriptors, finality declarations, and member declarations for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCustodyChallengeForm, MerkleOutboardForm,
    MerkleRootForm, MerkleVerifiedSliceForm,
};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorForm, SwarmLocatorKind};

use super::interface::SeedHostDeclarationError;
use super::interface_identifiers::{
    SeedHostCrashRepetitionBehavior, SeedHostEvictionPolicy, SeedHostFinalityMode,
    SeedHostHoldingKind, SeedHostIdentifier, SeedHostInnerFamilyKind, SeedHostInputSlot,
    SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputSlot, SeedHostQuotaMode,
    VoluntaryHoldingPolicy,
};

/// Constructor parameters for [`SeedHostCapacityQuota::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostCapacityQuotaConstructorParams {
    /// Selected quota ceiling mode (`Unbounded` or `BoundedBytes`).
    pub mode: SeedHostQuotaMode,
    /// Strictly positive byte ceiling when `mode` is [`SeedHostQuotaMode::BoundedBytes`], or `None` under [`SeedHostQuotaMode::Unbounded`].
    pub max_bytes: Option<u64>,
}

/// Validated byte-capacity quota descriptor governing holder scope and stage execution (`SW-05`).
///
/// # Examples
///
/// ```
/// // Covers: SW-05, BRANCH-QUOTA-TRY-NEW-VALID, BRANCH-QUOTA-FITS-WITHIN, BRANCH-QUOTA-ADDITION-EVALUATED
/// // Contract: SeedHostCapacityQuota admits positive BoundedBytes ceilings, checks ceiling containment, and evaluates overflow-checked byte additions.
/// // Arrange: a 1024-byte BoundedBytes quota and a 2048-byte BoundedBytes ceiling.
/// // Act: construct both quotas, check fits_within, and evaluate admits_additional_bytes(600, 400).
/// // Assert: 1024 fits within 2048, 2048 does not fit within 1024, and 600 + 400 is admitted under 1024.
/// use seed_host_port::declaration::{
///     SeedHostCapacityQuota, SeedHostCapacityQuotaConstructorParams, SeedHostDeclarationError,
///     SeedHostQuotaAdditionParams, SeedHostQuotaMode,
/// };
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::BoundedBytes,
///     max_bytes: Some(1_024),
/// })?;
/// let ceiling = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::BoundedBytes,
///     max_bytes: Some(2_048),
/// })?;
///
/// // Act
/// let fits = quota.fits_within(ceiling);
/// let reverse_fits = ceiling.fits_within(quota);
/// let admits = quota.admits_additional_bytes(SeedHostQuotaAdditionParams {
///     current_total_bytes: 600,
///     additional_bytes: 400,
/// })?;
///
/// // Assert
/// assert_eq!(quota.mode(), SeedHostQuotaMode::BoundedBytes);
/// assert_eq!(quota.max_bytes(), Some(1_024));
/// assert!(fits);
/// assert!(!reverse_fits);
/// assert!(admits);
/// # Ok::<(), SeedHostDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostCapacityQuota {
    pub(super) mode: SeedHostQuotaMode,
    pub(super) max_bytes: Option<u64>,
}

/// Two-arm return alias for [`SeedHostCapacityQuota::try_new`].
pub type SeedHostCapacityQuotaTryNewReturn =
    Result<SeedHostCapacityQuota, SeedHostDeclarationError>;

/// Overflow-checked byte-addition input parameters for [`SeedHostCapacityQuota::admits_additional_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostQuotaAdditionParams {
    /// Currently held total bytes across obligated and voluntary custody.
    pub current_total_bytes: u64,
    /// Candidate additional bytes to admit under the quota ceiling.
    pub additional_bytes: u64,
}

/// Two-arm overflow-checked admission return alias for [`SeedHostCapacityQuota::admits_additional_bytes`].
pub type SeedHostQuotaAdditionReturn = Result<bool, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostAuthorityScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostAuthorityScopeConstructorParams {
    /// Non-empty set of [`SeedHostOperationKind`] operations granted to this holder scope.
    pub admitted_operations: BTreeSet<SeedHostOperationKind>,
    /// Non-empty set of [`SeedHostObjectRole`] roles granted to this holder scope.
    pub admitted_object_roles: BTreeSet<SeedHostObjectRole>,
    /// Admitted [`SeedHostHoldingKind`] retention classes (non-empty for custody mutations; must include `Voluntary` when `EvictVoluntary` is admitted).
    pub admitted_holding_kinds: BTreeSet<SeedHostHoldingKind>,
    /// Non-empty set of [`CommitmentSchemeId`] commitment schemes granted to this holder scope.
    pub admitted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Maximum capacity ceiling granted to this holder scope.
    pub max_capacity_quota: SeedHostCapacityQuota,
}

/// Validated holder-scoped least-authority capability bounds preventing scope widening (`SW-03`, `SW-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostAuthorityScope {
    pub(super) admitted_operations: BTreeSet<SeedHostOperationKind>,
    pub(super) admitted_object_roles: BTreeSet<SeedHostObjectRole>,
    pub(super) admitted_holding_kinds: BTreeSet<SeedHostHoldingKind>,
    pub(super) admitted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) max_capacity_quota: SeedHostCapacityQuota,
}

/// Two-arm return alias for [`SeedHostAuthorityScope::try_new`].
pub type SeedHostAuthorityScopeTryNewReturn =
    Result<SeedHostAuthorityScope, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostPlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPlanParamsConstructorParams {
    /// Selected seed-host stage operation.
    pub operation: SeedHostOperationKind,
    /// Target ciphertext/sidecar role (required on single-object operations; optional filter on `EvictVoluntary`/`InspectArchive`).
    pub object_role: Option<SeedHostObjectRole>,
    /// Active verified-streaming Merkle commitment scheme fixed ahead of execution.
    pub commitment_scheme_id: CommitmentSchemeId,
    /// Canonical wire framing codec expected on Merkle products.
    pub merkle_codec_kind: MerkleCodecKind,
    /// Canonical wire framing codec expected on swarm locator products.
    pub swarm_codec_kind: SwarmCodecKind,
    /// Swarm addressing family emitted on output locator forms.
    pub emitted_locator_kind: SwarmLocatorKind,
    /// Holding retention reason (`Some` on `PinCustody`/`UpdateHoldingPolicy`/`EvictVoluntary`, optional on `InspectArchive`, `None` otherwise).
    pub holding_kind: Option<SeedHostHoldingKind>,
    /// Voluntary retention policy fixed for the stage.
    pub voluntary_policy: VoluntaryHoldingPolicy,
    /// Stage byte-capacity ceiling.
    pub capacity_quota: SeedHostCapacityQuota,
    /// Stage over-quota eviction policy.
    pub eviction_policy: SeedHostEvictionPolicy,
    /// Requested custody finality (`Some` on irreversible operations, `Some(Resumable)` on settlement steps, `None` on read-only operations).
    pub requested_finality: Option<SeedHostFinalityMode>,
    /// Whether the stage plan admits post-crash repetition (`false` on read-only operations).
    pub admits_crash_repetition: bool,
}

/// Validated stage plan parameters fixed prior to fold and execution without runtime payload inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostPlanParams {
    pub(super) operation: SeedHostOperationKind,
    pub(super) object_role: Option<SeedHostObjectRole>,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) merkle_codec_kind: MerkleCodecKind,
    pub(super) swarm_codec_kind: SwarmCodecKind,
    pub(super) emitted_locator_kind: SwarmLocatorKind,
    pub(super) holding_kind: Option<SeedHostHoldingKind>,
    pub(super) voluntary_policy: VoluntaryHoldingPolicy,
    pub(super) capacity_quota: SeedHostCapacityQuota,
    pub(super) eviction_policy: SeedHostEvictionPolicy,
    pub(super) requested_finality: Option<SeedHostFinalityMode>,
    pub(super) admits_crash_repetition: bool,
}

/// Two-arm return alias for [`SeedHostPlanParams::try_new`].
pub type SeedHostPlanParamsTryNewReturn = Result<SeedHostPlanParams, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostInputForm::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostInputFormConstructorParams {
    /// Form descriptor occupying [`SeedHostInputSlot::TargetRoot`].
    pub target_root_form: Option<MerkleRootForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::DeploymentId`].
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Form descriptor occupying [`SeedHostInputSlot::ParameterSetDigest`].
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Form descriptor occupying [`SeedHostInputSlot::PieceGeometry`].
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::Outboard`].
    pub outboard_form: Option<MerkleOutboardForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::VerifiedSlice`].
    pub verified_slice_form: Option<MerkleVerifiedSliceForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::Locator`].
    pub locator_form: Option<SwarmLocatorForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::ChallengeRequest`] (`Request` forms only).
    pub challenge_request_form: Option<MerkleCustodyChallengeForm>,
    /// Form descriptor occupying [`SeedHostInputSlot::SingleUseTicket`] (public `DeploymentId` or `PresenceConfirmationNonce` only).
    pub single_use_ticket_form: Option<SingleUseFormDescriptor>,
}

/// Closed per-slot input form descriptor bundle carrying zero runtime payload values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostInputForm {
    pub(super) target_root_form: Option<MerkleRootForm>,
    pub(super) deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub(super) parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    pub(super) piece_geometry_form: Option<PieceGeometryForm>,
    pub(super) outboard_form: Option<MerkleOutboardForm>,
    pub(super) verified_slice_form: Option<MerkleVerifiedSliceForm>,
    pub(super) locator_form: Option<SwarmLocatorForm>,
    pub(super) challenge_request_form: Option<MerkleCustodyChallengeForm>,
    pub(super) single_use_ticket_form: Option<SingleUseFormDescriptor>,
}

/// Two-arm return alias for [`SeedHostInputForm::try_new`].
pub type SeedHostInputFormTryNewReturn = Result<SeedHostInputForm, SeedHostDeclarationError>;

/// Two-arm return alias for [`SeedHostInputForm::compute_output_form`].
pub type SeedHostComputedOutputFormReturn = Result<SeedHostOutputForm, SeedHostDeclarationError>;

/// Provenance edge recording which [`SeedHostInputSlot`] an emitted [`SeedHostOutputSlot`] inherits properties from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostSlotInheritance {
    /// Emitted output slot whose form properties inherit from `inherited_from`.
    pub output_slot: SeedHostOutputSlot,
    /// Input slot supplying the inherited form properties.
    pub inherited_from: SeedHostInputSlot,
}

/// Constructor parameters for [`SeedHostOutputForm::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostOutputFormConstructorParams {
    /// Stage operation producing this output form.
    pub operation: SeedHostOperationKind,
    /// Emitted root form occupying [`SeedHostOutputSlot::Root`].
    pub emitted_root_form: Option<MerkleRootForm>,
    /// Emitted deployment-identifier form occupying [`SeedHostOutputSlot::DeploymentId`].
    pub emitted_deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Emitted swarm-locator form occupying [`SeedHostOutputSlot::Locator`].
    pub emitted_locator_form: Option<SwarmLocatorForm>,
    /// Emitted challenge audit-packet form occupying [`SeedHostOutputSlot::AuditPacket`] (`AuditPacket` forms only).
    pub emitted_audit_packet_form: Option<MerkleCustodyChallengeForm>,
    /// Effective holding retention reason established or targeted by the stage.
    pub effective_holding_kind: Option<SeedHostHoldingKind>,
    /// Effective finality mode governing stage completion.
    pub effective_finality: Option<SeedHostFinalityMode>,
    /// Whether custody state remains provisional until subsequent saga settlement (`true` solely on `Compensable` custody mutations).
    pub provisional_on_return: bool,
    /// Ordered set of input-to-output slot inheritance edges.
    pub inherited_slots: BTreeSet<SeedHostSlotInheritance>,
}

/// Closed output form descriptor bundle with explicit named-slot inheritance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostOutputForm {
    pub(super) operation: SeedHostOperationKind,
    pub(super) emitted_root_form: Option<MerkleRootForm>,
    pub(super) emitted_deployment_id_form: Option<DeploymentIdFormDescriptor>,
    pub(super) emitted_locator_form: Option<SwarmLocatorForm>,
    pub(super) emitted_audit_packet_form: Option<MerkleCustodyChallengeForm>,
    pub(super) effective_holding_kind: Option<SeedHostHoldingKind>,
    pub(super) effective_finality: Option<SeedHostFinalityMode>,
    pub(super) provisional_on_return: bool,
    pub(super) inherited_slots: BTreeSet<SeedHostSlotInheritance>,
}

/// Two-arm return alias for [`SeedHostOutputForm::try_new`].
pub type SeedHostOutputFormTryNewReturn = Result<SeedHostOutputForm, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostFinalityDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostFinalityDeclarationConstructorParams {
    /// Non-empty set of custody finality modes supported by the member.
    pub admitted_custody_finality_modes: BTreeSet<SeedHostFinalityMode>,
    /// Crash-repetition deduplication behavior of the member's irreversible effects.
    pub crash_repetition: SeedHostCrashRepetitionBehavior,
    /// Whether the member can raise a runtime value or service refusal after DAG fold admission.
    pub can_refuse_after_admission: bool,
    /// Whether the member can raise a refusal after performing its own effect (requires `can_refuse_after_admission` and `Compensable` finality).
    pub can_refuse_after_own_effect: bool,
}

/// Validated member finality, crash-repetition, and post-effect refusal declaration (`SW-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostFinalityDeclaration {
    pub(super) admitted_custody_finality_modes: BTreeSet<SeedHostFinalityMode>,
    pub(super) crash_repetition: SeedHostCrashRepetitionBehavior,
    pub(super) can_refuse_after_admission: bool,
    pub(super) can_refuse_after_own_effect: bool,
}

/// Two-arm return alias for [`SeedHostFinalityDeclaration::try_new`].
pub type SeedHostFinalityDeclarationTryNewReturn =
    Result<SeedHostFinalityDeclaration, SeedHostDeclarationError>;

/// Constructor parameters for [`SeedHostDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostDeclarationConstructorParams {
    /// Selectable member identifier (`Owned` or `Rqbit`).
    pub member_id: SeedHostIdentifier,
    /// Validated holder-scoped least-authority capability bounds.
    pub authority_scope: SeedHostAuthorityScope,
    /// Non-empty set of accepted Merkle canonical wire codecs.
    pub accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    /// Non-empty set of accepted swarm-locator canonical wire codecs.
    pub accepted_swarm_codecs: BTreeSet<SwarmCodecKind>,
    /// Non-empty set of accepted swarm-locator addressing families.
    pub accepted_locator_kinds: BTreeSet<SwarmLocatorKind>,
    /// Accepted `PieceGeometryForm` descriptors (required non-empty whenever `Ciphertext` `PinCustody` is admitted).
    pub accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    /// Admitted public-only single-use stage ticket form descriptors (`DeploymentId` or `PresenceConfirmationNonce`).
    pub admitted_single_use_ticket_forms: BTreeSet<SingleUseFormDescriptor>,
    /// Whether random streaming Merkle custody challenges are mandatory (`true` required whenever `member_id.is_delegated()`).
    pub requires_delegated_custody_challenge: bool,
    /// Declared inner family roles required by this concrete or adapter.
    pub declared_inner_families: BTreeSet<SeedHostInnerFamilyKind>,
    /// Validated custody finality and post-effect refusal declaration.
    pub finality: SeedHostFinalityDeclaration,
}

/// Validated `seed-host-port` member or service-read adapter declaration consumed by acceptance and the DAG fold (`SW-03`, `SW-04`, `SW-05`, `SW-07`, `PR-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostDeclaration {
    pub(super) member_id: SeedHostIdentifier,
    pub(super) authority_scope: SeedHostAuthorityScope,
    pub(super) accepted_merkle_codecs: BTreeSet<MerkleCodecKind>,
    pub(super) accepted_swarm_codecs: BTreeSet<SwarmCodecKind>,
    pub(super) accepted_locator_kinds: BTreeSet<SwarmLocatorKind>,
    pub(super) accepted_piece_geometry_forms: BTreeSet<PieceGeometryForm>,
    pub(super) admitted_single_use_ticket_forms: BTreeSet<SingleUseFormDescriptor>,
    pub(super) requires_delegated_custody_challenge: bool,
    pub(super) declared_inner_families: BTreeSet<SeedHostInnerFamilyKind>,
    pub(super) finality: SeedHostFinalityDeclaration,
}

/// Two-arm return alias for [`SeedHostDeclaration::try_new`].
pub type SeedHostDeclarationTryNewReturn = Result<SeedHostDeclaration, SeedHostDeclarationError>;
