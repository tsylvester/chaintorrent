//! Four-slot acceptance bundles, direct acceptance signature aliases, and pre-run or receipt [`SeedHostCompositionRefusal`] definitions for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    SeedHostCapacityQuota, SeedHostCrashRepetitionBehavior, SeedHostDeclaration,
    SeedHostDeclarationError, SeedHostFinalityMode, SeedHostHoldingKind, SeedHostIdentifier,
    SeedHostInputForm, SeedHostObjectRole, SeedHostOperationKind, SeedHostOutputForm,
    SeedHostPlanParams,
};

/// Fieldless dependency bundle for [`super::accept_seed_host`] holding zero collaborator handles (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostAcceptanceDeps;

/// Static member declaration and stage plan parameters evaluated by [`super::accept_seed_host`].
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-ACCEPTANCE-BUNDLE-ORDER
/// // Contract: SeedHostAcceptanceDeps, SeedHostAcceptanceParams, and SeedHostAcceptancePayload order deterministically via derived Ord.
/// // Arrange: Owned and Rqbit acceptance parameter bundles and empty versus DeploymentId-populated acceptance payloads.
/// // Act: insert the acceptance bundles into BTreeSet instances and inspect ordered elements.
/// // Assert: fieldless SeedHostAcceptanceDeps deduplicates to one entry, Owned precedes Rqbit in SeedHostAcceptanceParams, and None deployment_id_form precedes Some in SeedHostAcceptancePayload.
/// use std::collections::BTreeSet;
///
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind};
/// use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};
/// use seed_host_port::acceptance::{
///     SeedHostAcceptanceDeps, SeedHostAcceptanceParams, SeedHostAcceptancePayload,
/// };
/// use seed_host_port::declaration::{
///     SeedHostAuthorityScope, SeedHostAuthorityScopeConstructorParams, SeedHostCapacityQuota,
///     SeedHostCapacityQuotaConstructorParams, SeedHostCrashRepetitionBehavior,
///     SeedHostDeclaration, SeedHostDeclarationConstructorParams, SeedHostDeclarationError,
///     SeedHostEvictionPolicy, SeedHostFinalityDeclaration,
///     SeedHostFinalityDeclarationConstructorParams, SeedHostFinalityMode, SeedHostIdentifier,
///     SeedHostInputForm, SeedHostInputFormConstructorParams, SeedHostObjectRole,
///     SeedHostOperationKind, SeedHostPlanParams, SeedHostPlanParamsConstructorParams,
///     SeedHostQuotaMode, VoluntaryHoldingPolicy,
/// };
///
/// // Arrange
/// let quota = SeedHostCapacityQuota::try_new(SeedHostCapacityQuotaConstructorParams {
///     mode: SeedHostQuotaMode::Unbounded,
///     max_bytes: None,
/// })?;
/// let scope = SeedHostAuthorityScope::try_new(SeedHostAuthorityScopeConstructorParams {
///     admitted_operations: BTreeSet::from([SeedHostOperationKind::InspectArchive]),
///     admitted_object_roles: BTreeSet::from([SeedHostObjectRole::Ciphertext]),
///     admitted_holding_kinds: BTreeSet::new(),
///     admitted_commitment_schemes: BTreeSet::from([CommitmentSchemeId::CtMerkle512_4kV1]),
///     max_capacity_quota: quota,
/// })?;
/// let finality = SeedHostFinalityDeclaration::try_new(
///     SeedHostFinalityDeclarationConstructorParams {
///         admitted_custody_finality_modes: BTreeSet::from([SeedHostFinalityMode::Resumable]),
///         crash_repetition: SeedHostCrashRepetitionBehavior::DeduplicatedByIdentity,
///         can_refuse_after_admission: false,
///         can_refuse_after_own_effect: false,
///     },
/// )?;
/// let owned_decl = SeedHostDeclaration::try_new(SeedHostDeclarationConstructorParams {
///     member_id: SeedHostIdentifier::Owned,
///     authority_scope: scope.clone(),
///     accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///     accepted_swarm_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     accepted_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
///     accepted_piece_geometry_forms: BTreeSet::new(),
///     admitted_single_use_ticket_forms: BTreeSet::new(),
///     requires_delegated_custody_challenge: false,
///     declared_inner_families: BTreeSet::new(),
///     finality: finality.clone(),
/// })?;
/// let rqbit_decl = SeedHostDeclaration::try_new(SeedHostDeclarationConstructorParams {
///     member_id: SeedHostIdentifier::Rqbit,
///     authority_scope: scope,
///     accepted_merkle_codecs: BTreeSet::from([MerkleCodecKind::FieldFrame]),
///     accepted_swarm_codecs: BTreeSet::from([SwarmCodecKind::FieldFrame]),
///     accepted_locator_kinds: BTreeSet::from([SwarmLocatorKind::BitTorrentV1]),
///     accepted_piece_geometry_forms: BTreeSet::new(),
///     admitted_single_use_ticket_forms: BTreeSet::new(),
///     requires_delegated_custody_challenge: true,
///     declared_inner_families: BTreeSet::new(),
///     finality,
/// })?;
/// let plan_params = SeedHostPlanParams::try_new(SeedHostPlanParamsConstructorParams {
///     operation: SeedHostOperationKind::InspectArchive,
///     object_role: None,
///     commitment_scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
///     merkle_codec_kind: MerkleCodecKind::FieldFrame,
///     swarm_codec_kind: SwarmCodecKind::FieldFrame,
///     emitted_locator_kind: SwarmLocatorKind::BitTorrentV1,
///     holding_kind: None,
///     voluntary_policy: VoluntaryHoldingPolicy::OwnClosure,
///     capacity_quota: quota,
///     eviction_policy: SeedHostEvictionPolicy::RefuseOverQuota,
///     requested_finality: None,
///     admits_crash_repetition: false,
/// })?;
/// let owned_params = SeedHostAcceptanceParams { declaration: owned_decl, plan_params };
/// let rqbit_params = SeedHostAcceptanceParams { declaration: rqbit_decl, plan_params };
/// let empty_payload = SeedHostAcceptancePayload {
///     input_form: SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
///         target_root_form: None,
///         deployment_id_form: None,
///         parameter_set_digest_form: None,
///         piece_geometry_form: None,
///         outboard_form: None,
///         verified_slice_form: None,
///         locator_form: None,
///         challenge_request_form: None,
///         single_use_ticket_form: None,
///     })?,
/// };
/// let filtered_payload = SeedHostAcceptancePayload {
///     input_form: SeedHostInputForm::try_new(SeedHostInputFormConstructorParams {
///         target_root_form: None,
///         deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
///         parameter_set_digest_form: None,
///         piece_geometry_form: None,
///         outboard_form: None,
///         verified_slice_form: None,
///         locator_form: None,
///         challenge_request_form: None,
///         single_use_ticket_form: None,
///     })?,
/// };
///
/// // Act
/// let deps_set = BTreeSet::from([SeedHostAcceptanceDeps, SeedHostAcceptanceDeps]);
/// let params_set = BTreeSet::from([rqbit_params.clone(), owned_params.clone()]);
/// let payload_set = BTreeSet::from([filtered_payload, empty_payload]);
///
/// // Assert
/// assert_eq!(deps_set.len(), 1);
/// assert_eq!(params_set.into_iter().collect::<Vec<_>>(), vec![owned_params, rqbit_params]);
/// assert_eq!(payload_set.into_iter().collect::<Vec<_>>(), vec![empty_payload, filtered_payload]);
/// # Ok::<(), SeedHostDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostAcceptanceParams {
    /// Selected member's [`SeedHostDeclaration`] (`owned` or `rqbit`).
    pub declaration: SeedHostDeclaration,
    /// Stage's fixed [`SeedHostPlanParams`].
    pub plan_params: SeedHostPlanParams,
}

/// Declared upstream or received [`SeedHostInputForm`] descriptor bundle evaluated by [`super::accept_seed_host`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostAcceptancePayload {
    /// Declared upstream or received input form descriptor bundle.
    pub input_form: SeedHostInputForm,
}

/// Direct two-arm form-acceptance return alias yielding [`SeedHostOutputForm`] or [`SeedHostCompositionRefusal`].
pub type SeedHostAcceptanceReturn = Result<SeedHostOutputForm, SeedHostCompositionRefusal>;

/// Four-slot acceptance function pointer signature implemented by [`super::accept_seed_host`].
pub type AcceptSeedHostFn = fn(
    &SeedHostAcceptanceDeps,
    SeedHostAcceptanceParams,
    SeedHostAcceptancePayload,
) -> SeedHostAcceptanceReturn;

/// Secret-free uniquely owned thread-safe pre-run and receipt composition-refusal error for [`super`] (`IC-05`, `SW-03`, `SW-04`, `SW-05`, `SW-07`, `PR-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, SW-05, SW-07, BRANCH-REFUSAL-DISPLAY, BRANCH-REFUSAL-ERROR-SOURCE-DECLARATION, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: SeedHostCompositionRefusal renders canonical secret-free Display text, returns Some(inner) from Error::source on Declaration, and returns None on acceptance-owned variants.
/// // Arrange: a Declaration refusal wrapping ObligatedHoldingEvictionForbidden and an OperationNotAdmittedByScope refusal.
/// // Act: format both refusals with Display and query std::error::Error::source.
/// // Assert: Display matches canonical identifier spellings, Declaration exposes SeedHostDeclarationError as its source, and OperationNotAdmittedByScope returns None source.
/// use std::error::Error;
///
/// use seed_host_port::acceptance::SeedHostCompositionRefusal;
/// use seed_host_port::declaration::{
///     SeedHostDeclarationError, SeedHostIdentifier, SeedHostOperationKind,
/// };
///
/// // Arrange
/// let declaration_refusal = SeedHostCompositionRefusal::Declaration(
///     SeedHostDeclarationError::ObligatedHoldingEvictionForbidden,
/// );
/// let scope_refusal = SeedHostCompositionRefusal::OperationNotAdmittedByScope {
///     member_id: SeedHostIdentifier::Rqbit,
///     operation: SeedHostOperationKind::PinCustody,
/// };
///
/// // Act
/// let declaration_text = declaration_refusal.to_string();
/// let scope_text = scope_refusal.to_string();
/// let declaration_source = declaration_refusal
///     .source()
///     .and_then(|err| err.downcast_ref::<SeedHostDeclarationError>());
/// let scope_source = scope_refusal.source();
///
/// // Assert
/// assert_eq!(declaration_text, "evict_voluntary forbids targeting obligated holdings");
/// assert_eq!(
///     scope_text,
///     "seed-host member rqbit authority scope does not admit operation pin_custody",
/// );
/// assert_eq!(
///     declaration_source,
///     Some(&SeedHostDeclarationError::ObligatedHoldingEvictionForbidden),
/// );
/// assert!(scope_source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedHostCompositionRefusal {
    /// Slot-presence, cross-slot descriptor alignment, object-role conversion, or output-inheritance refusal from [`crate::declaration`].
    Declaration(SeedHostDeclarationError),
    /// Stage [`SeedHostOperationKind`] lies outside the holder's [`crate::declaration::SeedHostAuthorityScope`].
    OperationNotAdmittedByScope {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unadmitted stage operation.
        operation: SeedHostOperationKind,
    },
    /// Stage or input-slot [`SeedHostObjectRole`] lies outside the holder's [`crate::declaration::SeedHostAuthorityScope`].
    ObjectRoleNotAdmittedByScope {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unadmitted ciphertext or sidecar object role.
        object_role: SeedHostObjectRole,
    },
    /// Stage [`SeedHostHoldingKind`] lies outside the holder's [`crate::declaration::SeedHostAuthorityScope`].
    HoldingKindNotAdmittedByScope {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unadmitted obligated or voluntary holding retention reason.
        holding_kind: SeedHostHoldingKind,
    },
    /// Stage [`CommitmentSchemeId`] lies outside the holder's [`crate::declaration::SeedHostAuthorityScope`].
    CommitmentSchemeNotAdmittedByScope {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unadmitted verified-streaming Merkle commitment scheme.
        commitment_scheme_id: CommitmentSchemeId,
    },
    /// Stage [`SeedHostCapacityQuota`] escapes or exceeds the holder's `max_capacity_quota` ceiling.
    CapacityQuotaExceedsAuthorityCeiling {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Requested stage capacity quota.
        requested_quota: SeedHostCapacityQuota,
        /// Maximum capacity quota granted to the holder scope.
        max_admitted_quota: SeedHostCapacityQuota,
    },
    /// Stage [`MerkleCodecKind`] is absent from `accepted_merkle_codecs`.
    UnsupportedMerkleCodec {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unsupported Merkle canonical wire codec.
        merkle_codec_kind: MerkleCodecKind,
    },
    /// Stage [`SwarmCodecKind`] is absent from `accepted_swarm_codecs`.
    UnsupportedSwarmCodec {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unsupported swarm-locator canonical wire codec.
        swarm_codec_kind: SwarmCodecKind,
    },
    /// Emitted or input [`SwarmLocatorKind`] is absent from `accepted_locator_kinds`.
    UnsupportedSwarmLocatorKind {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unsupported swarm-locator addressing family.
        locator_kind: SwarmLocatorKind,
    },
    /// Input [`PieceGeometryForm`] is absent from `accepted_piece_geometry_forms`.
    UnsupportedPieceGeometryForm {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unsupported piece-geometry form descriptor.
        piece_geometry_form: PieceGeometryForm,
    },
    /// Input public unscoped [`SingleUseFormDescriptor`] is absent from `admitted_single_use_ticket_forms`.
    SingleUseTicketFormNotAdmitted {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Unadmitted public single-use stage ticket form descriptor.
        single_use_ticket_form: SingleUseFormDescriptor,
    },
    /// Primary custody mutation requested a [`SeedHostFinalityMode`] absent from `admitted_custody_finality_modes`.
    FinalityModeNotAdmitted {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Primary custody-mutating operation.
        operation: SeedHostOperationKind,
        /// Requested custody finality mode absent from the member declaration.
        requested_finality: SeedHostFinalityMode,
    },
    /// Member with `can_refuse_after_own_effect == true` was invoked on a primary custody mutation without `Compensable` finality.
    PostEffectRefusalRequiresCompensableFinality {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Primary custody-mutating operation.
        operation: SeedHostOperationKind,
        /// Non-`Compensable` finality mode requested by the stage.
        requested_finality: SeedHostFinalityMode,
    },
    /// Saga settlement step (`FinalizeCustody` or `CompensateCustody`) targeted a member without `Compensable` custody support.
    SagaSettlementRequiresCompensableMember {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Saga settlement operation (`FinalizeCustody` or `CompensateCustody`).
        operation: SeedHostOperationKind,
    },
    /// Irreversible member with `MayRepeatAfterCrash` targeted a stage plan with `admits_crash_repetition == false`.
    CrashRepetitionNotAdmittedByPlan {
        /// Refusing seed-host member identifier.
        member_id: SeedHostIdentifier,
        /// Irreversible stage operation.
        operation: SeedHostOperationKind,
        /// Member's declared crash-repetition behavior.
        crash_repetition: SeedHostCrashRepetitionBehavior,
    },
}
