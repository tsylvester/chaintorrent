//! Closed form descriptors, validated policy records, plan parameters, and static member declaration types.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    HealthProbeComponent, ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation,
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionSourceStage,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

/// Closed bounded input form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageInputForm {
    /// `SI-20` `PCN-CACHE-ONLY-MODE` package resolution input form (`PR-06`, `PR-08`, `SI-20`).
    ResolvePackageCacheOnly {
        /// Plaintext CAS Merkle root form descriptor.
        plaintext_root_form: MerkleRootForm,
    },
    /// Strict five-stage hedged `PR-03` package resolution input form (`PR-03`, `PR-06`–`PR-08`).
    ResolvePackageHedged {
        /// Active commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Admitted compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Admitted deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Requester principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Zero-metadata-store outage packument synthesis input form (`PR-09`).
    SynthesizeOutagePackument {
        /// Active commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Admitted deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Batched `PR-10`/`LC-12` grant-request enqueue input form.
    EnqueueGrantRequestBatch {
        /// Requester principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// Single-use signed-intent form descriptor.
        signed_intent_form: SignedIntentFormDescriptor,
        /// Target `CAIP-2` chain namespace.
        caip2_namespace: Caip2ChainNamespace,
        /// Declared finality mode for the grant-request batch write path.
        finality_mode: ResolutionStageFinalityMode,
    },
    /// Background `PR-11` `SET_MATCH` ciphertext and sidecar prefetch input form.
    PrefetchSetMatch {
        /// Active commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Swarm locator kind for ciphertext and sidecar fetches.
        locator_kind: SwarmLocatorKind,
        /// Target `SET_MATCH` credential suite form.
        credential_form: CredentialForm,
        /// Declared finality mode for the pinned prefetch write path.
        finality_mode: ResolutionStageFinalityMode,
    },
    /// Per-project independence and active end-to-end health probe input form (`PR-12`, `SI-13`, `SI-20`).
    EvaluateIndependenceHealth {
        /// Active operating mode governing which components are probed.
        operating_mode: ResolutionOperatingMode,
        /// Active-probe TLS channel profile descriptor.
        tls_profile_form: TlsProfileDescriptorFormDescriptor,
        /// Payload-length-independent secret custody class for key-custody readiness.
        secret_custody_class: SecretCustodyClass,
    },
}

/// Closed bounded output form descriptor computable strictly from declarations and plan parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResolutionStageOutputForm {
    /// `SI-20` cache-only package resolution output form.
    ResolvedPackageCacheOnly {
        /// Inherited plaintext CAS Merkle root form descriptor.
        plaintext_root_form: MerkleRootForm,
    },
    /// Five-stage hedged package resolution output form (`PR-03`, `PR-06`–`PR-08`).
    ResolvedPackageHedged {
        /// Inherited commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Inherited compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
        /// Inherited deployment hash-card form descriptor.
        hash_card_form: DeploymentHashCardFormDescriptor,
        /// Plan-fixed `PR-08` non-blocking upstream serve guarantee.
        non_blocking_upstream_serve: bool,
    },
    /// Zero-metadata-store outage packument synthesis output form (`PR-09`).
    SynthesizedOutagePackument {
        /// Inherited commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Plan-fixed `PR-09` marker indicating mutable `dist-tags` are best effort during outage.
        dist_tags_best_effort: bool,
    },
    /// Batched `PR-10`/`LC-12` grant-request enqueue output form.
    EnqueuedGrantRequestBatch {
        /// Inherited requester principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
        /// Inherited `CAIP-2` chain namespace.
        caip2_namespace: Caip2ChainNamespace,
        /// Inherited finality mode.
        finality_mode: ResolutionStageFinalityMode,
        /// Plan-fixed `LC-12` invariant confirming open requests confer zero decryption authorization.
        open_request_authorizes_nothing: bool,
    },
    /// Background `PR-11` `SET_MATCH` prefetch output form.
    PrefetchedSetMatch {
        /// Inherited commitment scheme identifier.
        commitment_scheme: CommitmentSchemeId,
        /// Inherited swarm locator kind.
        locator_kind: SwarmLocatorKind,
        /// Inherited `SET_MATCH` credential suite form.
        credential_form: CredentialForm,
        /// Inherited finality mode.
        finality_mode: ResolutionStageFinalityMode,
    },
    /// Per-project independence and active health probe output form (`PR-12`, `SI-13`, `SI-20`).
    EvaluatedIndependenceHealth {
        /// Inherited operating mode.
        operating_mode: ResolutionOperatingMode,
        /// Plan-fixed `SI-13` marker confirming active end-to-end readiness probe verification.
        active_probe_verified: bool,
    },
}

/// Constructor parameters for [`ResolutionConsentState::try_new`] (`SI-20`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionConsentStateConstructorParams {
    /// Active operating mode (`DefaultHedged` or `CacheOnly`).
    pub operating_mode: ResolutionOperatingMode,
    /// Whether automatic background grant requests are consented.
    pub automatic_grant_requests_consented: bool,
    /// Whether background ciphertext/sidecar prefetch is consented.
    pub ciphertext_prefetch_consented: bool,
    /// Whether first-run ~2x disk and bandwidth doubling disclosure was shown.
    pub first_run_doubling_disclosed: bool,
}

/// Two-arm return type for [`ResolutionConsentState::try_new`].
pub type ResolutionConsentStateTryNewReturn =
    Result<ResolutionConsentState, ResolutionStageDeclarationError>;

/// Validated `SI-20` user consent and first-run doubling disclosure state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionConsentState {
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) automatic_grant_requests_consented: bool,
    pub(super) ciphertext_prefetch_consented: bool,
    pub(super) first_run_doubling_disclosed: bool,
}

/// Constructor parameters for [`ResolutionHedgeDeadlinePolicy::try_new`] (`PR-03`, `PR-08`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionHedgeDeadlinePolicyConstructorParams {
    /// Active operating mode.
    pub operating_mode: ResolutionOperatingMode,
    /// Per-source hedge delay in milliseconds (`MIN_HEDGE_DELAY_MILLIS..=MAX_HEDGE_DELAY_MILLIS`).
    pub hedge_delay_millis: u64,
    /// Bounded wait budget in milliseconds for ingest-unavailable swarm grant acquisition.
    pub bounded_grant_wait_millis: u64,
    /// Ordered source precedence sequence matching `operating_mode.canonical_source_sequence()`.
    pub source_sequence: Vec<ResolutionSourceStage>,
    /// Mandatory `PR-08` non-blocking upstream serve flag (must be `true`).
    pub non_blocking_upstream_serve: bool,
}

/// Two-arm return type for [`ResolutionHedgeDeadlinePolicy::try_new`].
pub type ResolutionHedgeDeadlinePolicyTryNewReturn =
    Result<ResolutionHedgeDeadlinePolicy, ResolutionStageDeclarationError>;

/// Validated hedge deadline, bounded wait, and canonical source precedence policy (`PR-03`, `PR-08`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionHedgeDeadlinePolicy {
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) hedge_delay_millis: u64,
    pub(super) bounded_grant_wait_millis: u64,
    pub(super) source_sequence: Vec<ResolutionSourceStage>,
    pub(super) non_blocking_upstream_serve: bool,
}

/// Constructor parameters for [`ResolutionGrantRequestBatchPolicy::try_new`] (`PR-10`, `LC-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionGrantRequestBatchPolicyConstructorParams {
    /// Maximum assets per sponsored batch (`MIN_GRANT_REQUEST_BATCH_SIZE..=MAX_GRANT_REQUEST_BATCH_SIZE`).
    pub max_batch_size: u16,
    /// Target `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Mandatory `$0.00` guard when `caip2_namespace == Caip2ChainNamespace::Eip155`.
    pub require_zero_price_on_base: bool,
    /// Mandatory exclusion of held, absent, and `DEPLOYMENT_DEAD` assets (`PR-10`).
    pub skip_held_absent_and_dead_roots: bool,
    /// Mandatory notice-only handling for priced assets without automatic transactions (`PR-10`).
    pub priced_assets_notice_only: bool,
    /// Mandatory queueing behind identity key and envelope-key PoP registration (`PR-10`).
    pub require_key_and_pop_registration_ahead: bool,
}

/// Two-arm return type for [`ResolutionGrantRequestBatchPolicy::try_new`].
pub type ResolutionGrantRequestBatchPolicyTryNewReturn =
    Result<ResolutionGrantRequestBatchPolicy, ResolutionStageDeclarationError>;

/// Validated sponsored grant-request batching and exclusion policy (`PR-10`, `LC-12`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionGrantRequestBatchPolicy {
    pub(super) max_batch_size: u16,
    pub(super) caip2_namespace: Caip2ChainNamespace,
    pub(super) require_zero_price_on_base: bool,
    pub(super) skip_held_absent_and_dead_roots: bool,
    pub(super) priced_assets_notice_only: bool,
    pub(super) require_key_and_pop_registration_ahead: bool,
}

/// Constructor parameters for [`ResolutionPrefetchPolicy::try_new`] (`PR-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionPrefetchPolicyConstructorParams {
    /// Maximum concurrent background prefetch fetches (`MIN_PREFETCH_CONCURRENCY..=MAX_PREFETCH_CONCURRENCY`).
    pub max_concurrency: u16,
    /// Mandatory bandwidth-limit respect (`PR-11`).
    pub respect_bandwidth_limit: bool,
    /// Optional deferral on metered network connections.
    pub defer_on_metered_network: bool,
    /// Optional deferral on battery power.
    pub defer_on_battery_power: bool,
    /// Mandatory local ciphertext store quota enforcement (`PR-11`).
    pub enforce_ciphertext_store_quota: bool,
    /// Mandatory pinning and blind seeding until grant settlement (`PR-11`).
    pub pin_and_seed_until_grant_lands: bool,
    /// Mandatory refetch on `SET_MATCH` parameter-set mismatch (`PR-11`).
    pub refetch_on_set_mismatch: bool,
}

/// Two-arm return type for [`ResolutionPrefetchPolicy::try_new`].
pub type ResolutionPrefetchPolicyTryNewReturn =
    Result<ResolutionPrefetchPolicy, ResolutionStageDeclarationError>;

/// Validated background ciphertext and sidecar prefetch safety policy (`PR-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionPrefetchPolicy {
    pub(super) max_concurrency: u16,
    pub(super) respect_bandwidth_limit: bool,
    pub(super) defer_on_metered_network: bool,
    pub(super) defer_on_battery_power: bool,
    pub(super) enforce_ciphertext_store_quota: bool,
    pub(super) pin_and_seed_until_grant_lands: bool,
    pub(super) refetch_on_set_mismatch: bool,
}

/// Constructor parameters for [`ResolutionHealthProbePolicy::try_new`] (`SI-13`, `SI-20`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionHealthProbePolicyConstructorParams {
    /// Active operating mode constraining admitted probe components.
    pub operating_mode: ResolutionOperatingMode,
    /// Active end-to-end probe deadline in milliseconds (`MIN_HEALTH_PROBE_DEADLINE_MILLIS..=MAX_HEALTH_PROBE_DEADLINE_MILLIS`).
    pub probe_deadline_millis: u64,
    /// Non-empty ordered set of required active readiness probe components.
    pub required_components: BTreeSet<HealthProbeComponent>,
}

/// Two-arm return type for [`ResolutionHealthProbePolicy::try_new`].
pub type ResolutionHealthProbePolicyTryNewReturn =
    Result<ResolutionHealthProbePolicy, ResolutionStageDeclarationError>;

/// Validated active end-to-end readiness health probe policy (`SI-13`, `SI-20`).
///
/// # Examples
///
/// ```
/// // Covers: SI-13, SI-20, BRANCH-HEALTH-PROBE-POLICY-VALID, BRANCH-HEALTH-PROBE-CACHE-ONLY-REMOTE-COMPONENT
/// // Contract: ResolutionHealthProbePolicy::try_new admits local+ingest probes in CacheOnly and refuses remote components.
/// // Arrange: valid CacheOnly probe params and a CacheOnly probe params carrying LedgerQuorum.
/// // Act: invoke ResolutionHealthProbePolicy::try_new on both parameter sets.
/// // Assert: local+ingest succeeds; LedgerQuorum returns Err(CacheOnlyDisallowsRemoteHealthComponent).
/// use std::collections::BTreeSet;
/// use resolution_stage_port::declaration::{
///     HealthProbeComponent, ResolutionHealthProbePolicy,
///     ResolutionHealthProbePolicyConstructorParams, ResolutionOperatingMode,
///     ResolutionStageDeclarationError,
/// };
///
/// // Arrange
/// let valid_params = ResolutionHealthProbePolicyConstructorParams {
///     operating_mode: ResolutionOperatingMode::CacheOnly,
///     probe_deadline_millis: 1_000,
///     required_components: BTreeSet::from([
///         HealthProbeComponent::PlaintextCas,
///         HealthProbeComponent::IngestEndpoint,
///     ]),
/// };
/// let invalid_params = ResolutionHealthProbePolicyConstructorParams {
///     operating_mode: ResolutionOperatingMode::CacheOnly,
///     probe_deadline_millis: 1_000,
///     required_components: BTreeSet::from([HealthProbeComponent::LedgerQuorum]),
/// };
///
/// // Act
/// let valid = ResolutionHealthProbePolicy::try_new(valid_params);
/// let invalid = ResolutionHealthProbePolicy::try_new(invalid_params);
///
/// // Assert
/// assert!(valid.is_ok());
/// assert_eq!(
///     invalid,
///     Err(
///         ResolutionStageDeclarationError::CacheOnlyDisallowsRemoteHealthComponent {
///             component: HealthProbeComponent::LedgerQuorum,
///         }
///     )
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolutionHealthProbePolicy {
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) probe_deadline_millis: u64,
    pub(super) required_components: BTreeSet<HealthProbeComponent>,
}

/// Constructor parameters for [`ResolutionStagePlanParameters::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStagePlanParametersConstructorParams {
    /// Active operating mode (`DefaultHedged` or `CacheOnly`).
    pub operating_mode: ResolutionOperatingMode,
    /// Planned resolution stage operation kind.
    pub operation_kind: ResolutionStageOperationKind,
    /// Validated `SI-20` user consent state.
    pub consent_state: ResolutionConsentState,
    /// Validated `PR-03`/`PR-08` hedge deadline and source-sequence policy.
    pub hedge_policy: ResolutionHedgeDeadlinePolicy,
    /// Optional `PR-10`/`LC-12` grant-request batch policy (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    pub grant_batch_policy: Option<ResolutionGrantRequestBatchPolicy>,
    /// Optional `PR-11` prefetch policy (`Some` in `DefaultHedged`, `None` in `CacheOnly`).
    pub prefetch_policy: Option<ResolutionPrefetchPolicy>,
    /// Validated `SI-13` active health probe policy.
    pub health_probe_policy: ResolutionHealthProbePolicy,
    /// Planned finality mode (`Compensable` or `Resumable`).
    pub finality_mode: ResolutionStageFinalityMode,
    /// Maximum outage packument versions expanded (`1..=MAX_OUTAGE_PACKUMENT_VERSIONS`).
    pub outage_packument_max_versions: u16,
    /// Optional admitted release compatibility set form (`Some` required in `DefaultHedged`).
    pub admitted_release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
}

/// Two-arm return type for [`ResolutionStagePlanParameters::try_new`].
pub type ResolutionStagePlanParametersTryNewReturn =
    Result<ResolutionStagePlanParameters, ResolutionStageDeclarationError>;

/// Validated plan parameters binding mode, operation, policies, finality, and release-set form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStagePlanParameters {
    pub(super) operating_mode: ResolutionOperatingMode,
    pub(super) operation_kind: ResolutionStageOperationKind,
    pub(super) consent_state: ResolutionConsentState,
    pub(super) hedge_policy: ResolutionHedgeDeadlinePolicy,
    pub(super) grant_batch_policy: Option<ResolutionGrantRequestBatchPolicy>,
    pub(super) prefetch_policy: Option<ResolutionPrefetchPolicy>,
    pub(super) health_probe_policy: ResolutionHealthProbePolicy,
    pub(super) finality_mode: ResolutionStageFinalityMode,
    pub(super) outage_packument_max_versions: u16,
    pub(super) admitted_release_set_form: Option<ReleaseCompatibilitySetFormDescriptor>,
}

/// Constructor parameters for [`ResolutionStageMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageMemberDeclarationConstructorParams {
    /// Closed family member identifier.
    pub member_id: ResolutionStageIdentifier,
    /// Non-empty set of supported operating modes.
    pub supported_operating_modes: BTreeSet<ResolutionOperatingMode>,
    /// Non-empty set of supported stage operations.
    pub supported_operations: BTreeSet<ResolutionStageOperationKind>,
    /// Non-empty set of accepted input form descriptors.
    pub accepted_input_forms: BTreeSet<ResolutionStageInputForm>,
    /// Non-empty set of emitted output form descriptors.
    pub emitted_output_forms: BTreeSet<ResolutionStageOutputForm>,
    /// Non-empty set of required cross-slot relations.
    pub required_cross_slot_relations: BTreeSet<ResolutionCrossSlotRelation>,
    /// Non-empty set of inner family dependency slots.
    pub inner_family_slots: BTreeSet<ResolutionInnerFamilySlot>,
    /// Non-empty set of supported finality modes.
    pub supported_finality_modes: BTreeSet<ResolutionStageFinalityMode>,
    /// Whether the member performs irreversible write-path side effects.
    pub performs_irreversible_side_effect: bool,
    /// Crash-repetition policy for the member.
    pub crash_repetition_policy: ResolutionCrashRepetitionPolicy,
    /// Whether the member can raise post-admission refusals.
    pub can_raise_post_admission_refusal: bool,
    /// Whether a refusal can occur after the member's own irreversible side effect.
    pub refusal_can_follow_own_effect: bool,
}

/// Two-arm return type for [`ResolutionStageMemberDeclaration::try_new`].
pub type ResolutionStageMemberDeclarationTryNewReturn =
    Result<ResolutionStageMemberDeclaration, ResolutionStageDeclarationError>;

/// Concrete-independent static member declaration for `resolution-stage-port`.
///
/// # Examples
///
/// ```
/// // Covers: PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-DECLARATION-FOR-MEMBER
/// // Contract: ResolutionStageMemberDeclaration::for_member returns the canonical concrete-independent static declaration for HedgedResolution.
/// // Arrange: ResolutionStageIdentifier::HedgedResolution.
/// // Act: call ResolutionStageMemberDeclaration::for_member.
/// // Assert: returns 134 accepted input forms, 90 emitted output forms, and Compensable+Resumable finality modes.
/// use resolution_stage_port::declaration::{
///     ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageMemberDeclaration,
/// };
///
/// // Arrange
/// let member_id = ResolutionStageIdentifier::HedgedResolution;
///
/// // Act
/// let declaration = ResolutionStageMemberDeclaration::for_member(member_id);
///
/// // Assert
/// assert_eq!(declaration.member_id(), ResolutionStageIdentifier::HedgedResolution);
/// assert_eq!(declaration.accepted_input_forms().len(), 134);
/// assert_eq!(declaration.emitted_output_forms().len(), 90);
/// assert!(
///     declaration
///         .supported_finality_modes()
///         .contains(&ResolutionStageFinalityMode::Compensable)
/// );
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolutionStageMemberDeclaration {
    pub(super) member_id: ResolutionStageIdentifier,
    pub(super) supported_operating_modes: BTreeSet<ResolutionOperatingMode>,
    pub(super) supported_operations: BTreeSet<ResolutionStageOperationKind>,
    pub(super) accepted_input_forms: BTreeSet<ResolutionStageInputForm>,
    pub(super) emitted_output_forms: BTreeSet<ResolutionStageOutputForm>,
    pub(super) required_cross_slot_relations: BTreeSet<ResolutionCrossSlotRelation>,
    pub(super) inner_family_slots: BTreeSet<ResolutionInnerFamilySlot>,
    pub(super) supported_finality_modes: BTreeSet<ResolutionStageFinalityMode>,
    pub(super) performs_irreversible_side_effect: bool,
    pub(super) crash_repetition_policy: ResolutionCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal: bool,
    pub(super) refusal_can_follow_own_effect: bool,
}
