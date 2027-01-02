//! Public acceptance parameter types, accepted output forms record, composition refusal error, and return aliases for [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    ContentByteLimitPolicy, DeploymentBootstrapInputForm, EscrowKemAndDeliveryInputForm,
    FirstFinderBootstrapOrigin, FirstFinderDeclaredSlotKind, FirstFinderInnerFamilySelection,
    FirstFinderStageCrashRepetitionPolicy, FirstFinderStageIdentifier, FirstFinderStageInputForm,
    FirstFinderStageMemberDeclaration, FirstFinderStageOutputForm, FirstFinderStagePlanParameters,
    ForegroundIngestInputForm, RegistrationAndSeedingInputForm,
};

/// Bundle of all four validated First Finder stage input slot descriptors evaluated atomically during pre-fold acceptance (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageInputFormBundle {
    /// Validated foreground streaming Content Object ingest and CAS commit input slot descriptor.
    pub foreground_ingest: ForegroundIngestInputForm,
    /// Validated deployment-identity, piece-geometry, Option C1 root, and transient-secret bootstrap input slot descriptor.
    pub deployment_bootstrap: DeploymentBootstrapInputForm,
    /// Validated asset-scoped escrow KEM, `O(1)` sidecar wrap, and self-grant delivery input slot descriptor.
    pub escrow_kem_and_delivery: EscrowKemAndDeliveryInputForm,
    /// Validated escrow registration, swarm-seeding locator, and durable idempotency input slot descriptor.
    pub registration_and_seeding: RegistrationAndSeedingInputForm,
}

/// Constructor parameters for [`FirstFinderStageCollaboratorSet::from_selections`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageCollaboratorSetParams {
    /// Closed set of selected inner family ports wired into the First Finder bootstrap member.
    pub selections: BTreeSet<FirstFinderInnerFamilySelection>,
}

/// Bounded closed set of wired inner family selections verified against a member declaration's `inner_family_selections` (`IC-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-COLLABORATOR-SET-FROM-SELECTIONS, BRANCH-COLLABORATOR-SET-CANONICAL-BOOTSTRAP
/// // Contract: FirstFinderStageCollaboratorSet::canonical_bootstrap populates all 19 inner families while from_selections retains the caller-supplied subset.
/// // Arrange: canonical_bootstrap collaborator set and a one-element FirstFinderStageCollaboratorSetParams.
/// // Act: construct both sets and inspect len(), is_empty(), and contains().
/// // Assert: canonical set holds all 19 selections and subset holds only Ingest.
/// use std::collections::BTreeSet;
///
/// use first_finder_stage_port::acceptance::{
///     FirstFinderStageCollaboratorSet, FirstFinderStageCollaboratorSetParams,
/// };
/// use first_finder_stage_port::declaration::FirstFinderInnerFamilySelection;
///
/// // Arrange & Act
/// let canonical = FirstFinderStageCollaboratorSet::canonical_bootstrap();
/// let partial = FirstFinderStageCollaboratorSet::from_selections(
///     FirstFinderStageCollaboratorSetParams {
///         selections: BTreeSet::from([FirstFinderInnerFamilySelection::Ingest]),
///     },
/// );
///
/// // Assert
/// assert_eq!(canonical.len(), 19);
/// assert!(!canonical.is_empty());
/// assert!(canonical.contains(FirstFinderInnerFamilySelection::IdempotencyStore));
/// assert_eq!(partial.len(), 1);
/// assert!(partial.contains(FirstFinderInnerFamilySelection::Ingest));
/// assert!(!partial.contains(FirstFinderInnerFamilySelection::Custody));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageCollaboratorSet {
    pub(super) selections: BTreeSet<FirstFinderInnerFamilySelection>,
}

/// Pre-fold saga finality and recovery wiring assertions supplied by the composition root or orchestrator (`IC-05`, `FF-03`, `FF-05`, `FF-06`, `FF-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageFinalityWiring {
    /// Whether an idempotent finalizer is wired for every `Compensable` pre-registration phase.
    pub compensable_finalizer_wired: bool,
    /// Whether an idempotent compensation path is wired for every `Compensable` pre-registration phase.
    pub compensable_compensation_wired: bool,
    /// Whether lease-fenced durable reconciliation is wired for `Resumable` post-registration phases.
    pub lease_fenced_reconciliation_wired: bool,
    /// Whether any non-compensable irreversible stage precedes this stage in the composed plan.
    pub upstream_non_compensable_irreversible_stage_present: bool,
    /// Whether any refusal-capable stage follows the `Terminal` `EscrowRaceRegistration` commit point.
    pub downstream_refusal_capable_stage_after_terminal: bool,
}

/// Static inputs evaluated by `admit_first_finder_stage_composition` (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstFinderStageAcceptanceParams<'a> {
    /// Borrowed static member declaration under admission.
    pub declaration: &'a FirstFinderStageMemberDeclaration,
    /// Validated stage plan parameters from the admitted plan.
    pub plan_parameters: FirstFinderStagePlanParameters,
    /// Bundle of all four validated stage input slot form descriptors.
    pub input_forms: FirstFinderStageInputFormBundle,
    /// Wired inner family collaborator selections to verify against the member declaration.
    pub collaborators: FirstFinderStageCollaboratorSet,
    /// Pre-fold saga finality and recovery wiring assertions.
    pub finality_wiring: FirstFinderStageFinalityWiring,
}

/// Validated computed output form descriptors emitted on composition admission (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FirstFinderStageAcceptedOutputForms {
    pub(super) member: FirstFinderStageIdentifier,
    pub(super) origin: FirstFinderBootstrapOrigin,
    pub(super) compatibility_statement_form: CompatibilityStatementFormDescriptor,
    pub(super) commitment_scheme_id: CommitmentSchemeId,
    pub(super) counter_layout: CounterLayout,
    pub(super) wrap_suite: SidecarWrapSuiteIdentifier,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) foreground_cas_served: FirstFinderStageOutputForm,
    pub(super) bootstrap_completed: FirstFinderStageOutputForm,
    pub(super) bootstrap_checkpoint_recorded: FirstFinderStageOutputForm,
}

/// Direct two-arm return alias for First Finder stage composition acceptance.
pub type FirstFinderStageAcceptanceReturn =
    Result<FirstFinderStageAcceptedOutputForms, FirstFinderStageCompositionRefusal>;

/// Function-pointer type matching the sole First Finder stage composition acceptance entrypoint.
pub type AdmitFirstFinderStageCompositionFn =
    for<'a> fn(FirstFinderStageAcceptanceParams<'a>) -> FirstFinderStageAcceptanceReturn;

/// Distinct uniquely owned secret-free composition refusal returned on First Finder stage acceptance violations (`IC-05`, `FF-01` to `FF-09`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE
/// // Contract: FirstFinderStageCompositionRefusal formats deterministically using canonical identifier names and returns None from std::error::Error::source.
/// // Arrange: MissingCollaboratorSelections carrying FirstFinderInnerFamilySelection::Custody.
/// // Act: render Display and inspect std::error::Error::source.
/// // Assert: Display contains "custody_port" and source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use first_finder_stage_port::acceptance::FirstFinderStageCompositionRefusal;
/// use first_finder_stage_port::declaration::FirstFinderInnerFamilySelection;
///
/// // Arrange
/// let refusal = FirstFinderStageCompositionRefusal::MissingCollaboratorSelections {
///     missing: BTreeSet::from([FirstFinderInnerFamilySelection::Custody]),
/// };
///
/// // Act
/// let rendered = refusal.to_string();
///
/// // Assert
/// assert!(rendered.contains(FirstFinderInnerFamilySelection::Custody.name()));
/// assert!(refusal.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstFinderStageCompositionRefusal {
    /// One or more required inner family selections declared by the member are absent from the collaborator set.
    MissingCollaboratorSelections {
        /// Non-empty set difference `declaration.inner_family_selections() \ collaborators.selections()`.
        missing: BTreeSet<FirstFinderInnerFamilySelection>,
    },
    /// Plan trigger origin is not admitted by the member declaration.
    OriginNotAdmitted {
        /// Rejected bootstrap trigger origin.
        origin: FirstFinderBootstrapOrigin,
    },
    /// Deployment bootstrap slot trigger origin disagrees with the plan trigger origin.
    BootstrapOriginConflict {
        /// Trigger origin declared in plan parameters.
        plan_origin: FirstFinderBootstrapOrigin,
        /// Trigger origin carried by the deployment bootstrap input slot.
        slot_origin: FirstFinderBootstrapOrigin,
    },
    /// One of the four stage input slot form descriptors is absent from the member declaration's accepted set.
    SlotFormNotAccepted {
        /// Declared input slot kind that refused the descriptor.
        slot_kind: FirstFinderDeclaredSlotKind,
        /// Boxed rejected input slot form descriptor.
        actual_form: Box<FirstFinderStageInputForm>,
    },
    /// Plan or foreground ingest adapter `ContentByteLimitPolicy` widens beyond the effective declared or plan policy (`FF-01`, `FF-02`).
    ContentByteLimitPolicyExceeded {
        /// Effective monotonic parent policy (`declaration.content_byte_limit_policy()` or `plan_parameters.content_byte_limit_policy()`).
        effective_policy: ContentByteLimitPolicy,
        /// Rejected wider `ContentByteLimitPolicy`.
        actual_policy: ContentByteLimitPolicy,
    },
    /// Plan or foreground ingest streaming verified-slice (`<= 1 MiB`) or wire/IPC frame (`<= 2 MiB`) ceiling exceeds effective declared or plan bounds (`FF-01`, `FF-02`).
    StreamingFrameLimitOutOfRange {
        /// Inclusive effective maximum verified-slice byte bound.
        declared_max_slice_bytes: usize,
        /// Inclusive effective maximum wire/IPC frame byte bound.
        declared_max_frame_bytes: usize,
        /// Presented verified-slice byte ceiling.
        actual_slice_bytes: usize,
        /// Presented wire/IPC frame byte ceiling.
        actual_frame_bytes: usize,
    },
    /// Deployment bootstrap slot compatibility statement disagrees with plan parameters.
    CompatibilityStatementConflict {
        /// Compatibility statement form declared in plan parameters.
        plan_statement_form: CompatibilityStatementFormDescriptor,
        /// Compatibility statement form carried by the deployment bootstrap input slot.
        bootstrap_statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Asset-scoped escrow credential form derives a compatibility statement incompatible with plan parameters.
    CredentialStatementIncompatibility {
        /// Compatibility statement form declared in plan parameters.
        plan_statement_form: CompatibilityStatementFormDescriptor,
        /// Escrow credential form carried by the parameter set descriptor.
        credential_form: CredentialForm,
        /// Compatibility statement form derived from the escrow credential capability choice.
        derived_statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Selected settlement chain-forms profile refuses the escrow parameter set's algebraic capability choice.
    ChainFormsCapabilityRefusal {
        /// Settlement chain-forms profile declared in plan parameters.
        chain_forms: SuiteChainFormsIdentifier,
        /// Refused algebraic capability choice from the escrow parameter set.
        capability_choice: AlgebraicCapabilityChoice,
    },
    /// Deployment bootstrap Option C1 ciphertext/sidecar Merkle root scheme disagrees with plan parameters.
    BootstrapCommitmentSchemeConflict {
        /// Commitment scheme identifier declared in plan parameters.
        plan_scheme_id: CommitmentSchemeId,
        /// Commitment scheme identifier carried by the deployment bootstrap root descriptor.
        slot_scheme_id: CommitmentSchemeId,
    },
    /// Registration and seeding ciphertext/sidecar swarm locator scheme disagrees with plan parameters.
    LocatorCommitmentSchemeConflict {
        /// Commitment scheme identifier declared in plan parameters.
        plan_scheme_id: CommitmentSchemeId,
        /// Commitment scheme identifier carried by the swarm locator descriptor.
        locator_scheme_id: CommitmentSchemeId,
    },
    /// Deployment bootstrap or escrow KEM `AES-256-CTR` counter layout disagrees with plan parameters.
    CounterLayoutConflict {
        /// Declared input slot kind carrying the conflicting counter layout.
        slot_kind: FirstFinderDeclaredSlotKind,
        /// Counter layout declared in plan parameters.
        plan_layout: CounterLayout,
        /// Conflicting counter layout carried by the input slot.
        slot_layout: CounterLayout,
    },
    /// Escrow sidecar key-wrapping suite disagrees with plan parameters.
    SidecarWrapSuiteConflict {
        /// Sidecar wrapping suite declared in plan parameters.
        plan_wrap_suite: SidecarWrapSuiteIdentifier,
        /// Conflicting sidecar wrapping suite carried by the escrow slot.
        slot_wrap_suite: SidecarWrapSuiteIdentifier,
    },
    /// Registration signed-intent form descriptor disagrees with plan parameters.
    SignedIntentFormConflict {
        /// Signed-intent form descriptor declared in plan parameters.
        plan_intent_form: SignedIntentFormDescriptor,
        /// Conflicting signed-intent form descriptor carried by the registration slot.
        slot_intent_form: SignedIntentFormDescriptor,
    },
    /// Registration entitlement identifier form disagrees with `plan_parameters.chain_forms().entitlement_form()`.
    EntitlementFormConflict {
        /// Expected entitlement identifier form derived from plan chain forms.
        expected_entitlement_form: EntitlementIdFormDescriptor,
        /// Conflicting entitlement identifier form carried by the registration slot.
        actual_entitlement_form: EntitlementIdFormDescriptor,
    },
    /// Registration slot settlement finality tier does not satisfy the plan's minimum finality depth.
    SettlementTierBelowMinimum {
        /// Minimum settlement finality tier declared in plan parameters.
        plan_minimum_tier: SettlementTierIdentifier,
        /// Insufficient settlement finality tier carried by the registration slot.
        slot_tier: SettlementTierIdentifier,
    },
    /// Member declaration uses a crash-repetition policy unsupported for multi-phase First Finder bootstrap.
    UnsupportedCrashRepetitionPolicy {
        /// Unsupported crash-repetition recovery policy (`AtomicSingleCommit`).
        actual_policy: FirstFinderStageCrashRepetitionPolicy,
    },
    /// Pre-registration `Compensable` phases lack a wired idempotent finalizer or compensation path.
    IncompleteCompensableWiring {
        /// Whether the idempotent finalizer was wired.
        finalizer_wired: bool,
        /// Whether the idempotent compensation path was wired.
        compensation_wired: bool,
    },
    /// Post-registration `Resumable` phases lack wired lease-fenced durable reconciliation.
    MissingLeaseFencedReconciliation,
    /// A refusal-capable stage is preceded by a non-compensable irreversible upstream stage.
    UpstreamNonCompensableStage,
    /// A refusal-capable downstream stage is wired after the `Terminal` `EscrowRaceRegistration` commit point.
    DownstreamRefusalAfterTerminal,
    /// One of the three computed output slot forms is absent from `declaration.emitted_output_forms()`.
    ComputedOutputNotDeclared {
        /// Boxed computed output slot form absent from the member declaration.
        computed_form: Box<FirstFinderStageOutputForm>,
    },
}
