//! Closed refusal reasons, rejected input-form descriptors, four-slot acceptance bundles, direct return aliases, and [`PackageHostCompositionRefusal`] definitions for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor, LoopbackRegistryFormDescriptor,
    NAMESPACE_ID_BYTE_LENGTH, PackageHostCrashRepetition, PackageHostCrossSlotRelation,
    PackageHostEffectPosture, PackageHostIdentifier, PackageHostInnerSelection,
    PackageHostInputFormBundle, PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostOperationKind, PackageHostOutputFormBundle, PackageHostOutputInheritance,
    PackageHostOutputSlot, PackageHostStagePlanParams, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PreParseRequestCeiling, UpstreamRegistryAvailability,
};

/// Closed refusal-reason identifier classifying every [`PackageHostCompositionRefusal`] variant in strictly ascending `Ord` and nonzero `tag` (`1_u8..=12_u8`) order (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, BRANCH-CLOSED-SET-ORDER, BRANCH-REFUSAL-REASON-SPELLING-AND-TAG, BRANCH-REFUSAL-REASON-ADMIT-KNOWN-NAME, BRANCH-REFUSAL-REASON-REFUSE-UNKNOWN-NAME, BRANCH-UNKNOWN-REASON-ERROR-DISPLAY-AND-SOURCE
/// // Contract: PackageHostCompositionRefusalReason::ALL ascends strictly by Ord and nonzero tag 1..=12, round-trips every canonical spelling via try_from_name and TryFrom<&str>, and refuses unknown names with PackageHostUnknownRefusalReasonError whose Error::source is None.
/// // Arrange: PackageHostCompositionRefusalReason::ALL and an unrecognized spelling "unknown_reason".
/// // Act: inspect name(), tag(), try_from_name(), TryFrom<&str>, BTreeSet ordering, and unknown-name error Display and source().
/// // Assert: tags equal 1_u8..=12_u8, BTreeSet matches ALL, known spellings round-trip, and unknown spelling returns PackageHostUnknownRefusalReasonError with None source.
/// use std::collections::BTreeSet;
/// use std::error::Error;
///
/// use package_host_port::acceptance::{
///     PackageHostCompositionRefusalReason, PackageHostUnknownRefusalReasonError,
/// };
///
/// // Arrange
/// let all = PackageHostCompositionRefusalReason::ALL;
/// let ordered: BTreeSet<PackageHostCompositionRefusalReason> = all.into_iter().collect();
///
/// // Act
/// let tags: Vec<u8> = all.iter().map(|reason| reason.tag()).collect();
/// let round_tripped_by_name: Vec<PackageHostCompositionRefusalReason> = all
///     .iter()
///     .map(|reason| PackageHostCompositionRefusalReason::try_from_name(reason.name()))
///     .collect::<Result<Vec<_>, _>>()?;
/// let round_tripped: Vec<PackageHostCompositionRefusalReason> = all
///     .iter()
///     .map(|reason| PackageHostCompositionRefusalReason::try_from(reason.name()))
///     .collect::<Result<Vec<_>, _>>()?;
/// let unknown = PackageHostCompositionRefusalReason::try_from_name("unknown_reason");
///
/// // Assert
/// assert_eq!(tags, (1_u8..=12_u8).collect::<Vec<u8>>());
/// assert_eq!(ordered.into_iter().collect::<Vec<_>>(), all.to_vec());
/// assert_eq!(round_tripped_by_name, all.to_vec());
/// assert_eq!(round_tripped, all.to_vec());
/// assert_eq!(
///     unknown,
///     Err(PackageHostUnknownRefusalReasonError {
///         unrecognized_name: "unknown_reason".to_owned(),
///     })
/// );
/// let err = unknown.expect_err("unknown spelling must be refused");
/// assert!(err.to_string().contains("unknown_reason"));
/// assert!(err.source().is_none());
/// # Ok::<(), PackageHostUnknownRefusalReasonError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostCompositionRefusalReason {
    /// Expected `bytes32` namespace tag is all-zero or disagrees with the declared namespace (`tag == 1_u8`).
    NamespaceBindingMismatch,
    /// Plan's expected inner collaborator set disagrees with `declaration.fixed_inner_selections()` (`tag == 2_u8`).
    InnerCollaboratorSetMismatch,
    /// Caller offered a secret or public single-use form descriptor on a read-only input slot (`tag == 3_u8`).
    DisallowedSingleUseSlotBinding,
    /// Caller presented a `SagaRun`, `SagaCompensation`, or `SagaFinalizer` idempotency key scope (`tag == 4_u8`).
    DisallowedIdempotencyKeyScope,
    /// Stage plan pre-parse ceiling lies outside `[min_pre_parse_ceiling, max_pre_parse_ceiling]` (`tag == 5_u8`).
    PreParseCeilingOutsideDeclarationRange,
    /// Disclosure mode is not `Public` or commitment scheme is not Option C1 `CtMerkle512_4kV1` (`tag == 6_u8`).
    PlaintextCommitmentPolicyViolation,
    /// Stage plan client-evidence alias policy is absent from `declaration.admitted_evidence_policies()` (`tag == 7_u8`).
    UnadmittedAliasEvidencePolicy,
    /// Input slot received an output-direction form descriptor (`tag == 8_u8`).
    InvalidInputSlotFormDirection,
    /// Loopback inbound descriptor pre-parse ceiling disagrees with `plan_params.pre_parse_ceiling` (`tag == 9_u8`).
    LoopbackCeilingMismatch,
    /// Alias-lookup or packument-synthesis input slot commitment scheme disagrees with `plan_params.commitment_scheme` (`tag == 10_u8`).
    SlotCommitmentSchemeMismatch,
    /// Alias-lookup input slot evidence policy disagrees with `plan_params.evidence_policy` (`tag == 11_u8`).
    SlotEvidencePolicyMismatch,
    /// Packument-synthesis input slot upstream availability disagrees with `plan_params.upstream_availability` (`tag == 12_u8`).
    PackumentAvailabilityMismatch,
}

/// Secret-free boundary admission error returned when a text spelling matches no [`PackageHostCompositionRefusalReason`] variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostUnknownRefusalReasonError {
    /// Unrecognized text spelling rejected at the admission boundary.
    pub unrecognized_name: String,
}

/// Two-arm boundary admission return alias for [`PackageHostCompositionRefusalReason::try_from_name`] and `TryFrom<&str>`.
pub type PackageHostRefusalReasonAdmissionReturn =
    Result<PackageHostCompositionRefusalReason, PackageHostUnknownRefusalReasonError>;

/// Closed parameterized sum carrying an output-direction form descriptor rejected in an input slot without lossy coercion (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-01@v3, PR-01@v3, BRANCH-REJECTED-INPUT-FORM-PROJECTIONS
/// // Contract: PackageHostRejectedInputForm projects each variant onto its owning PackageHostInputSlot and delegates wire_code() to the inner descriptor.
/// // Arrange: an OutboundResponse loopback form descriptor wrapped in PackageHostRejectedInputForm::Loopback.
/// // Act: read input_slot() and wire_code().
/// // Assert: input_slot() equals PackageHostInputSlot::LoopbackInboundRequest and wire_code() equals 2_u8.
/// use package_host_port::acceptance::PackageHostRejectedInputForm;
/// use package_host_port::declaration::{
///     LoopbackRegistryFormDescriptor, PackageHostAuthorityScope, PackageHostInputSlot,
///     PackageNamespaceIdentifier,
/// };
///
/// // Arrange
/// let rejected = PackageHostRejectedInputForm::Loopback(
///     LoopbackRegistryFormDescriptor::OutboundResponse {
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     },
/// );
///
/// // Act
/// let slot = rejected.input_slot();
/// let wire_code = rejected.wire_code();
///
/// // Assert
/// assert_eq!(slot, PackageHostInputSlot::LoopbackInboundRequest);
/// assert_eq!(wire_code, 2_u8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PackageHostRejectedInputForm {
    /// Loopback registry form descriptor presented in [`PackageHostInputSlot::LoopbackInboundRequest`].
    Loopback(LoopbackRegistryFormDescriptor),
    /// Client-evidence alias form descriptor presented in [`PackageHostInputSlot::AliasLookupQuery`].
    ClientEvidenceAlias(ClientEvidenceAliasFormDescriptor),
    /// Portable packument form descriptor presented in [`PackageHostInputSlot::PackumentSynthesisInput`].
    PortablePackument(PortablePackumentFormDescriptor),
}

/// Secret-free uniquely owned thread-safe composition refusal raised by [`super::accept_package_host`] ahead of construction or side effects (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05@v3, XA-01@v3, BRANCH-COMPOSITION-REFUSAL-REASON-MAPPING, BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-COMPOSITION-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: PackageHostCompositionRefusal maps each variant to its PackageHostCompositionRefusalReason, formats secret-free Display text, and returns None from Error::source.
/// // Arrange: a DisallowedIdempotencyKeyScope refusal carrying IdempotencyScopeKind::SagaRun.
/// // Act: read reason(), format Display, and query Error::source().
/// // Assert: reason equals DisallowedIdempotencyKeyScope, Display contains canonical reason and scope names, and source() is None.
/// use std::error::Error;
///
/// use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
/// use package_host_port::acceptance::{
///     PackageHostCompositionRefusal, PackageHostCompositionRefusalReason,
/// };
///
/// // Arrange
/// let refusal = PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
///     actual_scope: IdempotencyScopeKind::SagaRun,
/// };
///
/// // Act
/// let reason = refusal.reason();
/// let rendered = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert_eq!(
///     reason,
///     PackageHostCompositionRefusalReason::DisallowedIdempotencyKeyScope
/// );
/// assert!(rendered.contains("disallowed_idempotency_key_scope"));
/// assert!(rendered.contains("saga_run"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostCompositionRefusal {
    /// Expected `bytes32` on-chain `AliasRecord` namespace binding is all-zero or mismatches `declaration.namespace()` (`PR-01`, `PR-02`, `IC-05`).
    NamespaceBindingMismatch {
        /// Declared package namespace identifier.
        declared_namespace: PackageNamespaceIdentifier,
        /// Declared fixed `32`-byte namespace tag from `declared_namespace.namespace_id_bytes32()`.
        declared_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH],
        /// Expected `32`-byte namespace tag supplied in stage acceptance parameters.
        expected_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH],
    },
    /// Declared `fixed_inner_selections()` disagrees with `expected_inner_selections` (`IC-05`).
    InnerCollaboratorSetMismatch {
        /// Inner family selections declared by the member.
        declared_inner_selections: BTreeSet<PackageHostInnerSelection>,
        /// Inner family selections expected by the stage plan.
        expected_inner_selections: BTreeSet<PackageHostInnerSelection>,
    },
    /// Upstream offered a secret or public [`SingleUseFormDescriptor`] on a read-only package-host input slot (`IC-05`, `XA-01`).
    DisallowedSingleUseSlotBinding {
        /// First ascending input slot bearing a disallowed single-use form descriptor.
        slot: PackageHostInputSlot,
        /// Offered single-use form descriptor refused under least authority.
        offered_form: SingleUseFormDescriptor,
        /// Confidentiality classification of `offered_form` (`Secret` or `Public`).
        payload_kind: SingleUsePayloadKind,
        /// Optional secret custody class (`Some(CustodyProtected | MemoryOnly)` for secrets, `None` for public single-use artifacts).
        secret_custody_class: Option<SecretCustodyClass>,
    },
    /// Optional stage idempotency key carried `SagaRun`, `SagaCompensation`, or `SagaFinalizer` scope (`IC-05`, `XA-01`).
    DisallowedIdempotencyKeyScope {
        /// Disallowed idempotency scope presented on the read-only package-host stage.
        actual_scope: IdempotencyScopeKind,
    },
    /// Stage plan pre-parse request ceiling lies outside `[min_declared_ceiling, max_declared_ceiling]` (`XA-01`, `PR-01`, `IC-05`).
    PreParseCeilingOutsideDeclarationRange {
        /// Requested stage plan pre-parse byte ceiling.
        requested_ceiling: PreParseRequestCeiling,
        /// Inclusive minimum ceiling admitted by the member declaration.
        min_declared_ceiling: PreParseRequestCeiling,
        /// Inclusive maximum ceiling admitted by the member declaration.
        max_declared_ceiling: PreParseRequestCeiling,
    },
    /// Disclosure mode is non-`Public` or commitment scheme violates universal Option C1 `CtMerkle512_4kV1` (`IC-05`, `PR-02`, `PR-09`).
    PlaintextCommitmentPolicyViolation {
        /// Requested plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Requested verified-streaming Merkle commitment scheme.
        commitment_scheme: CommitmentSchemeId,
    },
    /// Stage plan requested an [`AliasEvidencePolicy`] absent from `declaration.admitted_evidence_policies()` (`IC-05`, `PR-02`).
    UnadmittedAliasEvidencePolicy {
        /// Unadmitted client-evidence alias policy requested by the stage plan.
        requested_policy: AliasEvidencePolicy,
        /// Admitted client-evidence alias policies declared by the member.
        admitted_policies: BTreeSet<AliasEvidencePolicy>,
    },
    /// Input slot carried an output-direction form descriptor (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
    InvalidInputSlotFormDirection {
        /// Input slot whose form descriptor had output direction.
        slot: PackageHostInputSlot,
        /// Intact output-direction form descriptor rejected on `slot`.
        rejected_form: PackageHostRejectedInputForm,
    },
    /// Loopback inbound request form descriptor ceiling disagrees with `plan_params.pre_parse_ceiling` (`XA-01`, `PR-01`).
    LoopbackCeilingMismatch {
        /// Stage plan pre-parse request ceiling.
        plan_ceiling: PreParseRequestCeiling,
        /// Loopback inbound form descriptor pre-parse request ceiling.
        descriptor_ceiling: PreParseRequestCeiling,
    },
    /// Alias-lookup or packument-synthesis input slot commitment scheme disagrees with `plan_params.commitment_scheme` (`IC-05`, `PR-02`, `PR-09`).
    SlotCommitmentSchemeMismatch {
        /// Input slot whose commitment scheme disagreed with the stage plan.
        slot: PackageHostInputSlot,
        /// Cross-slot relation violated (`PlaintextCtMerkle512CommitmentAgreement`).
        violated_relation: PackageHostCrossSlotRelation,
        /// Commitment scheme expected by the stage plan.
        expected_scheme: CommitmentSchemeId,
        /// Commitment scheme carried by the input slot form descriptor.
        actual_scheme: CommitmentSchemeId,
    },
    /// Alias-lookup input slot evidence policy disagrees with `plan_params.evidence_policy` (`IC-05`, `PR-02`).
    SlotEvidencePolicyMismatch {
        /// Cross-slot relation violated (`EvidencePolicyAgreement`).
        violated_relation: PackageHostCrossSlotRelation,
        /// Evidence policy expected by the stage plan.
        plan_policy: AliasEvidencePolicy,
        /// Evidence policy carried by the `LookupQuery` form descriptor.
        descriptor_policy: AliasEvidencePolicy,
    },
    /// Packument-synthesis input slot upstream availability disagrees with `plan_params.upstream_availability` (`IC-05`, `PR-09`).
    PackumentAvailabilityMismatch {
        /// Cross-slot relation violated (`ZeroMetadataStorePortabilityAgreement`).
        violated_relation: PackageHostCrossSlotRelation,
        /// Upstream availability expected by the stage plan.
        plan_availability: UpstreamRegistryAvailability,
        /// Upstream availability carried by the `SynthesisInput` form descriptor.
        descriptor_availability: UpstreamRegistryAvailability,
    },
}

/// Fieldless dependency bundle for [`super::accept_package_host`] holding zero unused collaborator handles (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptanceDeps;

/// Static stage plan parameters, expected `bytes32` namespace tag, disclosure policy, and expected inner selections evaluated by [`super::accept_package_host`] (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptanceParams {
    /// Fixed package-host stage plan parameters.
    pub plan_params: PackageHostStagePlanParams,
    /// Expected on-chain `bytes32` `AliasRecord` namespace binding matching `declaration.namespace().namespace_id_bytes32()`.
    pub expected_namespace_id: [u8; NAMESPACE_ID_BYTE_LENGTH],
    /// Option C1 plaintext-root disclosure mode (must be [`PlaintextRootDisclosureMode::Public`]).
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Expected fixed inner family collaborator set matching `declaration.fixed_inner_selections()`.
    pub expected_inner_selections: BTreeSet<PackageHostInnerSelection>,
}

/// Borrowed member declaration, input-slot form descriptors, offered single-use descriptors, and optional execution idempotency key evaluated by [`super::accept_package_host`] (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostAcceptancePayload<'a> {
    /// Shared borrow of the member declaration so per-request receipt checks avoid cloning declaration collections.
    pub declaration: &'a PackageHostMemberDeclaration,
    /// Input-slot form descriptor bundle across loopback, alias-lookup, and packument-synthesis slots.
    pub input_forms: PackageHostInputFormBundle,
    /// Any upstream single-use form descriptors offered on input slots (must be empty under `XA-01` least authority).
    pub offered_single_use_forms: BTreeMap<PackageHostInputSlot, SingleUseFormDescriptor>,
    /// Optional stage idempotency key narrowed to `StageExecution` or `InnerFamilyCall` when present.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

/// Computed accepted output forms, active input/output slots, declaration invariants, and optional narrowed execution key returned by [`super::accept_package_host`] (`IC-05`, `XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostAcceptedForms {
    /// Admitted package-host member identifier.
    pub member_identifier: PackageHostIdentifier,
    /// Admitted stage operation kind.
    pub operation_kind: PackageHostOperationKind,
    /// Active input slot mapped from `operation_kind`.
    pub active_input_slot: PackageHostInputSlot,
    /// Active output slot mapped from `operation_kind`.
    pub active_output_slot: PackageHostOutputSlot,
    /// Computed output-slot form descriptor bundle inheriting declared properties across all three slots.
    pub output_forms: PackageHostOutputFormBundle,
    /// Output-slot property inheritances carried from `declaration`.
    pub output_inheritances: BTreeSet<PackageHostOutputInheritance>,
    /// Cross-slot relations verified during acceptance.
    pub verified_relations: BTreeSet<PackageHostCrossSlotRelation>,
    /// Fixed acyclic inner collaborator selections carried from `declaration`.
    pub fixed_inner_selections: BTreeSet<PackageHostInnerSelection>,
    /// Read-only non-irreversible effect posture carried from `declaration`.
    pub effect_posture: PackageHostEffectPosture,
    /// Crash-repetition posture carried from `declaration`.
    pub crash_repetition: PackageHostCrashRepetition,
    /// Optional narrowed non-`SagaRun` execution idempotency key admitted for this stage.
    pub admitted_execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Direct family-acceptance two-arm return alias yielding [`PackageHostAcceptedForms`] or [`PackageHostCompositionRefusal`].
pub type PackageHostAcceptanceReturn =
    Result<PackageHostAcceptedForms, PackageHostCompositionRefusal>;

/// Four-slot standalone acceptance function pointer signature implemented by [`super::accept_package_host`].
pub type AcceptPackageHostFn = for<'a> fn(
    &PackageHostAcceptanceDeps,
    PackageHostAcceptanceParams,
    PackageHostAcceptancePayload<'a>,
) -> PackageHostAcceptanceReturn;
