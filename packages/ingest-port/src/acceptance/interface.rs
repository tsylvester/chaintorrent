//! Public closed slot-form descriptors, four-slot acceptance signature types, accepted composition bundle, and secret-free composition refusal error for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretFormDescriptor};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCallBudget, IngestCrashRepetition, IngestCrossSlotRelation, IngestEffectPosture,
    IngestIdentifier, IngestInnerSelection, IngestInputFormBundle, IngestInputSlot,
    IngestMemberDeclaration, IngestOperationKind, IngestOutputFormBundle, IngestOutputInheritance,
    IngestOutputSlot, IngestStagePlanParams, ReleaseAttestationFormDescriptor,
    TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
};

/// Closed single-slot form descriptor presented to [`super::admit_ingest_composition`] during runtime receipt validation (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, FF-01, PC-02, BRANCH-CLOSED-SET-ORDER, BRANCH-RECEIVED-SLOT-PROJECTION
/// // Contract: IngestReceivedSlotForm orders TarballFetch < AttestationQuery < EscrowBinding and projects owning slot, source_id, namespace, and None single-use descriptor.
/// // Arrange: one FetchRequest, one VerificationQuery, and one BindingInput wrapped in IngestReceivedSlotForm.
/// // Act: sort them in a BTreeSet and inspect slot(), source_id(), namespace(), and single_use_form_descriptor().
/// // Assert: BTreeSet order matches declared variant order and every projection returns its owning slot, Npm, and None.
/// use std::collections::BTreeSet;
/// use ingest_port::acceptance::IngestReceivedSlotForm;
/// use ingest_port::declaration::{
///     EscrowAuthorityPosture, EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
///     IngestCallBudget, IngestCallBudgetConstructorParams, IngestDeclarationError,
///     IngestIdentifier, IngestInputSlot, ReleaseAttestationFormDescriptor,
///     TarballMutabilityPosture, UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
///     UpstreamTarballSizeCeilingConstructorParams,
/// };
/// use package_host_port::declaration::PackageNamespaceIdentifier;
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams { max_bytes: 4_096 },
/// )?;
/// let budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
///     deadline_millis: 5_000,
///     max_attempts: 2,
///     base_backoff_millis: 100,
/// })?;
/// let tarball = IngestReceivedSlotForm::TarballFetch(UpstreamTarballFormDescriptor::FetchRequest {
///     source_id: IngestIdentifier::Npm,
///     namespace: PackageNamespaceIdentifier::Npm,
///     tarball_ceiling: ceiling,
///     call_budget: budget,
///     mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
/// });
/// let attestation = IngestReceivedSlotForm::AttestationQuery(
///     ReleaseAttestationFormDescriptor::VerificationQuery {
///         source_id: IngestIdentifier::Npm,
///         namespace: PackageNamespaceIdentifier::Npm,
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     },
/// );
/// let escrow = IngestReceivedSlotForm::EscrowBinding(EscrowProvenanceFormDescriptor::BindingInput {
///     source_id: IngestIdentifier::Npm,
///     namespace: PackageNamespaceIdentifier::Npm,
///     scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
/// });
///
/// // Act
/// let ordered: Vec<_> = BTreeSet::from([escrow, attestation, tarball])
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(ordered, vec![tarball, attestation, escrow]);
/// assert_eq!(tarball.slot(), IngestInputSlot::TarballFetchRequest);
/// assert_eq!(attestation.slot(), IngestInputSlot::AttestationVerificationQuery);
/// assert_eq!(escrow.slot(), IngestInputSlot::EscrowProvenanceBindingInput);
/// assert_eq!(tarball.source_id(), IngestIdentifier::Npm);
/// assert_eq!(attestation.namespace(), PackageNamespaceIdentifier::Npm);
/// assert_eq!(escrow.single_use_form_descriptor(), None);
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestReceivedSlotForm {
    /// Upstream tarball fetch request or verified tarball descriptor on [`IngestInputSlot::TarballFetchRequest`].
    TarballFetch(UpstreamTarballFormDescriptor),
    /// Release-attestation query or validated attestation descriptor on [`IngestInputSlot::AttestationVerificationQuery`].
    AttestationQuery(ReleaseAttestationFormDescriptor),
    /// Escrow provenance binding input or record descriptor on [`IngestInputSlot::EscrowProvenanceBindingInput`].
    EscrowBinding(EscrowProvenanceFormDescriptor),
}

/// Closed two-arm input form intake distinguishing pre-run DAG full-bundle folding from runtime single-slot receipt admission (`IC-05`, `FF-01`, `PC-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestAcceptanceInputForms {
    /// Full three-slot input form bundle checked simultaneously during pre-run DAG folding.
    FullBundle(IngestInputFormBundle),
    /// Single received boundary wrapper form descriptor checked ahead of `decode_receipt`.
    ActiveSlot(IngestReceivedSlotForm),
}

/// Fieldless collaborator struct preserving the four-slot standalone acceptance signature (`IC-05`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestAcceptanceDeps {}

/// Static member declaration and concrete-independent stage plan parameters evaluated by [`super::admit_ingest_composition`] (`IC-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestAcceptanceParams {
    /// Static member declaration admitted for the selected upstream ingest source.
    pub declaration: IngestMemberDeclaration,
    /// Concrete-independent stage plan parameters governing operation, ceilings, transport, and policy.
    pub plan_params: IngestStagePlanParams,
}

/// Pure form-descriptor, Option C1 disclosure-mode, least-authority slot, execution-key, and required-scheme payload evaluated by [`super::admit_ingest_composition`] (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestAcceptancePayload {
    /// Full three-slot bundle for pre-run DAG folding or active single-slot form descriptor for runtime receipt gating.
    pub input_forms: IngestAcceptanceInputForms,
    /// Option C1 plaintext-root disclosure mode (must be [`PlaintextRootDisclosureMode::Public`]).
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Presented single-use custody slot forms (every present entry must be `None` for read-only public ingest).
    pub presented_single_use_slots: BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>,
    /// Presented secret-wrapper slot forms (every present entry must be `None` for read-only public ingest).
    pub presented_secret_slots: BTreeMap<IngestInputSlot, Option<SecretFormDescriptor>>,
    /// Optional stage idempotency key (`None` during static pre-run folding, `Some` on runtime receipt ahead of `decode_receipt`).
    pub execution_key: Option<StageIdempotencyKey>,
    /// Upstream `SourceKey` signature schemes expected by caller or chain counterpart (`LC08`, `S30`).
    pub required_attestation_schemes: BTreeSet<SignatureSchemeId>,
}

/// Accepted `ingest-port` stage composition carrying deterministically projected output forms and admitted policy metadata (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestAcceptedComposition {
    /// Admitted upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Admitted target package namespace identifier.
    pub namespace: PackageNamespaceIdentifier,
    /// Admitted ingest operation kind.
    pub operation_kind: IngestOperationKind,
    /// Active input slot corresponding to `operation_kind`.
    pub active_input_slot: IngestInputSlot,
    /// Active output slot corresponding to `operation_kind`.
    pub active_output_slot: IngestOutputSlot,
    /// Admitted upstream attestation signature-scheme policy.
    pub scheme_policy: IngestAttestationSchemePolicy,
    /// Closed subset of [`SignatureSchemeId::ALL`] admitted under `scheme_policy`.
    pub admitted_signature_schemes: BTreeSet<SignatureSchemeId>,
    /// Admitted upstream tarball byte ceiling.
    pub tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Admitted process-boundary call deadline and bounded retry budget.
    pub call_budget: IngestCallBudget,
    /// Admitted immutable-bytes tarball mutability posture.
    pub mutability_posture: TarballMutabilityPosture,
    /// Admitted `0-RTT`-rejecting WebPKI TLS 1.3 profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Admitted universal Option C1 `CtMerkle512_4kV1` commitment scheme.
    pub commitment_scheme: CommitmentSchemeId,
    /// Admitted Option C1 plaintext-root disclosure mode (`Public`).
    pub plaintext_disclosure_mode: PlaintextRootDisclosureMode,
    /// Admitted canonical `DeploymentId` form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Admitted canonical `ParameterSetDigest` form descriptor.
    pub parameter_set_form: ParameterSetDigestFormDescriptor,
    /// Admitted zero-maintainer-commitment escrow authority posture.
    pub authority_posture: EscrowAuthorityPosture,
    /// Accepted three-slot input form bundle.
    pub accepted_input_forms: IngestInputFormBundle,
    /// Deterministically projected three-slot output form bundle.
    pub output_forms: IngestOutputFormBundle,
    /// Admitted output-slot property inheritances from the member declaration.
    pub output_inheritances: BTreeSet<IngestOutputInheritance>,
    /// Admitted cross-slot consistency relations from the member declaration.
    pub cross_slot_relations: BTreeSet<IngestCrossSlotRelation>,
    /// Admitted acyclic fixed inner family selections from the member declaration.
    pub fixed_inner_selections: BTreeSet<IngestInnerSelection>,
    /// Admitted read-only non-irreversible effect posture.
    pub effect_posture: IngestEffectPosture,
    /// Admitted crash-repetition safety posture.
    pub crash_repetition: IngestCrashRepetition,
    /// Narrowed execution-scoped idempotency key when runtime receipt validation received `Some(StageIdempotencyKey)`.
    pub admitted_execution_key: Option<ExecutionStageIdempotencyKey>,
}

/// Direct two-arm return alias for [`super::admit_ingest_composition`] (`IC-05`).
pub type IngestAcceptanceReturn = Result<IngestAcceptedComposition, IngestCompositionRefusal>;

/// Four-slot standalone acceptance function-pointer type implemented by [`super::admit_ingest_composition`] (`IC-05`).
pub type AdmitIngestCompositionFn = fn(
    &IngestAcceptanceDeps,
    IngestAcceptanceParams,
    IngestAcceptancePayload,
) -> IngestAcceptanceReturn;

/// Secret-free, uniquely owned, thread-safe pre-run and pre-decode composition refusal error for [`super`] (`IC-05`, `FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC08, S30, BRANCH-REFUSAL-DISPLAY-SECRET-FREE, BRANCH-REFUSAL-ERROR-SOURCE-NONE
/// // Contract: IngestCompositionRefusal formats canonical identifier spellings in Display and returns None from std::error::Error::source.
/// // Arrange: a DisallowedAttestationSignatureScheme refusal for EcdsaP384 under EcdsaP256Only.
/// // Act: render Display text and query Error::source().
/// // Assert: Display contains "ecdsa_p256_only" and "ecdsa_p384", and Error::source() is None.
/// use std::error::Error;
/// use ingest_port::acceptance::IngestCompositionRefusal;
/// use ingest_port::declaration::IngestAttestationSchemePolicy;
/// use protocol_products::key_commitment::SignatureSchemeId;
///
/// // Arrange
/// let refusal = IngestCompositionRefusal::DisallowedAttestationSignatureScheme {
///     scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     disallowed_scheme: SignatureSchemeId::EcdsaP384,
/// };
///
/// // Act
/// let rendered = refusal.to_string();
/// let source = refusal.source();
///
/// // Assert
/// assert!(rendered.contains("ecdsa_p256_only"));
/// assert!(rendered.contains("ecdsa_p384"));
/// assert!(source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestCompositionRefusal {
    /// Declared source/namespace disagreed with requested stage plan or input slot source/namespace.
    MemberAndNamespaceAlignment {
        /// Declared or plan upstream ingest source identifier.
        declared_source: IngestIdentifier,
        /// Requested or slot upstream ingest source identifier.
        requested_source: IngestIdentifier,
        /// Declared or plan package namespace identifier.
        declared_namespace: PackageNamespaceIdentifier,
        /// Requested or slot package namespace identifier.
        requested_namespace: PackageNamespaceIdentifier,
    },
    /// Member declaration omitted an entry in `declared_single_use_slot_forms` for a closed input slot.
    MissingDeclaredSingleUseSlot {
        /// Input slot absent from `declared_single_use_slot_forms`.
        slot: IngestInputSlot,
    },
    /// Single-use custody form was declared or presented on a read-only public ingest input slot.
    SingleUseCustodyForbidden {
        /// Offending input slot.
        slot: IngestInputSlot,
        /// Forbidden single-use form descriptor.
        forbidden_form: SingleUseFormDescriptor,
    },
    /// Secret material was presented on a read-only public ingest input slot.
    SecretMaterialForbidden {
        /// Offending input slot.
        slot: IngestInputSlot,
        /// Forbidden secret form descriptor.
        secret_form: SecretFormDescriptor,
        /// Custody class of `secret_form`.
        custody_class: SecretCustodyClass,
    },
    /// Stage idempotency key carried a run-level, compensation, or finalizer scope disallowed on a read-only family.
    DisallowedIdempotencyScope {
        /// Refused execution scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Plan selected an upstream attestation signature-scheme policy absent from the member declaration.
    UnsupportedAttestationSchemePolicy {
        /// Unconfigured signature-scheme policy.
        requested_policy: IngestAttestationSchemePolicy,
    },
    /// Caller or chain counterpart required an upstream signature scheme disallowed by `scheme_policy` (`LC08`, `S30`).
    DisallowedAttestationSignatureScheme {
        /// Active upstream attestation signature-scheme policy.
        scheme_policy: IngestAttestationSchemePolicy,
        /// Disallowed signature scheme identifier.
        disallowed_scheme: SignatureSchemeId,
    },
    /// Plan tarball byte ceiling fell outside the member declaration's inclusive `[min_declared, max_declared]` range.
    TarballCeilingOutsideDeclaration {
        /// Requested stage tarball byte ceiling.
        requested_ceiling: UpstreamTarballSizeCeiling,
        /// Inclusive minimum ceiling declared by the member.
        min_declared: UpstreamTarballSizeCeiling,
        /// Inclusive maximum ceiling declared by the member.
        max_declared: UpstreamTarballSizeCeiling,
    },
    /// Plan call deadline fell outside the member declaration's inclusive `[min_declared_millis, max_declared_millis]` range.
    DeadlineOutsideDeclaration {
        /// Requested stage deadline in milliseconds.
        requested_deadline_millis: u64,
        /// Inclusive minimum deadline declared by the member in milliseconds.
        min_declared_millis: u64,
        /// Inclusive maximum deadline declared by the member in milliseconds.
        max_declared_millis: u64,
    },
    /// Plan retry attempt ceiling or base backoff exceeded member declaration bounds or deadline budget.
    RetryBudgetOutsideDeclaration {
        /// Requested total fetch attempts including initial try.
        requested_attempts: u8,
        /// Maximum attempts declared by the member.
        max_declared_attempts: u8,
        /// Requested single-step retry base backoff in milliseconds.
        base_backoff_millis: u64,
        /// Requested stage deadline in milliseconds.
        deadline_millis: u64,
    },
    /// Plan or tarball fetch slot carried a TLS 1.3 profile form other than `0-RTT`-rejecting `WebPkiBrowserEndpoint`.
    InvalidUpstreamTlsProfileForm {
        /// Refused TLS 1.3 profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Stage payload specified an Option C1 plaintext-root disclosure mode other than `Public`.
    NonPublicPlaintextDisclosureMode {
        /// Refused plaintext-root disclosure mode.
        actual_mode: PlaintextRootDisclosureMode,
    },
    /// Plan (`slot: None`) or input slot (`slot: Some(slot)`) specified a plaintext commitment scheme other than `CtMerkle512_4kV1`.
    NonCtMerkle512PlaintextScheme {
        /// Offending input slot, or `None` for stage plan parameters.
        slot: Option<IngestInputSlot>,
        /// Refused commitment scheme identifier.
        actual_scheme: CommitmentSchemeId,
    },
    /// Member declaration omitted a cross-slot consistency relation required by `operation_kind`.
    MissingRequiredCrossSlotRelation {
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
        /// First omitted required cross-slot relation in canonical order.
        missing_relation: IngestCrossSlotRelation,
    },
    /// Member declaration omitted an acyclic fixed inner family selection required by `operation_kind`.
    MissingRequiredInnerSelection {
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
        /// First omitted required inner family selection.
        missing_selection: IngestInnerSelection,
    },
    /// Member declaration omitted coverage for the active output slot or declared an incompatible `(source_input_slot, property, output_slot)` inheritance.
    InvalidOutputInheritance {
        /// Offending or missing output-slot inheritance entry.
        inheritance: IngestOutputInheritance,
    },
    /// Runtime `ActiveSlot` receipt presented a slot differing from the expected input slot for `operation_kind`.
    OperationSlotMismatch {
        /// Active ingest operation kind.
        operation_kind: IngestOperationKind,
        /// Expected input slot for `operation_kind`.
        expected_slot: IngestInputSlot,
        /// Actual received input slot.
        received_slot: IngestInputSlot,
    },
    /// Input slot carried an output-side form descriptor (`VerifiedTarball`, `ValidatedAttestation`, or `EscrowRecord`).
    UnexpectedOutputFormOnInputSlot {
        /// Input slot carrying an output-side form variant.
        slot: IngestInputSlot,
    },
    /// `TarballFetchRequest` slot tarball byte ceiling disagreed with `plan_params.tarball_ceiling`.
    InputSlotTarballCeilingMismatch {
        /// Stage plan tarball byte ceiling.
        plan_ceiling: UpstreamTarballSizeCeiling,
        /// Slot descriptor tarball byte ceiling.
        slot_ceiling: UpstreamTarballSizeCeiling,
    },
    /// `TarballFetchRequest` slot call budget disagreed with `plan_params.call_budget`.
    InputSlotCallBudgetMismatch {
        /// Stage plan call budget.
        plan_budget: IngestCallBudget,
        /// Slot descriptor call budget.
        slot_budget: IngestCallBudget,
    },
    /// Attestation or escrow input slot signature-scheme policy disagreed with `plan_params.scheme_policy`.
    CrossSlotSchemePolicyMismatch {
        /// Offending input slot.
        slot: IngestInputSlot,
        /// Stage plan signature-scheme policy.
        plan_policy: IngestAttestationSchemePolicy,
        /// Slot descriptor signature-scheme policy.
        slot_policy: IngestAttestationSchemePolicy,
    },
    /// Declaration posture or slot form descriptor field disagreed with `plan_params`.
    CrossSlotDescriptorFieldMismatch {
        /// Offending input slot.
        slot: IngestInputSlot,
    },
}
