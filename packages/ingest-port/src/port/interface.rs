//! Public boundary form descriptors, products, invocation envelope, port parameters, payload, pre-decode validation error, direct return aliases, and dynamically dispatchable [`IIngestPort`] trait for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowProvenanceFormDescriptor, EscrowProvenanceProduct, IngestAttestationSchemePolicy,
    IngestIdentifier, IngestInputSlot, IngestMemberDeclaration, IngestOperationKind,
    IngestStagePlanParams, ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    UpstreamTarballFormDescriptor, UpstreamTarballProduct,
};
use crate::error::{IngestBoundarySlot, IngestError};

/// Closed input-slot form descriptor sum across upstream tarball fetch, release-attestation query, and escrow provenance binding (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestInputFormDescriptor {
    /// Upstream tarball fetch input form descriptor (`FF-01`).
    TarballFetch(UpstreamTarballFormDescriptor),
    /// Release-attestation query input form descriptor (`FF-01`, `PC-02`, `LC08`, `S30`).
    AttestationQuery(ReleaseAttestationFormDescriptor),
    /// First Finder escrow provenance binding input form descriptor (`PC-02`).
    EscrowBinding(EscrowProvenanceFormDescriptor),
}

/// Closed output-slot form descriptor sum across verified tarball, validated attestation, and sealed escrow record (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IngestOutputFormDescriptor {
    /// Verified upstream tarball output form descriptor (`FF-01`).
    VerifiedTarball(UpstreamTarballFormDescriptor),
    /// Validated release-attestation output form descriptor (`FF-01`, `PC-02`, `LC08`, `S30`).
    ValidatedAttestation(ReleaseAttestationFormDescriptor),
    /// Sealed First Finder escrow provenance record output form descriptor (`PC-02`).
    EscrowRecord(EscrowProvenanceFormDescriptor),
}

/// Family boundary input product sum wrapping private-encoding products from [`crate::declaration`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestInput {
    /// Bounded immutable upstream tarball fetch request product (`FF-01`).
    TarballFetchRequest(UpstreamTarballProduct),
    /// Upstream `ECDSA P-256` / `P-384` release-attestation verification query product (`FF-01`, `PC-02`, `LC08`, `S30`).
    AttestationVerificationQuery(ReleaseAttestationProduct),
    /// Zero-maintainer-commitment First Finder escrow provenance binding input product (`PC-02`).
    EscrowProvenanceBindingInput(EscrowProvenanceProduct),
}

/// Family boundary output product sum wrapping private-encoding products from [`crate::declaration`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestOutput {
    /// Immutable verified upstream tarball output product under universal Option C1 `CtMerkle512_4kV1` (`FF-01`).
    VerifiedUpstreamTarball(UpstreamTarballProduct),
    /// Validated `ECDSA P-256` / `P-384` release-attestation output product (`FF-01`, `PC-02`, `LC08`, `S30`).
    ValidatedReleaseAttestation(ReleaseAttestationProduct),
    /// Sealed zero-maintainer-commitment First Finder escrow provenance record output product (`PC-02`).
    EscrowProvenanceRecord(EscrowProvenanceProduct),
}

/// Read-only stage invocation envelope omitting key-only store resumption (`FF-01`, `PC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestInvocationEnvelope {
    /// Fresh read-only upstream ingest invocation carrying [`IngestInput`].
    Fresh(IngestInput),
}

/// Fold-admitted stage plan parameters passed to [`IIngestPort::invoke`] (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-PARAMS-EXPECTED-SLOTS-AND-FORMS, BRANCH-PORT-PARAMS-PROTOCOL-FORMS-VALID, BRANCH-VERIFY-ATTESTATION-SCHEME-ADMITTED, BRANCH-VERIFY-ATTESTATION-SCHEME-DISALLOWED
/// // Contract: IngestPortParams validates CtMerkle512_4kV1 and WebPkiBrowserEndpoint forms, projects expected input/output slots and forms, and enforces the active attestation signature-scheme policy.
/// // Arrange: IngestPortParams for FetchUpstreamTarball under EcdsaP256Only, CtMerkle512_4kV1, and WebPkiBrowserEndpoint alongside independent expected input and output form descriptors.
/// // Act: project expected slots and forms, validate protocol forms, and check EcdsaP256 versus EcdsaP384 attestation schemes.
/// // Assert: expected slots and forms match the independent FetchRequest and VerifiedTarball descriptors, validate_protocol_forms returns Ok(expected_out_form), EcdsaP256 is admitted, and EcdsaP384 is refused with DisallowedAttestationScheme.
/// use ingest_port::declaration::{
///     EscrowAuthorityPosture, IngestAttestationSchemePolicy, IngestCallBudget,
///     IngestCallBudgetConstructorParams, IngestDeclarationError, IngestIdentifier, IngestInputSlot,
///     IngestOperationKind, IngestOutputSlot, IngestStagePlanParams, TarballMutabilityPosture,
///     UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
///     UpstreamTarballSizeCeilingConstructorParams,
/// };
/// use ingest_port::port::{
///     IngestInputFormDescriptor, IngestOutputFormDescriptor, IngestPortParams,
///     IngestPortValidationError,
/// };
/// use protocol_products::deployment_identity::{
///     DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
/// };
/// use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let tarball_ceiling = UpstreamTarballSizeCeiling::try_new(
///     UpstreamTarballSizeCeilingConstructorParams { max_bytes: 65_536 },
/// )?;
/// let call_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
///     deadline_millis: 5_000,
///     max_attempts: 3,
///     base_backoff_millis: 100,
/// })?;
/// let params = IngestPortParams {
///     plan_params: IngestStagePlanParams {
///         operation_kind: IngestOperationKind::FetchUpstreamTarball,
///         source_id: IngestIdentifier::Npm,
///         namespace: IngestIdentifier::Npm.namespace(),
///         scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         tarball_ceiling,
///         call_budget,
///         mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
///     },
/// };
/// let expected_in_form = IngestInputFormDescriptor::TarballFetch(
///     UpstreamTarballFormDescriptor::FetchRequest {
///         source_id: IngestIdentifier::Npm,
///         namespace: IngestIdentifier::Npm.namespace(),
///         tarball_ceiling,
///         call_budget,
///         mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
///     },
/// );
/// let expected_out_form = IngestOutputFormDescriptor::VerifiedTarball(
///     UpstreamTarballFormDescriptor::VerifiedTarball {
///         source_id: IngestIdentifier::Npm,
///         namespace: IngestIdentifier::Npm.namespace(),
///         tarball_ceiling,
///         mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     },
/// );
///
/// // Act
/// let input_slot = params.expected_input_slot();
/// let output_slot = params.expected_output_slot();
/// let input_form = params.expected_input_form();
/// let output_form = params.expected_output_form();
/// let checked = params.validate_protocol_forms();
/// let admitted = params.verify_attestation_scheme(SignatureSchemeId::EcdsaP256);
/// let refused = params.verify_attestation_scheme(SignatureSchemeId::EcdsaP384);
///
/// // Assert
/// assert_eq!(input_slot, IngestInputSlot::TarballFetchRequest);
/// assert_eq!(output_slot, IngestOutputSlot::VerifiedUpstreamTarball);
/// assert_eq!(input_form, expected_in_form);
/// assert_eq!(output_form, expected_out_form);
/// assert_eq!(checked, Ok(expected_out_form));
/// assert_eq!(admitted, Ok(SignatureSchemeId::EcdsaP256));
/// assert_eq!(
///     refused,
///     Err(IngestPortValidationError::DisallowedAttestationScheme {
///         policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///         scheme_id: SignatureSchemeId::EcdsaP384,
///     })
/// );
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestPortParams {
    /// Stage plan parameters fixing operation kind, source, namespace, ceilings, budgets, TLS profile, commitment scheme, identity forms, and authority posture.
    pub plan_params: IngestStagePlanParams,
}

/// Per-run execution context and read-only invocation envelope passed to [`IIngestPort::invoke`] (`FF-01`, `PC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestPortPayload {
    /// Run- and stage-scoped idempotency key narrowing to `StageExecution` or `InnerFamilyCall`.
    pub stage_idempotency_key: StageIdempotencyKey,
    /// Read-only fresh stage invocation envelope carrying [`IngestInput`].
    pub envelope: IngestInvocationEnvelope,
}

/// Parameters consumed by [`IngestPortPayload::validate_invocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidateIngestInvocationParams<'a> {
    /// Validated member declaration governing admitted execution idempotency scopes.
    pub declaration: &'a IngestMemberDeclaration,
    /// Fold-admitted port call parameters governing protocol forms and expected input/output descriptors.
    pub port_params: IngestPortParams,
}

/// Validated pre-decode invocation summary returned by [`IngestPortPayload::validate_invocation`] (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedIngestInvocation {
    /// Admitted narrowed non-`SagaRun` execution idempotency key (`StageExecution` or `InnerFamilyCall`).
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Verified pre-decode input form descriptor matching `port_params.expected_input_form()`.
    pub input_form: IngestInputFormDescriptor,
    /// Deterministic expected output form descriptor computed from `port_params`.
    pub expected_output_form: IngestOutputFormDescriptor,
}

/// Compact secret-free pre-decode port boundary validation error (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30, BRANCH-VALIDATION-ERROR-INTO-INGEST-ERROR, BRANCH-VALIDATION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: IngestPortValidationError renders canonical secret-free diagnostics with None source and converts infallibly into IngestError preserving canonical metadata.
/// // Arrange: IngestPortValidationError::DisallowedTlsProfile for PinnedMlDsa87Channel, PortValidationIntoIngestErrorParams, and expected whole IngestError.
/// // Act: format via Display, inspect Error::source, and convert into IngestError via into_ingest_error.
/// // Assert: Display includes canonical profile name, Error::source is None, whole IngestError equals expected_err, and metadata carries ValueRefusal, UpstreamTransport, and CorrectAdmittedPlanSelection.
/// use std::collections::BTreeMap;
/// use std::error::Error;
///
/// use ingest_port::declaration::{IngestIdentifier, IngestOperationKind};
/// use ingest_port::error::{
///     IngestDisposition, IngestError, IngestFailedCapability, IngestRecoveryAction,
///     RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
/// };
/// use ingest_port::port::{IngestPortValidationError, PortValidationIntoIngestErrorParams};
/// use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
///
/// // Arrange
/// let err = IngestPortValidationError::DisallowedTlsProfile {
///     actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
/// };
/// let expected_err = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
///     source_id: IngestIdentifier::Npm,
///     operation_kind: IngestOperationKind::FetchUpstreamTarball,
///     stage_idempotency_key: None,
///     detail: RecoverableIngestRefusalDetail::DisallowedTlsProfile {
///         actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     },
///     unconsumed_single_use_inputs: BTreeMap::new(),
/// });
///
/// // Act
/// let rendered = format!("{err}");
/// let has_source = err.source().is_some();
/// let family_err = err.into_ingest_error(PortValidationIntoIngestErrorParams {
///     source_id: IngestIdentifier::Npm,
///     operation_kind: IngestOperationKind::FetchUpstreamTarball,
///     stage_idempotency_key: None,
///     unconsumed_single_use_inputs: BTreeMap::new(),
/// });
///
/// // Assert
/// assert!(rendered.contains(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel.name()));
/// assert!(!has_source);
/// assert_eq!(family_err, expected_err);
/// assert_eq!(family_err.disposition(), IngestDisposition::ValueRefusal);
/// assert_eq!(family_err.failed_capability(), IngestFailedCapability::UpstreamTransport);
/// assert_eq!(
///     family_err.recovery_action(),
///     IngestRecoveryAction::CorrectAdmittedPlanSelection
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestPortValidationError {
    /// Stage idempotency key carried a disallowed `SagaRun`, `SagaCompensation`, or `SagaFinalizer` scope.
    DisallowedIdempotencyScope {
        /// Rejected [`IdempotencyScopeKind`].
        scope_kind: IdempotencyScopeKind,
    },
    /// Upstream fetch profile was not `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (`FF-01`).
    DisallowedTlsProfile {
        /// Rejected TLS 1.3 profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Option C1 public plaintext commitment required `CommitmentSchemeId::CtMerkle512_4kV1` (`FF-01`, `PC-02`).
    NonCtMerkle512CommitmentScheme {
        /// Rejected plaintext commitment scheme.
        actual_scheme: CommitmentSchemeId,
    },
    /// Candidate upstream release-attestation signature scheme violated `LC08`/`S30` policy.
    DisallowedAttestationScheme {
        /// Enforced upstream attestation signature-scheme policy.
        policy: IngestAttestationSchemePolicy,
        /// Disallowed cryptographic signature scheme.
        scheme_id: SignatureSchemeId,
    },
    /// Pre-decode input or output form descriptor disagreed with the form fixed by [`IngestPortParams`].
    ReceiptFormMismatch {
        /// Offending boundary input or output slot.
        slot: IngestBoundarySlot,
    },
}

/// Move-only parameters consumed by [`IngestPortValidationError::into_ingest_error`] preserving unconsumed [`SingleUseWrapper`] custody.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PortValidationIntoIngestErrorParams {
    /// Closed upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Closed ingest operation kind active when pre-decode validation failed.
    pub operation_kind: IngestOperationKind,
    /// Optional stage idempotency key bound to the refused call.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Unconsumed move-only single-use inputs keyed by [`IngestInputSlot`].
    pub unconsumed_single_use_inputs: BTreeMap<IngestInputSlot, SingleUseWrapper>,
}

/// Two-arm return type for [`IngestInput::verify_for_port_params`].
pub type IngestInputFormVerificationReturn =
    Result<IngestInputFormDescriptor, IngestPortValidationError>;

/// Two-arm return type for [`IngestOutput::verify_for_port_params`].
pub type IngestOutputFormVerificationReturn =
    Result<IngestOutputFormDescriptor, IngestPortValidationError>;

/// Two-arm return type for [`IngestPortParams::validate_protocol_forms`].
pub type IngestProtocolFormsCheckReturn =
    Result<IngestOutputFormDescriptor, IngestPortValidationError>;

/// Two-arm return type for [`IngestPortParams::verify_attestation_scheme`].
pub type IngestSchemeVerificationReturn = Result<SignatureSchemeId, IngestPortValidationError>;

/// Two-arm return type for [`IngestPortPayload::admit_execution_scope`].
pub type IngestExecutionScopeAdmissionReturn =
    Result<ExecutionStageIdempotencyKey, IngestPortValidationError>;

/// Two-arm return type for [`IngestPortPayload::validate_invocation`].
pub type IngestInvocationValidationReturn =
    Result<ValidatedIngestInvocation, IngestPortValidationError>;

/// Direct two-arm port return pairing [`IngestOutput`] and [`IngestError`] with zero per-function return wrapper (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type IngestPortReturn = Result<IngestOutput, IngestError>;

/// Heap-allocated, lifetime-bound, `Send` boxed future returned by [`IIngestPort::invoke`] (`FF-01`, `PC-02`, `LC08`, `S30`).
pub type IngestCallFuture<'a> = Pin<Box<dyn Future<Output = IngestPortReturn> + Send + 'a>>;

/// Dynamically dispatchable `Send + Sync` upstream ingest port trait (`FF-01`, `PC-02`, `LC08`, `S30`).
///
/// # Examples
///
/// ```
/// // Covers: FF-01, PC-02, LC08, S30
/// // Contract: IIngestPort is object-safe behind &dyn IIngestPort and Box<dyn IIngestPort> and enforces Send + Sync across threads.
/// // Arrange: helper function accepting &dyn IIngestPort and compile-time Send + Sync bound check for Box<dyn IIngestPort>.
/// // Act: verify compile-time trait-object dispatch signature and Send + Sync bounds.
/// // Assert: Box<dyn IIngestPort> satisfies Send + Sync + 'static and invoke returns IngestCallFuture.
/// use ingest_port::port::{IIngestPort, IngestCallFuture, IngestPortParams, IngestPortPayload};
///
/// // Arrange
/// fn assert_send_sync_static<T: Send + Sync + 'static>() {}
///
/// fn dispatch<'a>(
///     port: &'a dyn IIngestPort,
///     params: IngestPortParams,
///     payload: IngestPortPayload,
/// ) -> IngestCallFuture<'a> {
///     port.invoke(params, payload)
/// }
///
/// // Act
/// assert_send_sync_static::<Box<dyn IIngestPort>>();
/// let fn_ptr: for<'a> fn(&'a dyn IIngestPort, IngestPortParams, IngestPortPayload) -> IngestCallFuture<'a> = dispatch;
///
/// // Assert
/// assert!(std::mem::size_of_val(&fn_ptr) > 0);
/// ```
pub trait IIngestPort: Send + Sync {
    /// Executes one bounded read-only upstream ingest operation under fold-admitted `params` and per-run `payload`.
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        payload: IngestPortPayload,
    ) -> IngestCallFuture<'a>;
}
