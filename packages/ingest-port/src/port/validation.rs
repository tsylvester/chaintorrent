//! Deterministic [`super::IngestPortParams`] form computation and protocol guards, [`super::IngestPortPayload`] execution-scope admission and pre-decode validation, and [`super::IngestPortValidationError`] infallible [`crate::error::IngestError`] conversions and formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKeyNarrowing;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowProvenanceFormDescriptor, IngestDeclarationError, IngestIdentifier, IngestInputSlot,
    IngestMemberDeclaration, IngestOperationKind, IngestOutputSlot, IngestProductFingerprintParams,
    IngestProductFingerprintReturn, ReleaseAttestationFormDescriptor,
    UpstreamTarballFormDescriptor,
};
use crate::error::{
    IngestError, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
};

use super::interface::{
    IngestExecutionScopeAdmissionReturn, IngestInputFormDescriptor,
    IngestInvocationValidationReturn, IngestOutputFormDescriptor, IngestPortParams,
    IngestPortPayload, IngestPortValidationError, IngestProtocolFormsCheckReturn,
    IngestSchemeVerificationReturn, PortValidationIntoIngestErrorParams,
    ValidateIngestInvocationParams, ValidatedIngestInvocation,
};

impl IngestPortParams {
    /// Returns the selected ingest operation kind from `self.plan_params`.
    #[must_use]
    pub const fn operation_kind(&self) -> IngestOperationKind {
        self.plan_params.operation_kind
    }

    /// Returns the selected upstream ingest source identifier from `self.plan_params`.
    #[must_use]
    pub const fn source_id(&self) -> IngestIdentifier {
        self.plan_params.source_id
    }

    /// Returns the canonical `DeploymentId` form descriptor from `self.plan_params`.
    #[must_use]
    pub const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor {
        self.plan_params.deployment_id_form
    }

    /// Returns the canonical `ParameterSetDigest` form descriptor from `self.plan_params`.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetDigestFormDescriptor {
        self.plan_params.parameter_set_form
    }

    /// Projects `self.plan_params.operation_kind` onto its expected [`IngestInputSlot`].
    #[must_use]
    pub const fn expected_input_slot(&self) -> IngestInputSlot {
        match self.plan_params.operation_kind {
            IngestOperationKind::FetchUpstreamTarball => IngestInputSlot::TarballFetchRequest,
            IngestOperationKind::VerifyReleaseAttestation => {
                IngestInputSlot::AttestationVerificationQuery
            }
            IngestOperationKind::BindEscrowProvenance => {
                IngestInputSlot::EscrowProvenanceBindingInput
            }
        }
    }

    /// Projects `self.plan_params.operation_kind` onto its expected [`IngestOutputSlot`].
    #[must_use]
    pub const fn expected_output_slot(&self) -> IngestOutputSlot {
        match self.plan_params.operation_kind {
            IngestOperationKind::FetchUpstreamTarball => IngestOutputSlot::VerifiedUpstreamTarball,
            IngestOperationKind::VerifyReleaseAttestation => {
                IngestOutputSlot::ValidatedReleaseAttestation
            }
            IngestOperationKind::BindEscrowProvenance => IngestOutputSlot::EscrowProvenanceRecord,
        }
    }

    /// Computes the exact expected [`IngestInputFormDescriptor`] deterministically from `self.plan_params` without payload inspection.
    #[must_use]
    pub const fn expected_input_form(&self) -> IngestInputFormDescriptor {
        let plan = self.plan_params;
        match plan.operation_kind {
            IngestOperationKind::FetchUpstreamTarball => IngestInputFormDescriptor::TarballFetch(
                UpstreamTarballFormDescriptor::FetchRequest {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    tarball_ceiling: plan.tarball_ceiling,
                    call_budget: plan.call_budget,
                    mutability_posture: plan.mutability_posture,
                    tls_profile_form: plan.tls_profile_form,
                },
            ),
            IngestOperationKind::VerifyReleaseAttestation => {
                IngestInputFormDescriptor::AttestationQuery(
                    ReleaseAttestationFormDescriptor::VerificationQuery {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: plan.scheme_policy,
                        commitment_scheme: plan.commitment_scheme,
                    },
                )
            }
            IngestOperationKind::BindEscrowProvenance => IngestInputFormDescriptor::EscrowBinding(
                EscrowProvenanceFormDescriptor::BindingInput {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    scheme_policy: plan.scheme_policy,
                    commitment_scheme: plan.commitment_scheme,
                    deployment_id_form: plan.deployment_id_form,
                    parameter_set_form: plan.parameter_set_form,
                    authority_posture: plan.authority_posture,
                },
            ),
        }
    }

    /// Computes the exact expected [`IngestOutputFormDescriptor`] deterministically from `self.plan_params` without payload inspection.
    #[must_use]
    pub const fn expected_output_form(&self) -> IngestOutputFormDescriptor {
        let plan = self.plan_params;
        match plan.operation_kind {
            IngestOperationKind::FetchUpstreamTarball => {
                IngestOutputFormDescriptor::VerifiedTarball(
                    UpstreamTarballFormDescriptor::VerifiedTarball {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        tarball_ceiling: plan.tarball_ceiling,
                        mutability_posture: plan.mutability_posture,
                        commitment_scheme: plan.commitment_scheme,
                    },
                )
            }
            IngestOperationKind::VerifyReleaseAttestation => {
                IngestOutputFormDescriptor::ValidatedAttestation(
                    ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id: plan.source_id,
                        namespace: plan.namespace,
                        scheme_policy: plan.scheme_policy,
                        commitment_scheme: plan.commitment_scheme,
                    },
                )
            }
            IngestOperationKind::BindEscrowProvenance => IngestOutputFormDescriptor::EscrowRecord(
                EscrowProvenanceFormDescriptor::EscrowRecord {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    scheme_policy: plan.scheme_policy,
                    commitment_scheme: plan.commitment_scheme,
                    deployment_id_form: plan.deployment_id_form,
                    parameter_set_form: plan.parameter_set_form,
                    authority_posture: plan.authority_posture,
                },
            ),
        }
    }

    /// Enforces universal Option C1 `CtMerkle512_4kV1` commitment and `0-RTT`-rejecting `WebPkiBrowserEndpoint` TLS profile ahead of payload decoding.
    pub const fn validate_protocol_forms(&self) -> IngestProtocolFormsCheckReturn {
        match self.plan_params.commitment_scheme {
            CommitmentSchemeId::CtMerkle512_4kV1 => {}
            CommitmentSchemeId::Blake3Bao1k => {
                return Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme {
                    actual_scheme: self.plan_params.commitment_scheme,
                });
            }
        }
        match self.plan_params.tls_profile_form {
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {}
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
                return Err(IngestPortValidationError::DisallowedTlsProfile {
                    actual_form: self.plan_params.tls_profile_form,
                });
            }
        }
        Ok(self.expected_output_form())
    }

    /// Verifies that `scheme_id` is admitted by `self.plan_params.scheme_policy` (`LC08`, `S30`).
    pub const fn verify_attestation_scheme(
        &self,
        scheme_id: SignatureSchemeId,
    ) -> IngestSchemeVerificationReturn {
        if self
            .plan_params
            .scheme_policy
            .admits_signature_scheme(scheme_id)
        {
            Ok(scheme_id)
        } else {
            Err(IngestPortValidationError::DisallowedAttestationScheme {
                policy: self.plan_params.scheme_policy,
                scheme_id,
            })
        }
    }
}

impl IngestPortPayload {
    /// Narrows `self.stage_idempotency_key` and checks `declaration.admits_execution_key`, admitting `StageExecution` and `InnerFamilyCall` while refusing `SagaRun`, `SagaCompensation`, and `SagaFinalizer`.
    pub fn admit_execution_scope(
        &self,
        declaration: &IngestMemberDeclaration,
    ) -> IngestExecutionScopeAdmissionReturn {
        match self.stage_idempotency_key.into_narrowing() {
            StageIdempotencyKeyNarrowing::SagaRun(key) => {
                Err(IngestPortValidationError::DisallowedIdempotencyScope {
                    scope_kind: key.scope_kind(),
                })
            }
            StageIdempotencyKeyNarrowing::Execution(exec_key) => {
                if declaration.admits_execution_key(&exec_key) {
                    Ok(exec_key)
                } else {
                    Err(IngestPortValidationError::DisallowedIdempotencyScope {
                        scope_kind: exec_key.scope_kind(),
                    })
                }
            }
        }
    }

    /// Delegates to `self.envelope.fingerprint(params)` for secret-safe `KMAC256` fingerprinting.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        self.envelope.fingerprint(params)
    }

    /// Runs pre-decode execution-scope admission, protocol-form validation, and input-form verification ahead of private canonical byte decoding.
    pub fn validate_invocation(
        &self,
        params: ValidateIngestInvocationParams<'_>,
    ) -> IngestInvocationValidationReturn {
        let execution_key = self.admit_execution_scope(params.declaration)?;
        let input_form = self
            .envelope
            .input()
            .verify_for_port_params(params.port_params)?;
        Ok(ValidatedIngestInvocation {
            execution_key,
            input_form,
            expected_output_form: params.port_params.expected_output_form(),
        })
    }
}

impl IngestPortValidationError {
    /// Infallibly converts this pre-decode port validation error into its canonical [`RecoverableIngestRefusalDetail`].
    #[must_use]
    pub fn into_recoverable_refusal_detail(self) -> RecoverableIngestRefusalDetail {
        match self {
            Self::DisallowedIdempotencyScope { scope_kind } => {
                RecoverableIngestRefusalDetail::DisallowedIdempotencyScope { scope_kind }
            }
            Self::DisallowedTlsProfile { actual_form } => {
                RecoverableIngestRefusalDetail::DisallowedTlsProfile { actual_form }
            }
            Self::NonCtMerkle512CommitmentScheme { actual_scheme } => {
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                        actual_scheme,
                    },
                }
            }
            Self::DisallowedAttestationScheme { policy, scheme_id } => {
                RecoverableIngestRefusalDetail::DisallowedAttestationScheme { policy, scheme_id }
            }
            Self::ReceiptFormMismatch { slot } => {
                RecoverableIngestRefusalDetail::ReceiptFormRefusal { slot }
            }
        }
    }

    /// Infallibly converts this pre-decode port validation error into [`IngestError`] via [`IngestError::from_recoverable_refusal`], preserving moved [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] custody intact.
    #[must_use]
    pub fn into_ingest_error(self, params: PortValidationIntoIngestErrorParams) -> IngestError {
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: params.source_id,
            operation_kind: params.operation_kind,
            stage_idempotency_key: params.stage_idempotency_key,
            detail: self.into_recoverable_refusal_detail(),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        })
    }
}

impl Display for IngestPortValidationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DisallowedIdempotencyScope { scope_kind } => write!(
                f,
                "ingest port refused disallowed idempotency scope {}",
                scope_kind.name()
            ),
            Self::DisallowedTlsProfile { actual_form } => write!(
                f,
                "ingest port refused disallowed upstream TLS profile form {}",
                actual_form.name()
            ),
            Self::NonCtMerkle512CommitmentScheme { actual_scheme } => write!(
                f,
                "ingest port requires ct_merkle_512_4k_v1 plaintext commitment scheme; received {}",
                actual_scheme.name()
            ),
            Self::DisallowedAttestationScheme { policy, scheme_id } => write!(
                f,
                "ingest port policy {} refused upstream attestation signature scheme {}",
                policy.name(),
                scheme_id.name()
            ),
            Self::ReceiptFormMismatch { slot } => write!(
                f,
                "ingest port refused receipt form descriptor mismatch on slot {}",
                slot.name()
            ),
        }
    }
}

impl Error for IngestPortValidationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        None
    }
}
