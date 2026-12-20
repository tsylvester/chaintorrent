//! Implementation of [`IngestMemberDeclaration`] validation, accessors, and execution-key admission.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::PackageNamespaceIdentifier;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    EscrowAuthorityPosture, IngestAttestationSchemePolicy, IngestCrashRepetition,
    IngestCrossSlotRelation, IngestDeclarationError, IngestEffectPosture, IngestIdentifier,
    IngestInnerSelection, IngestInputSlot, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParams, IngestMemberDeclarationReturn,
    IngestOutputInheritance, IngestTransientFailureKind, MAX_INGEST_DEADLINE_MILLIS,
    MAX_INGEST_RETRY_ATTEMPTS, MIN_INGEST_DEADLINE_MILLIS, TarballMutabilityPosture,
    UpstreamTarballSizeCeiling,
};

impl IngestMemberDeclaration {
    /// Validates and seals an `ingest-port` member declaration enforcing least-authority zero single-use slots, tarball/deadline/retry bounds, WebPKI TLS 1.3, Option C1 `CtMerkle512_4kV1`, and complete slot metadata.
    pub fn try_new(
        params: IngestMemberDeclarationConstructorParams,
    ) -> IngestMemberDeclarationReturn {
        for (&slot, maybe_form) in &params.declared_single_use_slot_forms {
            if let Some(forbidden_form) = maybe_form {
                return Err(IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                    slot,
                    forbidden_form: *forbidden_form,
                });
            }
        }

        if params.identifier.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.identifier,
                namespace: params.namespace,
            });
        }

        if params.min_tarball_ceiling > params.max_tarball_ceiling {
            return Err(
                IngestDeclarationError::InvertedDeclarationTarballCeilingRange {
                    min_bytes: params.min_tarball_ceiling.max_bytes(),
                    max_bytes: params.max_tarball_ceiling.max_bytes(),
                },
            );
        }

        if params.min_deadline_millis < MIN_INGEST_DEADLINE_MILLIS {
            return Err(IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: params.min_deadline_millis,
                min_millis: MIN_INGEST_DEADLINE_MILLIS,
                max_millis: MAX_INGEST_DEADLINE_MILLIS,
            });
        }
        if params.max_deadline_millis > MAX_INGEST_DEADLINE_MILLIS {
            return Err(IngestDeclarationError::DeadlineOutOfBounds {
                attempted_millis: params.max_deadline_millis,
                min_millis: MIN_INGEST_DEADLINE_MILLIS,
                max_millis: MAX_INGEST_DEADLINE_MILLIS,
            });
        }
        if params.min_deadline_millis > params.max_deadline_millis {
            return Err(IngestDeclarationError::InvertedDeclarationDeadlineRange {
                min_millis: params.min_deadline_millis,
                max_millis: params.max_deadline_millis,
            });
        }

        if params.max_retry_attempts == 0 || params.max_retry_attempts > MAX_INGEST_RETRY_ATTEMPTS {
            return Err(IngestDeclarationError::RetryAttemptsOutOfBounds {
                attempted_count: params.max_retry_attempts,
                max_count: MAX_INGEST_RETRY_ATTEMPTS,
            });
        }

        if params.accepted_tls_profile_forms.is_empty() {
            return Err(IngestDeclarationError::IncompleteMemberDeclaration);
        }
        for &tls_form in &params.accepted_tls_profile_forms {
            match tls_form {
                TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => {}
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
                    return Err(IngestDeclarationError::InvalidUpstreamTlsProfileForm {
                        actual_form: tls_form,
                    });
                }
            }
        }

        if params.accepted_commitment_schemes.is_empty() {
            return Err(IngestDeclarationError::IncompleteMemberDeclaration);
        }
        for &scheme in &params.accepted_commitment_schemes {
            match scheme {
                CommitmentSchemeId::CtMerkle512_4kV1 => {}
                CommitmentSchemeId::Blake3Bao1k => {
                    return Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                        actual_scheme: scheme,
                    });
                }
            }
        }

        if params.admitted_scheme_policies.is_empty()
            || (params.max_retry_attempts > 1 && params.transient_retry_failures.is_empty())
            || params.accepted_deployment_id_forms.is_empty()
            || params.accepted_parameter_set_forms.is_empty()
            || !IngestInputSlot::ALL
                .iter()
                .all(|slot| params.declared_single_use_slot_forms.contains_key(slot))
            || params.output_inheritances.is_empty()
            || params.cross_slot_relations.is_empty()
            || !params.can_raise_post_admission_refusal
        {
            return Err(IngestDeclarationError::IncompleteMemberDeclaration);
        }

        Ok(Self {
            identifier: params.identifier,
            namespace: params.namespace,
            admitted_scheme_policies: params.admitted_scheme_policies,
            min_tarball_ceiling: params.min_tarball_ceiling,
            max_tarball_ceiling: params.max_tarball_ceiling,
            min_deadline_millis: params.min_deadline_millis,
            max_deadline_millis: params.max_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            transient_retry_failures: params.transient_retry_failures,
            mutability_posture: params.mutability_posture,
            accepted_tls_profile_forms: params.accepted_tls_profile_forms,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_deployment_id_forms: params.accepted_deployment_id_forms,
            accepted_parameter_set_forms: params.accepted_parameter_set_forms,
            authority_posture: params.authority_posture,
            declared_single_use_slot_forms: params.declared_single_use_slot_forms,
            output_inheritances: params.output_inheritances,
            cross_slot_relations: params.cross_slot_relations,
            fixed_inner_selections: params.fixed_inner_selections,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
        })
    }

    /// Returns the selectable upstream ingest member identifier.
    #[must_use]
    pub const fn identifier(&self) -> IngestIdentifier {
        self.identifier
    }

    /// Returns the served package namespace.
    #[must_use]
    pub const fn namespace(&self) -> PackageNamespaceIdentifier {
        self.namespace
    }

    /// Returns the admitted upstream attestation signature-scheme policies.
    #[must_use]
    pub fn admitted_scheme_policies(&self) -> &BTreeSet<IngestAttestationSchemePolicy> {
        &self.admitted_scheme_policies
    }

    /// Returns the inclusive minimum admitted upstream tarball ceiling.
    #[must_use]
    pub const fn min_tarball_ceiling(&self) -> UpstreamTarballSizeCeiling {
        self.min_tarball_ceiling
    }

    /// Returns the inclusive maximum admitted upstream tarball ceiling.
    #[must_use]
    pub const fn max_tarball_ceiling(&self) -> UpstreamTarballSizeCeiling {
        self.max_tarball_ceiling
    }

    /// Returns the inclusive minimum admitted process-boundary deadline in milliseconds.
    #[must_use]
    pub const fn min_deadline_millis(&self) -> u64 {
        self.min_deadline_millis
    }

    /// Returns the inclusive maximum admitted process-boundary deadline in milliseconds.
    #[must_use]
    pub const fn max_deadline_millis(&self) -> u64 {
        self.max_deadline_millis
    }

    /// Returns the inclusive maximum admitted retry attempt count.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the set of transient upstream failures eligible for bounded retry.
    #[must_use]
    pub fn transient_retry_failures(&self) -> &BTreeSet<IngestTransientFailureKind> {
        &self.transient_retry_failures
    }

    /// Returns the immutable-bytes tarball mutability posture.
    #[must_use]
    pub const fn mutability_posture(&self) -> TarballMutabilityPosture {
        self.mutability_posture
    }

    /// Returns the accepted WebPKI TLS 1.3 profile forms.
    #[must_use]
    pub fn accepted_tls_profile_forms(&self) -> &BTreeSet<TlsProfileDescriptorFormDescriptor> {
        &self.accepted_tls_profile_forms
    }

    /// Returns the accepted Option C1 plaintext commitment schemes.
    #[must_use]
    pub fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Returns the accepted canonical `DeploymentId` forms.
    #[must_use]
    pub fn accepted_deployment_id_forms(&self) -> &BTreeSet<DeploymentIdFormDescriptor> {
        &self.accepted_deployment_id_forms
    }

    /// Returns the accepted canonical `ParameterSetDigest` forms.
    #[must_use]
    pub fn accepted_parameter_set_forms(&self) -> &BTreeSet<ParameterSetDigestFormDescriptor> {
        &self.accepted_parameter_set_forms
    }

    /// Returns the zero-maintainer-commitment escrow authority posture.
    #[must_use]
    pub const fn authority_posture(&self) -> EscrowAuthorityPosture {
        self.authority_posture
    }

    /// Returns the single-use input-slot declaration map (every entry `None`).
    #[must_use]
    pub fn declared_single_use_slot_forms(
        &self,
    ) -> &BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>> {
        &self.declared_single_use_slot_forms
    }

    /// Returns the declared output-slot property inheritances.
    #[must_use]
    pub fn output_inheritances(&self) -> &BTreeSet<IngestOutputInheritance> {
        &self.output_inheritances
    }

    /// Returns the declared cross-slot invariants.
    #[must_use]
    pub fn cross_slot_relations(&self) -> &BTreeSet<IngestCrossSlotRelation> {
        &self.cross_slot_relations
    }

    /// Returns the fixed acyclic inner family selections.
    #[must_use]
    pub fn fixed_inner_selections(&self) -> &BTreeSet<IngestInnerSelection> {
        &self.fixed_inner_selections
    }

    /// Returns the read-only non-irreversible effect posture.
    #[must_use]
    pub const fn effect_posture(&self) -> IngestEffectPosture {
        self.effect_posture
    }

    /// Returns the crash-repetition safety posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> IngestCrashRepetition {
        self.crash_repetition
    }

    /// Returns `true` because ingest members can raise post-admission refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns `false` because upstream ingest performs strictly read-only work.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.effect_posture.performs_irreversible_effect()
    }

    /// Returns `false` because a read-only member has no irreversible effect ahead of refusal.
    #[must_use]
    pub const fn refusal_can_follow_irreversible_effect(&self) -> bool {
        false
    }

    /// Admits `StageExecution` and `InnerFamilyCall` execution keys while refusing `SagaCompensation` and `SagaFinalizer`.
    #[must_use]
    pub const fn admits_execution_key(&self, key: &ExecutionStageIdempotencyKey) -> bool {
        match key.execution_scope_kind() {
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall => true,
            ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer => false,
        }
    }
}
