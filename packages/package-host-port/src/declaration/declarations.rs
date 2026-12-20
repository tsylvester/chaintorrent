//! Implementation of [`PackageHostMemberDeclaration`] validation, accessors, and execution-key admission.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::interface::{
    AliasEvidencePolicy, DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostCrashRepetition, PackageHostCrossSlotRelation, PackageHostDeclarationError,
    PackageHostEffectPosture, PackageHostIdentifier, PackageHostInnerSelection,
    PackageHostInputSlot, PackageHostMemberDeclaration,
    PackageHostMemberDeclarationConstructorParams, PackageHostMemberDeclarationReturn,
    PackageHostOutputInheritance, PackageNamespaceIdentifier, PreParseRequestCeiling,
    UpstreamRegistryAvailability,
};

impl PackageHostMemberDeclaration {
    /// Validates and seals a `package-host-port` member declaration enforcing `XA-02` zero single-use slots, ceiling ordering, Option C1 `CtMerkle512_4kV1`, `PR-09` outage support, and complete slot metadata.
    pub fn try_new(
        params: PackageHostMemberDeclarationConstructorParams,
    ) -> PackageHostMemberDeclarationReturn {
        for (&slot, maybe_form) in &params.declared_single_use_slot_forms {
            if let Some(forbidden_form) = maybe_form {
                return Err(
                    PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot {
                        slot,
                        forbidden_form: *forbidden_form,
                    },
                );
            }
        }

        if params.min_pre_parse_ceiling > params.max_pre_parse_ceiling {
            return Err(
                PackageHostDeclarationError::InvertedDeclarationCeilingRange {
                    min_bytes: params.min_pre_parse_ceiling.max_bytes(),
                    max_bytes: params.max_pre_parse_ceiling.max_bytes(),
                },
            );
        }

        if params.accepted_commitment_schemes.is_empty() {
            return Err(PackageHostDeclarationError::IncompleteMemberDeclaration);
        }
        for &scheme in &params.accepted_commitment_schemes {
            match scheme {
                CommitmentSchemeId::CtMerkle512_4kV1 => {}
                CommitmentSchemeId::Blake3Bao1k => {
                    return Err(
                        PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                            actual_scheme: scheme,
                        },
                    );
                }
            }
        }

        if params.accepted_deployment_id_forms.is_empty()
            || params.admitted_evidence_policies.is_empty()
            || !params
                .admitted_upstream_availabilities
                .contains(&UpstreamRegistryAvailability::Available)
            || !params
                .admitted_upstream_availabilities
                .contains(&UpstreamRegistryAvailability::Outage)
            || !PackageHostInputSlot::ALL
                .iter()
                .all(|slot| params.declared_single_use_slot_forms.contains_key(slot))
            || params.output_inheritances.is_empty()
            || params.cross_slot_relations.is_empty()
            || !params.can_raise_post_admission_refusal
        {
            return Err(PackageHostDeclarationError::IncompleteMemberDeclaration);
        }

        Ok(Self {
            identifier: params.identifier,
            namespace: params.namespace,
            authority_scope: params.authority_scope,
            min_pre_parse_ceiling: params.min_pre_parse_ceiling,
            max_pre_parse_ceiling: params.max_pre_parse_ceiling,
            admitted_evidence_policies: params.admitted_evidence_policies,
            admitted_upstream_availabilities: params.admitted_upstream_availabilities,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_deployment_id_forms: params.accepted_deployment_id_forms,
            metadata_store_policy: params.metadata_store_policy,
            dist_tags_trust: params.dist_tags_trust,
            declared_single_use_slot_forms: params.declared_single_use_slot_forms,
            output_inheritances: params.output_inheritances,
            cross_slot_relations: params.cross_slot_relations,
            fixed_inner_selections: params.fixed_inner_selections,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
        })
    }

    /// Returns the selectable member identifier.
    #[must_use]
    pub const fn identifier(&self) -> PackageHostIdentifier {
        self.identifier
    }

    /// Returns the served package namespace.
    #[must_use]
    pub const fn namespace(&self) -> PackageNamespaceIdentifier {
        self.namespace
    }

    /// Returns the read-only least-authority scope.
    #[must_use]
    pub const fn authority_scope(&self) -> PackageHostAuthorityScope {
        self.authority_scope
    }

    /// Returns the inclusive minimum admitted pre-parse ceiling.
    #[must_use]
    pub const fn min_pre_parse_ceiling(&self) -> PreParseRequestCeiling {
        self.min_pre_parse_ceiling
    }

    /// Returns the inclusive maximum admitted pre-parse ceiling.
    #[must_use]
    pub const fn max_pre_parse_ceiling(&self) -> PreParseRequestCeiling {
        self.max_pre_parse_ceiling
    }

    /// Returns the admitted client-evidence alias policies.
    #[must_use]
    pub fn admitted_evidence_policies(&self) -> &BTreeSet<AliasEvidencePolicy> {
        &self.admitted_evidence_policies
    }

    /// Returns the admitted upstream availability modes.
    #[must_use]
    pub fn admitted_upstream_availabilities(&self) -> &BTreeSet<UpstreamRegistryAvailability> {
        &self.admitted_upstream_availabilities
    }

    /// Returns the accepted plaintext commitment schemes.
    #[must_use]
    pub fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Returns the accepted `DeploymentId` form descriptors.
    #[must_use]
    pub fn accepted_deployment_id_forms(&self) -> &BTreeSet<DeploymentIdFormDescriptor> {
        &self.accepted_deployment_id_forms
    }

    /// Returns the zero-metadata-store portability policy.
    #[must_use]
    pub const fn metadata_store_policy(&self) -> MetadataStorePolicy {
        self.metadata_store_policy
    }

    /// Returns the `dist-tags` trust classification.
    #[must_use]
    pub const fn dist_tags_trust(&self) -> DistTagsTrustClass {
        self.dist_tags_trust
    }

    /// Returns the single-use input-slot declaration map (every entry `None`).
    #[must_use]
    pub fn declared_single_use_slot_forms(
        &self,
    ) -> &BTreeMap<PackageHostInputSlot, Option<SingleUseFormDescriptor>> {
        &self.declared_single_use_slot_forms
    }

    /// Returns the declared output-slot property inheritances.
    #[must_use]
    pub fn output_inheritances(&self) -> &BTreeSet<PackageHostOutputInheritance> {
        &self.output_inheritances
    }

    /// Returns the declared cross-slot invariants.
    #[must_use]
    pub fn cross_slot_relations(&self) -> &BTreeSet<PackageHostCrossSlotRelation> {
        &self.cross_slot_relations
    }

    /// Returns the fixed acyclic inner family selections.
    #[must_use]
    pub fn fixed_inner_selections(&self) -> &BTreeSet<PackageHostInnerSelection> {
        &self.fixed_inner_selections
    }

    /// Returns the read-only non-irreversible effect posture.
    #[must_use]
    pub const fn effect_posture(&self) -> PackageHostEffectPosture {
        self.effect_posture
    }

    /// Returns the crash-repetition safety posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> PackageHostCrashRepetition {
        self.crash_repetition
    }

    /// Returns `true` because package-host members can raise post-admission refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns `false` because package-host members perform strictly read-only work.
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
