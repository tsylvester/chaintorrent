//! Stage-parameter slot projection, form-bundle construction, Option C1 posture validation, and secret-exposure refusal methods on [`PackageHostPortParams`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    ClientEvidenceAliasFormDescriptor, LoopbackRegistryFormDescriptor, PackageHostInputFormBundle,
    PackageHostInputSlot, PackageHostOperationKind, PackageHostOutputFormBundle,
    PackageHostOutputSlot, PortablePackumentFormDescriptor,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostError, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::interface::{
    PackageHostPortParams, PackageHostPostureCheckReturn, ValidatedPackageHostCommitmentPosture,
};

impl PackageHostPortParams {
    /// Returns the declared [`PackageHostOperationKind`] for this port invocation.
    #[must_use]
    pub const fn operation_kind(self) -> PackageHostOperationKind {
        self.plan_params.operation_kind
    }

    /// Maps the declared operation kind to its single active [`PackageHostInputSlot`].
    #[must_use]
    pub const fn expected_input_slot(self) -> PackageHostInputSlot {
        match self.plan_params.operation_kind {
            PackageHostOperationKind::ServeLoopbackRequest => {
                PackageHostInputSlot::LoopbackInboundRequest
            }
            PackageHostOperationKind::ResolveClientEvidenceAlias => {
                PackageHostInputSlot::AliasLookupQuery
            }
            PackageHostOperationKind::SynthesizePortablePackument => {
                PackageHostInputSlot::PackumentSynthesisInput
            }
        }
    }

    /// Maps the declared operation kind to its single active [`PackageHostOutputSlot`].
    #[must_use]
    pub const fn expected_output_slot(self) -> PackageHostOutputSlot {
        match self.plan_params.operation_kind {
            PackageHostOperationKind::ServeLoopbackRequest => {
                PackageHostOutputSlot::LoopbackOutboundResponse
            }
            PackageHostOperationKind::ResolveClientEvidenceAlias => {
                PackageHostOutputSlot::AliasResolutionRecord
            }
            PackageHostOperationKind::SynthesizePortablePackument => {
                PackageHostOutputSlot::AssembledPortablePackument
            }
        }
    }

    /// Constructs the deterministic [`PackageHostInputFormBundle`] bound by `self.plan_params`.
    #[must_use]
    pub const fn expected_input_forms(self) -> PackageHostInputFormBundle {
        let plan = self.plan_params;
        PackageHostInputFormBundle {
            loopback_request: LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: plan.namespace,
                authority_scope: plan.authority_scope,
                pre_parse_ceiling: plan.pre_parse_ceiling,
            },
            alias_lookup: ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: plan.namespace,
                evidence_policy: plan.evidence_policy,
                commitment_scheme: plan.commitment_scheme,
                deployment_id_form: plan.deployment_id_form,
            },
            packument_input: PortablePackumentFormDescriptor::SynthesisInput {
                namespace: plan.namespace,
                metadata_store_policy: plan.metadata_store_policy,
                dist_tags_trust: plan.dist_tags_trust,
                upstream_availability: plan.upstream_availability,
                commitment_scheme: plan.commitment_scheme,
                deployment_id_form: plan.deployment_id_form,
            },
        }
    }

    /// Constructs the deterministic [`PackageHostOutputFormBundle`] bound by `self.plan_params`.
    #[must_use]
    pub const fn expected_output_forms(self) -> PackageHostOutputFormBundle {
        let plan = self.plan_params;
        PackageHostOutputFormBundle {
            loopback_response: LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace: plan.namespace,
                authority_scope: plan.authority_scope,
            },
            alias_resolution: ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: plan.namespace,
                evidence_policy: plan.evidence_policy,
                commitment_scheme: plan.commitment_scheme,
                deployment_id_form: plan.deployment_id_form,
            },
            assembled_packument: PortablePackumentFormDescriptor::AssembledPackument {
                namespace: plan.namespace,
                metadata_store_policy: plan.metadata_store_policy,
                dist_tags_trust: plan.dist_tags_trust,
                upstream_availability: plan.upstream_availability,
                commitment_scheme: plan.commitment_scheme,
                deployment_id_form: plan.deployment_id_form,
            },
        }
    }

    /// Enforces Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` and `DeploymentIdFormDescriptor::CanonicalBytes64` posture fail-closed (`PR-02`, `PR-09`).
    pub fn validate_commitment_and_deployment_posture(self) -> PackageHostPostureCheckReturn {
        match (
            self.plan_params.commitment_scheme,
            self.plan_params.deployment_id_form,
        ) {
            (
                CommitmentSchemeId::CtMerkle512_4kV1,
                DeploymentIdFormDescriptor::CanonicalBytes64,
            ) => Ok(ValidatedPackageHostCommitmentPosture {
                namespace: self.plan_params.namespace,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            (CommitmentSchemeId::Blake3Bao1k, DeploymentIdFormDescriptor::CanonicalBytes64) => Err(
                PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                    detail:
                        PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                            namespace: self.plan_params.namespace,
                            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                        },
                    unconsumed_single_use_inputs: BTreeMap::new(),
                }),
            ),
        }
    }

    /// Constructs an `XA-02` `ValueRefusal` `LeastAuthorityViolation` recording `SecretMaterialExposure` without reading or retaining secret bytes.
    #[must_use]
    pub fn refuse_secret_material_exposure(
        self,
        secret_form: SecretFormDescriptor,
    ) -> PackageHostError {
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: self.plan_params.authority_scope,
                violation: PackageHostAuthorityViolation::SecretMaterialExposure { secret_form },
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    }
}
