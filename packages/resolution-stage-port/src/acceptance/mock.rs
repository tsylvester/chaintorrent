//! Reusable `test-support` owned-object builder and standalone function mock for [`super`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use crate::declaration::{
    ResolutionOperatingMode, ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStageOperationKind, ResolutionStageOutputForm, ResolutionStagePlanParameters,
};

use super::interface::{ResolutionStageAcceptanceParams, ResolutionStageAcceptanceReturn};

/// Optional field overrides for [`build_resolution_stage_acceptance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ResolutionStageAcceptanceParamsOverrides {
    /// Optional replacement candidate or received [`ResolutionStageInputForm`].
    pub input_form: Option<ResolutionStageInputForm>,
}

fn default_input_form_for_plan(
    plan_parameters: &ResolutionStagePlanParameters,
) -> ResolutionStageInputForm {
    let caip2_namespace = match plan_parameters.grant_batch_policy() {
        Some(policy) => policy.caip2_namespace(),
        None => Caip2ChainNamespace::Eip155,
    };
    let (principal_form, signed_intent_form) = match caip2_namespace {
        Caip2ChainNamespace::Eip155 => (
            PrincipalIdFormDescriptor::EvmBytes20,
            SignedIntentFormDescriptor::EvmEip712,
        ),
        Caip2ChainNamespace::ChainPq => (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            SignedIntentFormDescriptor::PqNativeMlDsa87,
        ),
    };
    match (
        plan_parameters.operating_mode(),
        plan_parameters.operation_kind(),
    ) {
        (ResolutionOperatingMode::CacheOnly, ResolutionStageOperationKind::ResolvePackage) => {
            ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            }
        }
        (ResolutionOperatingMode::DefaultHedged, ResolutionStageOperationKind::ResolvePackage) => {
            ResolutionStageInputForm::ResolvePackageHedged {
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
                principal_form,
            }
        }
        (
            ResolutionOperatingMode::DefaultHedged | ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::SynthesizeOutagePackument,
        ) => ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
            principal_form,
        },
        (
            ResolutionOperatingMode::DefaultHedged | ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
        ) => ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form,
            caip2_namespace,
            finality_mode: plan_parameters.finality_mode(),
        },
        (
            ResolutionOperatingMode::DefaultHedged | ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::PrefetchSetMatch,
        ) => ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            locator_kind: SwarmLocatorKind::BitTorrentV1,
            credential_form: CredentialForm::C12MpCat5Asset,
            finality_mode: plan_parameters.finality_mode(),
        },
        (operating_mode, ResolutionStageOperationKind::EvaluateIndependenceHealth) => {
            ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                secret_custody_class: SecretCustodyClass::MemoryOnly,
            }
        }
    }
}

/// Builds a valid [`ResolutionStageAcceptanceParams`] from handed declaration and plan-parameter borrows plus optional overrides.
#[must_use]
pub fn build_resolution_stage_acceptance_params<'a>(
    declaration: &'a ResolutionStageMemberDeclaration,
    plan_parameters: &'a ResolutionStagePlanParameters,
    overrides: ResolutionStageAcceptanceParamsOverrides,
) -> ResolutionStageAcceptanceParams<'a> {
    ResolutionStageAcceptanceParams {
        declaration,
        plan_parameters,
        input_form: overrides
            .input_form
            .unwrap_or_else(|| default_input_form_for_plan(plan_parameters)),
    }
}

/// Standalone production-typed function mock matching [`super::AdmitResolutionStageCompositionFn`] with identical signature, identical return type, and zero extra parameters.
pub fn mock_admit_resolution_stage_composition(
    params: ResolutionStageAcceptanceParams<'_>,
) -> ResolutionStageAcceptanceReturn {
    let output_form = match params.input_form {
        ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form,
        } => ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form,
        },
        ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            principal_form: _,
        } => ResolutionStageOutputForm::ResolvedPackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            non_blocking_upstream_serve: params
                .plan_parameters
                .hedge_policy()
                .non_blocking_upstream_serve(),
        },
        ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme,
            hash_card_form: _,
            principal_form: _,
        } => ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme,
            dist_tags_best_effort: true,
        },
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form: _,
            caip2_namespace,
            finality_mode,
        } => ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
            principal_form,
            caip2_namespace,
            finality_mode,
            open_request_authorizes_nothing: true,
        },
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => ResolutionStageOutputForm::PrefetchedSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        },
        ResolutionStageInputForm::EvaluateIndependenceHealth {
            operating_mode,
            tls_profile_form: _,
            secret_custody_class: _,
        } => ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode,
            active_probe_verified: true,
        },
    };
    Ok(output_form)
}
