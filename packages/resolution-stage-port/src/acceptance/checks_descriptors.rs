//! Cross-slot descriptor-relation checks and deterministic output-form inheritance for [`super::admit_resolution_stage_composition`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};

use crate::declaration::{
    ResolutionCrossSlotRelation, ResolutionOperatingMode, ResolutionStageInputForm,
    ResolutionStageInputSlot, ResolutionStageOutputForm,
};

use super::interface::{
    ResolutionStageAcceptanceParams, ResolutionStageAcceptanceReturn,
    ResolutionStageCompositionRefusal,
};

const fn namespace_matches_principal(
    namespace: Caip2ChainNamespace,
    principal_form: PrincipalIdFormDescriptor,
) -> bool {
    match (namespace, principal_form) {
        (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::EvmBytes20)
        | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::ProtocolBytes64) => true,
        (Caip2ChainNamespace::Eip155, PrincipalIdFormDescriptor::ProtocolBytes64)
        | (Caip2ChainNamespace::ChainPq, PrincipalIdFormDescriptor::EvmBytes20) => false,
    }
}

pub(super) fn validate_and_compute_output_form(
    params: ResolutionStageAcceptanceParams<'_>,
) -> ResolutionStageAcceptanceReturn {
    match params.input_form {
        ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form,
        } => {
            match plaintext_root_form {
                MerkleRootForm::PlaintextPublic { .. } => {}
                MerkleRootForm::PlaintextKeyed { .. }
                | MerkleRootForm::PlaintextAbsent { .. }
                | MerkleRootForm::Ciphertext { .. }
                | MerkleRootForm::Sidecar { .. }
                | MerkleRootForm::ClaimSet { .. } => {
                    return Err(
                        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                            relation: ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                            input_slot: ResolutionStageInputSlot::PackageRequest,
                        },
                    );
                }
            }
            Ok(ResolutionStageOutputForm::ResolvedPackageCacheOnly {
                plaintext_root_form,
            })
        }
        ResolutionStageInputForm::ResolvePackageHedged {
            commitment_scheme,
            statement_form,
            hash_card_form,
            principal_form,
        } => {
            if let Some(release_set_form) = params.plan_parameters.admitted_release_set_form()
                && !release_set_form.admits_statement_form(statement_form)
            {
                return Err(
                    ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                        release_set_form,
                        statement_form,
                    },
                );
            }
            if let Some(grant_policy) = params.plan_parameters.grant_batch_policy() {
                let expected_namespace = grant_policy.caip2_namespace();
                if !namespace_matches_principal(expected_namespace, principal_form) {
                    return Err(
                        ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                            expected_namespace,
                            principal_form,
                            input_slot: ResolutionStageInputSlot::PackageRequest,
                        },
                    );
                }
            }
            let lattice_with_blake3 = match commitment_scheme {
                CommitmentSchemeId::Blake3Bao1k => statement_form.uses_lattice_algebra(),
                CommitmentSchemeId::CtMerkle512_4kV1 => false,
            };
            let classical_with_protocol64 = match (statement_form, principal_form) {
                (
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                ) => true,
                (
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                    | CompatibilityStatementFormDescriptor::HybridDualCombiner,
                    PrincipalIdFormDescriptor::EvmBytes20
                    | PrincipalIdFormDescriptor::ProtocolBytes64,
                )
                | (
                    CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
                    PrincipalIdFormDescriptor::EvmBytes20,
                ) => false,
            };
            let hash_card_suite_conflict = match hash_card_form {
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
                    let non_protocol64 = match principal_form {
                        PrincipalIdFormDescriptor::ProtocolBytes64 => false,
                        PrincipalIdFormDescriptor::EvmBytes20 => true,
                    };
                    non_protocol64 || !statement_form.uses_lattice_algebra()
                }
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic => match statement_form {
                    CompatibilityStatementFormDescriptor::HybridDualCombiner => true,
                    CompatibilityStatementFormDescriptor::PurePostQuantumLattice
                    | CompatibilityStatementFormDescriptor::ClassicalPairingLaunch => false,
                },
                DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
                | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => false,
            };
            if lattice_with_blake3 || classical_with_protocol64 || hash_card_suite_conflict {
                return Err(
                    ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                        relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
                        input_slot: ResolutionStageInputSlot::PackageRequest,
                    },
                );
            }
            Ok(ResolutionStageOutputForm::ResolvedPackageHedged {
                commitment_scheme,
                statement_form,
                hash_card_form,
                non_blocking_upstream_serve: params
                    .plan_parameters
                    .hedge_policy()
                    .non_blocking_upstream_serve(),
            })
        }
        ResolutionStageInputForm::SynthesizeOutagePackument {
            commitment_scheme,
            hash_card_form,
            principal_form,
        } => {
            if let Some(grant_policy) = params.plan_parameters.grant_batch_policy() {
                let expected_namespace = grant_policy.caip2_namespace();
                if !namespace_matches_principal(expected_namespace, principal_form) {
                    return Err(
                        ResolutionStageCompositionRefusal::ChainNamespacePrincipalMismatch {
                            expected_namespace,
                            principal_form,
                            input_slot: ResolutionStageInputSlot::OutageAliasQuery,
                        },
                    );
                }
            }
            let pq_with_blake3 = match (principal_form, commitment_scheme) {
                (PrincipalIdFormDescriptor::ProtocolBytes64, CommitmentSchemeId::Blake3Bao1k) => {
                    true
                }
                (
                    PrincipalIdFormDescriptor::EvmBytes20,
                    CommitmentSchemeId::CtMerkle512_4kV1 | CommitmentSchemeId::Blake3Bao1k,
                )
                | (
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                    CommitmentSchemeId::CtMerkle512_4kV1,
                ) => false,
            };
            let confidential_conflict = match hash_card_form {
                DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential => {
                    match (principal_form, commitment_scheme) {
                        (
                            PrincipalIdFormDescriptor::ProtocolBytes64,
                            CommitmentSchemeId::CtMerkle512_4kV1,
                        ) => false,
                        (
                            PrincipalIdFormDescriptor::EvmBytes20,
                            CommitmentSchemeId::CtMerkle512_4kV1 | CommitmentSchemeId::Blake3Bao1k,
                        )
                        | (
                            PrincipalIdFormDescriptor::ProtocolBytes64,
                            CommitmentSchemeId::Blake3Bao1k,
                        ) => true,
                    }
                }
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
                | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder
                | DeploymentHashCardFormDescriptor::ExplicitPublisherPublicProjectPackage => false,
            };
            if pq_with_blake3 || confidential_conflict {
                return Err(
                    ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                        relation: ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
                        input_slot: ResolutionStageInputSlot::OutageAliasQuery,
                    },
                );
            }
            Ok(ResolutionStageOutputForm::SynthesizedOutagePackument {
                commitment_scheme,
                dist_tags_best_effort: true,
            })
        }
        ResolutionStageInputForm::EnqueueGrantRequestBatch {
            principal_form,
            signed_intent_form,
            caip2_namespace,
            finality_mode,
        } => {
            if signed_intent_form.principal_form() != principal_form
                || signed_intent_form.caip2_namespace() != caip2_namespace
            {
                return Err(
                    ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                        relation: ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch,
                        input_slot: ResolutionStageInputSlot::GrantRequestBatch,
                    },
                );
            }
            if let Some(grant_policy) = params.plan_parameters.grant_batch_policy() {
                let policy_namespace = grant_policy.caip2_namespace();
                if policy_namespace != caip2_namespace {
                    return Err(
                        ResolutionStageCompositionRefusal::GrantBatchNamespaceMismatch {
                            policy_namespace,
                            input_namespace: caip2_namespace,
                        },
                    );
                }
            }
            Ok(ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form,
                caip2_namespace,
                finality_mode,
                open_request_authorizes_nothing: true,
            })
        }
        ResolutionStageInputForm::PrefetchSetMatch {
            commitment_scheme,
            locator_kind,
            credential_form,
            finality_mode,
        } => {
            let capability_choice = credential_form.capability_choice();
            let lattice_with_blake3 = match commitment_scheme {
                CommitmentSchemeId::Blake3Bao1k => capability_choice.uses_lattice_algebra(),
                CommitmentSchemeId::CtMerkle512_4kV1 => false,
            };
            if lattice_with_blake3 {
                return Err(
                    ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                        relation: ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment,
                        input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
                    },
                );
            }
            if let Some(release_set_form) = params.plan_parameters.admitted_release_set_form() {
                let statement_form =
                    CompatibilityStatementFormDescriptor::from_capability_choice(capability_choice);
                if !release_set_form.admits_statement_form(statement_form) {
                    return Err(
                        ResolutionStageCompositionRefusal::ReleaseSetStatementFormIncompatible {
                            release_set_form,
                            statement_form,
                        },
                    );
                }
            }
            if let Some(grant_policy) = params.plan_parameters.grant_batch_policy() {
                match grant_policy.caip2_namespace() {
                    Caip2ChainNamespace::ChainPq if !capability_choice.uses_lattice_algebra() => {
                        return Err(
                            ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                                relation:
                                    ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment,
                                input_slot: ResolutionStageInputSlot::SetMatchPrefetch,
                            },
                        );
                    }
                    Caip2ChainNamespace::ChainPq | Caip2ChainNamespace::Eip155 => {}
                }
            }
            Ok(ResolutionStageOutputForm::PrefetchedSetMatch {
                commitment_scheme,
                locator_kind,
                credential_form,
                finality_mode,
            })
        }
        ResolutionStageInputForm::EvaluateIndependenceHealth {
            operating_mode,
            tls_profile_form,
            secret_custody_class,
        } => {
            let _admitted_tls = match tls_profile_form {
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel
                | TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => true,
            };
            match (operating_mode, secret_custody_class) {
                (ResolutionOperatingMode::CacheOnly, SecretCustodyClass::CustodyProtected) => {
                    return Err(
                        ResolutionStageCompositionRefusal::CrossSlotRelationViolation {
                            relation: ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
                            input_slot: ResolutionStageInputSlot::HealthProbeQuery,
                        },
                    );
                }
                (ResolutionOperatingMode::CacheOnly, SecretCustodyClass::MemoryOnly)
                | (
                    ResolutionOperatingMode::DefaultHedged,
                    SecretCustodyClass::CustodyProtected | SecretCustodyClass::MemoryOnly,
                ) => {}
            }
            Ok(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
                operating_mode,
                active_probe_verified: true,
            })
        }
    }
}
