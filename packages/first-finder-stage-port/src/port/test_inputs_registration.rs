//! Unit tests covering [`RegistrationAndSeedingInput`] boundary validation, form projection, and move destructuring in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::compatibility_suite::{
    DeploymentHashCardConstructorParamsOverrides, DeploymentHashCardFormDescriptor,
    build_deployment_hash_card_product,
};
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, ContentTermsProductConstructorParamsOverrides,
    PrincipalIdFormDescriptor, build_content_terms_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_pq_key_commitment,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;
use protocol_products::swarm_locators::{
    CandidatePeerForm, CandidatePeerProductConstructorParamsOverrides, SwarmCodecKind,
    SwarmLocatorForm, SwarmLocatorProductConstructorParamsOverrides, SwarmLocatorScope,
    build_candidate_peer_product, build_swarm_locator_product,
};

use crate::declaration::FirstFinderStageDeclarationError;
use crate::error::FirstFinderStageErrorValidationError;

use super::{
    FirstFinderStagePortValidationError, MAX_BOOTSTRAP_SWARM_LOCATORS, RegistrationAndSeedingInput,
    RegistrationAndSeedingInputConstructorParamsOverrides,
    build_registration_and_seeding_input_constructor_params,
};

/// Covers: FF-03, FF-05, FF-06, FF-07, FF-08, BRANCH-REGISTRATION-SEEDING-INVALID-ESCROW-CARD-OR-TERMS, BRANCH-REGISTRATION-SEEDING-NON-INITIAL-PQ-ANCHOR, BRANCH-REGISTRATION-SEEDING-INVALID-SIGNED-INTENTS, BRANCH-REGISTRATION-SEEDING-INVALID-LOCATORS-OR-PEERS, BRANCH-REGISTRATION-SEEDING-NON-STAGE-EXECUTION-SCOPE, BRANCH-REGISTRATION-SEEDING-VALID
/// Contract: RegistrationAndSeedingInput::try_new refuses non-escrow hash cards, non-rights-holder terms, rotated PQ anchors, empty or chain/principal-mismatched signed intents, out-of-bounds/scope/scheme/form-mismatched locators or candidate peers, and non-StageExecution scopes, while admitting valid inputs with form_descriptor and into_parts.
/// Arrange: targeted invalid RegistrationAndSeedingInputConstructorParams for every refusal condition plus a valid default configuration.
/// Act: call RegistrationAndSeedingInput::try_new on every case and destructure the valid input via into_parts().
/// Assert: every invalid case returns its exact typed error (including Declaration(NonStageExecutionIdempotencyScope)) and the valid input projects form_descriptor and moves all fields out through into_parts().
#[test]
fn registration_and_seeding_input_validation_and_parts() {
    // Arrange
    let bad_card = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            hash_card: Some(build_deployment_hash_card_product(
                DeploymentHashCardConstructorParamsOverrides {
                    form_descriptor: Some(
                        DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
                    ),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let bad_terms = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            content_terms: Some(build_content_terms_product(
                ContentTermsProductConstructorParamsOverrides {
                    form_descriptor: Some(ContentTermsFormDescriptor::ProjectPackage),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let rotated_anchor = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            authority_pq_anchor: Some(build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides {
                    form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let empty_intents = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            signed_intents: Some(Vec::new()),
            ..Default::default()
        },
    );
    let chain_mismatch_intents = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::Eip155),
                    chain_id: Some(8_453),
                },
            )),
            ..Default::default()
        },
    );
    let empty_ct_locators = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            ciphertext_locators: Some(Vec::new()),
            ..Default::default()
        },
    );
    let wrong_sidecar_scope_form = SwarmLocatorForm::MerkleStreamRootOnly {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let wrong_sidecar_scope = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            sidecar_locators: Some(vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(wrong_sidecar_scope_form),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let mixed_ct_form_1 = SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let mixed_ct_form_2 = SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: SwarmCodecKind::EvmAbi,
    };
    let mixed_ct_locators = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            ciphertext_locators: Some(vec![
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(mixed_ct_form_1),
                    ..Default::default()
                }),
                build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(mixed_ct_form_2),
                    ..Default::default()
                }),
            ]),
            ..Default::default()
        },
    );
    let too_many_peers = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            initial_candidate_peers: Some(
                (0..=MAX_BOOTSTRAP_SWARM_LOCATORS)
                    .map(|_| {
                        build_candidate_peer_product(
                            CandidatePeerProductConstructorParamsOverrides {
                                form: Some(CandidatePeerForm::ObservedUnfiltered {
                                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                                    codec_kind: SwarmCodecKind::EvmAbi,
                                }),
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        },
    );
    let peer_scheme_mismatch = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            initial_candidate_peers: Some(vec![build_candidate_peer_product(
                CandidatePeerProductConstructorParamsOverrides {
                    form: Some(CandidatePeerForm::ObservedUnfiltered {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    ..Default::default()
                },
            )]),
            ..Default::default()
        },
    );
    let non_stage_scope = build_registration_and_seeding_input_constructor_params(
        RegistrationAndSeedingInputConstructorParamsOverrides {
            idempotency_scope: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let valid = build_registration_and_seeding_input_constructor_params(Default::default());

    // Act
    let built = RegistrationAndSeedingInput::try_new(valid)
        .expect("valid registration and seeding input succeeds");
    let form = built.form_descriptor();
    let parts = built.into_parts();

    // Assert
    assert_eq!(
        form.hash_card_form(),
        DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
    );
    assert_eq!(
        form.idempotency_scope(),
        ExecutionIdempotencyScopeKind::StageExecution
    );
    assert_eq!(parts.signed_intents.len(), 1);
    assert_eq!(parts.ciphertext_locators.len(), 1);
    assert_eq!(parts.sidecar_locators.len(), 1);

    assert_eq!(
        RegistrationAndSeedingInput::try_new(bad_card),
        Err(FirstFinderStagePortValidationError::NonEscrowHashCard {
            actual_form: DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential,
        })
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(bad_terms),
        Err(
            FirstFinderStagePortValidationError::DisallowedEscrowContentTerms {
                actual_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(rotated_anchor),
        Err(
            FirstFinderStagePortValidationError::NonInitialAuthorityPqAnchor {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(empty_intents),
        Err(FirstFinderStagePortValidationError::ErrorValidation(
            Box::new(FirstFinderStageErrorValidationError::EmptyRecoveredSignedIntents)
        ))
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(chain_mismatch_intents),
        Err(
            FirstFinderStagePortValidationError::SignedIntentChainOrPrincipalDisagreement {
                expected_namespace: Caip2ChainNamespace::Eip155,
                actual_namespace: Caip2ChainNamespace::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(empty_ct_locators),
        Err(
            FirstFinderStagePortValidationError::SwarmLocatorCollectionOutOfBounds {
                expected_scope: SwarmLocatorScope::DeploymentCiphertext,
                actual_count: 0,
                max_count: MAX_BOOTSTRAP_SWARM_LOCATORS,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(wrong_sidecar_scope),
        Err(
            FirstFinderStagePortValidationError::SwarmLocatorScopeOrSchemeDisagreement {
                expected_scope: SwarmLocatorScope::DeploymentSidecar,
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_form: wrong_sidecar_scope_form,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(mixed_ct_locators),
        Err(
            FirstFinderStagePortValidationError::SwarmLocatorFormDisagreement {
                expected_form: mixed_ct_form_1,
                actual_form: mixed_ct_form_2,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(too_many_peers),
        Err(
            FirstFinderStagePortValidationError::CandidatePeerCollectionOutOfBounds {
                actual_count: MAX_BOOTSTRAP_SWARM_LOCATORS.saturating_add(1),
                max_count: MAX_BOOTSTRAP_SWARM_LOCATORS,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(peer_scheme_mismatch),
        Err(
            FirstFinderStagePortValidationError::CandidatePeerSchemeDisagreement {
                expected_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
    assert_eq!(
        RegistrationAndSeedingInput::try_new(non_stage_scope),
        Err(FirstFinderStagePortValidationError::Declaration(Box::new(
            FirstFinderStageDeclarationError::NonStageExecutionIdempotencyScope {
                actual_scope: ExecutionIdempotencyScopeKind::InnerFamilyCall,
            }
        )))
    );
} // registration_and_seeding_input_validation_and_parts
