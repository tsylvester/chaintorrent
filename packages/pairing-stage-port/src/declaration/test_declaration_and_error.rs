//! Unit tests for [`PairingStageDeclaration`], [`PairingStageDeclarationError`] secret-free `Display` and `Error::source`, and thread-safety guarantees in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::deployment_identity::SettlementTierIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingDeclarationDomain,
    PairingEffectPosture, PairingInnerCollaborator, PairingKemSuite,
    PairingPostAdmissionFailurePosture, PairingRecoverableSingleUseInputs,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingSlotRelation,
    PairingStageDeclaration, PairingStageDeclarationError, PairingStageIdentifier,
    Q17gCommitRevealCoverage, Q17gKemSuiteCoverage, RecipientDeliverySecretForm,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError,
    VerifiedAdmissionSettlementTier,
};
use super::mock::{
    PairingStageDeclarationConstructorParamsOverrides, Q17gDeclarationParamsOverrides,
    build_pairing_stage_declaration_constructor_params, build_q17g_declaration_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IW-05, XA-02, X33, BRANCH-DECLARATION-TRY-NEW-EMPTY-ACCEPTED-SET
/// Contract: PairingStageDeclaration::try_new refuses any empty accepted_* BTreeSet with its corresponding EmptyAccepted* error variant.
/// Arrange: 7 constructor-param mutations, each clearing one of the 7 accepted_* sets.
/// Act: invoke PairingStageDeclaration::try_new on each mutation.
/// Assert: each returns the exact corresponding EmptyAccepted* PairingStageDeclarationError variant.
#[test]
fn declaration_try_new_refuses_every_empty_accepted_set() {
    // Arrange
    let cases = [
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_kem_suites: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedKemSuites,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_commit_reveal_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedCommitRevealForms,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_sas_confirmation_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedSasConfirmationForms,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_session_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedSessionForms,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_chain_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedChainForms,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_pq_anchor_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedPqAnchorForms,
        ),
        (
            build_pairing_stage_declaration_constructor_params(
                PairingStageDeclarationConstructorParamsOverrides {
                    accepted_recipient_secret_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            PairingStageDeclarationError::EmptyAcceptedRecipientSecretForms,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(params, expected)| (PairingStageDeclaration::try_new(params), expected))
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // declaration_try_new_refuses_every_empty_accepted_set

/// Covers: X33, BRANCH-DECLARATION-TRY-NEW-SCHEME-KDF-OR-REPLAY-REFUSAL
/// Contract: PairingStageDeclaration::try_new refuses non-MlDsa87 signer schemes, non-Kmac256 KDFs, and non-IntentCounter replay keying modes.
/// Arrange: 3 constructor-param mutations setting Ed25519 signer, Blake3Keyed KDF, and VoucherIdentifier replay mode.
/// Act: invoke PairingStageDeclaration::try_new on each mutation.
/// Assert: each returns the exact NonMlDsa87DeviceSignerScheme, NonPostQuantumPairingKdf, or UnsupportedPairingReplayKeyingMode error.
#[test]
fn declaration_try_new_refuses_non_ml_dsa_87_non_kmac256_and_non_intent_counter() {
    // Arrange
    let wrong_signer = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            required_signer_scheme: Some(SignatureSchemeId::Ed25519),
            ..Default::default()
        },
    );
    let wrong_kdf = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            required_kdf: Some(SuiteKdfIdentifier::Blake3Keyed),
            ..Default::default()
        },
    );
    let wrong_replay = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            required_replay_keying_mode: Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            ..Default::default()
        },
    );

    // Act
    let signer_res = PairingStageDeclaration::try_new(wrong_signer);
    let kdf_res = PairingStageDeclaration::try_new(wrong_kdf);
    let replay_res = PairingStageDeclaration::try_new(wrong_replay);

    // Assert
    assert_eq!(
        signer_res,
        Err(PairingStageDeclarationError::NonMlDsa87DeviceSignerScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        })
    );
    assert_eq!(
        kdf_res,
        Err(PairingStageDeclarationError::NonPostQuantumPairingKdf {
            actual_kdf: SuiteKdfIdentifier::Blake3Keyed,
        })
    );
    assert_eq!(
        replay_res,
        Err(
            PairingStageDeclarationError::UnsupportedPairingReplayKeyingMode {
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            }
        )
    );
} // declaration_try_new_refuses_non_ml_dsa_87_non_kmac256_and_non_intent_counter

/// Covers: IW-05, BRANCH-DECLARATION-TRY-NEW-CHAIN-SECRET-INCOMPATIBLE
/// Contract: PairingStageDeclaration::try_new refuses classical ElGamal recipient secret forms when accepted_chain_forms contains ChainPq alone.
/// Arrange: declaration params with accepted_chain_forms = {ChainPq} and accepted_recipient_secret_forms containing ElGamalBn254.
/// Act: invoke PairingStageDeclaration::try_new.
/// Assert: returns Err(RecipientSecretFormDisallowedOnChain { chain_forms: ChainPq, secret_form: ElGamalBn254 }).
#[test]
fn declaration_try_new_refuses_unreachable_classical_secret_form_on_chain_pq_only() {
    // Arrange
    let params = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            accepted_chain_forms: Some(BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])),
            accepted_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat5,
                RecipientDeliverySecretForm::ElGamalBn254,
            ])),
            ..Default::default()
        },
    );

    // Act
    let result = PairingStageDeclaration::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::RecipientSecretFormDisallowedOnChain {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                secret_form: RecipientDeliverySecretForm::ElGamalBn254,
            }
        )
    );
} // declaration_try_new_refuses_unreachable_classical_secret_form_on_chain_pq_only

/// Covers: IW-05, XA-02, X33, BRANCH-DECLARATION-TRY-NEW-MISSING-RELATION-OR-COLLABORATOR
/// Contract: PairingStageDeclaration::try_new refuses declarations omitting any required PairingSlotRelation or PairingInnerCollaborator.
/// Arrange: one params fixture omitting ImmediateEphemeralSecretErasure and one omitting CsprngEntropyPort.
/// Act: invoke PairingStageDeclaration::try_new on each fixture.
/// Assert: returns MissingRequiredPairingSlotRelation { ImmediateEphemeralSecretErasure } and MissingRequiredInnerCollaborator { CsprngEntropyPort }.
#[test]
fn declaration_try_new_refuses_missing_slot_relation_or_inner_collaborator() {
    // Arrange
    let mut relations = BTreeSet::from(PairingSlotRelation::ALL);
    relations.remove(&PairingSlotRelation::ImmediateEphemeralSecretErasure);
    let missing_rel_params = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            required_slot_relations: Some(relations),
            ..Default::default()
        },
    );

    let mut collaborators = BTreeSet::from(PairingInnerCollaborator::ALL);
    collaborators.remove(&PairingInnerCollaborator::CsprngEntropyPort);
    let missing_collab_params = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides {
            declared_inner_collaborators: Some(collaborators),
            ..Default::default()
        },
    );

    // Act
    let rel_res = PairingStageDeclaration::try_new(missing_rel_params);
    let collab_res = PairingStageDeclaration::try_new(missing_collab_params);

    // Assert
    assert_eq!(
        rel_res,
        Err(
            PairingStageDeclarationError::MissingRequiredPairingSlotRelation {
                missing_relation: PairingSlotRelation::ImmediateEphemeralSecretErasure,
            }
        )
    );
    assert_eq!(
        collab_res,
        Err(
            PairingStageDeclarationError::MissingRequiredInnerCollaborator {
                missing_collaborator: PairingInnerCollaborator::CsprngEntropyPort,
            }
        )
    );
} // declaration_try_new_refuses_missing_slot_relation_or_inner_collaborator

/// Covers: IW-05, XA-02, X33, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-DECLARATION-NEW-Q17G-INFALLIBLE
/// Contract: PairingStageDeclaration::try_new admits valid complete declarations and PairingStageDeclaration::new_q17g infallibly constructs matching valid declarations across DualStage and PostQuantumOnly profiles.
/// Arrange: valid constructor params for try_new, plus Q17gDeclarationParams for DualStage and PostQuantumOnly profiles.
/// Act: call try_new and new_q17g and inspect all getters.
/// Assert: DualStage new_q17g equals the default try_new declaration, PostQuantumOnly restricts chains to {ChainPq} and recipient secrets to {ModuleLweCat5, AlternativeDDual, ModuleLweCat3}, and all security policies and postures hold.
#[test]
fn declaration_try_new_and_infallible_new_q17g_construct_matching_valid_declarations() {
    // Arrange
    let try_new_params = build_pairing_stage_declaration_constructor_params(
        PairingStageDeclarationConstructorParamsOverrides::default(),
    );
    let dual_stage_params =
        build_q17g_declaration_params(Q17gDeclarationParamsOverrides::default());
    let pq_only_params = build_q17g_declaration_params(Q17gDeclarationParamsOverrides {
        kem_suite_coverage: Some(Q17gKemSuiteCoverage::PureMlKem1024Only),
        commit_reveal_coverage: Some(Q17gCommitRevealCoverage::CommitThenRevealOnly),
        chain_stage_coverage: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        minimum_admission_tier: Some(VerifiedAdmissionSettlementTier::Settled),
    });

    // Act
    let validated = PairingStageDeclaration::try_new(try_new_params)
        .expect("complete Q17g declaration parameters satisfy try_new");
    let dual_infallible = PairingStageDeclaration::new_q17g(dual_stage_params);
    let pq_infallible = PairingStageDeclaration::new_q17g(pq_only_params);

    // Assert
    assert_eq!(validated, dual_infallible);
    assert_eq!(validated.identifier(), PairingStageIdentifier::Q17g);
    assert_eq!(
        validated.required_signer_scheme(),
        SignatureSchemeId::MlDsa87
    );
    assert_eq!(validated.required_kdf(), SuiteKdfIdentifier::Kmac256);
    assert_eq!(
        validated.required_replay_keying_mode(),
        ReplayKeyingModeIdentifier::IntentCounter
    );
    assert_eq!(
        validated.effect_posture(),
        PairingEffectPosture::NonIrreversibleInProcess
    );
    assert_eq!(
        validated.failure_posture(),
        PairingPostAdmissionFailurePosture::RuntimeRefusalWithoutIrreversibleEffect
    );
    assert_eq!(
        validated.accepted_pq_anchor_forms(),
        &BTreeSet::from(PqKeyCommitmentFormDescriptor::ALL)
    );
    assert_eq!(
        validated.required_slot_relations(),
        &BTreeSet::from(PairingSlotRelation::ALL)
    );
    assert_eq!(
        validated.declared_inner_collaborators(),
        &BTreeSet::from(PairingInnerCollaborator::ALL)
    );

    assert_eq!(
        pq_infallible.accepted_kem_suites(),
        &BTreeSet::from([PairingKemSuite::PureMlKem1024])
    );
    assert_eq!(
        pq_infallible.accepted_commit_reveal_forms(),
        &BTreeSet::from([PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal])
    );
    assert_eq!(
        pq_infallible.accepted_sas_confirmation_forms(),
        &BTreeSet::from([PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval])
    );
    assert_eq!(
        pq_infallible.accepted_session_forms(),
        &BTreeSet::from(PairingSessionFormDescriptor::ALL)
    );
    assert_eq!(
        pq_infallible.accepted_chain_forms(),
        &BTreeSet::from([SuiteChainFormsIdentifier::ChainPq])
    );
    assert_eq!(
        pq_infallible.accepted_recipient_secret_forms(),
        &BTreeSet::from([
            RecipientDeliverySecretForm::ModuleLweCat5,
            RecipientDeliverySecretForm::AlternativeDDual,
            RecipientDeliverySecretForm::ModuleLweCat3,
        ])
    );
    assert_eq!(
        pq_infallible.minimum_admission_tier(),
        VerifiedAdmissionSettlementTier::Settled
    );
} // declaration_try_new_and_infallible_new_q17g_construct_matching_valid_declarations

/// Covers: IW-05, XA-02, X33, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LOCAL
/// Contract: all 27 PairingStageDeclarationError variants format non-empty secret-free Display text, delegated variants expose intact Error::source(), local variants return None, and key custody/error types satisfy Send + Sync + 'static.
/// Arrange: representative instances of all 27 PairingStageDeclarationError variants.
/// Act: format Display and evaluate Error::source() on every variant, and verify Send + Sync + 'static bounds.
/// Assert: SingleUseWrapper and IdempotencyPrimitives downcast cleanly via source(), all 25 local variants return None, and every Display string is non-empty.
#[test]
fn declaration_error_display_and_source_cover_all_variants_and_thread_safety() {
    // Arrange
    assert_send_sync_static::<PairingStageDeclarationError>();
    assert_send_sync_static::<SingleUsePairingDecapsulationKey>();
    assert_send_sync_static::<SingleUsePairingDecapsulationKeyCommitError>();
    assert_send_sync_static::<PairingRecoverableSingleUseInputs>();

    let single_use_err = SingleUseWrapperError::SecretWrapper(
        SecretWrapperError::MemoryOnlySecretPersistenceRefused {
            material_kind: SecretMaterialKind::EphemeralPairingSecret,
        },
    );
    let idempotency_err = IdempotencyPrimitiveError::ZeroCorrelationId;
    let delegated_single_use = PairingStageDeclarationError::SingleUseWrapper(single_use_err);
    let delegated_idempotency =
        PairingStageDeclarationError::IdempotencyPrimitives(idempotency_err);

    let guard_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let local_errors = [
        PairingStageDeclarationError::UnknownIdentifierName {
            domain: PairingDeclarationDomain::StageIdentifier,
            unrecognized_name: "bad_member".to_owned(),
        },
        PairingStageDeclarationError::NonPairwiseEnvelopeAlgebra {
            actual_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        },
        PairingStageDeclarationError::PairwiseEphemeralKeyForbiddenInSyncBundle {
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
        },
        PairingStageDeclarationError::UnverifiedAdmissionSettlementTier {
            actual_tier: SettlementTierIdentifier::Included,
        },
        PairingStageDeclarationError::ZeroParameterSetDigest,
        PairingStageDeclarationError::ZeroAdmissionTransactionDigest,
        PairingStageDeclarationError::ZeroExplicitSessionNonce,
        PairingStageDeclarationError::EphemeralDecapsulationKeyFormMismatch {
            expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
        },
        PairingStageDeclarationError::DecapsulationSessionGuardFormMismatch {
            expected_form: guard_form,
            actual_form: SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: 64,
                },
            },
        },
        PairingStageDeclarationError::IncompatibleSessionAndCommitRevealForms {
            session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            commit_reveal_form: PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
        },
        PairingStageDeclarationError::IncompatibleSasAndCommitRevealForms {
            sas_confirmation_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        },
        PairingStageDeclarationError::EmptySyncedRecipientSecretForms,
        PairingStageDeclarationError::RecipientSecretFormDisallowedOnChain {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            secret_form: RecipientDeliverySecretForm::ElGamalBls12_381,
        },
        PairingStageDeclarationError::EmptyAcceptedKemSuites,
        PairingStageDeclarationError::EmptyAcceptedCommitRevealForms,
        PairingStageDeclarationError::EmptyAcceptedSasConfirmationForms,
        PairingStageDeclarationError::EmptyAcceptedSessionForms,
        PairingStageDeclarationError::EmptyAcceptedChainForms,
        PairingStageDeclarationError::EmptyAcceptedPqAnchorForms,
        PairingStageDeclarationError::EmptyAcceptedRecipientSecretForms,
        PairingStageDeclarationError::NonMlDsa87DeviceSignerScheme {
            actual_scheme: SignatureSchemeId::Ed25519,
        },
        PairingStageDeclarationError::NonPostQuantumPairingKdf {
            actual_kdf: SuiteKdfIdentifier::Blake3Keyed,
        },
        PairingStageDeclarationError::UnsupportedPairingReplayKeyingMode {
            actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
        },
        PairingStageDeclarationError::MissingRequiredPairingSlotRelation {
            missing_relation: PairingSlotRelation::PairwiseKemSuiteCoherence,
        },
        PairingStageDeclarationError::MissingRequiredInnerCollaborator {
            missing_collaborator: PairingInnerCollaborator::PairwiseMlKemEnvelopePort,
        },
    ];

    // Act
    let single_use_source = delegated_single_use
        .source()
        .and_then(|err| err.downcast_ref::<SingleUseWrapperError>())
        .copied();
    let idempotency_source = delegated_idempotency
        .source()
        .and_then(|err| err.downcast_ref::<IdempotencyPrimitiveError>())
        .copied();
    let delegated_displays = [
        format!("{delegated_single_use}"),
        format!("{delegated_idempotency}"),
    ];

    // Assert
    assert_eq!(single_use_source, Some(single_use_err));
    assert_eq!(idempotency_source, Some(idempotency_err));
    for display in delegated_displays {
        assert!(!display.is_empty());
    }
    for err in &local_errors {
        assert!(err.source().is_none());
        let text = format!("{err}");
        assert!(!text.is_empty());
    }
} // declaration_error_display_and_source_cover_all_variants_and_thread_safety
