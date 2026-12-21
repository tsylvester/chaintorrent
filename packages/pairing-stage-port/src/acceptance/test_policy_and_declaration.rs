//! Unit tests for collaborator wiring, cryptographic/replay policy, and declaration accepted-set refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier, SuiteKdfIdentifier,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingInnerCollaborator, PairingKemSuite,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageDeclaration,
    PairingStageDeclarationConstructorParamsOverrides,
    PairingStagePlanParamsConstructorParamsOverrides, Q17gCommitRevealCoverage,
    Q17gDeclarationParamsOverrides, Q17gKemSuiteCoverage, RecipientDeliverySecretForm,
    build_pairing_stage_declaration, build_pairing_stage_plan_params,
    build_q17g_declaration_params,
};

use super::{
    PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayloadOverrides, PairingStageCompositionRefusal,
    admit_pairing_stage_composition, build_pairing_stage_acceptance_deps,
    build_pairing_stage_acceptance_params, build_pairing_stage_acceptance_payload,
};

/// Covers: IC-05, BRANCH-MISSING-WIRED-COLLABORATOR
/// Contract: omitting any declared inner collaborator refuses composition with the lowest-ordered missing PairingInnerCollaborator ahead of cryptographic policy checks.
/// Arrange: wired collaborator sets omitting PairwiseMlKemEnvelopePort (empty set alongside non-ML-DSA-87 signer), CsprngEntropyPort, and TranscriptBoundAtRestCipher.
/// Act: invoke admit_pairing_stage_composition for each incomplete collaborator set.
/// Assert: each call returns Err(MissingWiredInnerCollaborator) naming the lowest-ordered missing collaborator in PairingInnerCollaborator::ALL order.
#[test]
fn missing_wired_collaborator_refuses_lowest_ordered_first_ahead_of_policy() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let cases = [
        (
            BTreeSet::new(),
            SignatureSchemeId::Ed25519,
            PairingInnerCollaborator::PairwiseMlKemEnvelopePort,
        ),
        (
            BTreeSet::from([
                PairingInnerCollaborator::PairwiseMlKemEnvelopePort,
                PairingInnerCollaborator::TranscriptBoundAtRestCipher,
            ]),
            SignatureSchemeId::MlDsa87,
            PairingInnerCollaborator::CsprngEntropyPort,
        ),
        (
            BTreeSet::from([
                PairingInnerCollaborator::PairwiseMlKemEnvelopePort,
                PairingInnerCollaborator::CsprngEntropyPort,
            ]),
            SignatureSchemeId::MlDsa87,
            PairingInnerCollaborator::TranscriptBoundAtRestCipher,
        ),
    ];

    for (wired_collaborators, device_signer_scheme, expected_missing) in cases {
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            wired_collaborators: Some(wired_collaborators),
            device_signer_scheme: Some(device_signer_scheme),
            ..Default::default()
        });
        let payload = build_pairing_stage_acceptance_payload(
            PairingStageAcceptancePayloadOverrides::default(),
        );

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(
            result,
            Err(
                PairingStageCompositionRefusal::MissingWiredInnerCollaborator {
                    missing_collaborator: expected_missing,
                }
            )
        );
    }
} // missing_wired_collaborator_refuses_lowest_ordered_first_ahead_of_policy

/// Covers: IW-05, X33, BRANCH-CRYPTOGRAPHIC-OR-REPLAY-POLICY-REFUSED
/// Contract: non-ML-DSA-87 device signers, classical Blake3Keyed session KDFs, and non-IntentCounter replay modes are refused in signer -> KDF -> replay order.
/// Arrange: acceptance params violating signer+KDF+replay simultaneously, KDF+replay simultaneously, and each non-ML-DSA-87 signer / non-IntentCounter replay variant individually.
/// Act: invoke admit_pairing_stage_composition for each policy violation.
/// Assert: returns NonMlDsa87DeviceSignerScheme, then NonPostQuantumSessionKdf, then UnsupportedReplayKeyingMode with exact required and actual identifiers.
#[test]
fn cryptographic_and_replay_policy_violations_refuse_in_declared_order() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let cases = [
        (
            SignatureSchemeId::Ed25519,
            SuiteKdfIdentifier::Blake3Keyed,
            ReplayKeyingModeIdentifier::VoucherIdentifier,
            PairingStageCompositionRefusal::NonMlDsa87DeviceSignerScheme {
                required_scheme: SignatureSchemeId::MlDsa87,
                actual_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            SignatureSchemeId::MlDsa65,
            SuiteKdfIdentifier::Kmac256,
            ReplayKeyingModeIdentifier::IntentCounter,
            PairingStageCompositionRefusal::NonMlDsa87DeviceSignerScheme {
                required_scheme: SignatureSchemeId::MlDsa87,
                actual_scheme: SignatureSchemeId::MlDsa65,
            },
        ),
        (
            SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            SuiteKdfIdentifier::Kmac256,
            ReplayKeyingModeIdentifier::IntentCounter,
            PairingStageCompositionRefusal::NonMlDsa87DeviceSignerScheme {
                required_scheme: SignatureSchemeId::MlDsa87,
                actual_scheme: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            SignatureSchemeId::MlDsa87,
            SuiteKdfIdentifier::Blake3Keyed,
            ReplayKeyingModeIdentifier::RotationCounter,
            PairingStageCompositionRefusal::NonPostQuantumSessionKdf {
                required_kdf: SuiteKdfIdentifier::Kmac256,
                actual_kdf: SuiteKdfIdentifier::Blake3Keyed,
            },
        ),
        (
            SignatureSchemeId::MlDsa87,
            SuiteKdfIdentifier::Kmac256,
            ReplayKeyingModeIdentifier::VoucherIdentifier,
            PairingStageCompositionRefusal::UnsupportedReplayKeyingMode {
                required_mode: ReplayKeyingModeIdentifier::IntentCounter,
                actual_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
        ),
        (
            SignatureSchemeId::MlDsa87,
            SuiteKdfIdentifier::Kmac256,
            ReplayKeyingModeIdentifier::RotationCounter,
            PairingStageCompositionRefusal::UnsupportedReplayKeyingMode {
                required_mode: ReplayKeyingModeIdentifier::IntentCounter,
                actual_mode: ReplayKeyingModeIdentifier::RotationCounter,
            },
        ),
    ];

    for (device_signer_scheme, session_kdf, replay_keying_mode, expected_refusal) in cases {
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            device_signer_scheme: Some(device_signer_scheme),
            session_kdf: Some(session_kdf),
            replay_keying_mode: Some(replay_keying_mode),
            ..Default::default()
        });
        let payload = build_pairing_stage_acceptance_payload(
            PairingStageAcceptancePayloadOverrides::default(),
        );

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }
} // cryptographic_and_replay_policy_violations_refuse_in_declared_order

/// Covers: IC-05, IW-05, XA-02, X33, BRANCH-PLAN-FORM-UNACCEPTED-BY-DECLARATION
/// Contract: plan forms outside the member declaration's accepted sets are refused in order: kem_suite, commit_reveal_form, sas_confirmation_form, session_form, chain_forms, pq_anchor_form, then synced_recipient_secret_forms (ascending Ord).
/// Arrange: narrowed declarations omitting each form dimension in turn while holding matching or cascading plan parameters.
/// Act: invoke admit_pairing_stage_composition for each declaration accepted-set mismatch.
/// Assert: each case returns the exact *NotAcceptedByDeclaration refusal variant in documented precedence order.
#[test]
fn plan_forms_unaccepted_by_declaration_refuse_in_exact_precedence_order() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);

    let pure_only_decl = PairingStageDeclaration::new_q17g(build_q17g_declaration_params(
        Q17gDeclarationParamsOverrides {
            kem_suite_coverage: Some(Q17gKemSuiteCoverage::PureMlKem1024Only),
            commit_reveal_coverage: Some(Q17gCommitRevealCoverage::ScannedQr512Only),
            chain_stage_coverage: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..Default::default()
        },
    ));
    let hybrid_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            ..Default::default()
        });

    let qr_only_decl = PairingStageDeclaration::new_q17g(build_q17g_declaration_params(
        Q17gDeclarationParamsOverrides {
            commit_reveal_coverage: Some(Q17gCommitRevealCoverage::ScannedQr512Only),
            ..Default::default()
        },
    ));
    let commit_reveal_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        });

    let no_qr_sas_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            accepted_sas_confirmation_forms: Some(BTreeSet::from([
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            ])),
            ..Default::default()
        });
    let qr_sas_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            sas_confirmation_form: Some(PairingSasConfirmationFormDescriptor::QrOutOfBandPresence),
            ..Default::default()
        });

    let no_challenge_session_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            accepted_session_forms: Some(BTreeSet::from([
                PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            ])),
            ..Default::default()
        });
    let challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            ..Default::default()
        });

    let pq_only_chain_decl = PairingStageDeclaration::new_q17g(build_q17g_declaration_params(
        Q17gDeclarationParamsOverrides {
            chain_stage_coverage: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..Default::default()
        },
    ));
    let evm_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            ..Default::default()
        });

    let initial_anchor_only_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ])),
            ..Default::default()
        });
    let rotated_anchor_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            ..Default::default()
        });

    let cat5_only_secret_decl =
        build_pairing_stage_declaration(PairingStageDeclarationConstructorParamsOverrides {
            accepted_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat5,
            ])),
            ..Default::default()
        });
    let multi_unaccepted_secret_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat3,
                RecipientDeliverySecretForm::AlternativeDDual,
            ])),
            ..Default::default()
        });

    let cases = [
        (
            pure_only_decl,
            hybrid_plan,
            PairingStageCompositionRefusal::KemSuiteNotAcceptedByDeclaration {
                requested_suite: PairingKemSuite::HybridMlKem1024P384,
            },
        ),
        (
            qr_only_decl,
            commit_reveal_plan,
            PairingStageCompositionRefusal::CommitRevealFormNotAcceptedByDeclaration {
                requested_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            },
        ),
        (
            no_qr_sas_decl,
            qr_sas_plan,
            PairingStageCompositionRefusal::SasConfirmationFormNotAcceptedByDeclaration {
                requested_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            },
        ),
        (
            no_challenge_session_decl,
            challenge_plan,
            PairingStageCompositionRefusal::SessionFormNotAcceptedByDeclaration {
                requested_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            },
        ),
        (
            pq_only_chain_decl,
            evm_plan,
            PairingStageCompositionRefusal::ChainFormsNotAcceptedByDeclaration {
                requested_chain_forms: SuiteChainFormsIdentifier::Evm,
            },
        ),
        (
            initial_anchor_only_decl,
            rotated_anchor_plan,
            PairingStageCompositionRefusal::PqAnchorFormNotAcceptedByDeclaration {
                requested_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            cat5_only_secret_decl,
            multi_unaccepted_secret_plan,
            PairingStageCompositionRefusal::RecipientSecretFormNotAcceptedByDeclaration {
                requested_form: RecipientDeliverySecretForm::AlternativeDDual,
            },
        ),
    ];

    for (declaration, plan_params, expected_refusal) in cases {
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(plan_params.expected_input_forms()),
                ..Default::default()
            });
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            declaration: Some(declaration),
            plan_params: Some(plan_params),
            ..Default::default()
        });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }
} // plan_forms_unaccepted_by_declaration_refuse_in_exact_precedence_order
