//! Unit tests for [`PairingStagePlanParams`] validation and deterministic input/output form computation in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingKemSuite,
    PairingOutputFormInheritance, PairingOutputSlot, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageDeclarationError, PairingStageInputForms,
    PairingStageOutputForms, PairingStagePlanParams, RecipientDeliverySecretForm,
    RootWrapBootstrapInputForms, VerifiedAdmissionSettlementTier,
};
use super::mock::{
    PairingStagePlanParamsConstructorParamsOverrides, build_pairing_stage_plan_params,
    build_pairing_stage_plan_params_constructor_params,
};

/// Covers: X33, BRANCH-PLAN-PARAMS-INCOMPATIBLE-SESSION-AND-COMMIT-REVEAL
/// Contract: PairingStagePlanParams::try_new refuses RootChallengeEncapsulate paired with ScannedQr512Commitment.
/// Arrange: plan params pairing RootChallengeEncapsulate with ScannedQr512Commitment.
/// Act: call PairingStagePlanParams::try_new.
/// Assert: returns Err(IncompatibleSessionAndCommitRevealForms { session_form: RootChallengeEncapsulate, commit_reveal_form: ScannedQr512Commitment }).
#[test]
fn plan_params_refuses_incompatible_session_and_commit_reveal_forms() {
    // Arrange
    let params = build_pairing_stage_plan_params_constructor_params(
        PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            ..Default::default()
        },
    );

    // Act
    let result = PairingStagePlanParams::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::IncompatibleSessionAndCommitRevealForms {
                session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
                commit_reveal_form: PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            }
        )
    );
} // plan_params_refuses_incompatible_session_and_commit_reveal_forms

/// Covers: XA-02, BRANCH-PLAN-PARAMS-INCOMPATIBLE-SAS-AND-COMMIT-REVEAL
/// Contract: PairingStagePlanParams::try_new refuses QrOutOfBandPresence paired with PreEncapsulationCommitThenReveal.
/// Arrange: plan params pairing QrOutOfBandPresence with PreEncapsulationCommitThenReveal.
/// Act: call PairingStagePlanParams::try_new.
/// Assert: returns Err(IncompatibleSasAndCommitRevealForms { sas_confirmation_form: QrOutOfBandPresence, commit_reveal_form: PreEncapsulationCommitThenReveal }).
#[test]
fn plan_params_refuses_incompatible_sas_and_commit_reveal_forms() {
    // Arrange
    let params = build_pairing_stage_plan_params_constructor_params(
        PairingStagePlanParamsConstructorParamsOverrides {
            sas_confirmation_form: Some(PairingSasConfirmationFormDescriptor::QrOutOfBandPresence),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        },
    );

    // Act
    let result = PairingStagePlanParams::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::IncompatibleSasAndCommitRevealForms {
                sas_confirmation_form: PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
                commit_reveal_form:
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            }
        )
    );
} // plan_params_refuses_incompatible_sas_and_commit_reveal_forms

/// Covers: IW-05, BRANCH-PLAN-PARAMS-EMPTY-SYNCED-SECRET-FORMS
/// Contract: PairingStagePlanParams::try_new refuses empty synced_recipient_secret_forms with EmptySyncedRecipientSecretForms.
/// Arrange: plan params with empty synced_recipient_secret_forms BTreeSet.
/// Act: call PairingStagePlanParams::try_new.
/// Assert: returns Err(PairingStageDeclarationError::EmptySyncedRecipientSecretForms).
#[test]
fn plan_params_refuses_empty_synced_recipient_secret_forms() {
    // Arrange
    let params = build_pairing_stage_plan_params_constructor_params(
        PairingStagePlanParamsConstructorParamsOverrides {
            synced_recipient_secret_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    // Act
    let result = PairingStagePlanParams::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageDeclarationError::EmptySyncedRecipientSecretForms)
    );
} // plan_params_refuses_empty_synced_recipient_secret_forms

/// Covers: IW-05, BRANCH-PLAN-PARAMS-SECRET-FORM-DISALLOWED-ON-CHAIN
/// Contract: PairingStagePlanParams::try_new refuses classical ElGamalBls12_381 and ElGamalBn254 on ChainPq with RecipientSecretFormDisallowedOnChain.
/// Arrange: plan params on ChainPq requesting ElGamalBls12_381.
/// Act: call PairingStagePlanParams::try_new.
/// Assert: returns Err(RecipientSecretFormDisallowedOnChain { chain_forms: ChainPq, secret_form: ElGamalBls12_381 }).
#[test]
fn plan_params_refuses_classical_secret_form_on_chain_pq() {
    // Arrange
    let params = build_pairing_stage_plan_params_constructor_params(
        PairingStagePlanParamsConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ModuleLweCat5,
                RecipientDeliverySecretForm::ElGamalBls12_381,
            ])),
            ..Default::default()
        },
    );

    // Act
    let result = PairingStagePlanParams::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::RecipientSecretFormDisallowedOnChain {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                secret_form: RecipientDeliverySecretForm::ElGamalBls12_381,
            }
        )
    );
} // plan_params_refuses_classical_secret_form_on_chain_pq

/// Covers: IW-05, XA-02, X33, BRANCH-PLAN-PARAMS-VALID, BRANCH-PLAN-PARAMS-EXPECTED-INPUT-FORMS, BRANCH-PLAN-PARAMS-COMPUTED-OUTPUT-FORMS
/// Contract: validated PairingStagePlanParams deterministically computes expected_input_forms and computed_output_forms with explicit input-slot inheritance across all 4 session forms and both RootConfirmAndWrapSecrets bootstrap variants.
/// Arrange: valid PairingStagePlanParams for BootstrapPrepare, ChallengeEncapsulate, ConfirmAndWrap (Qr512Direct and CommitRevealSession), and VerifyAndUnwrap.
/// Act: evaluate expected_input_forms() and computed_output_forms() on each validated plan.
/// Assert: every slot descriptor, DerivedKeyMaterial hedge salt, PresenceConfirmationNonce, widened recipient secret forms, and non-empty inheritance edge set matches the Q17g specification.
#[test]
fn plan_params_computes_deterministic_input_and_output_forms_for_every_session_step() {
    // Arrange
    let expected_salt = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let expected_guard = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let expected_presence = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let plan_bootstrap =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
            synced_recipient_secret_forms: Some(BTreeSet::from([
                RecipientDeliverySecretForm::ElGamalBls12_381,
            ])),
            ..Default::default()
        });
    let plan_challenge =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        });
    let plan_wrap_qr =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            sas_confirmation_form: Some(PairingSasConfirmationFormDescriptor::QrOutOfBandPresence),
            ..Default::default()
        });
    let plan_wrap_cr =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            sas_confirmation_form: Some(
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            ),
            ..Default::default()
        });
    let plan_unwrap =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets),
            ..Default::default()
        });

    // Act
    let boot_in = plan_bootstrap.expected_input_forms();
    let boot_out = plan_bootstrap.computed_output_forms();
    let chal_in = plan_challenge.expected_input_forms();
    let chal_out = plan_challenge.computed_output_forms();
    let qr_in = plan_wrap_qr.expected_input_forms();
    let qr_out = plan_wrap_qr.computed_output_forms();
    let cr_in = plan_wrap_cr.expected_input_forms();
    let cr_out = plan_wrap_cr.computed_output_forms();
    let unwrap_in = plan_unwrap.expected_input_forms();
    let unwrap_out = plan_unwrap.computed_output_forms();

    // Assert
    assert_eq!(
        plan_bootstrap.kem_suite(),
        PairingKemSuite::HybridMlKem1024P384
    );
    assert_eq!(plan_bootstrap.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert_eq!(
        plan_bootstrap.pq_anchor_form(),
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
    );
    assert_eq!(
        plan_bootstrap.minimum_admission_tier(),
        VerifiedAdmissionSettlementTier::Hard
    );

    match boot_in {
        PairingStageInputForms::BootstrapPrepare(f) => {
            assert_eq!(f.principal_form, PrincipalIdFormDescriptor::EvmBytes20);
            assert_eq!(
                f.reader_device_commitment_form,
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            );
        }
        PairingStageInputForms::ChallengeEncapsulate(_)
        | PairingStageInputForms::ConfirmAndWrap(_)
        | PairingStageInputForms::VerifyAndUnwrap(_) => panic!("expected BootstrapPrepare"),
    }
    match boot_out {
        PairingStageOutputForms::PreparedBootstrap(o) => {
            assert_eq!(o.decapsulation_session_guard_form, expected_guard);
            assert!(o.inheritance.contains(&PairingOutputFormInheritance {
                output_slot: PairingOutputSlot::PreparedReaderBootstrap,
                inherited_from_input_slot: PairingInputSlot::ReaderDeviceCommitment,
            }));
        }
        PairingStageOutputForms::IssuedChallenge(_)
        | PairingStageOutputForms::WrappedSecrets(_)
        | PairingStageOutputForms::SyncedSecrets(_) => panic!("expected PreparedBootstrap"),
    }

    match chal_in {
        PairingStageInputForms::ChallengeEncapsulate(f) => {
            assert_eq!(f.root_static_hedge_salt_form, expected_salt);
            assert_eq!(
                f.root_device_commitment_form,
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
            );
        }
        PairingStageInputForms::BootstrapPrepare(_)
        | PairingStageInputForms::ConfirmAndWrap(_)
        | PairingStageInputForms::VerifyAndUnwrap(_) => panic!("expected ChallengeEncapsulate"),
    }
    match chal_out {
        PairingStageOutputForms::IssuedChallenge(o) => {
            assert_eq!(o.pre_established_session_key_form, expected_guard);
            assert!(o.inheritance.contains(&PairingOutputFormInheritance {
                output_slot: PairingOutputSlot::IssuedRootChallenge,
                inherited_from_input_slot: PairingInputSlot::RootStaticHedgeSalt,
            }));
        }
        PairingStageOutputForms::PreparedBootstrap(_)
        | PairingStageOutputForms::WrappedSecrets(_)
        | PairingStageOutputForms::SyncedSecrets(_) => panic!("expected IssuedChallenge"),
    }

    match qr_in {
        PairingStageInputForms::ConfirmAndWrap(f) => {
            assert_eq!(f.local_presence_nonce_form, expected_presence);
            assert_eq!(
                f.recipient_secret_key_forms,
                BTreeSet::from([EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient])
            );
            match f.bootstrap {
                RootWrapBootstrapInputForms::Qr512Direct(qr) => {
                    assert_eq!(qr.root_static_hedge_salt_form, expected_salt);
                }
                RootWrapBootstrapInputForms::CommitRevealSession(_) => {
                    panic!("expected Qr512Direct")
                }
            }
        }
        PairingStageInputForms::BootstrapPrepare(_)
        | PairingStageInputForms::ChallengeEncapsulate(_)
        | PairingStageInputForms::VerifyAndUnwrap(_) => panic!("expected ConfirmAndWrap"),
    }
    match qr_out {
        PairingStageOutputForms::WrappedSecrets(o) => {
            assert!(o.inheritance.contains(&PairingOutputFormInheritance {
                output_slot: PairingOutputSlot::WrappedSecretSyncEnvelope,
                inherited_from_input_slot: PairingInputSlot::HedgedWrapCoins,
            }));
        }
        PairingStageOutputForms::PreparedBootstrap(_)
        | PairingStageOutputForms::IssuedChallenge(_)
        | PairingStageOutputForms::SyncedSecrets(_) => panic!("expected WrappedSecrets"),
    }

    match cr_in {
        PairingStageInputForms::ConfirmAndWrap(f) => match f.bootstrap {
            RootWrapBootstrapInputForms::CommitRevealSession(cr) => {
                assert_eq!(cr.pre_established_session_key_form, expected_guard);
                assert_eq!(cr.commit_reveal_token_form, expected_guard);
            }
            RootWrapBootstrapInputForms::Qr512Direct(_) => {
                panic!("expected CommitRevealSession")
            }
        },
        PairingStageInputForms::BootstrapPrepare(_)
        | PairingStageInputForms::ChallengeEncapsulate(_)
        | PairingStageInputForms::VerifyAndUnwrap(_) => panic!("expected ConfirmAndWrap"),
    }
    match cr_out {
        PairingStageOutputForms::WrappedSecrets(o) => {
            assert!(o.inheritance.contains(&PairingOutputFormInheritance {
                output_slot: PairingOutputSlot::WrappedSecretSyncEnvelope,
                inherited_from_input_slot: PairingInputSlot::CommitRevealToken,
            }));
        }
        PairingStageOutputForms::PreparedBootstrap(_)
        | PairingStageOutputForms::IssuedChallenge(_)
        | PairingStageOutputForms::SyncedSecrets(_) => panic!("expected WrappedSecrets"),
    }

    match unwrap_in {
        PairingStageInputForms::VerifyAndUnwrap(f) => {
            assert_eq!(f.decapsulation_session_guard_form, expected_guard);
            assert_eq!(f.local_presence_nonce_form, expected_presence);
        }
        PairingStageInputForms::BootstrapPrepare(_)
        | PairingStageInputForms::ChallengeEncapsulate(_)
        | PairingStageInputForms::ConfirmAndWrap(_) => panic!("expected VerifyAndUnwrap"),
    }
    match unwrap_out {
        PairingStageOutputForms::SyncedSecrets(o) => {
            assert_eq!(
                o.synced_recipient_secret_key_forms,
                BTreeSet::from([EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient])
            );
            assert!(o.inheritance.contains(&PairingOutputFormInheritance {
                output_slot: PairingOutputSlot::SyncedReaderSecrets,
                inherited_from_input_slot: PairingInputSlot::EphemeralDecapsulationKey,
            }));
        }
        PairingStageOutputForms::PreparedBootstrap(_)
        | PairingStageOutputForms::IssuedChallenge(_)
        | PairingStageOutputForms::WrappedSecrets(_) => panic!("expected SyncedSecrets"),
    }
} // plan_params_computes_deterministic_input_and_output_forms_for_every_session_step
