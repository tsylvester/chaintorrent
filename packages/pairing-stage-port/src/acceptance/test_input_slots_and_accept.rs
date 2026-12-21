//! Unit tests for input-form arm matching, identity/device-commitment slots, and pairwise `Q17g` KEM cipher-suite slots in [`super`].

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use crate::declaration::{
    CommitRevealWrapBootstrapFormsOverrides, PairingCommitRevealFormDescriptor, PairingInputSlot,
    PairingKemSuite, PairingSessionFormDescriptor, PairingStageInputForms,
    PairingStagePlanParamsConstructorParamsOverrides, Qr512WrapBootstrapFormsOverrides,
    ReaderBootstrapInputFormsOverrides, ReaderUnwrapSecretsInputFormsOverrides,
    RootChallengeInputFormsOverrides, RootWrapBootstrapInputForms,
    RootWrapSecretsInputFormsOverrides, build_commit_reveal_wrap_bootstrap_forms,
    build_pairing_stage_plan_params, build_qr512_wrap_bootstrap_forms,
    build_reader_bootstrap_input_forms, build_reader_unwrap_secrets_input_forms,
    build_root_challenge_input_forms, build_root_wrap_secrets_input_forms,
};

use super::{
    PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayloadOverrides, PairingStageCompositionRefusal,
    admit_pairing_stage_composition, build_pairing_stage_acceptance_deps,
    build_pairing_stage_acceptance_params, build_pairing_stage_acceptance_payload,
};

/// Covers: IC-05, IW-05, BRANCH-INPUT-FORMS-ARM-MISMATCH
/// Contract: mismatched PairingStageInputForms arms return InputFormsSessionArmMismatch and mismatched RootWrapBootstrapInputForms arms within ConfirmAndWrap return WrapBootstrapArmMismatch.
/// Arrange: planned ReaderBootstrapPrepare receiving ChallengeEncapsulate, planned ConfirmAndWrap(CommitThenReveal) receiving VerifyAndUnwrap or Qr512Direct, and planned ConfirmAndWrap(Qr512) receiving CommitRevealSession.
/// Act: invoke admit_pairing_stage_composition for each arm mismatch.
/// Assert: returns exact InputFormsSessionArmMismatch and WrapBootstrapArmMismatch variants with expected and actual descriptors.
#[test]
fn input_forms_session_and_wrap_bootstrap_arm_mismatches_are_refused() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let bootstrap_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
            ..Default::default()
        });
    let wrap_commit_reveal_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        });
    let wrap_qr512_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            ..Default::default()
        });

    let cases = [
        (
            bootstrap_plan,
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides::default(),
            )),
            PairingStageCompositionRefusal::InputFormsSessionArmMismatch {
                expected_session_form: PairingSessionFormDescriptor::ReaderBootstrapPrepare,
                actual_session_form: PairingSessionFormDescriptor::RootChallengeEncapsulate,
            },
        ),
        (
            wrap_commit_reveal_plan.clone(),
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides::default(),
            )),
            PairingStageCompositionRefusal::InputFormsSessionArmMismatch {
                expected_session_form: PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
                actual_session_form: PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            },
        ),
        (
            wrap_commit_reveal_plan,
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::Qr512Direct(
                        build_qr512_wrap_bootstrap_forms(
                            Qr512WrapBootstrapFormsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::WrapBootstrapArmMismatch {
                expected_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
                actual_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            },
        ),
        (
            wrap_qr512_plan,
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::CommitRevealSession(
                        build_commit_reveal_wrap_bootstrap_forms(
                            CommitRevealWrapBootstrapFormsOverrides::default(),
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::WrapBootstrapArmMismatch {
                expected_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
                actual_commit_reveal_form:
                    PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            },
        ),
    ];

    for (plan_params, input_forms, expected_refusal) in cases {
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            ..Default::default()
        });
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }
} // input_forms_session_and_wrap_bootstrap_arm_mismatches_are_refused

/// Covers: IC-05, IW-05, X33, BRANCH-IDENTITY-OR-DEVICE-COMMITMENT-SLOT-REFUSED
/// Contract: identity and device-commitment slot mismatches refuse in PairingInputSlot declaration order (PrincipalIdentity, IdentityPqAnchor, ReaderDeviceCommitment, RootDeviceCommitment).
/// Arrange: ChallengeEncapsulate input forms mutating principal_form (with simultaneous anchor/device defects), pq_anchor_form, reader_device_commitment_form, and root_device_commitment_form.
/// Act: invoke admit_pairing_stage_composition for each identity/device-commitment defect.
/// Assert: returns PrincipalSlotFormMismatch, PqAnchorSlotFormMismatch, and DeviceCommitmentFormRefused for ReaderDeviceCommitment and RootDeviceCommitment in slot order.
#[test]
fn identity_and_device_commitment_slot_mismatches_refuse_in_slot_order() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            ..Default::default()
        });

    let cases = [
        (
            RootChallengeInputFormsOverrides {
                principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
                pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                reader_device_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ),
                ..Default::default()
            },
            PairingStageCompositionRefusal::PrincipalSlotFormMismatch {
                slot: PairingInputSlot::PrincipalIdentity,
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        ),
        (
            RootChallengeInputFormsOverrides {
                pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                root_device_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                ),
                ..Default::default()
            },
            PairingStageCompositionRefusal::PqAnchorSlotFormMismatch {
                slot: PairingInputSlot::IdentityPqAnchor,
                expected_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
        ),
        (
            RootChallengeInputFormsOverrides {
                reader_device_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                ),
                root_device_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                ),
                ..Default::default()
            },
            PairingStageCompositionRefusal::DeviceCommitmentFormRefused {
                slot: PairingInputSlot::ReaderDeviceCommitment,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            },
        ),
        (
            RootChallengeInputFormsOverrides {
                root_device_commitment_form: Some(
                    HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                ),
                ..Default::default()
            },
            PairingStageCompositionRefusal::DeviceCommitmentFormRefused {
                slot: PairingInputSlot::RootDeviceCommitment,
                expected_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                actual_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
        ),
    ];

    for (overrides, expected_refusal) in cases {
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(challenge_plan.clone()),
            ..Default::default()
        });
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(PairingStageInputForms::ChallengeEncapsulate(
                    build_root_challenge_input_forms(overrides),
                )),
                ..Default::default()
            });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }
} // identity_and_device_commitment_slot_mismatches_refuse_in_slot_order

/// Covers: IC-05, IW-05, X33, BRANCH-PAIRWISE-KEM-SUITE-SLOT-MISMATCH
/// Contract: pairwise KEM slots refuse recipient-delivery algebras and cross-suite (0x0042 vs 0x0051) mismatches across ReaderEphemeralPublicKey, DeviceBindingPop, HedgedWrapCoins, EphemeralDecapsulationKey, and PairwiseSyncEnvelope in slot order.
/// Arrange: PureMlKem1024 ChallengeEncapsulate and VerifyAndUnwrap plans receiving recipient-delivery and HybridMlKem1024P384 slot descriptors.
/// Act: invoke admit_pairing_stage_composition on each defective KEM slot.
/// Assert: returns the exact pairwise KEM slot mismatch refusal variant with expected and actual descriptors.
#[test]
fn pairwise_kem_suite_slot_mismatches_refuse_recipient_algebras_and_cross_suite_forms() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            ..Default::default()
        });
    let unwrap_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            session_form: Some(PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets),
            ..Default::default()
        });

    let cases = [
        (
            challenge_plan.clone(),
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides {
                    reader_ephemeral_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                    ),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::EphemeralPublicKeySlotFormMismatch {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
                expected_form: EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            },
        ),
        (
            challenge_plan.clone(),
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides {
                    device_binding_pop_form: Some(
                        PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
                    ),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::DeviceBindingPopSlotFormMismatch {
                slot: PairingInputSlot::DeviceBindingPop,
                expected_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                actual_form: PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            },
        ),
        (
            challenge_plan,
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides {
                    hedged_wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::HedgedWrapCoinsSlotFormMismatch {
                slot: PairingInputSlot::HedgedWrapCoins,
                expected_form: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            },
        ),
        (
            unwrap_plan.clone(),
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides {
                    ephemeral_decapsulation_key_form: Some(
                        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                    ),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::EphemeralDecapsulationKeySlotFormMismatch {
                slot: PairingInputSlot::EphemeralDecapsulationKey,
                expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            },
        ),
        (
            unwrap_plan,
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides {
                    pairwise_sync_envelope_form: Some(
                        EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
                    ),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::PairwiseEnvelopeSlotFormMismatch {
                slot: PairingInputSlot::PairwiseSyncEnvelope,
                expected_form: EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync,
                actual_form: EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync,
            },
        ),
    ];

    for (plan_params, input_forms, expected_refusal) in cases {
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            ..Default::default()
        });
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(input_forms),
                ..Default::default()
            });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Err(expected_refusal));
    }
} // pairwise_kem_suite_slot_mismatches_refuse_recipient_algebras_and_cross_suite_forms

/// Covers: IC-05, IW-05, X33, BRANCH-IDENTITY-OR-DEVICE-COMMITMENT-SLOT-REFUSED
/// Contract: ReaderBootstrapPrepare on an Evm plan refuses a mismatched ProtocolBytes64 PrincipalIdentity slot descriptor with PrincipalSlotFormMismatch.
/// Arrange: ReaderBootstrapPrepare plan over SuiteChainFormsIdentifier::Evm paired with BootstrapPrepare input forms overriding principal_form to ProtocolBytes64.
/// Act: invoke admit_pairing_stage_composition over the mismatched BootstrapPrepare input forms.
/// Assert: returns Err(PrincipalSlotFormMismatch) naming PrincipalIdentity, expected EvmBytes20, and actual ProtocolBytes64.
#[test]
fn bootstrap_prepare_principal_slot_mismatch_is_refused() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let evm_bootstrap_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::ReaderBootstrapPrepare),
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            ..Default::default()
        });
    let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
        plan_params: Some(evm_bootstrap_plan),
        ..Default::default()
    });
    let payload = build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
        input_forms: Some(PairingStageInputForms::BootstrapPrepare(
            build_reader_bootstrap_input_forms(ReaderBootstrapInputFormsOverrides {
                principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let result = admit_pairing_stage_composition(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Err(PairingStageCompositionRefusal::PrincipalSlotFormMismatch {
            slot: PairingInputSlot::PrincipalIdentity,
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
} // bootstrap_prepare_principal_slot_mismatch_is_refused
