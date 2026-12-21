//! Unit tests proving [`PairingStageInput`] non-consuming projections, `received_input_forms`, single-use move recovery, and [`PairingStagePayload::into_pre_effect_refusal_error`] in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    CommitRevealWrapBootstrapForms, PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES,
    PAIRING_RANDOMNESS_TOKEN_BYTES, PairingCommitRevealFormDescriptor, PairingKemSuite,
    PairingRecoverableSingleUseInputs, PairingSasConfirmationFormDescriptor,
    PairingSessionFormDescriptor, PairingStageInputForms, Qr512WrapBootstrapForms,
    ReaderBootstrapInputForms, ReaderUnwrapRecovery, ReaderUnwrapSecretsInputForms,
    RootChallengeInputForms, RootWrapBootstrapInputForms, RootWrapSecretsInputForms,
};
use crate::error::{
    PairingPreEffectDisposition, PairingPreEffectRefusalDetail, PairingPreEffectRefusalParams,
    PairingRecoverableInputsKind, PairingStageError,
};

use super::{
    PairingPayloadRefusalParamsOverrides, PairingStageInput, PairingStagePayloadOverrides,
    RootWrapBootstrapInput, RootWrapSecretsInputOverrides, build_pairing_payload_refusal_params,
    build_pairing_stage_payload, build_qr512_wrap_bootstrap_input, build_reader_bootstrap_input,
    build_reader_unwrap_secrets_input, build_root_challenge_input, build_root_wrap_secrets_input,
};

/// Covers: IW-05, XA-02, X33, BRANCH-STAGE-INPUT-SESSION-AND-RECOVERY-KIND
/// Contract: PairingStageInput::session_form, commit_reveal_form, and recoverable_inputs_kind map all four input variants (and both ConfirmAndWrap bootstrap arms) non-consumingly.
/// Arrange: all five PairingStageInput configurations (BootstrapPrepare, ChallengeEncapsulate, ConfirmAndWrap QR-512, ConfirmAndWrap CommitReveal, VerifyAndUnwrap).
/// Act: evaluate session_form(), commit_reveal_form(), and recoverable_inputs_kind() on each input.
/// Assert: every triple matches the exact PairingSessionFormDescriptor, PairingCommitRevealFormDescriptor, and PairingRecoverableInputsKind.
#[test]
fn stage_input_projects_session_commit_reveal_and_recovery_kind() {
    // Arrange
    let cases = [
        (
            "bootstrap_prepare",
            PairingStageInput::BootstrapPrepare(build_reader_bootstrap_input(Default::default())),
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingRecoverableInputsKind::NoneSupplied,
        ),
        (
            "challenge_encapsulate",
            PairingStageInput::ChallengeEncapsulate(build_root_challenge_input(Default::default())),
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingRecoverableInputsKind::HedgedCoins,
        ),
        (
            "confirm_and_wrap_qr512",
            PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(
                RootWrapSecretsInputOverrides {
                    bootstrap: Some(RootWrapBootstrapInput::Qr512Direct(
                        build_qr512_wrap_bootstrap_input(Default::default()),
                    )),
                    ..Default::default()
                },
            )),
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            PairingRecoverableInputsKind::QrRootWrap,
        ),
        (
            "confirm_and_wrap_commit_reveal",
            PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(Default::default())),
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingRecoverableInputsKind::CommitRevealRootWrap,
        ),
        (
            "verify_and_unwrap",
            PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(
                Default::default(),
            )),
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingRecoverableInputsKind::ReaderUnwrap,
        ),
    ];

    for (case_name, input, expected_session, expected_bootstrap, expected_recovery) in cases {
        // Act
        let actual_session = input.session_form();
        let actual_bootstrap = input.commit_reveal_form();
        let actual_recovery = input.recoverable_inputs_kind();

        // Assert
        assert_eq!(actual_session, expected_session, "{case_name}");
        assert_eq!(actual_bootstrap, expected_bootstrap, "{case_name}");
        assert_eq!(actual_recovery, expected_recovery, "{case_name}");
    }
} // stage_input_projects_session_commit_reveal_and_recovery_kind

/// Covers: IW-05, XA-02, X33, BRANCH-STAGE-INPUT-RECEIVED-FORMS-PROJECTION
/// Contract: PairingStageInput::received_input_forms projects every carried product and wrapper form descriptor into the matching PairingStageInputForms arm with zero payload decoding.
/// Arrange: all five PairingStageInput variants (BootstrapPrepare, ChallengeEncapsulate, ConfirmAndWrap QR-512, ConfirmAndWrap CommitReveal, VerifyAndUnwrap).
/// Act: invoke received_input_forms() on each variant.
/// Assert: every returned PairingStageInputForms equals the exact expected slot-form bundle.
#[test]
fn stage_input_projects_exact_received_input_forms_across_all_arms() {
    // Arrange
    let suite = PairingKemSuite::PureMlKem1024;
    let salt_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let ephemeral_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let bootstrap_input =
        PairingStageInput::BootstrapPrepare(build_reader_bootstrap_input(Default::default()));
    let challenge_input =
        PairingStageInput::ChallengeEncapsulate(build_root_challenge_input(Default::default()));
    let qr_wrap_input = PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(
        RootWrapSecretsInputOverrides {
            bootstrap: Some(RootWrapBootstrapInput::Qr512Direct(
                build_qr512_wrap_bootstrap_input(Default::default()),
            )),
            ..Default::default()
        },
    ));
    let commit_wrap_input =
        PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(Default::default()));
    let unwrap_input =
        PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(Default::default()));

    // Act
    let bootstrap_forms = bootstrap_input.received_input_forms();
    let challenge_forms = challenge_input.received_input_forms();
    let qr_wrap_forms = qr_wrap_input.received_input_forms();
    let commit_wrap_forms = commit_wrap_input.received_input_forms();
    let unwrap_forms = unwrap_input.received_input_forms();

    // Assert
    assert_eq!(
        bootstrap_forms,
        PairingStageInputForms::BootstrapPrepare(ReaderBootstrapInputForms {
            kem_suite: suite,
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reader_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
    );
    assert_eq!(
        challenge_forms,
        PairingStageInputForms::ChallengeEncapsulate(RootChallengeInputForms {
            kem_suite: suite,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reader_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            root_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            reader_ephemeral_public_key_form: suite.ephemeral_public_key_form(),
            device_binding_pop_form: suite.device_binding_pop_form(),
            root_static_hedge_salt_form: salt_form,
            hedged_wrap_coins_form: suite.hedged_wrap_coins_form(),
        })
    );
    assert_eq!(
        qr_wrap_forms,
        PairingStageInputForms::ConfirmAndWrap(RootWrapSecretsInputForms {
            kem_suite: suite,
            sas_confirmation_form:
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reader_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            root_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            bootstrap: RootWrapBootstrapInputForms::Qr512Direct(Qr512WrapBootstrapForms {
                reader_ephemeral_public_key_form: suite.ephemeral_public_key_form(),
                device_binding_pop_form: suite.device_binding_pop_form(),
                root_static_hedge_salt_form: salt_form,
                hedged_wrap_coins_form: suite.hedged_wrap_coins_form(),
            }),
            local_presence_nonce_form: presence_form,
            recipient_secret_key_forms: BTreeSet::from([
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            ]),
        })
    );
    assert_eq!(
        commit_wrap_forms,
        PairingStageInputForms::ConfirmAndWrap(RootWrapSecretsInputForms {
            kem_suite: suite,
            sas_confirmation_form:
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reader_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            root_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            bootstrap: RootWrapBootstrapInputForms::CommitRevealSession(
                CommitRevealWrapBootstrapForms {
                    pre_established_session_key_form: ephemeral_form,
                    commit_reveal_token_form: ephemeral_form,
                }
            ),
            local_presence_nonce_form: presence_form,
            recipient_secret_key_forms: BTreeSet::from([
                EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            ]),
        })
    );
    assert_eq!(
        unwrap_forms,
        PairingStageInputForms::VerifyAndUnwrap(ReaderUnwrapSecretsInputForms {
            kem_suite: suite,
            commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            sas_confirmation_form:
                PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            reader_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            root_device_commitment_form:
                HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            ephemeral_decapsulation_key_form: suite.ephemeral_secret_key_form(),
            decapsulation_session_guard_form: ephemeral_form,
            local_presence_nonce_form: presence_form,
            pairwise_sync_envelope_form: suite.pairwise_sync_envelope_form(),
        })
    );
} // stage_input_projects_exact_received_input_forms_across_all_arms

/// Covers: IW-05, BRANCH-RECOVER-BOOTSTRAP-NONE-SUPPLIED
/// Contract: into_recoverable_single_use_inputs on BootstrapPrepare returns PairingRecoverableSingleUseInputs::NoneSupplied.
/// Arrange: a PairingStageInput::BootstrapPrepare fixture.
/// Act: consume via into_recoverable_single_use_inputs().
/// Assert: result equals PairingRecoverableSingleUseInputs::NoneSupplied.
#[test]
fn recover_bootstrap_prepare_returns_none_supplied() {
    // Arrange
    let input =
        PairingStageInput::BootstrapPrepare(build_reader_bootstrap_input(Default::default()));

    // Act
    let recovered = input.into_recoverable_single_use_inputs();

    // Assert
    assert_eq!(recovered, PairingRecoverableSingleUseInputs::NoneSupplied);
} // recover_bootstrap_prepare_returns_none_supplied

/// Covers: IW-05, X33, BRANCH-RECOVER-CHALLENGE-HEDGED-COINS
/// Contract: into_recoverable_single_use_inputs on ChallengeEncapsulate drops root_static_hedge_salt and moves hedged_wrap_coins intact into HedgedCoins.
/// Arrange: a ChallengeEncapsulate input and an independent baseline hedged_wrap_coins product.
/// Act: consume via into_recoverable_single_use_inputs().
/// Assert: returns HedgedCoins carrying the identical hedged_wrap_coins via constant-time equality.
#[test]
fn recover_challenge_encapsulate_moves_hedged_wrap_coins_intact() {
    // Arrange
    let input =
        PairingStageInput::ChallengeEncapsulate(build_root_challenge_input(Default::default()));
    let baseline = build_root_challenge_input(Default::default()).hedged_wrap_coins;

    // Act
    let recovered = input.into_recoverable_single_use_inputs();

    // Assert
    match recovered {
        PairingRecoverableSingleUseInputs::HedgedCoins(payload) => {
            assert!(bool::from(payload.hedged_wrap_coins.ct_eq(&baseline)));
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::QrRootWrap(_)
        | PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_)
        | PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => {
            unreachable!("ChallengeEncapsulate must recover HedgedCoins");
        }
    }
} // recover_challenge_encapsulate_moves_hedged_wrap_coins_intact

/// Covers: IW-05, XA-02, X33, BRANCH-RECOVER-QR-ROOT-WRAP-SINGLE-USE-INPUTS
/// Contract: into_recoverable_single_use_inputs on ConfirmAndWrap(Qr512Direct) moves hedged_wrap_coins and local_presence_nonce intact into QrRootWrap.
/// Arrange: ConfirmAndWrap input carrying Qr512Direct bootstrap plus baseline single-use wrappers.
/// Act: consume via into_recoverable_single_use_inputs().
/// Assert: returns QrRootWrap preserving both hedged_wrap_coins and local_presence_nonce via ct_eq.
#[test]
fn recover_qr_root_wrap_moves_coins_and_presence_nonce_intact() {
    // Arrange
    let input = PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(
        RootWrapSecretsInputOverrides {
            bootstrap: Some(RootWrapBootstrapInput::Qr512Direct(
                build_qr512_wrap_bootstrap_input(Default::default()),
            )),
            ..Default::default()
        },
    ));
    let baseline_coins = build_qr512_wrap_bootstrap_input(Default::default()).hedged_wrap_coins;
    let baseline_nonce = build_root_wrap_secrets_input(Default::default()).local_presence_nonce;

    // Act
    let recovered = input.into_recoverable_single_use_inputs();

    // Assert
    match recovered {
        PairingRecoverableSingleUseInputs::QrRootWrap(payload) => {
            assert!(bool::from(payload.hedged_wrap_coins.ct_eq(&baseline_coins)));
            assert!(bool::from(
                payload.local_presence_nonce.ct_eq(&baseline_nonce)
            ));
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::HedgedCoins(_)
        | PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_)
        | PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => {
            unreachable!("ConfirmAndWrap(Qr512Direct) must recover QrRootWrap");
        }
    }
} // recover_qr_root_wrap_moves_coins_and_presence_nonce_intact

/// Covers: IW-05, XA-02, X33, BRANCH-RECOVER-COMMIT-REVEAL-ROOT-WRAP-SINGLE-USE-INPUTS
/// Contract: into_recoverable_single_use_inputs on ConfirmAndWrap(CommitRevealSession) moves pre_established_session_key, commit_reveal_token, and local_presence_nonce intact into CommitRevealRootWrap.
/// Arrange: ConfirmAndWrap input carrying CommitRevealSession bootstrap plus baseline single-use wrappers.
/// Act: consume via into_recoverable_single_use_inputs().
/// Assert: returns CommitRevealRootWrap preserving all three single-use wrappers via ct_eq.
#[test]
fn recover_commit_reveal_root_wrap_moves_all_three_single_use_wrappers_intact() {
    // Arrange
    let input =
        PairingStageInput::ConfirmAndWrap(build_root_wrap_secrets_input(Default::default()));
    let baseline_wrap = build_root_wrap_secrets_input(Default::default());
    let RootWrapBootstrapInput::CommitRevealSession(baseline_session) = baseline_wrap.bootstrap
    else {
        unreachable!("default RootWrapSecretsInput uses CommitRevealSession");
    };

    // Act
    let recovered = input.into_recoverable_single_use_inputs();

    // Assert
    match recovered {
        PairingRecoverableSingleUseInputs::CommitRevealRootWrap(payload) => {
            assert!(bool::from(
                payload
                    .pre_established_session_key
                    .ct_eq(&baseline_session.pre_established_session_key)
            ));
            assert!(bool::from(
                payload
                    .commit_reveal_token
                    .ct_eq(&baseline_session.commit_reveal_token)
            ));
            assert!(bool::from(
                payload
                    .local_presence_nonce
                    .ct_eq(&baseline_wrap.local_presence_nonce)
            ));
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::HedgedCoins(_)
        | PairingRecoverableSingleUseInputs::QrRootWrap(_)
        | PairingRecoverableSingleUseInputs::ReaderUnwrap(_) => {
            unreachable!("ConfirmAndWrap(CommitRevealSession) must recover CommitRevealRootWrap");
        }
    }
} // recover_commit_reveal_root_wrap_moves_all_three_single_use_wrappers_intact

/// Covers: IW-05, XA-02, BRANCH-RECOVER-READER-UNWRAP-SINGLE-USE-INPUTS
/// Contract: into_recoverable_single_use_inputs on VerifyAndUnwrap moves ephemeral_decapsulation_key and local_presence_nonce intact into ReaderUnwrap.
/// Arrange: VerifyAndUnwrap input plus baseline dk_pair and presence nonce.
/// Act: consume via into_recoverable_single_use_inputs().
/// Assert: returns ReaderUnwrap preserving both ephemeral_decapsulation_key and local_presence_nonce via ct_eq.
#[test]
fn recover_reader_unwrap_moves_dk_pair_and_presence_nonce_intact() {
    // Arrange
    let input =
        PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(Default::default()));
    let baseline = build_reader_unwrap_secrets_input(Default::default());

    // Act
    let recovered = input.into_recoverable_single_use_inputs();

    // Assert
    match recovered {
        PairingRecoverableSingleUseInputs::ReaderUnwrap(payload) => {
            assert!(bool::from(
                payload
                    .ephemeral_decapsulation_key
                    .ct_eq(&baseline.ephemeral_decapsulation_key)
            ));
            assert!(bool::from(
                payload
                    .local_presence_nonce
                    .ct_eq(&baseline.local_presence_nonce)
            ));
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::HedgedCoins(_)
        | PairingRecoverableSingleUseInputs::QrRootWrap(_)
        | PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_) => {
            unreachable!("VerifyAndUnwrap must recover ReaderUnwrap");
        }
    }
} // recover_reader_unwrap_moves_dk_pair_and_presence_nonce_intact

/// Covers: IW-05, XA-02, X33, BRANCH-PAYLOAD-INTO-PRE-EFFECT-REFUSAL-ERROR
/// Contract: PairingStagePayload::into_pre_effect_refusal_error pairs disposition and detail with all unconsumed single-use inputs extracted by move.
/// Arrange: PairingStagePayload carrying VerifyAndUnwrap input, baseline VerifyAndUnwrap single-use inputs, and PairingPayloadRefusalParams for PreEffectFailure + SasTranscriptMismatch.
/// Act: invoke payload.into_pre_effect_refusal_error(refusal_params) and extract recovered single-use inputs by move.
/// Assert: returned PairingStageError equals the whole expected pre-effect error via PartialEq and ct_eq, and extracted ReaderUnwrap inputs match baseline dk_pair and local_presence_nonce via ct_eq.
#[test]
fn payload_into_pre_effect_refusal_error_preserves_disposition_detail_and_single_use_inputs() {
    // Arrange
    let payload = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::VerifyAndUnwrap(
            build_reader_unwrap_secrets_input(Default::default()),
        )),
        ..Default::default()
    });
    let baseline_unwrap = build_reader_unwrap_secrets_input(Default::default());
    let expected_err_unwrap = build_reader_unwrap_secrets_input(Default::default());
    let refusal_detail = PairingPreEffectRefusalDetail::SasTranscriptMismatch {
        sas_form: PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
        commit_reveal_form: PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
        kem_suite: PairingKemSuite::PureMlKem1024,
    };
    let refusal_params =
        build_pairing_payload_refusal_params(PairingPayloadRefusalParamsOverrides {
            disposition: Some(PairingPreEffectDisposition::PreEffectFailure),
            detail: Some(refusal_detail.clone()),
        });
    let expected_err = PairingStageError::from_pre_effect_refusal(PairingPreEffectRefusalParams {
        disposition: PairingPreEffectDisposition::PreEffectFailure,
        detail: refusal_detail,
        recoverable_inputs: PairingRecoverableSingleUseInputs::ReaderUnwrap(ReaderUnwrapRecovery {
            ephemeral_decapsulation_key: expected_err_unwrap.ephemeral_decapsulation_key,
            local_presence_nonce: expected_err_unwrap.local_presence_nonce,
        }),
    });

    // Act
    let err = payload.into_pre_effect_refusal_error(refusal_params);

    // Assert
    assert_eq!(err, expected_err);
    assert!(bool::from(err.ct_eq(&expected_err)));
    let recovered = err.into_recoverable_single_use_inputs();
    match recovered {
        PairingRecoverableSingleUseInputs::ReaderUnwrap(recovered_unwrap) => {
            assert!(bool::from(
                recovered_unwrap
                    .ephemeral_decapsulation_key
                    .ct_eq(&baseline_unwrap.ephemeral_decapsulation_key)
            ));
            assert!(bool::from(
                recovered_unwrap
                    .local_presence_nonce
                    .ct_eq(&baseline_unwrap.local_presence_nonce)
            ));
        }
        PairingRecoverableSingleUseInputs::NoneSupplied
        | PairingRecoverableSingleUseInputs::HedgedCoins(_)
        | PairingRecoverableSingleUseInputs::QrRootWrap(_)
        | PairingRecoverableSingleUseInputs::CommitRevealRootWrap(_) => {
            unreachable!("VerifyAndUnwrap pre-effect refusal must recover ReaderUnwrap");
        }
    }
} // payload_into_pre_effect_refusal_error_preserves_disposition_detail_and_single_use_inputs
