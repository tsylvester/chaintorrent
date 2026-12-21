//! Per-arm and per-slot input form-descriptor validation helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;
use protocol_products::key_commitment::HandshakeKeyCommitmentFormDescriptor;

use crate::declaration::{
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingSessionFormDescriptor,
    PairingStageInputForms, PairingStagePlanParams, ReaderBootstrapInputForms,
    ReaderUnwrapSecretsInputForms, RecipientDeliverySecretForm, RootChallengeInputForms,
    RootWrapBootstrapInputForms, RootWrapSecretsInputForms,
};

use super::interface::{
    EncapsulateKemSlots, IdentityAndReaderCommitmentSlots, InternalAcceptanceCheckReturn,
    PairingStageCompositionRefusal,
};

const fn input_forms_session_form(forms: &PairingStageInputForms) -> PairingSessionFormDescriptor {
    match forms {
        PairingStageInputForms::BootstrapPrepare(_) => {
            PairingSessionFormDescriptor::ReaderBootstrapPrepare
        }
        PairingStageInputForms::ChallengeEncapsulate(_) => {
            PairingSessionFormDescriptor::RootChallengeEncapsulate
        }
        PairingStageInputForms::ConfirmAndWrap(_) => {
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets
        }
        PairingStageInputForms::VerifyAndUnwrap(_) => {
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets
        }
    }
}

const fn wrap_bootstrap_commit_reveal_form(
    bootstrap: &RootWrapBootstrapInputForms,
) -> PairingCommitRevealFormDescriptor {
    match bootstrap {
        RootWrapBootstrapInputForms::Qr512Direct(_) => {
            PairingCommitRevealFormDescriptor::ScannedQr512Commitment
        }
        RootWrapBootstrapInputForms::CommitRevealSession(_) => {
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal
        }
    }
}

fn check_identity_and_reader_commitment(
    actual: IdentityAndReaderCommitmentSlots,
    expected: IdentityAndReaderCommitmentSlots,
) -> InternalAcceptanceCheckReturn {
    if actual.principal_form != expected.principal_form {
        return Err(PairingStageCompositionRefusal::PrincipalSlotFormMismatch {
            slot: PairingInputSlot::PrincipalIdentity,
            expected_form: expected.principal_form,
            actual_form: actual.principal_form,
        });
    }
    if actual.pq_anchor_form != expected.pq_anchor_form {
        return Err(PairingStageCompositionRefusal::PqAnchorSlotFormMismatch {
            slot: PairingInputSlot::IdentityPqAnchor,
            expected_form: expected.pq_anchor_form,
            actual_form: actual.pq_anchor_form,
        });
    }
    if actual.reader_device_commitment_form != expected.reader_device_commitment_form {
        return Err(
            PairingStageCompositionRefusal::DeviceCommitmentFormRefused {
                slot: PairingInputSlot::ReaderDeviceCommitment,
                expected_form: expected.reader_device_commitment_form,
                actual_form: actual.reader_device_commitment_form,
            },
        );
    }
    Ok(())
}

fn check_root_device_commitment(
    actual: HandshakeKeyCommitmentFormDescriptor,
    expected: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual != expected {
        return Err(
            PairingStageCompositionRefusal::DeviceCommitmentFormRefused {
                slot: PairingInputSlot::RootDeviceCommitment,
                expected_form: expected,
                actual_form: actual,
            },
        );
    }
    Ok(())
}

fn check_encapsulate_kem_slots(
    actual: EncapsulateKemSlots,
    expected: EncapsulateKemSlots,
) -> InternalAcceptanceCheckReturn {
    if !actual
        .reader_ephemeral_public_key_form
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
        || actual.reader_ephemeral_public_key_form != expected.reader_ephemeral_public_key_form
    {
        return Err(
            PairingStageCompositionRefusal::EphemeralPublicKeySlotFormMismatch {
                slot: PairingInputSlot::ReaderEphemeralPublicKey,
                expected_form: expected.reader_ephemeral_public_key_form,
                actual_form: actual.reader_ephemeral_public_key_form,
            },
        );
    }
    if !actual
        .device_binding_pop_form
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
        || actual.device_binding_pop_form != expected.device_binding_pop_form
    {
        return Err(
            PairingStageCompositionRefusal::DeviceBindingPopSlotFormMismatch {
                slot: PairingInputSlot::DeviceBindingPop,
                expected_form: expected.device_binding_pop_form,
                actual_form: actual.device_binding_pop_form,
            },
        );
    }
    if !actual
        .hedged_wrap_coins_form
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
        || actual.hedged_wrap_coins_form != expected.hedged_wrap_coins_form
    {
        return Err(
            PairingStageCompositionRefusal::HedgedWrapCoinsSlotFormMismatch {
                slot: PairingInputSlot::HedgedWrapCoins,
                expected_form: expected.hedged_wrap_coins_form,
                actual_form: actual.hedged_wrap_coins_form,
            },
        );
    }
    Ok(())
}

fn check_secret_holder_seed(
    slot: PairingInputSlot,
    actual: SecretFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual.material_kind() == SecretMaterialKind::HolderSeed {
        return Err(PairingStageCompositionRefusal::HolderSeedExportForbidden {
            slot,
            actual_form: actual,
        });
    }
    Ok(())
}

fn check_single_use_holder_seed(
    slot: PairingInputSlot,
    actual: SingleUseFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if let Some(secret_form) = actual.secret_form() {
        check_secret_holder_seed(slot, secret_form)?;
    }
    Ok(())
}

fn check_root_static_hedge_salt(
    actual: SecretFormDescriptor,
    expected: SecretFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual.custody_class() != SecretCustodyClass::MemoryOnly || actual != expected {
        return Err(PairingStageCompositionRefusal::SecretSlotFormRefused {
            slot: PairingInputSlot::RootStaticHedgeSalt,
            expected_form: expected,
            actual_form: actual,
        });
    }
    Ok(())
}

fn check_single_use_slot(
    slot: PairingInputSlot,
    actual: SingleUseFormDescriptor,
    expected: SingleUseFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if actual != expected {
        return Err(PairingStageCompositionRefusal::SingleUseSlotFormRefused {
            slot,
            expected_form: expected,
            actual_form: actual,
        });
    }
    Ok(())
}

fn check_recipient_secrets_bundle(
    actual_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
    expected_forms: BTreeSet<EnvelopeSecretKeyFormDescriptor>,
) -> InternalAcceptanceCheckReturn {
    for &form in &actual_forms {
        if RecipientDeliverySecretForm::try_from_envelope_secret_key_form(form).is_err() {
            return Err(
                PairingStageCompositionRefusal::PairwiseKeyForbiddenInRecipientSecretsBundle {
                    offending_form: form,
                },
            );
        }
    }
    if actual_forms != expected_forms {
        return Err(
            PairingStageCompositionRefusal::RecipientSecretsBundleMismatch {
                expected_forms,
                actual_forms,
            },
        );
    }
    Ok(())
}

fn check_bootstrap_prepare_slots(
    actual: &ReaderBootstrapInputForms,
    expected: &ReaderBootstrapInputForms,
) -> InternalAcceptanceCheckReturn {
    check_identity_and_reader_commitment(
        IdentityAndReaderCommitmentSlots {
            principal_form: actual.principal_form,
            pq_anchor_form: actual.pq_anchor_form,
            reader_device_commitment_form: actual.reader_device_commitment_form,
        },
        IdentityAndReaderCommitmentSlots {
            principal_form: expected.principal_form,
            pq_anchor_form: expected.pq_anchor_form,
            reader_device_commitment_form: expected.reader_device_commitment_form,
        },
    )
}

fn check_challenge_encapsulate_slots(
    actual: &RootChallengeInputForms,
    expected: &RootChallengeInputForms,
) -> InternalAcceptanceCheckReturn {
    check_identity_and_reader_commitment(
        IdentityAndReaderCommitmentSlots {
            principal_form: actual.principal_form,
            pq_anchor_form: actual.pq_anchor_form,
            reader_device_commitment_form: actual.reader_device_commitment_form,
        },
        IdentityAndReaderCommitmentSlots {
            principal_form: expected.principal_form,
            pq_anchor_form: expected.pq_anchor_form,
            reader_device_commitment_form: expected.reader_device_commitment_form,
        },
    )?;
    check_root_device_commitment(
        actual.root_device_commitment_form,
        expected.root_device_commitment_form,
    )?;
    check_encapsulate_kem_slots(
        EncapsulateKemSlots {
            reader_ephemeral_public_key_form: actual.reader_ephemeral_public_key_form,
            device_binding_pop_form: actual.device_binding_pop_form,
            hedged_wrap_coins_form: actual.hedged_wrap_coins_form,
        },
        EncapsulateKemSlots {
            reader_ephemeral_public_key_form: expected.reader_ephemeral_public_key_form,
            device_binding_pop_form: expected.device_binding_pop_form,
            hedged_wrap_coins_form: expected.hedged_wrap_coins_form,
        },
    )?;
    check_secret_holder_seed(
        PairingInputSlot::RootStaticHedgeSalt,
        actual.root_static_hedge_salt_form,
    )?;
    check_root_static_hedge_salt(
        actual.root_static_hedge_salt_form,
        expected.root_static_hedge_salt_form,
    )
}

fn check_confirm_and_wrap_slots(
    plan_params: &PairingStagePlanParams,
    actual: RootWrapSecretsInputForms,
    expected: RootWrapSecretsInputForms,
) -> InternalAcceptanceCheckReturn {
    match (&expected.bootstrap, &actual.bootstrap) {
        (
            RootWrapBootstrapInputForms::Qr512Direct(expected_qr),
            RootWrapBootstrapInputForms::Qr512Direct(actual_qr),
        ) => {
            check_identity_and_reader_commitment(
                IdentityAndReaderCommitmentSlots {
                    principal_form: actual.principal_form,
                    pq_anchor_form: actual.pq_anchor_form,
                    reader_device_commitment_form: actual.reader_device_commitment_form,
                },
                IdentityAndReaderCommitmentSlots {
                    principal_form: expected.principal_form,
                    pq_anchor_form: expected.pq_anchor_form,
                    reader_device_commitment_form: expected.reader_device_commitment_form,
                },
            )?;
            check_root_device_commitment(
                actual.root_device_commitment_form,
                expected.root_device_commitment_form,
            )?;
            check_encapsulate_kem_slots(
                EncapsulateKemSlots {
                    reader_ephemeral_public_key_form: actual_qr.reader_ephemeral_public_key_form,
                    device_binding_pop_form: actual_qr.device_binding_pop_form,
                    hedged_wrap_coins_form: actual_qr.hedged_wrap_coins_form,
                },
                EncapsulateKemSlots {
                    reader_ephemeral_public_key_form: expected_qr.reader_ephemeral_public_key_form,
                    device_binding_pop_form: expected_qr.device_binding_pop_form,
                    hedged_wrap_coins_form: expected_qr.hedged_wrap_coins_form,
                },
            )?;
            check_secret_holder_seed(
                PairingInputSlot::RootStaticHedgeSalt,
                actual_qr.root_static_hedge_salt_form,
            )?;
            check_single_use_holder_seed(
                PairingInputSlot::LocalPresenceNonce,
                actual.local_presence_nonce_form,
            )?;
            check_root_static_hedge_salt(
                actual_qr.root_static_hedge_salt_form,
                expected_qr.root_static_hedge_salt_form,
            )?;
        }
        (
            RootWrapBootstrapInputForms::CommitRevealSession(expected_cr),
            RootWrapBootstrapInputForms::CommitRevealSession(actual_cr),
        ) => {
            check_identity_and_reader_commitment(
                IdentityAndReaderCommitmentSlots {
                    principal_form: actual.principal_form,
                    pq_anchor_form: actual.pq_anchor_form,
                    reader_device_commitment_form: actual.reader_device_commitment_form,
                },
                IdentityAndReaderCommitmentSlots {
                    principal_form: expected.principal_form,
                    pq_anchor_form: expected.pq_anchor_form,
                    reader_device_commitment_form: expected.reader_device_commitment_form,
                },
            )?;
            check_root_device_commitment(
                actual.root_device_commitment_form,
                expected.root_device_commitment_form,
            )?;
            check_single_use_holder_seed(
                PairingInputSlot::PreEstablishedSessionKey,
                actual_cr.pre_established_session_key_form,
            )?;
            check_single_use_holder_seed(
                PairingInputSlot::CommitRevealToken,
                actual_cr.commit_reveal_token_form,
            )?;
            check_single_use_holder_seed(
                PairingInputSlot::LocalPresenceNonce,
                actual.local_presence_nonce_form,
            )?;
            check_single_use_slot(
                PairingInputSlot::PreEstablishedSessionKey,
                actual_cr.pre_established_session_key_form,
                expected_cr.pre_established_session_key_form,
            )?;
            check_single_use_slot(
                PairingInputSlot::CommitRevealToken,
                actual_cr.commit_reveal_token_form,
                expected_cr.commit_reveal_token_form,
            )?;
        }
        (
            RootWrapBootstrapInputForms::Qr512Direct(_),
            RootWrapBootstrapInputForms::CommitRevealSession(_),
        )
        | (
            RootWrapBootstrapInputForms::CommitRevealSession(_),
            RootWrapBootstrapInputForms::Qr512Direct(_),
        ) => {
            return Err(PairingStageCompositionRefusal::WrapBootstrapArmMismatch {
                expected_commit_reveal_form: wrap_bootstrap_commit_reveal_form(&expected.bootstrap),
                actual_commit_reveal_form: wrap_bootstrap_commit_reveal_form(&actual.bootstrap),
            });
        }
    }

    if plan_params.session_form().requires_local_presence_nonce() {
        check_single_use_slot(
            PairingInputSlot::LocalPresenceNonce,
            actual.local_presence_nonce_form,
            plan_params
                .sas_confirmation_form()
                .presence_nonce_form_descriptor(),
        )?;
    }

    check_recipient_secrets_bundle(
        actual.recipient_secret_key_forms,
        expected.recipient_secret_key_forms,
    )
}

fn check_verify_and_unwrap_slots(
    plan_params: &PairingStagePlanParams,
    actual: &ReaderUnwrapSecretsInputForms,
    expected: &ReaderUnwrapSecretsInputForms,
) -> InternalAcceptanceCheckReturn {
    check_identity_and_reader_commitment(
        IdentityAndReaderCommitmentSlots {
            principal_form: actual.principal_form,
            pq_anchor_form: actual.pq_anchor_form,
            reader_device_commitment_form: actual.reader_device_commitment_form,
        },
        IdentityAndReaderCommitmentSlots {
            principal_form: expected.principal_form,
            pq_anchor_form: expected.pq_anchor_form,
            reader_device_commitment_form: expected.reader_device_commitment_form,
        },
    )?;
    check_root_device_commitment(
        actual.root_device_commitment_form,
        expected.root_device_commitment_form,
    )?;
    if !actual
        .ephemeral_decapsulation_key_form
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
        || actual.ephemeral_decapsulation_key_form != expected.ephemeral_decapsulation_key_form
    {
        return Err(
            PairingStageCompositionRefusal::EphemeralDecapsulationKeySlotFormMismatch {
                slot: PairingInputSlot::EphemeralDecapsulationKey,
                expected_form: expected.ephemeral_decapsulation_key_form,
                actual_form: actual.ephemeral_decapsulation_key_form,
            },
        );
    }
    if !actual
        .pairwise_sync_envelope_form
        .envelope_algebra()
        .is_pairwise_device_pairing_algebra()
        || actual.pairwise_sync_envelope_form != expected.pairwise_sync_envelope_form
    {
        return Err(
            PairingStageCompositionRefusal::PairwiseEnvelopeSlotFormMismatch {
                slot: PairingInputSlot::PairwiseSyncEnvelope,
                expected_form: expected.pairwise_sync_envelope_form,
                actual_form: actual.pairwise_sync_envelope_form,
            },
        );
    }
    check_single_use_holder_seed(
        PairingInputSlot::EphemeralDecapsulationKey,
        actual.decapsulation_session_guard_form,
    )?;
    check_single_use_holder_seed(
        PairingInputSlot::LocalPresenceNonce,
        actual.local_presence_nonce_form,
    )?;
    check_single_use_slot(
        PairingInputSlot::EphemeralDecapsulationKey,
        actual.decapsulation_session_guard_form,
        expected.decapsulation_session_guard_form,
    )?;
    if plan_params.session_form().requires_local_presence_nonce() {
        check_single_use_slot(
            PairingInputSlot::LocalPresenceNonce,
            actual.local_presence_nonce_form,
            plan_params
                .sas_confirmation_form()
                .presence_nonce_form_descriptor(),
        )?;
    }
    Ok(())
}

pub(super) fn check_input_forms(
    plan_params: &PairingStagePlanParams,
    actual: PairingStageInputForms,
) -> InternalAcceptanceCheckReturn {
    let expected = plan_params.expected_input_forms();
    match (expected, actual) {
        (
            PairingStageInputForms::BootstrapPrepare(expected_arm),
            PairingStageInputForms::BootstrapPrepare(actual_arm),
        ) => check_bootstrap_prepare_slots(&actual_arm, &expected_arm),
        (
            PairingStageInputForms::ChallengeEncapsulate(expected_arm),
            PairingStageInputForms::ChallengeEncapsulate(actual_arm),
        ) => check_challenge_encapsulate_slots(&actual_arm, &expected_arm),
        (
            PairingStageInputForms::ConfirmAndWrap(expected_arm),
            PairingStageInputForms::ConfirmAndWrap(actual_arm),
        ) => check_confirm_and_wrap_slots(plan_params, actual_arm, expected_arm),
        (
            PairingStageInputForms::VerifyAndUnwrap(expected_arm),
            PairingStageInputForms::VerifyAndUnwrap(actual_arm),
        ) => check_verify_and_unwrap_slots(plan_params, &actual_arm, &expected_arm),
        (
            expected_arm @ PairingStageInputForms::BootstrapPrepare(_),
            actual_arm @ (PairingStageInputForms::ChallengeEncapsulate(_)
            | PairingStageInputForms::ConfirmAndWrap(_)
            | PairingStageInputForms::VerifyAndUnwrap(_)),
        )
        | (
            expected_arm @ PairingStageInputForms::ChallengeEncapsulate(_),
            actual_arm @ (PairingStageInputForms::BootstrapPrepare(_)
            | PairingStageInputForms::ConfirmAndWrap(_)
            | PairingStageInputForms::VerifyAndUnwrap(_)),
        )
        | (
            expected_arm @ PairingStageInputForms::ConfirmAndWrap(_),
            actual_arm @ (PairingStageInputForms::BootstrapPrepare(_)
            | PairingStageInputForms::ChallengeEncapsulate(_)
            | PairingStageInputForms::VerifyAndUnwrap(_)),
        )
        | (
            expected_arm @ PairingStageInputForms::VerifyAndUnwrap(_),
            actual_arm @ (PairingStageInputForms::BootstrapPrepare(_)
            | PairingStageInputForms::ChallengeEncapsulate(_)
            | PairingStageInputForms::ConfirmAndWrap(_)),
        ) => Err(
            PairingStageCompositionRefusal::InputFormsSessionArmMismatch {
                expected_session_form: input_forms_session_form(&expected_arm),
                actual_session_form: input_forms_session_form(&actual_arm),
            },
        ),
    }
}
