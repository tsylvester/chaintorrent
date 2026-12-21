//! Unit tests for holder-seed non-export, ephemeral secret/single-use slots, `XA-02` local-presence nonces, synced recipient-secret bundles, and accepted output-form computation in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    CommitRevealWrapBootstrapFormsOverrides, PAIRING_COMMITMENT_BYTES,
    PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingCommitRevealFormDescriptor, PairingInputSlot, PairingKemSuite, PairingOutputSlot,
    PairingSasConfirmationFormDescriptor, PairingSessionFormDescriptor, PairingStageInputForms,
    PairingStageOutputForms, PairingStagePlanParamsConstructorParamsOverrides,
    Qr512WrapBootstrapFormsOverrides, ReaderUnwrapSecretsInputFormsOverrides,
    RecipientDeliverySecretForm, RootChallengeInputFormsOverrides, RootWrapBootstrapInputForms,
    RootWrapSecretsInputFormsOverrides, build_commit_reveal_wrap_bootstrap_forms,
    build_pairing_stage_plan_params, build_qr512_wrap_bootstrap_forms,
    build_reader_unwrap_secrets_input_forms, build_root_challenge_input_forms,
    build_root_wrap_secrets_input_forms,
};

use super::{
    PairingStageAcceptanceDepsOverrides, PairingStageAcceptanceParamsOverrides,
    PairingStageAcceptancePayloadOverrides, PairingStageCompositionRefusal,
    admit_pairing_stage_composition, build_pairing_stage_acceptance_deps,
    build_pairing_stage_acceptance_params, build_pairing_stage_acceptance_payload,
};

/// Covers: IW-05, BRANCH-HOLDER-SEED-EXPORT-REFUSED
/// Contract: any SecretFormDescriptor or secret-backed SingleUseFormDescriptor slot carrying SecretMaterialKind::HolderSeed is refused with HolderSeedExportForbidden in PairingInputSlot declaration order ahead of general secret/single-use checks.
/// Arrange: HolderSeed placed in RootStaticHedgeSalt (ChallengeEncapsulate and ConfirmAndWrap::Qr512Direct), PreEstablishedSessionKey, CommitRevealToken, EphemeralDecapsulationKey session guard, and LocalPresenceNonce.
/// Act: invoke admit_pairing_stage_composition for each HolderSeed injection.
/// Assert: each returns Err(HolderSeedExportForbidden { slot, actual_form }) naming the exact offending slot.
#[test]
fn holder_seed_export_is_forbidden_across_every_secret_and_single_use_slot() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let holder_seed_64 = SecretFormDescriptor::HolderSeed {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let holder_seed_32 = SecretFormDescriptor::HolderSeed {
        declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
    };
    let single_use_holder_seed = SingleUseFormDescriptor::Unscoped {
        secret_form: holder_seed_32,
    };

    let challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            ..Default::default()
        });
    let wrap_qr_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(PairingCommitRevealFormDescriptor::ScannedQr512Commitment),
            ..Default::default()
        });
    let wrap_cr_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        });
    let unwrap_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets),
            ..Default::default()
        });

    let cases = [
        (
            challenge_plan,
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides {
                    root_static_hedge_salt_form: Some(holder_seed_64),
                    ..Default::default()
                },
            )),
            PairingInputSlot::RootStaticHedgeSalt,
            holder_seed_64,
        ),
        (
            wrap_qr_plan,
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::Qr512Direct(
                        build_qr512_wrap_bootstrap_forms(Qr512WrapBootstrapFormsOverrides {
                            root_static_hedge_salt_form: Some(holder_seed_64),
                            ..Default::default()
                        }),
                    )),
                    ..Default::default()
                },
            )),
            PairingInputSlot::RootStaticHedgeSalt,
            holder_seed_64,
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::CommitRevealSession(
                        build_commit_reveal_wrap_bootstrap_forms(
                            CommitRevealWrapBootstrapFormsOverrides {
                                pre_established_session_key_form: Some(single_use_holder_seed),
                                commit_reveal_token_form: Some(single_use_holder_seed),
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingInputSlot::PreEstablishedSessionKey,
            holder_seed_32,
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::CommitRevealSession(
                        build_commit_reveal_wrap_bootstrap_forms(
                            CommitRevealWrapBootstrapFormsOverrides {
                                commit_reveal_token_form: Some(single_use_holder_seed),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingInputSlot::CommitRevealToken,
            holder_seed_32,
        ),
        (
            wrap_cr_plan,
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    local_presence_nonce_form: Some(single_use_holder_seed),
                    ..Default::default()
                },
            )),
            PairingInputSlot::LocalPresenceNonce,
            holder_seed_32,
        ),
        (
            unwrap_plan,
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides {
                    decapsulation_session_guard_form: Some(single_use_holder_seed),
                    ..Default::default()
                },
            )),
            PairingInputSlot::EphemeralDecapsulationKey,
            holder_seed_32,
        ),
    ];

    for (plan_params, input_forms, expected_slot, expected_secret_form) in cases {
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
        assert_eq!(
            result,
            Err(PairingStageCompositionRefusal::HolderSeedExportForbidden {
                slot: expected_slot,
                actual_form: expected_secret_form,
            })
        );
    }
} // holder_seed_export_is_forbidden_across_every_secret_and_single_use_slot

/// Covers: IC-05, IW-05, XA-02, X33, BRANCH-EPHEMERAL-SECRET-OR-SINGLE-USE-SLOT-REFUSED, BRANCH-LOCAL-PRESENCE-NONCE-FORM-REFUSED, BRANCH-RECIPIENT-SECRETS-BUNDLE-REFUSED
/// Contract: non-HolderSeed secret/single-use slot mismatches, invalid XA-02 LocalPresenceNonce descriptors, pairwise dk_pair keys in RecipientSecretsBundle, and RecipientSecretsBundle set mismatches are refused with exact variants.
/// Arrange: invalid RootStaticHedgeSalt, invalid PreEstablishedSessionKey/CommitRevealToken/EphemeralDecapsulationKey guard, invalid LocalPresenceNonce on ConfirmAndWrap and VerifyAndUnwrap, pairwise dk_pair in RecipientSecretsBundle, and mismatched RecipientSecretsBundle.
/// Act: invoke admit_pairing_stage_composition for each slot defect.
/// Assert: returns SecretSlotFormRefused, SingleUseSlotFormRefused, PairwiseKeyForbiddenInRecipientSecretsBundle (lowest-ordered pairwise key), and RecipientSecretsBundleMismatch.
#[test]
fn ephemeral_secret_single_use_presence_nonce_and_recipient_bundle_slots_refuse_invalid_forms() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let expected_salt = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let wrong_salt = SecretFormDescriptor::WrappingKey {
        declared_byte_length: PAIRING_COMMITMENT_BYTES,
    };
    let expected_ephemeral_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let wrong_scoped_su = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };
    let expected_nonce = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let wrong_nonce = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };

    let challenge_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootChallengeEncapsulate),
            ..Default::default()
        });
    let wrap_cr_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::RootConfirmAndWrapSecrets),
            commit_reveal_form: Some(
                PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            ),
            ..Default::default()
        });
    let unwrap_plan =
        build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
            session_form: Some(PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets),
            ..Default::default()
        });

    let cases = [
        (
            challenge_plan,
            PairingStageInputForms::ChallengeEncapsulate(build_root_challenge_input_forms(
                RootChallengeInputFormsOverrides {
                    root_static_hedge_salt_form: Some(wrong_salt),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SecretSlotFormRefused {
                slot: PairingInputSlot::RootStaticHedgeSalt,
                expected_form: expected_salt,
                actual_form: wrong_salt,
            },
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::CommitRevealSession(
                        build_commit_reveal_wrap_bootstrap_forms(
                            CommitRevealWrapBootstrapFormsOverrides {
                                pre_established_session_key_form: Some(wrong_scoped_su),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::PreEstablishedSessionKey,
                expected_form: expected_ephemeral_su,
                actual_form: wrong_scoped_su,
            },
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    bootstrap: Some(RootWrapBootstrapInputForms::CommitRevealSession(
                        build_commit_reveal_wrap_bootstrap_forms(
                            CommitRevealWrapBootstrapFormsOverrides {
                                commit_reveal_token_form: Some(wrong_nonce),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::CommitRevealToken,
                expected_form: expected_ephemeral_su,
                actual_form: wrong_nonce,
            },
        ),
        (
            unwrap_plan.clone(),
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides {
                    decapsulation_session_guard_form: Some(wrong_scoped_su),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::EphemeralDecapsulationKey,
                expected_form: expected_ephemeral_su,
                actual_form: wrong_scoped_su,
            },
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    local_presence_nonce_form: Some(wrong_nonce),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::LocalPresenceNonce,
                expected_form: expected_nonce,
                actual_form: wrong_nonce,
            },
        ),
        (
            unwrap_plan,
            PairingStageInputForms::VerifyAndUnwrap(build_reader_unwrap_secrets_input_forms(
                ReaderUnwrapSecretsInputFormsOverrides {
                    local_presence_nonce_form: Some(expected_ephemeral_su),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::SingleUseSlotFormRefused {
                slot: PairingInputSlot::LocalPresenceNonce,
                expected_form: expected_nonce,
                actual_form: expected_ephemeral_su,
            },
        ),
        (
            wrap_cr_plan.clone(),
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    recipient_secret_key_forms: Some(BTreeSet::from([
                        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
                        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    ])),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::PairwiseKeyForbiddenInRecipientSecretsBundle {
                offending_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
        ),
        (
            wrap_cr_plan,
            PairingStageInputForms::ConfirmAndWrap(build_root_wrap_secrets_input_forms(
                RootWrapSecretsInputFormsOverrides {
                    recipient_secret_key_forms: Some(BTreeSet::from([
                        EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                    ])),
                    ..Default::default()
                },
            )),
            PairingStageCompositionRefusal::RecipientSecretsBundleMismatch {
                expected_forms: BTreeSet::from([
                    EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                ]),
                actual_forms: BTreeSet::from([
                    EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
                ]),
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
} // ephemeral_secret_single_use_presence_nonce_and_recipient_bundle_slots_refuse_invalid_forms

/// Covers: IC-05, IW-05, XA-02, X33, BRANCH-ACCEPT-COMPUTED-OUTPUT-FORMS
/// Contract: valid acceptance invocations across all 4 PairingSessionFormDescriptor transforms (including both Qr512Direct and CommitRevealSession ConfirmAndWrap modes) and both PairingKemSuite values (0x0042 and 0x0051) return their expected PairingStageOutputForms arm, KEM suite, and input-slot inheritance count.
/// Arrange: valid plans and aligned expected_input_forms covering ReaderBootstrapPrepare, RootChallengeEncapsulate, RootConfirmAndWrapSecrets (Qr512 and CommitThenReveal), and ReaderVerifyAndUnwrapSecrets across PureMlKem1024 and HybridMlKem1024P384 paired with independent expected PairingOutputSlot and inheritance edge counts.
/// Act: invoke admit_pairing_stage_composition for each valid configuration.
/// Assert: every call returns Ok matching the expected PairingOutputSlot arm, PairingKemSuite, exact inheritance edge count, and plan_params.computed_output_forms().
#[test]
fn valid_invocations_across_all_session_transforms_and_kem_suites_return_computed_output_forms() {
    // Arrange
    let deps = build_pairing_stage_acceptance_deps(PairingStageAcceptanceDepsOverrides);
    let configs = [
        (
            PairingKemSuite::PureMlKem1024,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            PairingSessionFormDescriptor::ReaderBootstrapPrepare,
            SuiteChainFormsIdentifier::ChainPq,
            RecipientDeliverySecretForm::ModuleLweCat5,
            PairingOutputSlot::PreparedReaderBootstrap,
            3_usize,
        ),
        (
            PairingKemSuite::HybridMlKem1024P384,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            PairingSessionFormDescriptor::RootChallengeEncapsulate,
            SuiteChainFormsIdentifier::Evm,
            RecipientDeliverySecretForm::ElGamalBls12_381,
            PairingOutputSlot::IssuedRootChallenge,
            8_usize,
        ),
        (
            PairingKemSuite::PureMlKem1024,
            PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            SuiteChainFormsIdentifier::ChainPq,
            RecipientDeliverySecretForm::AlternativeDDual,
            PairingOutputSlot::WrappedSecretSyncEnvelope,
            10_usize,
        ),
        (
            PairingKemSuite::HybridMlKem1024P384,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            PairingSessionFormDescriptor::RootConfirmAndWrapSecrets,
            SuiteChainFormsIdentifier::ChainPq,
            RecipientDeliverySecretForm::ModuleLweCat3,
            PairingOutputSlot::WrappedSecretSyncEnvelope,
            8_usize,
        ),
        (
            PairingKemSuite::PureMlKem1024,
            PairingCommitRevealFormDescriptor::ScannedQr512Commitment,
            PairingSasConfirmationFormDescriptor::QrOutOfBandPresence,
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            SuiteChainFormsIdentifier::Evm,
            RecipientDeliverySecretForm::ElGamalBn254,
            PairingOutputSlot::SyncedReaderSecrets,
            7_usize,
        ),
        (
            PairingKemSuite::HybridMlKem1024P384,
            PairingCommitRevealFormDescriptor::PreEncapsulationCommitThenReveal,
            PairingSasConfirmationFormDescriptor::TranscriptSasInteractiveApproval,
            PairingSessionFormDescriptor::ReaderVerifyAndUnwrapSecrets,
            SuiteChainFormsIdentifier::ChainPq,
            RecipientDeliverySecretForm::ModuleLweCat5,
            PairingOutputSlot::SyncedReaderSecrets,
            7_usize,
        ),
    ];

    for (
        kem_suite,
        commit_reveal_form,
        sas_confirmation_form,
        session_form,
        chain_forms,
        secret_form,
        expected_output_slot,
        expected_inheritance_len,
    ) in configs
    {
        let plan_params =
            build_pairing_stage_plan_params(PairingStagePlanParamsConstructorParamsOverrides {
                kem_suite: Some(kem_suite),
                commit_reveal_form: Some(commit_reveal_form),
                sas_confirmation_form: Some(sas_confirmation_form),
                session_form: Some(session_form),
                chain_forms: Some(chain_forms),
                synced_recipient_secret_forms: Some(BTreeSet::from([secret_form])),
                ..Default::default()
            });
        let expected_outputs = plan_params.computed_output_forms();
        let payload =
            build_pairing_stage_acceptance_payload(PairingStageAcceptancePayloadOverrides {
                input_forms: Some(plan_params.expected_input_forms()),
                ..Default::default()
            });
        let params = build_pairing_stage_acceptance_params(PairingStageAcceptanceParamsOverrides {
            plan_params: Some(plan_params),
            ..Default::default()
        });

        // Act
        let result = admit_pairing_stage_composition(&deps, params, payload);

        // Assert
        assert_eq!(result, Ok(expected_outputs));
        if let Ok(ref output_forms) = result {
            let (actual_slot, actual_suite, actual_inheritance) = match output_forms {
                PairingStageOutputForms::PreparedBootstrap(forms) => (
                    PairingOutputSlot::PreparedReaderBootstrap,
                    forms.kem_suite,
                    &forms.inheritance,
                ),
                PairingStageOutputForms::IssuedChallenge(forms) => (
                    PairingOutputSlot::IssuedRootChallenge,
                    forms.kem_suite,
                    &forms.inheritance,
                ),
                PairingStageOutputForms::WrappedSecrets(forms) => (
                    PairingOutputSlot::WrappedSecretSyncEnvelope,
                    forms.kem_suite,
                    &forms.inheritance,
                ),
                PairingStageOutputForms::SyncedSecrets(forms) => (
                    PairingOutputSlot::SyncedReaderSecrets,
                    forms.kem_suite,
                    &forms.inheritance,
                ),
            };
            assert_eq!(actual_slot, expected_output_slot);
            assert_eq!(actual_suite, kem_suite);
            assert_eq!(actual_inheritance.len(), expected_inheritance_len);
            assert!(
                actual_inheritance
                    .iter()
                    .all(|edge| edge.output_slot == expected_output_slot)
            );
        }
    }
} // valid_invocations_across_all_session_transforms_and_kem_suites_return_computed_output_forms
