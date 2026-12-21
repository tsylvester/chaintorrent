//! Unit tests proving secret-free form-descriptor-only `Debug`/`Display` and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`/`PartialEq` across all move-only and secret-bearing port carriers in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestView,
    build_parameter_set_digest,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyView, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES, MIN_MLWE_SECRET_KEY_BYTES,
    MlKem1024PairwiseSecretKeyViewOverrides, MlKem1024PairwiseWrapCoinsViewOverrides,
    MlweEnvelopeSecretKeyViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_envelope_secret_key_product,
    build_ml_kem_1024_pairwise_secret_key_view, build_ml_kem_1024_pairwise_wrap_coins_view,
    build_mlwe_envelope_secret_key_view, build_wrap_coins_product,
};
use subtle::ConstantTimeEq;

use crate::declaration::{
    PAIRING_COMMITMENT_BYTES, PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES,
    PairingKemSuite, RecipientDeliverySecretForm,
    SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
    SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides,
    build_single_use_pairing_decapsulation_key, build_synced_envelope_secret_slot_key,
};

use super::{
    CommitRevealBootstrapArtifactConstructorParamsOverrides,
    CommitRevealWrapBootstrapInputOverrides, IssuedRootChallengeOutputConstructorParamsOverrides,
    PairingBootstrapCommitmentArtifact, PairingStageInput, PairingStageOutput,
    PairingStagePayloadOverrides, PreparedReaderBootstrapOutputConstructorParamsOverrides,
    Qr512WrapBootstrapInputOverrides, ReaderBootstrapInputOverrides,
    ReaderUnwrapSecretsInputOverrides, RootChallengeInputOverrides, RootWrapBootstrapInput,
    RootWrapSecretsInputOverrides, ScannedQr512BootstrapArtifactConstructorParamsOverrides,
    SyncedReaderSecretsOutputConstructorParamsOverrides, SyncedRecipientSecretEntryOverrides,
    build_commit_reveal_bootstrap_artifact, build_commit_reveal_wrap_bootstrap_input,
    build_issued_root_challenge_output, build_pairing_stage_payload,
    build_prepared_reader_bootstrap_output, build_qr512_wrap_bootstrap_input,
    build_reader_bootstrap_input, build_reader_unwrap_secrets_input, build_root_challenge_input,
    build_root_wrap_secrets_input, build_scanned_qr512_bootstrap_artifact,
    build_synced_reader_secrets_output, build_synced_recipient_secret_entry,
    build_wrapped_secrets_output,
};

const SECRET_MARKER_32: &str = "SECRET_MARKER_32_BYTES_LEAK_CHK!";
const SECRET_MARKER_64: &str = "SECRET_MARKER_64_BYTES_LEAK_CHECK_SALT_NEVER_PRINT_IN_LOG_OUTPUT";
const NONCE_MARKER_32: &str = "PRESENCE_NONCE_32B_SECRET_MARKER";

fn marker_ephemeral_single_use(
    marker: &str,
) -> boundary_wrappers::single_use_wrapper::SingleUseWrapper {
    let form = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
    };
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(form),
        secret_bytes: Some(marker.as_bytes().to_vec()),
    });
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form: form }),
        material: Some(SingleUseMaterial::Secret(secret)),
    })
}

fn marker_presence_nonce(marker: &str) -> boundary_wrappers::single_use_wrapper::SingleUseWrapper {
    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
        }),
        material: Some(SingleUseMaterial::Public(marker.as_bytes().to_vec())),
    })
}

fn marker_hedge_salt(marker: &str) -> boundary_wrappers::secret_wrapper::SecretWrapper {
    build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: PAIRING_COMMITMENT_BYTES,
        }),
        secret_bytes: Some(marker.as_bytes().to_vec()),
    })
}

fn marker_wrap_coins(marker: &str) -> protocol_products::envelope_and_pop_forms::WrapCoinsProduct {
    let coin_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        }),
        secret_bytes: Some(marker.as_bytes().to_vec()),
    });
    let view =
        build_ml_kem_1024_pairwise_wrap_coins_view(MlKem1024PairwiseWrapCoinsViewOverrides {
            hedged_mlkem_coin_m: Some(coin_secret),
            ..Default::default()
        });
    build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        view: Some(WrapCoinsView::MlKem1024PairwiseSecretSync(view)),
    })
}

fn marker_synced_entry(marker: &str) -> super::SyncedRecipientSecretEntry {
    let mut secret_bytes = vec![0x41_u8; MIN_MLWE_SECRET_KEY_BYTES];
    secret_bytes[..marker.len()].copy_from_slice(marker.as_bytes());
    let short_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: secret_bytes.len(),
        }),
        secret_bytes: Some(secret_bytes),
    });
    let key_view = build_mlwe_envelope_secret_key_view(MlweEnvelopeSecretKeyViewOverrides {
        short_secret_s_b: Some(short_secret),
        ..Default::default()
    });
    let secret_key =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
            view: Some(EnvelopeSecretKeyView::ModuleLweCat5Recipient(key_view)),
        });
    build_synced_recipient_secret_entry(SyncedRecipientSecretEntryOverrides {
        parameter_set_digest: Some(build_parameter_set_digest(
            ParameterSetDigestConstructorParamsOverrides {
                form_descriptor: None,
                view: Some(ParameterSetDigestView {
                    bytes: [0x6F_u8; PAIRING_COMMITMENT_BYTES],
                }),
            },
        )),
        secret_key: Some(secret_key),
        ..Default::default()
    })
}

fn marker_dk_pair(marker: &str) -> crate::declaration::SingleUsePairingDecapsulationKey {
    let mut dk_bytes = vec![0x51_u8; FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES];
    dk_bytes[..marker.len()].copy_from_slice(marker.as_bytes());
    let dk_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
        }),
        secret_bytes: Some(dk_bytes),
    });
    let sk_view =
        build_ml_kem_1024_pairwise_secret_key_view(MlKem1024PairwiseSecretKeyViewOverrides {
            decapsulation_key_dk: Some(dk_secret),
            ..Default::default()
        });
    let sk =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral),
            view: Some(EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(sk_view)),
        });
    build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            secret_key: Some(sk),
            session_guard: Some(marker_ephemeral_single_use(marker)),
        },
    )
}

fn assert_secret_free(carrier_name: &str, debug_out: &str, display_out: &str) {
    assert!(!debug_out.is_empty(), "{carrier_name} Debug empty");
    assert!(!display_out.is_empty(), "{carrier_name} Display empty");
    for marker in [SECRET_MARKER_32, SECRET_MARKER_64, NONCE_MARKER_32] {
        assert!(
            !debug_out.contains(marker),
            "{carrier_name} Debug leaked marker: {debug_out}"
        );
        assert!(
            !display_out.contains(marker),
            "{carrier_name} Display leaked marker: {display_out}"
        );
    }
}

/// Covers: IW-05, XA-02, X33, BRANCH-PORT-CARRIERS-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across every move-only and secret-bearing port carrier format closed form descriptors and public metadata alone without leaking raw secret, dk_pair, coin m, r_R, or presence-nonce bytes.
/// Arrange: every move-only and secret-bearing port carrier populated with recognizable ASCII secret/nonce markers.
/// Act: format each carrier via std::fmt::Debug and std::fmt::Display.
/// Assert: every formatted output is non-empty and omits SECRET_MARKER_32, SECRET_MARKER_64, and NONCE_MARKER_32.
#[test]
fn port_carriers_debug_and_display_never_leak_secret_or_nonce_bytes() {
    // Arrange
    let commit_artifact = build_commit_reveal_bootstrap_artifact(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            commit_reveal_token_r_r: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            ..Default::default()
        },
    );
    let bootstrap_artifact = PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
        build_commit_reveal_bootstrap_artifact(
            CommitRevealBootstrapArtifactConstructorParamsOverrides {
                commit_reveal_token_r_r: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
                ..Default::default()
            },
        ),
    );
    let entry = marker_synced_entry(SECRET_MARKER_32);
    let slot_key = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some([0x6F_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );

    let reader_bootstrap = build_reader_bootstrap_input(Default::default());
    let root_challenge = build_root_challenge_input(RootChallengeInputOverrides {
        root_static_hedge_salt: Some(marker_hedge_salt(SECRET_MARKER_64)),
        hedged_wrap_coins: Some(marker_wrap_coins(SECRET_MARKER_32)),
        ..Default::default()
    });
    let qr_wrap_bootstrap = build_qr512_wrap_bootstrap_input(Qr512WrapBootstrapInputOverrides {
        root_static_hedge_salt: Some(marker_hedge_salt(SECRET_MARKER_64)),
        hedged_wrap_coins: Some(marker_wrap_coins(SECRET_MARKER_32)),
        ..Default::default()
    });
    let cr_wrap_bootstrap =
        build_commit_reveal_wrap_bootstrap_input(CommitRevealWrapBootstrapInputOverrides {
            pre_established_session_key: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            commit_reveal_token: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            ..Default::default()
        });
    let root_wrap = build_root_wrap_secrets_input(RootWrapSecretsInputOverrides {
        local_presence_nonce: Some(marker_presence_nonce(NONCE_MARKER_32)),
        recipient_secrets_bundle: Some(BTreeMap::from([(slot_key, entry.clone())])),
        bootstrap: Some(RootWrapBootstrapInput::CommitRevealSession(Box::new(
            build_commit_reveal_wrap_bootstrap_input(CommitRevealWrapBootstrapInputOverrides {
                pre_established_session_key: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
                commit_reveal_token: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
                ..Default::default()
            }),
        ))),
        ..Default::default()
    });
    let reader_unwrap = build_reader_unwrap_secrets_input(ReaderUnwrapSecretsInputOverrides {
        ephemeral_decapsulation_key: Some(marker_dk_pair(SECRET_MARKER_32)),
        local_presence_nonce: Some(marker_presence_nonce(NONCE_MARKER_32)),
        ..Default::default()
    });
    let payload = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::VerifyAndUnwrap(
            build_reader_unwrap_secrets_input(ReaderUnwrapSecretsInputOverrides {
                ephemeral_decapsulation_key: Some(marker_dk_pair(SECRET_MARKER_32)),
                local_presence_nonce: Some(marker_presence_nonce(NONCE_MARKER_32)),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let prepared_output = build_prepared_reader_bootstrap_output(
        PreparedReaderBootstrapOutputConstructorParamsOverrides {
            ephemeral_decapsulation_key: Some(marker_dk_pair(SECRET_MARKER_32)),
            bootstrap_artifact: Some(
                PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
                    build_commit_reveal_bootstrap_artifact(
                        CommitRevealBootstrapArtifactConstructorParamsOverrides {
                            commit_reveal_token_r_r: Some(marker_ephemeral_single_use(
                                SECRET_MARKER_32,
                            )),
                            ..Default::default()
                        },
                    ),
                ),
            ),
            ..Default::default()
        },
    );
    let issued_output =
        build_issued_root_challenge_output(IssuedRootChallengeOutputConstructorParamsOverrides {
            pre_established_session_key: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            ..Default::default()
        });
    let synced_output =
        build_synced_reader_secrets_output(SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, entry.clone())])),
            ..Default::default()
        });
    let stage_input_challenge = PairingStageInput::ChallengeEncapsulate(root_challenge);
    let stage_output_synced = PairingStageOutput::SyncedSecrets(synced_output.clone());

    // Act
    let rendered_carriers = [
        (
            "commit_artifact",
            format!("{commit_artifact:?}"),
            format!("{commit_artifact}"),
        ),
        (
            "bootstrap_artifact",
            format!("{bootstrap_artifact:?}"),
            format!("{bootstrap_artifact}"),
        ),
        ("entry", format!("{entry:?}"), format!("{entry}")),
        (
            "reader_bootstrap",
            format!("{reader_bootstrap:?}"),
            format!("{reader_bootstrap}"),
        ),
        (
            "qr_wrap_bootstrap",
            format!("{qr_wrap_bootstrap:?}"),
            format!("{qr_wrap_bootstrap}"),
        ),
        (
            "cr_wrap_bootstrap",
            format!("{cr_wrap_bootstrap:?}"),
            format!("{cr_wrap_bootstrap}"),
        ),
        (
            "root_wrap",
            format!("{root_wrap:?}"),
            format!("{root_wrap}"),
        ),
        (
            "reader_unwrap",
            format!("{reader_unwrap:?}"),
            format!("{reader_unwrap}"),
        ),
        (
            "stage_input_challenge",
            format!("{stage_input_challenge:?}"),
            format!("{stage_input_challenge}"),
        ),
        ("payload", format!("{payload:?}"), format!("{payload}")),
        (
            "prepared_output",
            format!("{prepared_output:?}"),
            format!("{prepared_output}"),
        ),
        (
            "issued_output",
            format!("{issued_output:?}"),
            format!("{issued_output}"),
        ),
        (
            "synced_output",
            format!("{synced_output:?}"),
            format!("{synced_output}"),
        ),
        (
            "stage_output_synced",
            format!("{stage_output_synced:?}"),
            format!("{stage_output_synced}"),
        ),
    ];

    // Assert
    for (carrier_name, debug_out, display_out) in &rendered_carriers {
        assert_secret_free(carrier_name, debug_out, display_out);
    }
} // port_carriers_debug_and_display_never_leak_secret_or_nonce_bytes

/// Covers: IW-05, XA-02, X33, BRANCH-PORT-CARRIERS-TEST-CT-EQ
/// Contract: Under test/test-support, ConstantTimeEq and PartialEq on every move-only and secret-bearing port carrier return true for identical instances and false whenever arms, form descriptors, or secret/nonce bytes differ.
/// Arrange: identical pairs and secret-byte/arm-divergent pairs across CommitRevealBootstrapArtifact, PairingBootstrapCommitmentArtifact, SyncedRecipientSecretEntry, PairingStageInput, PairingStagePayload, PreparedReaderBootstrapOutput, IssuedRootChallengeOutput, SyncedReaderSecretsOutput, and PairingStageOutput.
/// Act: evaluate ct_eq and PartialEq::eq across identical and divergent pairs.
/// Assert: identical pairs yield Choice(1) and == true; divergent pairs yield Choice(0) and == false.
#[test]
fn port_carriers_test_ct_eq_and_partial_eq_distinguish_secret_and_arm_changes() {
    // Arrange
    let alt_marker = "DIFF_MARKER_32_BYTES_LEAK_CHECK!";
    let cr_a1 = build_commit_reveal_bootstrap_artifact(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            commit_reveal_token_r_r: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            ..Default::default()
        },
    );
    let cr_a2 = build_commit_reveal_bootstrap_artifact(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            commit_reveal_token_r_r: Some(marker_ephemeral_single_use(SECRET_MARKER_32)),
            ..Default::default()
        },
    );
    let cr_diff = build_commit_reveal_bootstrap_artifact(
        CommitRevealBootstrapArtifactConstructorParamsOverrides {
            commit_reveal_token_r_r: Some(marker_ephemeral_single_use(alt_marker)),
            ..Default::default()
        },
    );

    let boot_qr_a1 = PairingBootstrapCommitmentArtifact::ScannedQr512(
        build_scanned_qr512_bootstrap_artifact(Default::default()),
    );
    let boot_qr_a2 = PairingBootstrapCommitmentArtifact::ScannedQr512(
        build_scanned_qr512_bootstrap_artifact(Default::default()),
    );
    let boot_qr_diff =
        PairingBootstrapCommitmentArtifact::ScannedQr512(build_scanned_qr512_bootstrap_artifact(
            ScannedQr512BootstrapArtifactConstructorParamsOverrides {
                qr_commitment: Some([0x9E_u8; PAIRING_COMMITMENT_BYTES]),
            },
        ));
    let boot_cr_a1 = PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
        build_commit_reveal_bootstrap_artifact(Default::default()),
    );
    let boot_cr_a2 = PairingBootstrapCommitmentArtifact::PreEncapsulationCommitReveal(
        build_commit_reveal_bootstrap_artifact(Default::default()),
    );

    let entry_a1 = marker_synced_entry(SECRET_MARKER_32);
    let entry_a2 = marker_synced_entry(SECRET_MARKER_32);
    let entry_diff = marker_synced_entry(alt_marker);

    let input_a1 =
        PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(Default::default()));
    let input_a2 =
        PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(Default::default()));
    let input_diff = PairingStageInput::VerifyAndUnwrap(build_reader_unwrap_secrets_input(
        ReaderUnwrapSecretsInputOverrides {
            ephemeral_decapsulation_key: Some(marker_dk_pair(alt_marker)),
            ..Default::default()
        },
    ));

    let payload_a1 = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::BootstrapPrepare(
            build_reader_bootstrap_input(ReaderBootstrapInputOverrides::default()),
        )),
        ..Default::default()
    });
    let payload_a2 = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::BootstrapPrepare(
            build_reader_bootstrap_input(ReaderBootstrapInputOverrides::default()),
        )),
        ..Default::default()
    });
    let payload_diff = build_pairing_stage_payload(PairingStagePayloadOverrides {
        input: Some(PairingStageInput::ChallengeEncapsulate(
            build_root_challenge_input(Default::default()),
        )),
        ..Default::default()
    });

    let prepared_a1 = build_prepared_reader_bootstrap_output(Default::default());
    let prepared_a2 = build_prepared_reader_bootstrap_output(Default::default());
    let prepared_diff = build_prepared_reader_bootstrap_output(
        PreparedReaderBootstrapOutputConstructorParamsOverrides {
            ephemeral_decapsulation_key: Some(marker_dk_pair(alt_marker)),
            ..Default::default()
        },
    );

    let issued_a1 = build_issued_root_challenge_output(Default::default());
    let issued_a2 = build_issued_root_challenge_output(Default::default());
    let issued_diff =
        build_issued_root_challenge_output(IssuedRootChallengeOutputConstructorParamsOverrides {
            pre_established_session_key: Some(marker_ephemeral_single_use(alt_marker)),
            ..Default::default()
        });

    let slot_key = build_synced_envelope_secret_slot_key(
        SyncedEnvelopeSecretSlotKeyConstructorParamsOverrides {
            secret_form: Some(RecipientDeliverySecretForm::ModuleLweCat5),
            parameter_set_digest_bytes: Some([0x6F_u8; PAIRING_COMMITMENT_BYTES]),
        },
    );
    let synced_a1 =
        build_synced_reader_secrets_output(SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, entry_a1.clone())])),
            ..Default::default()
        });
    let synced_a2 =
        build_synced_reader_secrets_output(SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, entry_a2.clone())])),
            ..Default::default()
        });
    let synced_diff =
        build_synced_reader_secrets_output(SyncedReaderSecretsOutputConstructorParamsOverrides {
            synced_recipient_secrets: Some(BTreeMap::from([(slot_key, entry_diff.clone())])),
            ..Default::default()
        });

    let out_a1 =
        PairingStageOutput::WrappedSecrets(build_wrapped_secrets_output(Default::default()));
    let out_a2 =
        PairingStageOutput::WrappedSecrets(build_wrapped_secrets_output(Default::default()));
    let out_diff = PairingStageOutput::SyncedSecrets(synced_a1.clone());

    // Act
    let equality_outcomes = [
        (
            "commit_reveal_artifact",
            bool::from(cr_a1.ct_eq(&cr_a2)),
            cr_a1 == cr_a2,
            bool::from(cr_a1.ct_eq(&cr_diff)),
            cr_a1 == cr_diff,
        ),
        (
            "bootstrap_commitment_artifact_qr",
            bool::from(boot_qr_a1.ct_eq(&boot_qr_a2)),
            boot_qr_a1 == boot_qr_a2,
            bool::from(boot_qr_a1.ct_eq(&boot_qr_diff)),
            boot_qr_a1 == boot_qr_diff,
        ),
        (
            "bootstrap_commitment_artifact_arms",
            bool::from(boot_cr_a1.ct_eq(&boot_cr_a2)),
            boot_cr_a1 == boot_cr_a2,
            bool::from(boot_cr_a1.ct_eq(&boot_qr_a1)),
            boot_cr_a1 == boot_qr_a1,
        ),
        (
            "synced_recipient_secret_entry",
            bool::from(entry_a1.ct_eq(&entry_a2)),
            entry_a1 == entry_a2,
            bool::from(entry_a1.ct_eq(&entry_diff)),
            entry_a1 == entry_diff,
        ),
        (
            "pairing_stage_input",
            bool::from(input_a1.ct_eq(&input_a2)),
            input_a1 == input_a2,
            bool::from(input_a1.ct_eq(&input_diff)),
            input_a1 == input_diff,
        ),
        (
            "pairing_stage_payload",
            bool::from(payload_a1.ct_eq(&payload_a2)),
            payload_a1 == payload_a2,
            bool::from(payload_a1.ct_eq(&payload_diff)),
            payload_a1 == payload_diff,
        ),
        (
            "prepared_reader_bootstrap_output",
            bool::from(prepared_a1.ct_eq(&prepared_a2)),
            prepared_a1 == prepared_a2,
            bool::from(prepared_a1.ct_eq(&prepared_diff)),
            prepared_a1 == prepared_diff,
        ),
        (
            "issued_root_challenge_output",
            bool::from(issued_a1.ct_eq(&issued_a2)),
            issued_a1 == issued_a2,
            bool::from(issued_a1.ct_eq(&issued_diff)),
            issued_a1 == issued_diff,
        ),
        (
            "synced_reader_secrets_output",
            bool::from(synced_a1.ct_eq(&synced_a2)),
            synced_a1 == synced_a2,
            bool::from(synced_a1.ct_eq(&synced_diff)),
            synced_a1 == synced_diff,
        ),
        (
            "pairing_stage_output",
            bool::from(out_a1.ct_eq(&out_a2)),
            out_a1 == out_a2,
            bool::from(out_a1.ct_eq(&out_diff)),
            out_a1 == out_diff,
        ),
    ];

    // Assert
    for (carrier_name, same_ct, same_eq, diff_ct, diff_eq) in equality_outcomes {
        assert!(same_ct, "{carrier_name} identical ct_eq");
        assert!(same_eq, "{carrier_name} identical PartialEq");
        assert!(!diff_ct, "{carrier_name} divergent ct_eq");
        assert!(!diff_eq, "{carrier_name} divergent PartialEq");
    }
} // port_carriers_test_ct_eq_and_partial_eq_distinguish_secret_and_arm_changes
