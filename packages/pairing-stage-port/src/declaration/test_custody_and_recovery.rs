//! Unit tests for move-only [`SingleUsePairingDecapsulationKey`], [`SingleUsePairingDecapsulationKeyCommitError`], [`PairingRecoverableSingleUseInputs`], secret-free `Debug`/`Display`, and `ConstantTimeEq` in [`super`].

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParamsOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper, build_single_use_commit_params, build_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_secret_key_product, build_wrap_coins_product,
};
use subtle::ConstantTimeEq;

use super::interface::{
    PAIRING_PRESENCE_NONCE_BYTES, PAIRING_RANDOMNESS_TOKEN_BYTES, PairingKemSuite,
    PairingRecoverableSingleUseInputs, PairingStageDeclarationError,
    SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError,
};
use super::mock::{
    CommitRevealRootWrapRecoveryOverrides, HedgedCoinsRecoveryOverrides,
    QrRootWrapRecoveryOverrides, ReaderUnwrapRecoveryOverrides,
    SingleUsePairingDecapsulationKeyCommitErrorOverrides,
    SingleUsePairingDecapsulationKeyConstructorParamsOverrides,
    build_commit_reveal_root_wrap_recovery, build_hedged_coins_recovery,
    build_qr_root_wrap_recovery, build_reader_unwrap_recovery,
    build_single_use_pairing_decapsulation_key,
    build_single_use_pairing_decapsulation_key_commit_error,
    build_single_use_pairing_decapsulation_key_constructor_params,
};

/// Covers: IW-05, BRANCH-SINGLE-USE-DK-TRY-NEW-KEY-FORM-MISMATCH
/// Contract: SingleUsePairingDecapsulationKey::try_new refuses secret_key whose form disagrees with kem_suite.ephemeral_secret_key_form().
/// Arrange: PureMlKem1024 suite paired with a Hybrid MlKem1024P384PairwiseEphemeral secret_key.
/// Act: call SingleUsePairingDecapsulationKey::try_new.
/// Assert: returns Err(EphemeralDecapsulationKeyFormMismatch { expected_form: MlKem1024PairwiseEphemeral, actual_form: MlKem1024P384PairwiseEphemeral }).
#[test]
fn single_use_dk_try_new_refuses_mismatched_secret_key_form() {
    // Arrange
    let mismatched_key =
        build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
            form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral),
            view: None,
        });
    let params = build_single_use_pairing_decapsulation_key_constructor_params(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            secret_key: Some(mismatched_key),
            ..Default::default()
        },
    );

    // Act
    let result = SingleUsePairingDecapsulationKey::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::EphemeralDecapsulationKeyFormMismatch {
                expected_form: EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                actual_form: EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            }
        )
    );
} // single_use_dk_try_new_refuses_mismatched_secret_key_form

/// Covers: IW-05, BRANCH-SINGLE-USE-DK-TRY-NEW-GUARD-FORM-MISMATCH
/// Contract: SingleUsePairingDecapsulationKey::try_new refuses a session_guard whose form is not 32-byte Unscoped EphemeralPairingSecret.
/// Arrange: valid PureMlKem1024 secret_key paired with a public PresenceConfirmationNonce session_guard.
/// Act: call SingleUsePairingDecapsulationKey::try_new.
/// Assert: returns Err(DecapsulationSessionGuardFormMismatch { expected_form, actual_form }).
#[test]
fn single_use_dk_try_new_refuses_mismatched_session_guard_form() {
    // Arrange
    let wrong_guard_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let wrong_guard = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_guard_form),
        ..Default::default()
    });
    let params = build_single_use_pairing_decapsulation_key_constructor_params(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::PureMlKem1024),
            session_guard: Some(wrong_guard),
            ..Default::default()
        },
    );
    let expected_guard_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

    // Act
    let result = SingleUsePairingDecapsulationKey::try_new(params);

    // Assert
    assert_eq!(
        result,
        Err(
            PairingStageDeclarationError::DecapsulationSessionGuardFormMismatch {
                expected_form: expected_guard_form,
                actual_form: wrong_guard_form,
            }
        )
    );
} // single_use_dk_try_new_refuses_mismatched_session_guard_form

/// Covers: IW-05, BRANCH-SINGLE-USE-DK-TRY-NEW-VALID, BRANCH-SINGLE-USE-DK-CONSUME-SUCCESS
/// Contract: SingleUsePairingDecapsulationKey::try_new admits aligned dk_pair + 32-byte EphemeralPairingSecret guard, and consume_for_unwrap(OutputEmission) releases ConsumedPairingDecapsulationKey once.
/// Arrange: aligned HybridMlKem1024P384 constructor params.
/// Act: construct via try_new, inspect getters, and call consume_for_unwrap(OutputEmission).
/// Assert: getters match HybridMlKem1024P384 and consume_for_unwrap returns Ok(ConsumedPairingDecapsulationKey) with OutputEmission receipt and matching secret_key form.
#[test]
fn single_use_dk_try_new_and_consume_for_unwrap_succeeds_under_output_emission() {
    // Arrange
    let params = build_single_use_pairing_decapsulation_key_constructor_params(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            ..Default::default()
        },
    );
    let expected_guard_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EphemeralPairingSecret {
            declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
        },
    };

    // Act
    let key = SingleUsePairingDecapsulationKey::try_new(params)
        .expect("aligned hybrid dk_pair and guard construct SingleUsePairingDecapsulationKey");
    let suite = key.kem_suite();
    let sk_form = key.secret_key_form_descriptor();
    let guard_form = key.session_guard_form_descriptor();
    let consumed = key
        .consume_for_unwrap(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("OutputEmission consumes SingleUsePairingDecapsulationKey once");

    // Assert
    assert_eq!(suite, PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(
        sk_form,
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
    );
    assert_eq!(guard_form, expected_guard_form);
    assert_eq!(consumed.kem_suite, PairingKemSuite::HybridMlKem1024P384);
    assert_eq!(
        consumed.secret_key.form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral
    );
    assert_eq!(
        consumed.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(consumed.commit_receipt.form_descriptor, expected_guard_form);
} // single_use_dk_try_new_and_consume_for_unwrap_succeeds_under_output_emission

/// Covers: IW-05, BRANCH-SINGLE-USE-DK-CONSUME-WRAPPER-REFUSAL, BRANCH-SINGLE-USE-DK-COMMIT-ERROR-INTO-UNCONSUMED
/// Contract: consume_for_unwrap refuses DurableStoreCustody and HolderAssistedGrantEmission, surfaces SingleUseWrapperError intact via reason() and Error::source(), and returns the intact unconsumed key via into_unconsumed().
/// Arrange: two identical SingleUsePairingDecapsulationKey fixtures, one tested with DurableStoreCustody and one with HolderAssistedGrantEmission.
/// Act: call consume_for_unwrap under each disallowed mode, inspect reason() and source(), and recover via into_unconsumed().
/// Assert: exact SingleUseWrapperError variants match, Error::source downcasts to PairingStageDeclarationError, and recovered keys equal reference fixtures and subsequently consume under OutputEmission.
#[test]
fn single_use_dk_consume_refuses_custody_and_grant_and_recovers_unconsumed_key() {
    // Arrange
    let key_for_custody = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides::default(),
    );
    let reference_key = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides::default(),
    );
    let expected_custody_reason =
        PairingStageDeclarationError::SingleUseWrapper(SingleUseWrapperError::SecretWrapper(
            SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::EphemeralPairingSecret,
            },
        ));
    let expected_grant_reason = PairingStageDeclarationError::SingleUseWrapper(
        SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
            scope: SingleUseScope::Unscoped,
        },
    );

    // Act
    let custody_err = key_for_custody
        .consume_for_unwrap(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::DurableStoreCustody),
            },
        ))
        .expect_err("MemoryOnly dk_pair guard refuses DurableStoreCustody");
    let custody_source = custody_err
        .source()
        .and_then(|err| err.downcast_ref::<PairingStageDeclarationError>())
        .cloned();
    let custody_reason = custody_err.reason().clone();
    let recovered_after_custody = custody_err.into_unconsumed();

    let grant_err = recovered_after_custody
        .consume_for_unwrap(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::HolderAssistedGrantEmission),
            },
        ))
        .expect_err("Unscoped dk_pair guard refuses HolderAssistedGrantEmission");
    let grant_source = grant_err
        .source()
        .and_then(|err| err.downcast_ref::<PairingStageDeclarationError>())
        .cloned();
    let grant_reason = grant_err.reason().clone();
    let recovered_after_grant = grant_err.into_unconsumed();

    // Assert
    assert_eq!(custody_reason, expected_custody_reason);
    assert_eq!(custody_source, Some(expected_custody_reason));
    assert_eq!(grant_reason, expected_grant_reason);
    assert_eq!(grant_source, Some(expected_grant_reason));
    assert_eq!(recovered_after_grant, reference_key);
    let consumed = recovered_after_grant
        .consume_for_unwrap(build_single_use_commit_params(
            SingleUseCommitParamsOverrides {
                mode: Some(SingleUseCommitMode::OutputEmission),
            },
        ))
        .expect("recovered key remains intact and consumable once under OutputEmission");
    assert_eq!(consumed.kem_suite, PairingKemSuite::PureMlKem1024);
} // single_use_dk_consume_refuses_custody_and_grant_and_recovers_unconsumed_key

/// Covers: IW-05, XA-02, BRANCH-SINGLE-USE-CARRIERS-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display on SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError, and every arm of PairingRecoverableSingleUseInputs emit form descriptors and error reasons alone without leaking secret or nonce bytes.
/// Arrange: SingleUsePairingDecapsulationKey with distinctive sentinel secret guard byte 0xA9, commit error wrapping it, and all 5 arms of PairingRecoverableSingleUseInputs using distinctive sentinel nonce byte 0xC7.
/// Act: format each value with {:?} and {}.
/// Assert: every formatted output mentions descriptor/type metadata and contains zero sentinel byte renderings ("169", "a9", "199", "c7").
#[test]
fn single_use_carriers_debug_and_display_emit_metadata_only_without_secret_bytes() {
    // Arrange
    let ephemeral_secret_form = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
    };
    let ephemeral_guard_form = SingleUseFormDescriptor::Unscoped {
        secret_form: ephemeral_secret_form,
    };
    let presence_nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: PAIRING_PRESENCE_NONCE_BYTES,
    };
    let key = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            session_guard: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ephemeral_guard_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_secret_form),
                            secret_bytes: Some(vec![0xA9_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        },
    );
    let commit_err = build_single_use_pairing_decapsulation_key_commit_error(
        SingleUsePairingDecapsulationKeyCommitErrorOverrides {
            unconsumed: Some(build_single_use_pairing_decapsulation_key(
                SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
                    session_guard: Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_guard_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(ephemeral_secret_form),
                                    secret_bytes: Some(vec![
                                        0xA9_u8;
                                        PAIRING_RANDOMNESS_TOKEN_BYTES
                                    ]),
                                },
                            ))),
                        },
                    )),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    );
    let arms = [
        PairingRecoverableSingleUseInputs::NoneSupplied,
        PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
            HedgedCoinsRecoveryOverrides::default(),
        )),
        PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
            QrRootWrapRecoveryOverrides {
                local_presence_nonce: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_nonce_form),
                        material: Some(SingleUseMaterial::Public(vec![
                            0xC7_u8;
                            PAIRING_PRESENCE_NONCE_BYTES
                        ])),
                    },
                )),
                ..Default::default()
            },
        )),
        PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
            build_commit_reveal_root_wrap_recovery(CommitRevealRootWrapRecoveryOverrides {
                pre_established_session_key: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ephemeral_guard_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ephemeral_secret_form),
                                secret_bytes: Some(vec![0xA9_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                            },
                        ))),
                    },
                )),
                commit_reveal_token: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ephemeral_guard_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ephemeral_secret_form),
                                secret_bytes: Some(vec![0xA9_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                            },
                        ))),
                    },
                )),
                local_presence_nonce: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_nonce_form),
                        material: Some(SingleUseMaterial::Public(vec![
                            0xC7_u8;
                            PAIRING_PRESENCE_NONCE_BYTES
                        ])),
                    },
                )),
            }),
        ),
        PairingRecoverableSingleUseInputs::ReaderUnwrap(build_reader_unwrap_recovery(
            ReaderUnwrapRecoveryOverrides {
                ephemeral_decapsulation_key: Some(build_single_use_pairing_decapsulation_key(
                    SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
                        session_guard: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(ephemeral_guard_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(ephemeral_secret_form),
                                        secret_bytes: Some(vec![
                                            0xA9_u8;
                                            PAIRING_RANDOMNESS_TOKEN_BYTES
                                        ]),
                                    },
                                ))),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                local_presence_nonce: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_nonce_form),
                        material: Some(SingleUseMaterial::Public(vec![
                            0xC7_u8;
                            PAIRING_PRESENCE_NONCE_BYTES
                        ])),
                    },
                )),
            },
        )),
    ];

    // Act
    let mut rendered = vec![
        ("SingleUsePairingDecapsulationKey", format!("{key:?}")),
        ("SingleUsePairingDecapsulationKey", format!("{key}")),
        (
            "SingleUsePairingDecapsulationKeyCommitError",
            format!("{commit_err:?}"),
        ),
        ("SingleUsePairingDecapsulationKey", format!("{commit_err}")),
    ];
    for arm in &arms {
        rendered.push(("PairingRecoverableSingleUseInputs", format!("{arm:?}")));
        rendered.push(("PairingRecoverableSingleUseInputs", format!("{arm}")));
    }

    // Assert
    for (expected_metadata, text) in &rendered {
        let lower = text.to_ascii_lowercase();
        assert!(text.contains(expected_metadata));
        assert!(!lower.contains("169"));
        assert!(!lower.contains("a9"));
        assert!(!lower.contains("199"));
        assert!(!lower.contains("c7"));
    }
} // single_use_carriers_debug_and_display_emit_metadata_only_without_secret_bytes

/// Covers: IW-05, XA-02, BRANCH-SINGLE-USE-CARRIERS-TEST-CT-EQ
/// Contract: ConstantTimeEq and PartialEq on SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError, and PairingRecoverableSingleUseInputs return true for identical values and false for differing arms, descriptors, or payload bytes.
/// Arrange: identical pairs and differing pairs across SingleUsePairingDecapsulationKey, SingleUsePairingDecapsulationKeyCommitError, and all 5 PairingRecoverableSingleUseInputs arms.
/// Act: evaluate ct_eq and == on identical and differing pairs.
/// Assert: identical pairs return Choice(1) / true, while differing arm, suite, reason, or byte pairs return Choice(0) / false.
#[test]
fn single_use_carriers_constant_time_equality_discriminates_arms_and_payloads() {
    // Arrange
    let ephemeral_secret_form = SecretFormDescriptor::EphemeralPairingSecret {
        declared_byte_length: PAIRING_RANDOMNESS_TOKEN_BYTES,
    };
    let ephemeral_guard_form = SingleUseFormDescriptor::Unscoped {
        secret_form: ephemeral_secret_form,
    };
    let dk_a1 = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            session_guard: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ephemeral_guard_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_secret_form),
                            secret_bytes: Some(vec![0x31_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        },
    );
    let dk_a2 = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            session_guard: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ephemeral_guard_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_secret_form),
                            secret_bytes: Some(vec![0x31_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        },
    );
    let dk_diff_bytes = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            session_guard: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ephemeral_guard_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_secret_form),
                            secret_bytes: Some(vec![0x32_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        },
    );
    let dk_diff_suite = build_single_use_pairing_decapsulation_key(
        SingleUsePairingDecapsulationKeyConstructorParamsOverrides {
            kem_suite: Some(PairingKemSuite::HybridMlKem1024P384),
            session_guard: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(ephemeral_guard_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ephemeral_secret_form),
                            secret_bytes: Some(vec![0x31_u8; PAIRING_RANDOMNESS_TOKEN_BYTES]),
                        },
                    ))),
                },
            )),
            ..Default::default()
        },
    );

    let err_a1: SingleUsePairingDecapsulationKeyCommitError =
        build_single_use_pairing_decapsulation_key_commit_error(
            SingleUsePairingDecapsulationKeyCommitErrorOverrides::default(),
        );
    let err_a2 = build_single_use_pairing_decapsulation_key_commit_error(
        SingleUsePairingDecapsulationKeyCommitErrorOverrides::default(),
    );
    let err_diff_reason = build_single_use_pairing_decapsulation_key_commit_error(
        SingleUsePairingDecapsulationKeyCommitErrorOverrides {
            reason: Some(PairingStageDeclarationError::ZeroExplicitSessionNonce),
            ..Default::default()
        },
    );

    let rec_none_1 = PairingRecoverableSingleUseInputs::NoneSupplied;
    let rec_none_2 = PairingRecoverableSingleUseInputs::NoneSupplied;
    let rec_coins_1 = PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
        HedgedCoinsRecoveryOverrides::default(),
    ));
    let rec_coins_2 = PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
        HedgedCoinsRecoveryOverrides::default(),
    ));
    let rec_coins_hybrid = PairingRecoverableSingleUseInputs::HedgedCoins(
        build_hedged_coins_recovery(HedgedCoinsRecoveryOverrides {
            hedged_wrap_coins: Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync),
                    view: None,
                },
            )),
        }),
    );
    let rec_qr_1 = PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
        QrRootWrapRecoveryOverrides::default(),
    ));
    let rec_qr_2 = PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
        QrRootWrapRecoveryOverrides::default(),
    ));
    let rec_cr_1 = PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
        build_commit_reveal_root_wrap_recovery(CommitRevealRootWrapRecoveryOverrides::default()),
    );
    let rec_cr_2 = PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
        build_commit_reveal_root_wrap_recovery(CommitRevealRootWrapRecoveryOverrides::default()),
    );
    let rec_unwrap_1 = PairingRecoverableSingleUseInputs::ReaderUnwrap(
        build_reader_unwrap_recovery(ReaderUnwrapRecoveryOverrides::default()),
    );
    let rec_unwrap_2 = PairingRecoverableSingleUseInputs::ReaderUnwrap(
        build_reader_unwrap_recovery(ReaderUnwrapRecoveryOverrides::default()),
    );

    // Act
    let dk_same = bool::from(dk_a1.ct_eq(&dk_a2));
    let dk_diff_b = bool::from(dk_a1.ct_eq(&dk_diff_bytes));
    let dk_diff_s = bool::from(dk_a1.ct_eq(&dk_diff_suite));
    let err_same = bool::from(err_a1.ct_eq(&err_a2));
    let err_diff = bool::from(err_a1.ct_eq(&err_diff_reason));
    let none_same = bool::from(rec_none_1.ct_eq(&rec_none_2));
    let coins_same = bool::from(rec_coins_1.ct_eq(&rec_coins_2));
    let coins_diff = bool::from(rec_coins_1.ct_eq(&rec_coins_hybrid));
    let qr_same = bool::from(rec_qr_1.ct_eq(&rec_qr_2));
    let cr_same = bool::from(rec_cr_1.ct_eq(&rec_cr_2));
    let unwrap_same = bool::from(rec_unwrap_1.ct_eq(&rec_unwrap_2));
    let cross_arm_1 = bool::from(rec_none_1.ct_eq(&rec_coins_1));
    let cross_arm_2 = bool::from(rec_qr_1.ct_eq(&rec_cr_1));
    let cross_arm_3 = bool::from(rec_cr_1.ct_eq(&rec_unwrap_1));

    // Assert
    assert!(dk_same);
    assert_eq!(dk_a1, dk_a2);
    assert!(!dk_diff_b);
    assert_ne!(dk_a1, dk_diff_bytes);
    assert!(!dk_diff_s);
    assert_ne!(dk_a1, dk_diff_suite);

    assert!(err_same);
    assert_eq!(err_a1, err_a2);
    assert!(!err_diff);
    assert_ne!(err_a1, err_diff_reason);

    assert!(none_same);
    assert!(coins_same);
    assert!(!coins_diff);
    assert!(qr_same);
    assert!(cr_same);
    assert!(unwrap_same);
    assert!(!cross_arm_1);
    assert!(!cross_arm_2);
    assert!(!cross_arm_3);
} // single_use_carriers_constant_time_equality_discriminates_arms_and_payloads
