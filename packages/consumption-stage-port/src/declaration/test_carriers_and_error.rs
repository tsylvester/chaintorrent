//! Unit tests for `DecryptedPlaintextOutput`, move-only single-use decrypt carriers, `IntervalZeroizationOutput`, form-descriptor-only `Debug`/`Display`, `ConsumptionDeclarationError` `Display`/`Error::source`, and `Send + Sync + 'static` bounds in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES, BN254_ENCAPSULATED_KEY_ENCODED_BYTES,
    BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES, EncapsulatedKeyFormDescriptor,
    EncapsulatedKeyViewOverrides, PIECE_GROUP_KEY_ENCODED_BYTES,
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_encapsulated_key_view,
    build_single_use_encapsulated_key_product, build_single_use_piece_group_key_product,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::deployment_identity::{DeploymentIdentityError, SettlementTierIdentifier};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, PlaintextRootDisclosureMode,
    build_ct_merkle_512_root, build_merkle_root, build_merkle_verified_slice_product,
};

use super::interface::{
    ConsumptionDeclarationDomain, ConsumptionDeclarationError, ConsumptionDecryptSingleUseInputs,
    ConsumptionInputSlot, ConsumptionStageInput, ConsumptionStageOutput, ConsumptionStagePayload,
    DecryptedPlaintextOutput, EvaluateIntervalZeroizationInput, IntervalZeroizationAction,
    IntervalZeroizationOutput, MemoryOnlySingleUseDecryptSecret,
    MemoryOnlySingleUseDecryptSecretError, UnwrapAndDecryptGroupInput,
};
use super::mock::{
    ConsumptionStagePayloadOverrides, EvaluateIntervalZeroizationInputOverrides,
    MemoryOnlySingleUseDecryptSecretErrorOverrides,
    MemoryOnlySingleUseDecryptSecretParamsOverrides,
    UnverifiedAbsentPlaintextSliceConstructorParamsOverrides, UnwrapAndDecryptGroupInputOverrides,
    build_consumption_stage_payload, build_evaluate_interval_zeroization_input,
    build_memory_only_single_use_decrypt_secret, build_memory_only_single_use_decrypt_secret_error,
    build_memory_only_single_use_decrypt_secret_params, build_unverified_absent_plaintext_slice,
    build_unwrap_and_decrypt_group_input,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: EC-07, BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-VERIFIED-PUBLIC, BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-VERIFIED-KEYED, BRANCH-DECRYPTED-PLAINTEXT-OUTPUT-UNVERIFIED-ABSENT
/// Contract: DecryptedPlaintextOutput projects disclosure_mode, is_merkle_verified, is_cas_committable, plaintext_root, and verified_slice exhaustively across Public, Keyed, and Absent variants.
/// Arrange: VerifiedPublic, VerifiedKeyed, and UnverifiedAbsent DecryptedPlaintextOutput instances.
/// Act: invoke all five accessor methods on each variant.
/// Assert: Public is verified and CAS-committable with CtMerkle512 root and slice; Keyed is verified and non-CAS-committable with root and slice; Absent is unverified, non-CAS-committable, and yields None for root and slice.
#[test]
fn decrypted_plaintext_output_projects_option_c1_properties() {
    // Arrange
    let ct_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let public_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            view: None,
        });
    let keyed_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: None,
    });
    let keyed_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::PlaintextKeyed {
                scheme_id: CommitmentSchemeId::Blake3Bao1k,
                codec_kind: MerkleCodecKind::EvmAbi,
            }),
            view: None,
        });
    let absent_slice = build_unverified_absent_plaintext_slice(
        UnverifiedAbsentPlaintextSliceConstructorParamsOverrides::default(),
    );
    let verified_public = DecryptedPlaintextOutput::VerifiedPublic {
        plaintext_root: ct_root,
        plaintext_slice: public_slice.clone(),
    };
    let verified_keyed = DecryptedPlaintextOutput::VerifiedKeyed {
        plaintext_root: keyed_root,
        plaintext_slice: keyed_slice.clone(),
    };
    let unverified_absent = DecryptedPlaintextOutput::UnverifiedAbsent {
        plaintext_slice: absent_slice,
    };

    // Act
    let pub_props = (
        verified_public.disclosure_mode(),
        verified_public.is_merkle_verified(),
        verified_public.is_cas_committable(),
        verified_public.plaintext_root(),
        verified_public.verified_slice().cloned(),
    );
    let key_props = (
        verified_keyed.disclosure_mode(),
        verified_keyed.is_merkle_verified(),
        verified_keyed.is_cas_committable(),
        verified_keyed.plaintext_root(),
        verified_keyed.verified_slice().cloned(),
    );
    let abs_props = (
        unverified_absent.disclosure_mode(),
        unverified_absent.is_merkle_verified(),
        unverified_absent.is_cas_committable(),
        unverified_absent.plaintext_root(),
        unverified_absent.verified_slice().cloned(),
    );

    // Assert
    assert_eq!(
        pub_props,
        (
            PlaintextRootDisclosureMode::Public,
            true,
            true,
            Some(ct_root.into_merkle_root()),
            Some(public_slice),
        )
    );
    assert_eq!(
        key_props,
        (
            PlaintextRootDisclosureMode::Keyed,
            true,
            false,
            Some(keyed_root),
            Some(keyed_slice),
        )
    );
    assert_eq!(
        abs_props,
        (
            PlaintextRootDisclosureMode::Absent,
            false,
            false,
            None,
            None
        )
    );
} // decrypted_plaintext_output_projects_option_c1_properties

/// Covers: CR-07, EC-08, BRANCH-MEMORY-ONLY-SINGLE-USE-REFUSED, BRANCH-MEMORY-ONLY-SINGLE-USE-VALID, BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-INTO-UNCONSUMED, BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-DIAGNOSTIC, BRANCH-MEMORY-ONLY-SINGLE-USE-ERROR-SOURCE
/// Contract: MemoryOnlySingleUseDecryptSecret admits MemoryOnly PieceGroupKey and DerivedKeyMaterial, refuses public/custody/non-decrypt wrappers while returning them unconsumed, renders secret-free diagnostics, and exposes reason via Error::source.
/// Arrange: valid PieceGroupKey and DerivedKeyMaterial wrappers plus refused PublicUnscoped, CustodyProtected, and MemoryOnly VerificationSecret wrappers carrying recognizable secret sentinel bytes.
/// Act: invoke MemoryOnlySingleUseDecryptSecret::try_new, into_inner, reason, Error::source, Debug/Display formatting, and into_unconsumed.
/// Assert: valid wrappers succeed and preserve form_descriptor; refused wrappers return exact NonMemoryOnlySingleUseFormRefused, omit sentinel text from Debug/Display, expose downcast Some(reason) from source(), and move out the intact unconsumed wrapper equal by constant-time equality.
#[test]
fn memory_only_single_use_decrypt_secret_admits_refuses_and_recovers_secret_free() {
    // Arrange
    let sentinel = *b"SENTINEL_SECRET_BYTES_32_CHARS!!";
    let derived_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: sentinel.len(),
        },
    };
    let derived_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(derived_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: sentinel.len(),
                }),
                secret_bytes: Some(sentinel.to_vec()),
            },
        ))),
    });
    let custody_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::RecipientEnvelopeSecret {
            declared_byte_length: sentinel.len(),
        },
    };
    let custody_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(custody_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                    declared_byte_length: sentinel.len(),
                }),
                secret_bytes: Some(sentinel.to_vec()),
            },
        ))),
    });
    let expected_custody_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(custody_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::RecipientEnvelopeSecret {
                        declared_byte_length: sentinel.len(),
                    }),
                    secret_bytes: Some(sentinel.to_vec()),
                },
            ))),
        });
    let verification_secret_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: sentinel.len(),
        },
    };
    let verification_secret_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(verification_secret_form),
            material: None,
        });
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let expected_public_form = public_wrapper.form_descriptor();
    let public_err = build_memory_only_single_use_decrypt_secret_error(
        MemoryOnlySingleUseDecryptSecretErrorOverrides {
            rejected_wrapper: Some(public_wrapper),
        },
    );

    // Act
    let piece_group_secret = build_memory_only_single_use_decrypt_secret(
        MemoryOnlySingleUseDecryptSecretParamsOverrides::default(),
    );
    let piece_group_form = piece_group_secret.form_descriptor();
    let piece_group_inner = piece_group_secret.into_inner();
    let derived_secret = MemoryOnlySingleUseDecryptSecret::try_new(
        build_memory_only_single_use_decrypt_secret_params(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(derived_wrapper),
            },
        ),
    )
    .expect("MemoryOnly DerivedKeyMaterial is admitted");
    let derived_debug = format!("{derived_secret:?}");
    let derived_display = format!("{derived_secret}");
    let custody_err = MemoryOnlySingleUseDecryptSecret::try_new(
        build_memory_only_single_use_decrypt_secret_params(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(custody_wrapper),
            },
        ),
    )
    .expect_err("CustodyProtected wrapper is refused");
    let custody_debug = format!("{custody_err:?}");
    let custody_display = format!("{custody_err}");
    let custody_source = custody_err
        .source()
        .and_then(|src| src.downcast_ref::<ConsumptionDeclarationError>())
        .cloned();
    let custody_reason = custody_err.reason().clone();
    let recovered_custody = custody_err.into_unconsumed();
    let ver_secret_err = MemoryOnlySingleUseDecryptSecret::try_new(
        build_memory_only_single_use_decrypt_secret_params(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(verification_secret_wrapper),
            },
        ),
    )
    .expect_err("VerificationSecret is not a decrypt input kind");

    // Assert
    let expected_custody_reason = ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
        actual_form: custody_form,
    };
    assert_eq!(piece_group_inner.form_descriptor(), piece_group_form);
    assert_eq!(derived_secret.form_descriptor(), derived_form);
    assert!(!derived_debug.contains("SENTINEL_SECRET_BYTES"));
    assert!(!derived_display.contains("SENTINEL_SECRET_BYTES"));
    assert!(!custody_debug.contains("SENTINEL_SECRET_BYTES"));
    assert!(!custody_display.contains("SENTINEL_SECRET_BYTES"));
    assert_eq!(custody_source, Some(expected_custody_reason.clone()));
    assert_eq!(custody_reason, expected_custody_reason);
    assert_eq!(recovered_custody, expected_custody_wrapper);
    assert_eq!(
        ver_secret_err.reason(),
        &ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
            actual_form: verification_secret_form,
        }
    );
    assert_eq!(
        public_err.reason(),
        &ConsumptionDeclarationError::NonMemoryOnlySingleUseFormRefused {
            actual_form: expected_public_form,
        }
    );
} // memory_only_single_use_decrypt_secret_admits_refuses_and_recovers_secret_free

/// Covers: CR-07, EC-04, EC-08, BRANCH-SINGLE-USE-INPUTS-FORM-DESCRIPTOR-ONLY, BRANCH-INTERVAL-ZEROIZATION-OUTPUT-ACTION
/// Contract: ConsumptionDecryptSingleUseInputs projects exact SingleUseFormDescriptor across EncapsulatedKey (C12/BLS/BN), PieceGroupKey, and RawMemoryOnlySecret; every move-only carrier/input/output/payload renders form-descriptor-only Debug/Display; IntervalZeroizationOutput::action maps every arm exhaustively.
/// Arrange: all three ConsumptionDecryptSingleUseInputs variants (covering 64B, BLS12-381, and BN254 encapsulated keys), move-only inputs/payload carrying recognizable secret sentinel bytes, and all four IntervalZeroizationOutput variants.
/// Act: query form_descriptor(), format Debug and Display across all move-only types, and invoke IntervalZeroizationOutput::action().
/// Assert: every form_descriptor matches its declared byte length and identity scope, Debug/Display omit secret sentinel bytes, and all four zeroization outputs map to their exact IntervalZeroizationAction.
#[test]
fn single_use_carriers_render_form_descriptors_and_zeroization_output_maps_action() {
    // Arrange
    assert_send_sync_static::<MemoryOnlySingleUseDecryptSecret>();
    assert_send_sync_static::<MemoryOnlySingleUseDecryptSecretError>();
    assert_send_sync_static::<ConsumptionDecryptSingleUseInputs>();
    assert_send_sync_static::<UnwrapAndDecryptGroupInput>();
    assert_send_sync_static::<EvaluateIntervalZeroizationInput>();
    assert_send_sync_static::<ConsumptionStageInput>();
    assert_send_sync_static::<ConsumptionStagePayload>();
    assert_send_sync_static::<IntervalZeroizationOutput>();
    assert_send_sync_static::<ConsumptionStageOutput>();
    assert_send_sync_static::<ConsumptionDeclarationError>();

    let sentinel_prefix = *b"CARRIER_SECRET_SENTINEL_32BYTES!";
    let mut sentinel_bytes = vec![0x5A_u8; PIECE_GROUP_KEY_ENCODED_BYTES];
    sentinel_bytes[..sentinel_prefix.len()].copy_from_slice(&sentinel_prefix);
    let sentinel_form = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };
    let enc_c12 = ConsumptionDecryptSingleUseInputs::EncapsulatedKey(
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::C12MpCat5Asset),
                    ..Default::default()
                })),
            },
        ),
    );
    let enc_bls = ConsumptionDecryptSingleUseInputs::EncapsulatedKey(
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(
                    EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                ),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Entitlement,
                    ),
                    ..Default::default()
                })),
            },
        ),
    );
    let enc_bn = ConsumptionDecryptSingleUseInputs::EncapsulatedKey(
        build_single_use_encapsulated_key_product(
            SingleUseEncapsulatedKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                view: Some(build_encapsulated_key_view(EncapsulatedKeyViewOverrides {
                    form_descriptor: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset),
                    ..Default::default()
                })),
            },
        ),
    );
    let pgk =
        ConsumptionDecryptSingleUseInputs::PieceGroupKey(build_single_use_piece_group_key_product(
            SingleUsePieceGroupKeyProductConstructorParamsOverrides::default(),
        ));
    let raw_sentinel_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(sentinel_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
                    }),
                    secret_bytes: Some(sentinel_bytes.clone()),
                },
            ))),
        });
    let raw = ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
        build_memory_only_single_use_decrypt_secret(
            MemoryOnlySingleUseDecryptSecretParamsOverrides {
                wrapper: Some(raw_sentinel_wrapper),
            },
        ),
    );
    let params = build_memory_only_single_use_decrypt_secret_params(
        MemoryOnlySingleUseDecryptSecretParamsOverrides {
            wrapper: Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(sentinel_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
                            }),
                            secret_bytes: Some(sentinel_bytes.clone()),
                        },
                    ))),
                },
            )),
        },
    );
    let unwrap_input = build_unwrap_and_decrypt_group_input(UnwrapAndDecryptGroupInputOverrides {
        single_use_decrypt_inputs: Some(vec![
            ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                build_memory_only_single_use_decrypt_secret(
                    MemoryOnlySingleUseDecryptSecretParamsOverrides {
                        wrapper: Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(sentinel_form),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::PieceGroupKey {
                                                declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(sentinel_bytes.clone()),
                                    },
                                ))),
                            },
                        )),
                    },
                ),
            ),
        ]),
        ..Default::default()
    });
    let zeroize_input =
        build_evaluate_interval_zeroization_input(EvaluateIntervalZeroizationInputOverrides {
            live_single_use_inputs: Some(vec![
                ConsumptionDecryptSingleUseInputs::RawMemoryOnlySecret(
                    build_memory_only_single_use_decrypt_secret(
                        MemoryOnlySingleUseDecryptSecretParamsOverrides {
                            wrapper: Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(sentinel_form),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::PieceGroupKey {
                                                        declared_byte_length:
                                                            PIECE_GROUP_KEY_ENCODED_BYTES,
                                                    },
                                                ),
                                                secret_bytes: Some(sentinel_bytes),
                                            },
                                        ),
                                    )),
                                },
                            )),
                        },
                    ),
                ),
            ]),
            ..Default::default()
        });
    let payload = build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
        input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
            Box::new(unwrap_input),
        )),
        ..Default::default()
    });
    let outputs = [
        (
            IntervalZeroizationOutput::Continued {
                retained_single_use_inputs: vec![enc_c12],
            },
            IntervalZeroizationAction::ContinueAttempts,
        ),
        (
            IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs: vec![pgk],
            },
            IntervalZeroizationAction::StopNewAttemptsRetainDecryptState,
        ),
        (
            IntervalZeroizationOutput::DestroyedAtHardTier,
            IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody,
        ),
        (
            IntervalZeroizationOutput::PurgedForRevokedDevice,
            IntervalZeroizationAction::PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
        ),
    ];

    let stage_out =
        ConsumptionStageOutput::IntervalZeroization(IntervalZeroizationOutput::DestroyedAtHardTier);

    // Act
    let bls_form = enc_bls.form_descriptor();
    let bn_form = enc_bn.form_descriptor();
    let raw_form = raw.form_descriptor();
    let rendered = [
        format!("{params:?}"),
        format!("{params}"),
        format!("{raw:?}"),
        format!("{raw}"),
        format!("{enc_bls:?}"),
        format!("{enc_bls}"),
        format!("{zeroize_input:?}"),
        format!("{zeroize_input}"),
        format!("{payload:?}"),
        format!("{payload}"),
        format!("{stage_out:?}"),
        format!("{stage_out}"),
    ];

    // Assert
    assert_eq!(
        bls_form,
        IdentityScope::Entitlement.to_single_use_form_descriptor(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BLS12_381_ENCAPSULATED_KEY_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(
        bn_form,
        IdentityScope::Asset.to_single_use_form_descriptor(
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: BN254_ENCAPSULATED_KEY_ENCODED_BYTES,
            }
        )
    );
    assert_eq!(raw_form, sentinel_form);
    for text in rendered {
        assert!(!text.is_empty());
        assert!(!text.contains("CARRIER_SECRET_SENTINEL"));
    }
    for (output, expected_action) in outputs {
        assert_eq!(output.action(), expected_action);
        let debug_str = format!("{output:?}");
        let display_str = format!("{output}");
        assert!(!debug_str.is_empty());
        assert!(!display_str.is_empty());
        assert!(!debug_str.contains("CARRIER_SECRET_SENTINEL"));
        assert!(!display_str.contains("CARRIER_SECRET_SENTINEL"));
        match output {
            IntervalZeroizationOutput::Continued {
                retained_single_use_inputs,
            } => {
                assert_eq!(
                    retained_single_use_inputs[0].form_descriptor(),
                    IdentityScope::Asset.to_single_use_form_descriptor(
                        SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: BYTES64_ENCAPSULATED_KEY_ENCODED_BYTES,
                        }
                    )
                );
            }
            IntervalZeroizationOutput::StoppedNewAttempts {
                retained_single_use_inputs,
            } => {
                assert_eq!(
                    retained_single_use_inputs[0].form_descriptor(),
                    sentinel_form
                );
            }
            IntervalZeroizationOutput::DestroyedAtHardTier
            | IntervalZeroizationOutput::PurgedForRevokedDevice => {}
        }
    }
} // single_use_carriers_render_form_descriptors_and_zeroization_output_maps_action

/// Covers: CR-07, BRANCH-ERROR-DISPLAY-DELEGATED, BRANCH-ERROR-DISPLAY-DIRECT-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATED, BRANCH-ERROR-SOURCE-DIRECT
/// Contract: ConsumptionDeclarationError formats delegated DeploymentIdentity errors and all direct validation variants secret-free, returning Some(inner) from Error::source on DeploymentIdentity and None on direct variants.
/// Arrange: a delegated DeploymentIdentity error and representative direct validation variants covering identifiers, bounds, custody, forms, declarations, and arithmetic.
/// Act: format Display and query std::error::Error::source() on each error.
/// Assert: delegated Display matches inner Display and source() returns Some(inner); direct variants format non-empty secret-free messages and source() returns None.
#[test]
fn consumption_declaration_error_display_and_source_behave_secret_free() {
    // Arrange
    let inner = DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
        attempted_tier: SettlementTierIdentifier::Included,
    };
    let delegated = ConsumptionDeclarationError::DeploymentIdentity(inner.clone());
    let direct_variants = [
        ConsumptionDeclarationError::UnknownIdentifierName {
            domain: ConsumptionDeclarationDomain::Member,
            unrecognized_name: "bogus".to_owned(),
        },
        ConsumptionDeclarationError::ZeroSettlementReferenceOrdinal,
        ConsumptionDeclarationError::AllZeroSettlementReferenceDigest,
        ConsumptionDeclarationError::HolderIdentityEqualsEntitlementContract,
        ConsumptionDeclarationError::EmptyDeclarationSet {
            slot: ConsumptionInputSlot::HashCard,
        },
        ConsumptionDeclarationError::EmptyDeclarationMetadata,
        ConsumptionDeclarationError::ArithmeticOverflow,
    ];

    // Act
    let delegated_display = format!("{delegated}");
    let inner_display = format!("{inner}");
    let delegated_source = delegated
        .source()
        .and_then(|src| src.downcast_ref::<DeploymentIdentityError>())
        .cloned();

    // Assert
    assert_eq!(delegated_display, inner_display);
    assert_eq!(delegated_source, Some(inner));
    for err in direct_variants {
        assert!(!format!("{err}").is_empty());
        assert!(err.source().is_none());
    }
} // consumption_declaration_error_display_and_source_behave_secret_free
