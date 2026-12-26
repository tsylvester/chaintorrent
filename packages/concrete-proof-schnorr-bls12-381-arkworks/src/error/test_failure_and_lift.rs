//! Unit tests for [`SchnorrBls12_381ArkworksFailure`] recovery custody, outer equality, secret-free diagnostics, and [`lift_schnorr_bls12_381_arkworks_error`] family lifting.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use proof_port::declaration::{
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use proof_port::error::{
    DeliveryProofDisposition, DeliveryProofError, DeliveryProofErrorConstructorParams,
    DeliveryProofErrorContext, DeliveryProofErrorContextOverrides, DeliveryProofFailureEnvelope,
    DeliveryProofPreEffectDisposition, DeliveryProofUnconsumedInputDescriptors,
    DeliveryProofUnconsumedInputsOverrides, build_delivery_proof_error_context,
    build_delivery_proof_unconsumed_inputs,
};
use protocol_products::credential_forms::{
    PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
    ReissueWitnessProductConstructorParamsOverrides, build_reissue_witness_product,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::envelope_and_pop_forms::{
    ElGamalWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_elgamal_wrap_coins_view,
    build_wrap_coins_product,
};

use super::{
    LiftSchnorrBls12_381ArkworksErrorDepsOverrides,
    LiftSchnorrBls12_381ArkworksErrorParamsOverrides,
    LiftSchnorrBls12_381ArkworksErrorPayloadOverrides, SchnorrBls12_381ArkworksError,
    SchnorrBls12_381ArkworksFailure, SchnorrBls12_381ArkworksFailureOverrides,
    SchnorrBls12_381ArkworksFailureParamsOverrides, SchnorrBls12_381ArkworksFailurePartsOverrides,
    SchnorrBls12_381ArkworksSlotRefusalKind, SchnorrBls12_381ArkworksVerificationStage,
    build_lift_schnorr_bls12_381_arkworks_error_deps,
    build_lift_schnorr_bls12_381_arkworks_error_params,
    build_lift_schnorr_bls12_381_arkworks_error_payload, build_schnorr_bls12_381_arkworks_failure,
    build_schnorr_bls12_381_arkworks_failure_params,
    build_schnorr_bls12_381_arkworks_failure_parts, lift_schnorr_bls12_381_arkworks_error,
};

/// Covers: CD-01, CD-02, CR-09, BRANCH-FAILURE-NEW-AND-INSPECT-WITH-RECOVERY
/// Contract: SchnorrBls12_381ArkworksFailure::new preserves populated single-use ReissueWitnessProduct and WrapCoinsProduct inputs by move, exposes non-consuming inspection, unconditional outer PartialEq across Failure/FailureParams/FailureParts, secret-free Debug/Display, and by-move extraction via into_unconsumed_inputs and into_parts.
/// Arrange: populated DeliveryProofUnconsumedInputs carrying a BonehBoyenBls12_381Asset ReissueWitnessProduct and a BonehBoyenBls12_381AssetElGamal WrapCoinsProduct containing ASCII secret canary "FAILURE_RECOVERY_CANARY_BYTES32!", paired with a SlotEncoding error via owning builders.
/// Act: inspect error(), pre_effect_disposition(), disposition(), has_unconsumed_inputs(), unconsumed_input_descriptors(), PartialEq, Debug, and Display; then extract via into_unconsumed_inputs() and into_parts().
/// Assert: metadata and outer equality match across Failure/FailureParams/FailureParts, Debug and Display omit the secret canary, and extracted single-use products match by constant-time equality and commit cleanly.
#[test]
fn failure_new_inspects_and_recovers_populated_single_use_inputs_by_move() {
    // Arrange
    let canary = "FAILURE_RECOVERY_CANARY_BYTES32!";
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: PAIRING_SCALAR_BYTES,
    };
    let witness_form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint;
    let coins_form = WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal;
    let wrap_coins_with_canary =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(coins_form),
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(canary.as_bytes().to_vec()),
                        },
                    )),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let expected_wrap_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(coins_form),
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(canary.as_bytes().to_vec()),
                        },
                    )),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        });
    let witness = build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
        form_descriptor: Some(witness_form),
        view: None,
    });
    let unconsumed_a =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(witness)),
            credential: Some(None),
            wrap_coins: Some(Some(wrap_coins_with_canary)),
            single_use_wrapper: Some(None),
        });
    let unconsumed_b =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(coins_form),
                    view: None,
                },
            ))),
            single_use_wrapper: Some(None),
        });
    let params_a = build_schnorr_bls12_381_arkworks_failure_params(
        SchnorrBls12_381ArkworksFailureParamsOverrides {
            error: Some(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::NonCanonicalGroupElement,
            }),
            unconsumed_inputs: Some(unconsumed_a),
        },
    );
    let params_b = build_schnorr_bls12_381_arkworks_failure_params(
        SchnorrBls12_381ArkworksFailureParamsOverrides {
            error: Some(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::NonCanonicalGroupElement,
            }),
            unconsumed_inputs: Some(unconsumed_b),
        },
    );
    let parts_expected = build_schnorr_bls12_381_arkworks_failure_parts(
        SchnorrBls12_381ArkworksFailurePartsOverrides {
            error: Some(SchnorrBls12_381ArkworksError::SlotEncoding {
                operation: DeliveryProofOperationKind::ProveMint,
                slot: DeliveryProofInputSlot::SingleUseWrapCoins,
                reason: SchnorrBls12_381ArkworksSlotRefusalKind::NonCanonicalGroupElement,
            }),
            unconsumed_inputs: Some(build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    witness: Some(Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(witness_form),
                            view: None,
                        },
                    ))),
                    credential: Some(None),
                    wrap_coins: Some(Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    ))),
                    single_use_wrapper: Some(None),
                },
            )),
        },
    );

    // Act
    let params_eq = params_a == params_b;
    let failure_a = SchnorrBls12_381ArkworksFailure::new(params_a);
    let failure_b = SchnorrBls12_381ArkworksFailure::new(params_b);
    let failure_eq = failure_a == failure_b;
    let debug_text = format!("{failure_a:?}");
    let display_text = failure_a.to_string();
    let descriptors = failure_a.unconsumed_input_descriptors();
    let has_inputs = failure_a.has_unconsumed_inputs();
    let pre_effect = failure_a.pre_effect_disposition();
    let disposition = failure_a.disposition();
    let recovered_inputs = failure_a.into_unconsumed_inputs();
    let parts_actual = failure_b.into_parts();

    // Assert
    assert!(params_eq);
    assert!(failure_eq);
    assert!(has_inputs);
    assert_eq!(pre_effect, DeliveryProofPreEffectDisposition::ValueRefusal);
    assert_eq!(disposition, DeliveryProofDisposition::ValueRefusal);
    assert_eq!(
        descriptors,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: Some(witness_form),
            credential_form: None,
            wrap_coins_form: Some(coins_form),
            single_use_wrapper_form: None,
        }
    );
    assert!(!debug_text.contains(canary));
    assert!(!display_text.contains(canary));
    assert_eq!(recovered_inputs.wrap_coins, Some(expected_wrap_coins));
    assert!(recovered_inputs.witness.is_some());
    assert_eq!(parts_actual, parts_expected);
    assert_eq!(
        parts_actual.error,
        SchnorrBls12_381ArkworksError::SlotEncoding {
            operation: DeliveryProofOperationKind::ProveMint,
            slot: DeliveryProofInputSlot::SingleUseWrapCoins,
            reason: SchnorrBls12_381ArkworksSlotRefusalKind::NonCanonicalGroupElement,
        }
    );
    if let Some(coins) = recovered_inputs.wrap_coins {
        let commit_mode = coins
            .commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::OutputEmission,
            })
            .map(|receipt| receipt.commit_mode);
        assert_eq!(commit_mode, Ok(SingleUseCommitMode::OutputEmission));
    }
} // failure_new_inspects_and_recovers_populated_single_use_inputs_by_move

/// Covers: CD-01, CD-02, CR-09, BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS
/// Contract: SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs binds DeliveryProofUnconsumedInputs::none() beside error with has_unconsumed_inputs() == false and all descriptors None.
/// Arrange: a stateless Verify VerificationFailed error.
/// Act: construct SchnorrBls12_381ArkworksFailure via without_unconsumed_inputs() and inspect error(), has_unconsumed_inputs(), unconsumed_input_descriptors(), and into_unconsumed_inputs().
/// Assert: error() matches VerificationFailed, has_unconsumed_inputs() is false, all four descriptors are None, and into_unconsumed_inputs().is_empty() is true.
#[test]
fn failure_without_unconsumed_inputs_binds_empty_recovery_bundle() {
    // Arrange
    let err = SchnorrBls12_381ArkworksError::VerificationFailed {
        stage: SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation,
    };

    // Act
    let failure = SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs(err);
    let has_inputs = failure.has_unconsumed_inputs();
    let descriptors = failure.unconsumed_input_descriptors();
    let error_matches = failure.error()
        == &SchnorrBls12_381ArkworksError::VerificationFailed {
            stage: SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation,
        };
    let recovered = failure.into_unconsumed_inputs();

    // Assert
    assert!(error_matches);
    assert!(!has_inputs);
    assert_eq!(
        descriptors,
        DeliveryProofUnconsumedInputDescriptors {
            witness_form: None,
            credential_form: None,
            wrap_coins_form: None,
            single_use_wrapper_form: None,
        }
    );
    assert!(recovered.is_empty());
} // failure_without_unconsumed_inputs_binds_empty_recovery_bundle

/// Covers: CD-01, CD-02, CR-09, BRANCH-LIFT-VALUE-REFUSAL-WITH-RECOVERY
/// Contract: lift_schnorr_bls12_381_arkworks_error lifts a ValueRefusal failure into DeliveryProofError, unconditionally normalizing context.member_identifier to Some(SchnorrBls12_381Arkworks) while preserving operation/purpose/verifier_form, nested opaque-source recovery, and moved single-use inputs.
/// Arrange: a ValueRefusal failure wrapping an inner HashingError (with nested HashingSyntheticMemberError(DigestBytes64, 515)) and populated ReissueWitnessProduct/WrapCoinsProduct inputs, plus a context whose member_identifier is initially Lnp22VeCat5.
/// Act: invoke lift_schnorr_bls12_381_arkworks_error(), compare whole-error equality against expected DeliveryProofError, downcast SchnorrBls12_381ArkworksError and nested HashingSyntheticMemberError, and extract unconsumed inputs by move.
/// Assert: whole lifted DeliveryProofError equals expected ValueRefusal with normalized member_identifier SchnorrBls12_381Arkworks, downcast recovers the intact member error and nested HashingSyntheticMemberError(515), and extracted unconsumed inputs match by constant-time equality.
#[test]
fn lift_value_refusal_normalizes_member_id_and_preserves_nested_source_and_recovery() {
    // Arrange
    let witness_form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint;
    let coins_form = WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal;
    let nested_hashing =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(515),
        });
    let unconsumed =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(coins_form),
                    view: None,
                },
            ))),
            single_use_wrapper: Some(None),
        });
    let expected_unconsumed =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(coins_form),
                    view: None,
                },
            ))),
            single_use_wrapper: Some(None),
        });
    let failure =
        build_schnorr_bls12_381_arkworks_failure(SchnorrBls12_381ArkworksFailureOverrides {
            error: Some(SchnorrBls12_381ArkworksError::Hashing(Box::new(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(nested_hashing),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                }),
            ))),
            unconsumed_inputs: Some(unconsumed),
        });
    let deps = build_lift_schnorr_bls12_381_arkworks_error_deps(
        LiftSchnorrBls12_381ArkworksErrorDepsOverrides::default(),
    );
    let input_context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
        member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat5)),
        operation: Some(Some(DeliveryProofOperationKind::ProveTransfer)),
        purpose: Some(Some(DeliveryPurpose::Resale)),
        verifier_form: Some(Some(VerifierForm::SchnorrG2Direct)),
    });
    let params = build_lift_schnorr_bls12_381_arkworks_error_params(
        LiftSchnorrBls12_381ArkworksErrorParamsOverrides {
            context: Some(input_context),
        },
    );
    let payload = build_lift_schnorr_bls12_381_arkworks_error_payload(
        LiftSchnorrBls12_381ArkworksErrorPayloadOverrides {
            failure: Some(failure),
        },
    );
    let expected_context = DeliveryProofErrorContext {
        member_identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
        ..input_context
    };
    let expected_member_err = SchnorrBls12_381ArkworksError::Hashing(Box::new(
        build_hashing_error(HashingErrorConstructorParamsOverrides {
            origin: Some(HashingErrorOrigin::PreEffectMember {
                disposition: HashingRecoverableDisposition::ValueRefusal,
                member_identifier: HashingIdentifier::CtMerkle,
                source: Box::new(nested_hashing),
                unconsumed_single_use_inputs: Vec::new(),
            }),
        }),
    ));
    let expected_outer = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: expected_context,
        envelope: DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(SchnorrBls12_381ArkworksError::Hashing(Box::new(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::ValueRefusal,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(nested_hashing),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                }),
            ))),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    witness: Some(Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(witness_form),
                            view: None,
                        },
                    ))),
                    credential: Some(None),
                    wrap_coins: Some(Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    ))),
                    single_use_wrapper: Some(None),
                },
            ),
        },
    });

    // Act
    let lifted = lift_schnorr_bls12_381_arkworks_error(&deps, params, payload);
    let member_matches = lifted.downcast_member_source::<SchnorrBls12_381ArkworksError>()
        == Some(&expected_member_err);
    let recovered_nested = lifted
        .downcast_member_source::<SchnorrBls12_381ArkworksError>()
        .and_then(SchnorrBls12_381ArkworksError::hashing_error)
        .and_then(|err| err.downcast_member_source::<HashingSyntheticMemberError>())
        .copied();
    let outer_eq = lifted == expected_outer;
    let recovered_inputs = lifted.into_unconsumed_inputs();

    // Assert
    assert!(outer_eq);
    assert!(member_matches);
    assert_eq!(recovered_nested, Some(nested_hashing));
    assert_eq!(recovered_inputs, expected_unconsumed);
} // lift_value_refusal_normalizes_member_id_and_preserves_nested_source_and_recovery

/// Covers: CD-01, CD-02, CR-09, BRANCH-LIFT-PRE-EFFECT-FAILURE-WITH-RECOVERY
/// Contract: lift_schnorr_bls12_381_arkworks_error lifts a PreEffectFailure failure into DeliveryProofError with DeliveryProofDisposition::PreEffectFailure, normalized member_identifier SchnorrBls12_381Arkworks, intact member and nested opaque-source recovery, and moved single-use inputs.
/// Arrange: a PreEffectFailure failure wrapping an inner EntropyError (carrying nested EntropyDeclarationError::ZeroDrawByteLength) and populated ReissueWitnessProduct/WrapCoinsProduct inputs, plus a ProveMint context with member_identifier set to None.
/// Act: invoke lift_schnorr_bls12_381_arkworks_error(), assert whole-error equality against expected DeliveryProofError, downcast SchnorrBls12_381ArkworksError and nested EntropyDeclarationError, and extract unconsumed inputs by move.
/// Assert: whole lifted DeliveryProofError equals expected PreEffectFailure with normalized member_identifier SchnorrBls12_381Arkworks, downcast recovers the intact member error and nested EntropyDeclarationError, and extracted unconsumed inputs match by constant-time equality.
#[test]
fn lift_pre_effect_failure_normalizes_member_id_and_preserves_nested_source_and_recovery() {
    // Arrange
    let witness_form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint;
    let coins_form = WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal;
    let nested_entropy = EntropyDeclarationError::ZeroDrawByteLength;
    let unconsumed =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(coins_form),
                    view: None,
                },
            ))),
            single_use_wrapper: Some(None),
        });
    let expected_unconsumed =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides {
            witness: Some(Some(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides {
                    form_descriptor: Some(witness_form),
                    view: None,
                },
            ))),
            credential: Some(None),
            wrap_coins: Some(Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(coins_form),
                    view: None,
                },
            ))),
            single_use_wrapper: Some(None),
        });
    let failure =
        build_schnorr_bls12_381_arkworks_failure(SchnorrBls12_381ArkworksFailureOverrides {
            error: Some(SchnorrBls12_381ArkworksError::Entropy(Box::new(
                EntropyError::from_member_source(build_entropy_member_source_params(
                    nested_entropy,
                    EntropyMemberSourceParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                    },
                )),
            ))),
            unconsumed_inputs: Some(unconsumed),
        });
    let deps = build_lift_schnorr_bls12_381_arkworks_error_deps(
        LiftSchnorrBls12_381ArkworksErrorDepsOverrides::default(),
    );
    let input_context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
        member_identifier: Some(None),
        operation: Some(Some(DeliveryProofOperationKind::ProveMint)),
        purpose: Some(Some(DeliveryPurpose::Mint)),
        verifier_form: Some(Some(VerifierForm::SchnorrG2Direct)),
    });
    let params = build_lift_schnorr_bls12_381_arkworks_error_params(
        LiftSchnorrBls12_381ArkworksErrorParamsOverrides {
            context: Some(input_context),
        },
    );
    let payload = build_lift_schnorr_bls12_381_arkworks_error_payload(
        LiftSchnorrBls12_381ArkworksErrorPayloadOverrides {
            failure: Some(failure),
        },
    );
    let expected_context = DeliveryProofErrorContext {
        member_identifier: Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks),
        ..input_context
    };
    let expected_member_err = SchnorrBls12_381ArkworksError::Entropy(Box::new(
        EntropyError::from_member_source(build_entropy_member_source_params(
            nested_entropy,
            EntropyMemberSourceParamsOverrides {
                disposition: Some(EntropyDisposition::PreEffectFailure),
            },
        )),
    ));
    let expected_outer = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
        context: expected_context,
        envelope: DeliveryProofFailureEnvelope::PreEffectWithMember {
            source: Box::new(SchnorrBls12_381ArkworksError::Entropy(Box::new(
                EntropyError::from_member_source(build_entropy_member_source_params(
                    nested_entropy,
                    EntropyMemberSourceParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                    },
                )),
            ))),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides {
                    witness: Some(Some(build_reissue_witness_product(
                        ReissueWitnessProductConstructorParamsOverrides {
                            form_descriptor: Some(witness_form),
                            view: None,
                        },
                    ))),
                    credential: Some(None),
                    wrap_coins: Some(Some(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(coins_form),
                            view: None,
                        },
                    ))),
                    single_use_wrapper: Some(None),
                },
            ),
        },
    });

    // Act
    let lifted = lift_schnorr_bls12_381_arkworks_error(&deps, params, payload);
    let member_matches = lifted.downcast_member_source::<SchnorrBls12_381ArkworksError>()
        == Some(&expected_member_err);
    let recovered_nested = lifted
        .downcast_member_source::<SchnorrBls12_381ArkworksError>()
        .and_then(SchnorrBls12_381ArkworksError::entropy_error)
        .and_then(EntropyError::downcast_member_source::<EntropyDeclarationError>)
        .copied();
    let outer_eq = lifted == expected_outer;
    let recovered_inputs = lifted.into_unconsumed_inputs();

    // Assert
    assert!(outer_eq);
    assert!(member_matches);
    assert_eq!(recovered_nested, Some(nested_entropy));
    assert_eq!(recovered_inputs, expected_unconsumed);
} // lift_pre_effect_failure_normalizes_member_id_and_preserves_nested_source_and_recovery
