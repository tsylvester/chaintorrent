//! Unit tests for [`ElgamalBls12_381ArkworksError`] lifting into `EnvelopeError`, drop-time single-use zeroization, outer equality, and secret-free `Debug`/`Display`.

use std::error::Error;
use std::mem::needs_drop;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::build_single_use_wrapper;
use envelope_port::declaration::{
    EnvelopeIdentifier, EnvelopeInputSlot, EnvelopeOperation, EnvelopeOutputSlot,
};
use envelope_port::error::{
    EnvelopeCauseKind, EnvelopeDisposition, EnvelopeError, EnvelopeUnconsumedSingleUseInputs,
    EnvelopeUnconsumedSingleUseInputsOverrides, build_envelope_unconsumed_single_use_inputs,
    build_populated_envelope_unconsumed_single_use_inputs,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberError, HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use protocol_products::credential_forms::PAIRING_SCALAR_BYTES;
use protocol_products::envelope_and_pop_forms::{
    ElGamalWrapCoinsViewOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, WrapCoinsView, build_elgamal_wrap_coins_view,
    build_wrap_coins_product,
};

use super::{
    ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorCause,
    ElgamalBls12_381ArkworksErrorConstructorParamsOverrides, ElgamalBls12_381ArkworksErrorParts,
    ElgamalBls12_381ArkworksErrorPartsOverrides, ElgamalBls12_381RefusalDetail,
    build_elgamal_bls12_381_arkworks_error, build_elgamal_bls12_381_arkworks_error_parts,
};

#[derive(Debug)]
struct DropTrackingHashingMemberError {
    counter: &'static AtomicUsize,
}

impl std::fmt::Display for DropTrackingHashingMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("drop_tracking_hashing_member_error")
    }
}

impl Error for DropTrackingHashingMemberError {}

impl Drop for DropTrackingHashingMemberError {
    fn drop(&mut self) {
        self.counter.fetch_add(1, Ordering::SeqCst);
    }
}

/// Covers: CR-04, CR-07, BRANCH-ERROR-INTO-ENVELOPE-ERROR-VALUE-REFUSAL, BRANCH-ERROR-INTO-ENVELOPE-ERROR-PRE-EFFECT-FAILURE
/// Contract: into_envelope_error and From<ElgamalBls12_381ArkworksError> for EnvelopeError lift ValueRefusal and PreEffectFailure errors losslessly, moving unconsumed WrapCoinsProduct to EnvelopeError while retaining ElgamalBls12_381ArkworksError with empty single-use inputs and full nested opaque-source recovery.
/// Arrange: a ValueRefusal concrete error (MalformedCiphertext with asset wrap coins) and a PreEffectFailure error (inner HashingError carrying HashingSyntheticMemberError(DigestBytes64, 707) with entitlement wrap coins).
/// Act: lift the first via into_envelope_error() and the second via EnvelopeError::from(), recover retained member errors via downcast_member_source_ref, recover nested HashingSyntheticMemberError, and extract unconsumed WrapCoinsProduct from both EnvelopeError values.
/// Assert: both EnvelopeError values carry exact dispositions (ValueRefusal and PreEffectFailure), MemberSource cause kind, retained member errors with empty unconsumed inputs, recoverable nested HashingSyntheticMemberError(707), and exact moved WrapCoinsProduct bundles.
#[test]
fn error_lifts_into_envelope_error_for_value_refusal_and_pre_effect_failure_with_nested_recovery() {
    // Arrange
    let value_refusal_coins = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );
    let expected_value_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        });
    let value_refusal_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Unwrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::MalformedCiphertext,
            )),
            unconsumed_single_use_inputs: Some(value_refusal_coins),
        },
    );
    let expected_retained_value = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Unwrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::MalformedCiphertext,
            )),
            unconsumed_single_use_inputs: Some(build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )),
        },
    );

    let nested_hashing_member =
        build_hashing_synthetic_member_error(HashingSyntheticMemberErrorOverrides {
            operation: Some(HashingOperationKind::DigestBytes64),
            detail_code: Some(707),
        });
    let pre_effect_coins = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        },
    );
    let expected_pre_effect_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        });
    let pre_effect_err = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(nested_hashing_member),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                }),
            )),
            unconsumed_single_use_inputs: Some(pre_effect_coins),
        },
    );
    let expected_retained_pre_effect = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(nested_hashing_member),
                        unconsumed_single_use_inputs: Vec::new(),
                    }),
                }),
            )),
            unconsumed_single_use_inputs: Some(build_envelope_unconsumed_single_use_inputs(
                EnvelopeUnconsumedSingleUseInputsOverrides::default(),
            )),
        },
    );

    // Act
    let lifted_value: EnvelopeError = value_refusal_err.into_envelope_error();
    let lifted_pre_effect: EnvelopeError = EnvelopeError::from(pre_effect_err);

    // Assert
    assert_eq!(
        lifted_value.disposition(),
        EnvelopeDisposition::ValueRefusal
    );
    assert_eq!(lifted_value.cause_kind(), EnvelopeCauseKind::MemberSource);
    let recovered_value =
        lifted_value.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>();
    assert_eq!(recovered_value, Some(&expected_retained_value));
    assert!(recovered_value.is_some_and(|member| !member.has_unconsumed_single_use_inputs()));
    assert_eq!(
        lifted_value.into_unconsumed_wrap_coins(),
        Some(expected_value_coins)
    );

    assert_eq!(
        lifted_pre_effect.disposition(),
        EnvelopeDisposition::PreEffectFailure
    );
    assert_eq!(
        lifted_pre_effect.cause_kind(),
        EnvelopeCauseKind::MemberSource
    );
    let recovered_pre_effect =
        lifted_pre_effect.downcast_member_source_ref::<ElgamalBls12_381ArkworksError>();
    assert_eq!(recovered_pre_effect, Some(&expected_retained_pre_effect));
    assert!(recovered_pre_effect.is_some_and(|member| !member.has_unconsumed_single_use_inputs()));
    assert_eq!(
        recovered_pre_effect.and_then(|member| {
            member.downcast_inner_member_source::<HashingSyntheticMemberError>()
        }),
        Some(&nested_hashing_member)
    );
    assert_eq!(
        lifted_pre_effect.into_unconsumed_wrap_coins(),
        Some(expected_pre_effect_coins)
    );
} // error_lifts_into_envelope_error_for_value_refusal_and_pre_effect_failure_with_nested_recovery

/// Covers: CR-07, BRANCH-ERROR-DROP-UNRECOVERED-SINGLE-USE
/// Contract: dropping an unrecovered ElgamalBls12_381ArkworksError or ElgamalBls12_381ArkworksErrorParts holding populated EnvelopeUnconsumedSingleUseInputs and an inner HashingError with SingleUseWrapper executes drop glue in place on normal exit and unwind.
/// Arrange: a static AtomicUsize drop counter, an unrecovered ElgamalBls12_381ArkworksError, an unrecovered ElgamalBls12_381ArkworksErrorParts, and an unwind scope holding an unrecovered ElgamalBls12_381ArkworksError each carrying populated wrap coins and DropTrackingHashingMemberError alongside SingleUseWrapper.
/// Act: check needs_drop invariants, drop the error, drop the parts, and unwind the third instance via std::panic::catch_unwind with std::panic::resume_unwind.
/// Assert: needs_drop is true for ElgamalBls12_381ArkworksError, ElgamalBls12_381ArkworksErrorParts, and EnvelopeUnconsumedSingleUseInputs, catch_unwind captures the unwind, and the drop counter advances strictly 0 -> 1 -> 2 -> 3.
#[test]
fn dropping_unrecovered_error_and_parts_drops_single_use_and_inner_cause_in_place() {
    static DROP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    // Arrange
    DROP_COUNTER.store(0, Ordering::SeqCst);
    let unrecovered_error = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(DropTrackingHashingMemberError {
                            counter: &DROP_COUNTER,
                        }),
                        unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                            Default::default(),
                        )],
                    }),
                }),
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides::default(),
                ),
            ),
            ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
        },
    );
    let unrecovered_parts =
        build_elgamal_bls12_381_arkworks_error_parts(ElgamalBls12_381ArkworksErrorPartsOverrides {
            cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                build_hashing_error(HashingErrorConstructorParamsOverrides {
                    origin: Some(HashingErrorOrigin::PreEffectMember {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        member_identifier: HashingIdentifier::CtMerkle,
                        source: Box::new(DropTrackingHashingMemberError {
                            counter: &DROP_COUNTER,
                        }),
                        unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                            Default::default(),
                        )],
                    }),
                }),
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides::default(),
                ),
            ),
            ..ElgamalBls12_381ArkworksErrorPartsOverrides::default()
        });

    // Act
    let initial_error_has_inputs = unrecovered_error.has_unconsumed_single_use_inputs();
    let initial_parts_has_inputs = unrecovered_parts.unconsumed_single_use_inputs.has_any();
    let before_drops = DROP_COUNTER.load(Ordering::SeqCst);
    drop(unrecovered_error);
    let after_error_drop = DROP_COUNTER.load(Ordering::SeqCst);
    drop(unrecovered_parts);
    let after_parts_drop = DROP_COUNTER.load(Ordering::SeqCst);
    let unwind_result = std::panic::catch_unwind(|| {
        let _unwound = build_elgamal_bls12_381_arkworks_error(
            ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
                cause: Some(ElgamalBls12_381ArkworksErrorCause::Hashing(
                    build_hashing_error(HashingErrorConstructorParamsOverrides {
                        origin: Some(HashingErrorOrigin::PreEffectMember {
                            disposition: HashingRecoverableDisposition::PreEffectFailure,
                            member_identifier: HashingIdentifier::CtMerkle,
                            source: Box::new(DropTrackingHashingMemberError {
                                counter: &DROP_COUNTER,
                            }),
                            unconsumed_single_use_inputs: vec![build_single_use_wrapper(
                                Default::default(),
                            )],
                        }),
                    }),
                )),
                unconsumed_single_use_inputs: Some(
                    build_populated_envelope_unconsumed_single_use_inputs(
                        WrapCoinsProductConstructorParamsOverrides::default(),
                    ),
                ),
                ..ElgamalBls12_381ArkworksErrorConstructorParamsOverrides::default()
            },
        );
        std::panic::resume_unwind(Box::new("simulated unwind for unrecovered single-use drop"));
    });
    let after_unwind_drop = DROP_COUNTER.load(Ordering::SeqCst);

    // Assert
    assert!(needs_drop::<ElgamalBls12_381ArkworksError>());
    assert!(needs_drop::<ElgamalBls12_381ArkworksErrorParts>());
    assert!(needs_drop::<EnvelopeUnconsumedSingleUseInputs>());
    assert!(initial_error_has_inputs);
    assert!(initial_parts_has_inputs);
    assert_eq!(before_drops, 0);
    assert_eq!(after_error_drop, 1);
    assert_eq!(after_parts_drop, 2);
    assert!(unwind_result.is_err());
    assert_eq!(after_unwind_drop, 3);
} // dropping_unrecovered_error_and_parts_drops_single_use_and_inner_cause_in_place

/// Covers: CR-04, CR-07, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: ElgamalBls12_381ArkworksError and ElgamalBls12_381ArkworksErrorParts compare outer equality by operation, cause, and unconsumed wrap_coins_form metadata without reading private secret bytes, and format secret-free Debug (with member, operation, cause, unconsumed_single_use_inputs) and Display (canonical names only).
/// Arrange: two errors and parts with identical operation, cause, and BonehBoyenBls12_381AssetElGamal form but distinct ASCII secret coin markers ("RHO_MARKER_A..." vs "RHO_MARKER_B..."), plus errors differing in operation, cause, and wrap_coins_form.
/// Act: compare outer equality across matching and differing errors/parts and format Debug and Display on both ElgamalBls12_381ArkworksError and ElgamalBls12_381ArkworksErrorParts.
/// Assert: same-form differing-secret errors and parts compare outer-equal, differing operation/cause/form compare unequal, Debug includes member/operation/cause/unconsumed_single_use_inputs fields while omitting secret markers, and Display includes canonical member/operation/cause/form names while omitting secret markers and Debug struct text.
#[test]
fn error_and_parts_outer_equality_and_debug_display_are_secret_free() {
    // Arrange
    let secret_marker_a = b"BLS12_381_SECRET_COIN_MARKER_AA!";
    let secret_marker_b = b"BLS12_381_SECRET_COIN_MARKER_BB!";
    let secret_sigma_a = b"BLS12_381_SIGMA_SECRET_MARKER_A!";
    let secret_sigma_b = b"BLS12_381_SIGMA_SECRET_MARKER_B!";

    let coins_a = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: PAIRING_SCALAR_BYTES,
                            }),
                            secret_bytes: Some(secret_marker_a.to_vec()),
                        },
                    )),
                    coin_sigma: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: PAIRING_SCALAR_BYTES,
                            }),
                            secret_bytes: Some(secret_sigma_a.to_vec()),
                        },
                    )),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        },
    );
    let coins_b = build_populated_envelope_unconsumed_single_use_inputs(
        WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
            view: Some(WrapCoinsView::BonehBoyenBls12_381AssetElGamal(
                build_elgamal_wrap_coins_view(ElGamalWrapCoinsViewOverrides {
                    coin_rho: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: PAIRING_SCALAR_BYTES,
                            }),
                            secret_bytes: Some(secret_marker_b.to_vec()),
                        },
                    )),
                    coin_sigma: Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::ProtocolWitness {
                                declared_byte_length: PAIRING_SCALAR_BYTES,
                            }),
                            secret_bytes: Some(secret_sigma_b.to_vec()),
                        },
                    )),
                    ..ElGamalWrapCoinsViewOverrides::default()
                }),
            )),
        },
    );

    let err_a = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::WrappedEnvelope,
                },
            )),
            unconsumed_single_use_inputs: Some(coins_a),
        },
    );
    let err_b = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::WrappedEnvelope,
                },
            )),
            unconsumed_single_use_inputs: Some(coins_b),
        },
    );
    let diff_op = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::GenerateKeys),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::WrappedEnvelope,
                },
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let diff_cause = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::InputReceiptDecode {
                    slot: EnvelopeInputSlot::RecipientPublicKey,
                },
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );
    let diff_form = build_elgamal_bls12_381_arkworks_error(
        ElgamalBls12_381ArkworksErrorConstructorParamsOverrides {
            operation: Some(EnvelopeOperation::Wrap),
            cause: Some(ElgamalBls12_381ArkworksErrorCause::ConcreteRefusal(
                ElgamalBls12_381RefusalDetail::OutputProductEncode {
                    slot: EnvelopeOutputSlot::WrappedEnvelope,
                },
            )),
            unconsumed_single_use_inputs: Some(
                build_populated_envelope_unconsumed_single_use_inputs(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
                        ),
                        ..WrapCoinsProductConstructorParamsOverrides::default()
                    },
                ),
            ),
        },
    );

    // Act
    let err_debug = format!("{err_a:?}");
    let err_display = err_a.to_string();
    let eq_same_form_diff_secret = err_a == err_b;
    let eq_diff_op = err_a == diff_op;
    let eq_diff_cause = err_a == diff_cause;
    let eq_diff_form = err_a == diff_form;
    let parts_a = err_a.into_parts();
    let parts_b = err_b.into_parts();
    let parts_debug = format!("{parts_a:?}");
    let parts_display = parts_a.to_string();
    let parts_outer_eq = parts_a == parts_b;

    // Assert
    assert!(eq_same_form_diff_secret);
    assert!(!eq_diff_op);
    assert!(!eq_diff_cause);
    assert!(!eq_diff_form);
    assert!(parts_outer_eq);

    for debug_text in [&err_debug, &parts_debug] {
        assert!(debug_text.contains("member: ElgamalBls12_381Arkworks"));
        assert!(debug_text.contains("operation: Wrap"));
        assert!(debug_text.contains("cause:"));
        assert!(debug_text.contains("unconsumed_single_use_inputs:"));
        assert!(!debug_text.contains("BLS12_381_SECRET_COIN_MARKER_AA!"));
        assert!(!debug_text.contains("BLS12_381_SIGMA_SECRET_MARKER_A!"));
    }
    for display_text in [&err_display, &parts_display] {
        assert!(display_text.contains(EnvelopeIdentifier::ElgamalBls12_381Arkworks.name()));
        assert!(display_text.contains(EnvelopeOperation::Wrap.name()));
        assert!(display_text.contains("concrete_refusal"));
        assert!(display_text.contains("output_product_encode"));
        assert!(display_text.contains("wrapped_envelope"));
        assert!(display_text.contains("boneh_boyen_bls12_381_asset_elgamal"));
        assert!(!display_text.contains("ElgamalBls12_381Arkworks"));
        assert!(!display_text.contains("BLS12_381_SECRET_COIN_MARKER_AA!"));
        assert!(!display_text.contains("BLS12_381_SIGMA_SECRET_MARKER_A!"));
    }
} // error_and_parts_outer_equality_and_debug_display_are_secret_free
