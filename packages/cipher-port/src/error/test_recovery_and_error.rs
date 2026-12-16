//! Unit tests proving `CipherRecoveredSingleUseInputs` projections, form-descriptor-only diagnostics, and constant-time equality, together with `CipherError::try_new` invariant enforcement and `CipherErrorValidationError` move recovery for [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use protocol_products::piece_geometry::CounterLayout;
use subtle::ConstantTimeEq;

use crate::declaration::{
    CipherIvFormDescriptor, CipherIvViewOverrides,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_iv_view,
    build_single_use_cipher_iv_product,
};

use super::{
    CipherCause, CipherCounterOverflowReason, CipherDisposition, CipherError,
    CipherErrorConstructorParamsOverrides, CipherErrorInvariantError,
    CipherErrorValidationErrorOverrides, CipherRecoveredSingleUseInputsOverrides,
    CipherRefusalDetail, CipherRefusalKind, build_cipher_error_constructor_params,
    build_cipher_error_validation_error, build_cipher_recovered_single_use_inputs,
};

/// Covers: CR-07@v2, BRANCH-RECOVERED-INPUTS-PRESENCE-AND-FORM-PROJECTIONS, BRANCH-RECOVERED-INPUTS-DESCRIPTOR-ONLY-DIAGNOSTICS, BRANCH-RECOVERED-INPUTS-TEST-CONSTANT-TIME-EQUALITY
/// Contract: CipherRecoveredSingleUseInputs projects presence and form descriptors across all four Option combinations, renders form-descriptor-only Debug and Display without leaking secret key or IV bytes, and evaluates constant-time equality over slot presence, form descriptors, and wrapped bytes.
/// Arrange: four CipherRecoveredSingleUseInputs presence combinations plus sentinel key bytes b"SECRET_PIECE_GROUP_KEY_BYTES_32!" and IV bytes b"IV_64BIT" and an alternate key differing in one byte.
/// Act: evaluate is_empty, has_piece_group_key, has_initialization_vector, piece_group_key_form, initialization_vector_form, Debug, Display, and ct_eq / PartialEq.
/// Assert: all four presence combinations return exact expected booleans and form descriptors, Debug and Display contain canonical form names while omitting "SECRET_PIECE_GROUP_KEY" and "IV_64BIT", and ct_eq / PartialEq return 1 / true solely when presence, form, and bytes match.
#[test]
fn recovered_single_use_inputs_project_presence_forms_descriptor_diagnostics_and_constant_time_equality()
 {
    // Arrange
    let both = build_cipher_recovered_single_use_inputs(
        CipherRecoveredSingleUseInputsOverrides::default(),
    );
    let key_only =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            initialization_vector: Some(None),
            ..CipherRecoveredSingleUseInputsOverrides::default()
        });
    let iv_only =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: Some(None),
            ..CipherRecoveredSingleUseInputsOverrides::default()
        });
    let neither =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: Some(None),
            initialization_vector: Some(None),
        });

    let sentinel_a =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: Some(Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                }),
                                secret_bytes: Some(b"SECRET_PIECE_GROUP_KEY_BYTES_32!".to_vec()),
                            },
                        )),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            ))),
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(b"IV_64BIT".to_vec()),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });
    let sentinel_b =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: Some(Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                }),
                                secret_bytes: Some(b"SECRET_PIECE_GROUP_KEY_BYTES_32!".to_vec()),
                            },
                        )),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            ))),
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(b"IV_64BIT".to_vec()),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });
    let sentinel_diff_key =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: Some(Some(build_single_use_piece_group_key_product(
                SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                        key_material: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                }),
                                secret_bytes: Some(b"SECRET_PIECE_GROUP_KEY_BYTES_32?".to_vec()),
                            },
                        )),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            ))),
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(b"IV_64BIT".to_vec()),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });

    // Act
    let sentinel_debug = format!("{sentinel_a:?}");
    let sentinel_display = sentinel_a.to_string();
    let neither_display = neither.to_string();
    let equal_choice = sentinel_a.ct_eq(&sentinel_b).unwrap_u8();
    let diff_key_choice = sentinel_a.ct_eq(&sentinel_diff_key).unwrap_u8();
    let diff_presence_choice = sentinel_a.ct_eq(&key_only).unwrap_u8();
    let empty_equal_choice = neither.ct_eq(&neither).unwrap_u8();

    // Assert
    assert!(!both.is_empty());
    assert!(both.has_piece_group_key());
    assert!(both.has_initialization_vector());
    assert_eq!(
        both.piece_group_key_form(),
        Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour)
    );
    assert_eq!(
        both.initialization_vector_form(),
        Some(CipherIvFormDescriptor::SixtyFourBit)
    );

    assert!(!key_only.is_empty());
    assert!(key_only.has_piece_group_key());
    assert!(!key_only.has_initialization_vector());
    assert_eq!(
        key_only.piece_group_key_form(),
        Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour)
    );
    assert_eq!(key_only.initialization_vector_form(), None);

    assert!(!iv_only.is_empty());
    assert!(!iv_only.has_piece_group_key());
    assert!(iv_only.has_initialization_vector());
    assert_eq!(iv_only.piece_group_key_form(), None);
    assert_eq!(
        iv_only.initialization_vector_form(),
        Some(CipherIvFormDescriptor::SixtyFourBit)
    );

    assert!(neither.is_empty());
    assert!(!neither.has_piece_group_key());
    assert!(!neither.has_initialization_vector());
    assert_eq!(neither.piece_group_key_form(), None);
    assert_eq!(neither.initialization_vector_form(), None);

    assert!(sentinel_debug.contains("piece_group_key_aes256_ctr_64_iv_64_block"));
    assert!(sentinel_debug.contains("cipher_iv_64_bit"));
    assert!(!sentinel_debug.contains("SECRET_PIECE_GROUP_KEY"));
    assert!(!sentinel_debug.contains("IV_64BIT"));
    assert!(sentinel_display.contains("piece_group_key_aes256_ctr_64_iv_64_block"));
    assert!(sentinel_display.contains("cipher_iv_64_bit"));
    assert!(!sentinel_display.contains("SECRET_PIECE_GROUP_KEY"));
    assert!(!sentinel_display.contains("IV_64BIT"));
    assert!(neither_display.contains("none"));

    assert_eq!(equal_choice, 1_u8);
    assert_eq!(sentinel_a, sentinel_b);
    assert_eq!(diff_key_choice, 0_u8);
    assert_ne!(sentinel_a, sentinel_diff_key);
    assert_eq!(diff_presence_choice, 0_u8);
    assert_ne!(sentinel_a, key_only);
    assert_eq!(empty_equal_choice, 1_u8);
} // recovered_single_use_inputs_project_presence_forms_descriptor_diagnostics_and_constant_time_equality

/// Covers: CR-01@v2, CR-07@v2, BRANCH-TRY-NEW-INCOMPATIBLE-REFUSAL-DISPOSITION
/// Contract: CipherError::try_new refuses lifecycle-contradictory (disposition, CipherRefusalDetail) pairings and returns Err(CipherErrorValidationError) preserving unconsumed single-use inputs intact by move.
/// Arrange: CipherErrorConstructorParams pairing SettledPostEffectFailure with CounterOverflow and ValueRefusal with LiveLeaseConflict, each carrying populated single-use inputs.
/// Act: invoke CipherError::try_new on both contradictory parameter structs.
/// Assert: both return Err(CipherErrorValidationError) equal to the expected validation errors with DispositionIncompatibleWithRefusalDetail and intact constant-time-equal unconsumed inputs.
#[test]
fn cipher_error_try_new_refuses_incompatible_dispositions_and_preserves_unconsumed_inputs() {
    // Arrange
    let counter_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::SettledPostEffectFailure),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::CounterOverflow {
                    reason: CipherCounterOverflowReason::CheckedArithmeticOverflow,
                },
            )),
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )),
        });
    let lease_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::ValueRefusal),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )),
        });
    let expected_counter_err =
        build_cipher_error_validation_error(CipherErrorValidationErrorOverrides {
            reason: Some(
                CipherErrorInvariantError::DispositionIncompatibleWithRefusalDetail {
                    disposition: CipherDisposition::SettledPostEffectFailure,
                    refusal_kind: CipherRefusalKind::CounterOverflow,
                },
            ),
            unconsumed_inputs: None,
        });
    let expected_lease_err =
        build_cipher_error_validation_error(CipherErrorValidationErrorOverrides {
            reason: Some(
                CipherErrorInvariantError::DispositionIncompatibleWithRefusalDetail {
                    disposition: CipherDisposition::ValueRefusal,
                    refusal_kind: CipherRefusalKind::LiveLeaseConflict,
                },
            ),
            unconsumed_inputs: None,
        });

    // Act
    let counter_result = CipherError::try_new(counter_params);
    let lease_result = CipherError::try_new(lease_params);

    // Assert
    assert_eq!(counter_result, Err(expected_counter_err));
    assert_eq!(lease_result, Err(expected_lease_err));
} // cipher_error_try_new_refuses_incompatible_dispositions_and_preserves_unconsumed_inputs

/// Covers: CR-07@v2, BRANCH-TRY-NEW-POST-CUSTODY-SINGLE-USE-DISALLOWED, BRANCH-TRY-NEW-REPLAYED-FAILURE-SINGLE-USE-DISALLOWED, BRANCH-VALIDATION-ERROR-RECOVERY-AND-DIAGNOSTICS
/// Contract: CipherError::try_new refuses non-empty single-use inputs under post-custody dispositions (SettledPostEffectFailure, AmbiguousInFlightFailure) and under ReplayedFailure, returning CipherErrorValidationError exposing reason(), unconsumed_inputs(), into_unconsumed_single_use_inputs(), Error::source, and secret-free diagnostics.
/// Arrange: three CipherErrorConstructorParams values carrying populated single-use inputs under SettledPostEffectFailure MemberSource, AmbiguousInFlightFailure LiveLeaseConflict, and ValueRefusal ReplayedFailure (with sentinel IV bytes b"IV_64BIT").
/// Act: invoke CipherError::try_new on all three, inspect reason(), unconsumed_inputs(), Error::source, Debug, and Display on the ReplayedFailure validation error, and extract its unconsumed inputs by move.
/// Assert: post-custody errors equal SingleUseRecoveryDisallowedForDisposition, ReplayedFailure error exposes SingleUseRecoveryDisallowedOnReplayedFailure via reason() and Error::source and reports has_piece_group_key() true on borrowed unconsumed_inputs(), Debug and Display name the invariant violation while omitting "IV_64BIT", and into_unconsumed_single_use_inputs recovers the exact constant-time-equal single-use inputs.
#[test]
fn cipher_error_try_new_refuses_post_custody_and_replayed_failure_single_use_inputs() {
    // Arrange
    let settled_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::SettledPostEffectFailure),
            cause: None,
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )),
        });
    let ambiguous_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::AmbiguousInFlightFailure),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides::default(),
            )),
        });
    let replayed_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::ValueRefusal),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::ReplayedFailure {
                    outcome: build_settlement_outcome_envelope(
                        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: None,
                    initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                        SingleUseCipherIvProductConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                                initialization_vector: Some(build_payload_cipher_iv(
                                    PayloadCipherIvOverrides {
                                        counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                        bytes: Some(b"IV_64BIT".to_vec()),
                                    },
                                )),
                                ..CipherIvViewOverrides::default()
                            })),
                        },
                    ))),
                },
            )),
        });
    let expected_settled_err =
        build_cipher_error_validation_error(CipherErrorValidationErrorOverrides {
            reason: Some(
                CipherErrorInvariantError::SingleUseRecoveryDisallowedForDisposition {
                    disposition: CipherDisposition::SettledPostEffectFailure,
                },
            ),
            unconsumed_inputs: None,
        });
    let expected_ambiguous_err =
        build_cipher_error_validation_error(CipherErrorValidationErrorOverrides {
            reason: Some(
                CipherErrorInvariantError::SingleUseRecoveryDisallowedForDisposition {
                    disposition: CipherDisposition::AmbiguousInFlightFailure,
                },
            ),
            unconsumed_inputs: None,
        });
    let expected_replayed_inputs =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: None,
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(b"IV_64BIT".to_vec()),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });

    // Act
    let settled_result = CipherError::try_new(settled_params);
    let ambiguous_result = CipherError::try_new(ambiguous_params);
    let replayed_err = match CipherError::try_new(replayed_params) {
        Err(err) => err,
        Ok(unexpected) => {
            panic!("expected validation error on ReplayedFailure, got {unexpected:?}")
        }
    };
    let replayed_reason = *replayed_err.reason();
    let borrowed_has_key = replayed_err.unconsumed_inputs().has_piece_group_key();
    let std_source_reason = replayed_err
        .source()
        .and_then(|src| src.downcast_ref::<CipherErrorInvariantError>())
        .copied();
    let replayed_debug = format!("{replayed_err:?}");
    let replayed_display = replayed_err.to_string();
    let recovered_inputs = replayed_err.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(settled_result, Err(expected_settled_err));
    assert_eq!(ambiguous_result, Err(expected_ambiguous_err));
    assert_eq!(
        replayed_reason,
        CipherErrorInvariantError::SingleUseRecoveryDisallowedOnReplayedFailure
    );
    assert!(borrowed_has_key);
    assert_eq!(
        std_source_reason,
        Some(CipherErrorInvariantError::SingleUseRecoveryDisallowedOnReplayedFailure)
    );
    assert!(replayed_debug.contains("SingleUseRecoveryDisallowedOnReplayedFailure"));
    assert!(!replayed_debug.contains("IV_64BIT"));
    assert!(replayed_display.contains("replayed_failure"));
    assert!(!replayed_display.contains("IV_64BIT"));
    assert_eq!(recovered_inputs, expected_replayed_inputs);
} // cipher_error_try_new_refuses_post_custody_and_replayed_failure_single_use_inputs
