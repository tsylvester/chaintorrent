//! Unit tests proving total infallible `CipherError::from_valid` and `From<CipherValidErrorParams>` construction across all five `CipherValidErrorParams` variants matching `CipherError::try_new` for [`super`].

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{
    CipherIdentifier, CipherIvViewOverrides, SingleUseCipherIvProductConstructorParamsOverrides,
    build_cipher_iv_view, build_single_use_cipher_iv_product,
};

use super::{
    CipherAmbiguousInFlightCause, CipherCause, CipherDisposition, CipherError,
    CipherErrorConstructorParamsOverrides, CipherErrorPartsOverrides, CipherPreEffectCause,
    CipherRecoveredSingleUseInputsOverrides, CipherRefusalDetail, CipherReplayedDisposition,
    CipherSettledPostEffectCause, CipherValidErrorParams, CipherValueRefusalCause,
    SampleCipherMemberError, SampleCipherMemberErrorOverrides,
    build_cipher_error_constructor_params, build_cipher_error_parts,
    build_cipher_recovered_single_use_inputs, build_sample_cipher_member_error,
};

/// Covers: CR-01@v2, CR-07@v2, BRANCH-FROM-VALID-LIFECYCLE-CONSTRUCTION, BRANCH-TRY-NEW-VALID@v2
/// Contract: CipherError::from_valid and CipherError::from construct CipherError across all five CipherValidErrorParams variants into the identical representation produced by CipherError::try_new, preserving opaque member downcasting, secret-free diagnostics, pre-effect single-use move recovery, and empty unconsumed_inputs on ReplayedFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// Arrange: ValueRefusal, PreEffectFailure, ReplayedFailure (across CipherReplayedDisposition::ALL), SettledPostEffectFailure, and AmbiguousInFlightFailure CipherValidErrorParams fixtures paired with equivalent CipherError::try_new constructor params and sentinel secret key/IV bytes.
/// Act: construct CipherError instances via CipherError::from_valid, CipherError::from, and CipherError::try_new, downcast opaque member errors, format Debug and Display, compare outer PartialEq, and extract unconsumed single-use inputs and parts by move.
/// Assert: every from_valid and From CipherError equals its equivalent try_new CipherError, member sources downcast to expected SampleCipherMemberError values, Debug and Display omit sentinel secret key and IV bytes, ReplayedFailure/SettledPostEffectFailure/AmbiguousInFlightFailure carry empty unconsumed_inputs, and ValueRefusal and PreEffectFailure recover exact constant-time-equal single-use inputs and CipherErrorParts.
#[test]
fn cipher_error_from_valid_and_from_construct_all_lifecycle_variants_matching_try_new() {
    // Arrange
    let value_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(101),
    });
    let pre_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(202),
    });
    let settled_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(303),
    });
    let ambiguous_sample = build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
        failure_sequence: Some(404),
    });

    let expected_sentinel_inputs =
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
    let expected_pre_parts = build_cipher_error_parts(CipherErrorPartsOverrides {
        disposition: Some(CipherDisposition::PreEffectFailure),
        cause: Some(CipherCause::FamilyRefusal(
            CipherRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides::default(),
        )),
    });

    let outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );

    // Act
    let value_from_valid = CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
        cause: CipherValueRefusalCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(value_sample),
        },
        unconsumed_inputs: build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides {
                piece_group_key: Some(Some(build_single_use_piece_group_key_product(
                    SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                            key_material: Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                                        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                    }),
                                    secret_bytes: Some(
                                        b"SECRET_PIECE_GROUP_KEY_BYTES_32!".to_vec(),
                                    ),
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
            },
        ),
    });
    let value_try_new = CipherError::try_new(build_cipher_error_constructor_params(
        CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::ValueRefusal),
            cause: Some(CipherCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(value_sample),
            }),
            unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: Some(Some(build_single_use_piece_group_key_product(
                        SingleUsePieceGroupKeyProductConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(build_piece_group_key_view(PieceGroupKeyViewOverrides {
                                key_material: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::PieceGroupKey {
                                                declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(
                                            b"SECRET_PIECE_GROUP_KEY_BYTES_32!".to_vec(),
                                        ),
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
                },
            )),
        },
    ))
    .expect("valid ValueRefusal params");

    let pre_lease_via_from = CipherError::from(CipherValidErrorParams::PreEffectFailure {
        cause: CipherPreEffectCause::LiveLeaseConflict,
        unconsumed_inputs: build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides::default(),
        ),
    });
    let pre_lease_try_new = CipherError::try_new(build_cipher_error_constructor_params(
        CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::PreEffectFailure),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_inputs: None,
        },
    ))
    .expect("valid PreEffectFailure LiveLeaseConflict params");

    let pre_member_from_valid = CipherError::from_valid(CipherValidErrorParams::PreEffectFailure {
        cause: CipherPreEffectCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(pre_sample),
        },
        unconsumed_inputs: build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides {
                piece_group_key: Some(None),
                initialization_vector: Some(None),
            },
        ),
    });

    let replayed_pairs: Vec<(CipherReplayedDisposition, CipherError, CipherError)> =
        CipherReplayedDisposition::ALL
            .into_iter()
            .map(|replayed_disp| {
                let from_valid_err =
                    CipherError::from_valid(CipherValidErrorParams::ReplayedFailure {
                        disposition: replayed_disp,
                        outcome: outcome.clone(),
                    });
                let try_new_err = CipherError::try_new(build_cipher_error_constructor_params(
                    CipherErrorConstructorParamsOverrides {
                        disposition: Some(replayed_disp.into_disposition()),
                        cause: Some(CipherCause::FamilyRefusal(
                            CipherRefusalDetail::ReplayedFailure {
                                outcome: outcome.clone(),
                            },
                        )),
                        unconsumed_inputs: None,
                    },
                ))
                .expect("valid ReplayedFailure params");
                (replayed_disp, from_valid_err, try_new_err)
            })
            .collect();

    let settled_claimed_from_valid =
        CipherError::from_valid(CipherValidErrorParams::SettledPostEffectFailure {
            cause: CipherSettledPostEffectCause::AlreadyClaimedSingleUseOutput,
        });
    let settled_claimed_try_new = CipherError::try_new(build_cipher_error_constructor_params(
        CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::SettledPostEffectFailure),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::AlreadyClaimedSingleUseOutput,
            )),
            unconsumed_inputs: None,
        },
    ))
    .expect("valid SettledPostEffectFailure params");
    let settled_member_via_from =
        CipherError::from(CipherValidErrorParams::SettledPostEffectFailure {
            cause: CipherSettledPostEffectCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(settled_sample),
            },
        });

    let ambiguous_lease_via_from =
        CipherError::from(CipherValidErrorParams::AmbiguousInFlightFailure {
            cause: CipherAmbiguousInFlightCause::LiveLeaseConflict,
        });
    let ambiguous_lease_try_new = CipherError::try_new(build_cipher_error_constructor_params(
        CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::AmbiguousInFlightFailure),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::LiveLeaseConflict,
            )),
            unconsumed_inputs: None,
        },
    ))
    .expect("valid AmbiguousInFlightFailure params");
    let ambiguous_member_from_valid =
        CipherError::from_valid(CipherValidErrorParams::AmbiguousInFlightFailure {
            cause: CipherAmbiguousInFlightCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(ambiguous_sample),
            },
        });

    let value_debug = format!("{value_from_valid:?}");
    let value_display = value_from_valid.to_string();

    // Assert
    assert_eq!(value_from_valid, value_try_new);
    assert_eq!(
        value_from_valid
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(value_sample)
    );
    assert!(!value_debug.contains("SECRET_PIECE_GROUP_KEY"));
    assert!(!value_debug.contains("IV_64BIT"));
    assert!(!value_display.contains("SECRET_PIECE_GROUP_KEY"));
    assert!(!value_display.contains("IV_64BIT"));

    assert_eq!(pre_lease_via_from, pre_lease_try_new);
    assert_eq!(
        pre_member_from_valid
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(pre_sample)
    );
    assert!(!pre_member_from_valid.has_unconsumed_single_use_inputs());

    for (replayed_disp, from_valid_err, try_new_err) in replayed_pairs {
        assert_eq!(
            from_valid_err, try_new_err,
            "ReplayedFailure equality for {replayed_disp}"
        );
        assert_eq!(
            from_valid_err.disposition(),
            replayed_disp.into_disposition()
        );
        assert!(!from_valid_err.has_unconsumed_single_use_inputs());
        assert!(from_valid_err.unconsumed_inputs().is_empty());
    }

    assert_eq!(settled_claimed_from_valid, settled_claimed_try_new);
    assert!(!settled_claimed_from_valid.has_unconsumed_single_use_inputs());
    assert!(settled_claimed_from_valid.unconsumed_inputs().is_empty());
    assert_eq!(
        settled_member_via_from
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(settled_sample)
    );
    assert!(!settled_member_via_from.has_unconsumed_single_use_inputs());

    assert_eq!(ambiguous_lease_via_from, ambiguous_lease_try_new);
    assert!(!ambiguous_lease_via_from.has_unconsumed_single_use_inputs());
    assert!(ambiguous_lease_via_from.unconsumed_inputs().is_empty());
    assert_eq!(
        ambiguous_member_from_valid
            .downcast_member_source_ref::<SampleCipherMemberError>()
            .copied(),
        Some(ambiguous_sample)
    );
    assert!(!ambiguous_member_from_valid.has_unconsumed_single_use_inputs());

    let recovered_from_valid = value_from_valid.into_unconsumed_single_use_inputs();
    let recovered_from_try_new = value_try_new.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_from_valid, expected_sentinel_inputs);
    assert_eq!(recovered_from_try_new, expected_sentinel_inputs);
    assert_eq!(pre_lease_via_from.into_parts(), expected_pre_parts);
} // cipher_error_from_valid_and_from_construct_all_lifecycle_variants_matching_try_new
