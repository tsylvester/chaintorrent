//! Unit tests proving `Aes256CtrError` lossless lifting into `CipherError` with opaque
//! downcasting and single-use recovery, descriptor-only equality versus `Aes256CtrErrorParts`
//! constant-time equality, `Error::source`, secret-free diagnostics, thread safety, and
//! pointer-sized stack layout for [`super`] (`CR-01`, `CR-07`).

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use cipher_port::declaration::{
    CipherIdentifier, CipherIvFormDescriptor, CipherIvViewOverrides, CipherOperation,
    SingleUseCipherIvProductConstructorParamsOverrides, build_cipher_iv_view,
    build_single_use_cipher_iv_product,
};
use cipher_port::error::{
    CipherCause, CipherDisposition, CipherError, CipherErrorConstructorParamsOverrides,
    CipherRecoveredSingleUseInputsOverrides, build_cipher_error,
    build_cipher_recovered_single_use_inputs,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};
use protocol_products::compatibility_suite::{PayloadCipherIvOverrides, build_payload_cipher_iv};
use protocol_products::piece_geometry::CounterLayout;

use crate::declaration::{AES_256_CTR_IV_BYTES, AES_256_CTR_KEY_BYTES};

use super::{
    AES_256_CTR_ERROR_MAX_STACK_BYTES, Aes256CtrDeclarationErrorParams, Aes256CtrError,
    Aes256CtrErrorConstructorParams, Aes256CtrErrorKind, Aes256CtrErrorOverrides,
    Aes256CtrErrorParts, Aes256CtrErrorReason, build_aes_256_ctr_error,
};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-01, CR-07@v3, BRANCH-LIFT-INTO-CIPHER-ERROR
/// Contract: Aes256CtrError::into_cipher_error and CipherError::from move single-use inputs once into a ValueRefusal CipherError carrying an opaque Aes256CtrError::from_reason(reason) member source recoverable via downcast_member_source_ref and Error::source.
/// Arrange: four presence combinations pairing both direct KeystreamExhausted/KeyLengthMismatch and upstream SecretWrapper reasons with test-support builders.
/// Act: lift each error via into_cipher_error and CipherError::from, inspect outer equality, downcasts, chained source, and recover single-use inputs.
/// Assert: outer CipherError matches expected ValueRefusal MemberSource, downcast_member_source_ref and Error::source yield exact Aes256CtrError::from_reason(reason) with empty inner single-use slots, upstream source chains through, and extracted single-use inputs match in constant time.
#[test]
fn error_lifts_losslessly_into_cipher_error_with_opaque_downcast_and_single_use_recovery() {
    // Arrange
    let cases = [
        (
            "BRANCH-LIFT-INTO-CIPHER-ERROR:none_via_method",
            false,
            false,
            false,
            Aes256CtrErrorReason::KeystreamExhausted {
                operation: CipherOperation::Encrypt,
                starting_block_index: 42,
                slice_byte_length: 64,
            },
        ),
        (
            "BRANCH-LIFT-INTO-CIPHER-ERROR:key_only_via_from",
            true,
            false,
            true,
            Aes256CtrErrorReason::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ),
        (
            "BRANCH-LIFT-INTO-CIPHER-ERROR:iv_only_via_method",
            false,
            true,
            false,
            Aes256CtrErrorReason::KeyLengthMismatch {
                expected_bytes: AES_256_CTR_KEY_BYTES,
                actual_bytes: 24,
            },
        ),
        (
            "BRANCH-LIFT-INTO-CIPHER-ERROR:both_via_from",
            true,
            true,
            true,
            Aes256CtrErrorReason::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ),
    ];

    // Act
    let observations: Vec<_> = cases
        .into_iter()
        .map(|(case_name, has_key, has_iv, use_from_trait, reason)| {
            let member_error = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
                reason: Some(reason.clone()),
                unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                    CipherRecoveredSingleUseInputsOverrides {
                        piece_group_key: if has_key { None } else { Some(None) },
                        initialization_vector: if has_iv { None } else { Some(None) },
                    },
                )),
            });
            let expected_outer = build_cipher_error(CipherErrorConstructorParamsOverrides {
                disposition: Some(CipherDisposition::ValueRefusal),
                cause: Some(CipherCause::MemberSource {
                    member_identifier: CipherIdentifier::Aes256Ctr,
                    source: Box::new(Aes256CtrError::from_reason(reason.clone())),
                }),
                unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
                    CipherRecoveredSingleUseInputsOverrides {
                        piece_group_key: if has_key { None } else { Some(None) },
                        initialization_vector: if has_iv { None } else { Some(None) },
                    },
                )),
            });
            let expected_recovered =
                build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
                    piece_group_key: if has_key { None } else { Some(None) },
                    initialization_vector: if has_iv { None } else { Some(None) },
                });
            let lifted: CipherError = if use_from_trait {
                CipherError::from(member_error)
            } else {
                member_error.into_cipher_error()
            };
            let expected_source_member = Aes256CtrError::from_reason(reason.clone());
            let outer_matches = lifted == expected_outer;
            let disposition = lifted.disposition();
            let member_identifier = lifted.member_identifier();
            let direct_downcast_matches = lifted.downcast_member_source_ref::<Aes256CtrError>()
                == Some(&expected_source_member);
            let std_source_downcast_matches = lifted
                .source()
                .and_then(|src| src.downcast_ref::<Aes256CtrError>())
                == Some(&expected_source_member);
            let inner_has_inputs = lifted
                .downcast_member_source_ref::<Aes256CtrError>()
                .map(Aes256CtrError::has_unconsumed_single_use_inputs);
            let chained_secret_source = lifted
                .downcast_member_source_ref::<Aes256CtrError>()
                .and_then(Error::source)
                .and_then(|src| src.downcast_ref::<SecretWrapperError>())
                .copied();
            let recovered = lifted.into_unconsumed_single_use_inputs();
            (
                case_name,
                reason,
                outer_matches,
                disposition,
                member_identifier,
                direct_downcast_matches,
                std_source_downcast_matches,
                inner_has_inputs,
                chained_secret_source,
                recovered,
                expected_recovered,
            )
        })
        .collect();

    // Assert
    for (
        case_name,
        reason,
        outer_matches,
        disposition,
        member_identifier,
        direct_downcast_matches,
        std_source_downcast_matches,
        inner_has_inputs,
        chained_secret_source,
        recovered,
        expected_recovered,
    ) in observations
    {
        assert!(outer_matches, "case {case_name}");
        assert_eq!(
            disposition,
            CipherDisposition::ValueRefusal,
            "case {case_name}"
        );
        assert_eq!(
            member_identifier,
            Some(CipherIdentifier::Aes256Ctr),
            "case {case_name}"
        );
        assert!(direct_downcast_matches, "case {case_name}");
        assert!(std_source_downcast_matches, "case {case_name}");
        assert_eq!(inner_has_inputs, Some(false), "case {case_name}");
        if matches!(reason, Aes256CtrErrorReason::SecretWrapper(_)) {
            assert_eq!(
                chained_secret_source,
                Some(SecretWrapperError::EmptyDigestKey),
                "case {case_name}"
            );
        } else {
            assert_eq!(chained_secret_source, None, "case {case_name}");
        }
        assert_eq!(recovered, expected_recovered, "case {case_name}");
    }
} // error_lifts_losslessly_into_cipher_error_with_opaque_downcast_and_single_use_recovery

/// Covers: CR-01, CR-07@v3, BRANCH-ERROR-EQUALITY-DESCRIPTOR-ONLY
/// Contract: Aes256CtrError::eq compares reason plus unconsumed slot presence and closed form descriptors without reading raw secret bytes, whereas Aes256CtrErrorParts::eq distinguishes raw wrapped key and IV contents in constant time under test configurations.
/// Arrange: pairs of Aes256CtrError built via test-support builders varying secret key bytes, IV bytes, reason, key presence, and IV form (SixtyFourBit vs NinetySixBit).
/// Act: evaluate PartialEq on Aes256CtrError pairs and decompose matching-form distinct-byte errors into Aes256CtrErrorParts.
/// Assert: Aes256CtrError compares equal across distinct secret/IV bytes of identical form, unequal across distinct reasons, slot presence, or IV form descriptors, and Aes256CtrErrorParts compares unequal across distinct secret/IV bytes.
#[test]
fn error_equality_compares_reason_and_slot_descriptors_while_parts_compares_wrapped_bytes() {
    // Arrange
    let first_inputs =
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
                                secret_bytes: Some(vec![0x11_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                            },
                        )),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            ))),
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(vec![0x22_u8; AES_256_CTR_IV_BYTES]),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });
    let alternate_bytes_same_form_inputs =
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
                                secret_bytes: Some(vec![0x99_u8; AES_256_PIECE_GROUP_KEY_BYTES]),
                            },
                        )),
                        ..PieceGroupKeyViewOverrides::default()
                    })),
                },
            ))),
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherIvFormDescriptor::SixtyFourBit),
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
                                bytes: Some(vec![0x88_u8; AES_256_CTR_IV_BYTES]),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });
    let ninety_six_bit_iv_inputs =
        build_cipher_recovered_single_use_inputs(CipherRecoveredSingleUseInputsOverrides {
            piece_group_key: None,
            initialization_vector: Some(Some(build_single_use_cipher_iv_product(
                SingleUseCipherIvProductConstructorParamsOverrides {
                    form_descriptor: Some(CipherIvFormDescriptor::NinetySixBit),
                    view: Some(build_cipher_iv_view(CipherIvViewOverrides {
                        initialization_vector: Some(build_payload_cipher_iv(
                            PayloadCipherIvOverrides {
                                counter_layout: Some(CounterLayout::NinetySixIvThirtyTwo),
                                bytes: Some(vec![0x33_u8; 12]),
                            },
                        )),
                        ..CipherIvViewOverrides::default()
                    })),
                },
            ))),
        });

    let err_a = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: None,
        unconsumed_inputs: Some(first_inputs),
    });
    let err_b = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: None,
        unconsumed_inputs: Some(alternate_bytes_same_form_inputs),
    });
    let err_different_reason = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: Some(Aes256CtrErrorReason::KeyLengthMismatch {
            expected_bytes: AES_256_CTR_KEY_BYTES,
            actual_bytes: 0,
        }),
        unconsumed_inputs: None,
    });
    let err_missing_key = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: None,
        unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides {
                piece_group_key: Some(None),
                initialization_vector: None,
            },
        )),
    });
    let err_ninety_six_iv = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: None,
        unconsumed_inputs: Some(ninety_six_bit_iv_inputs),
    });

    // Act
    let equal_same_form_different_bytes = err_a == err_b;
    let differs_by_reason = err_a != err_different_reason;
    let differs_by_key_presence = err_a != err_missing_key;
    let differs_by_iv_form = err_a != err_ninety_six_iv;
    let parts_a = err_a.into_parts();
    let parts_b = err_b.into_parts();

    // Assert
    assert!(equal_same_form_different_bytes);
    assert!(differs_by_reason);
    assert!(differs_by_key_presence);
    assert!(differs_by_iv_form);
    assert_ne!(parts_a, parts_b);
} // error_equality_compares_reason_and_slot_descriptors_while_parts_compares_wrapped_bytes

/// Covers: CR-01, CR-07@v3, BRANCH-ERROR-SOURCE-AND-SECRET-FREE-DIAGNOSTICS
/// Contract: Aes256CtrError is Send + Sync + 'static, fits in pointer-sized stack storage <= AES_256_CTR_ERROR_MAX_STACK_BYTES (64), delegates Error::source to reason().source(), and formats Debug and Display with member name and form descriptors alone while omitting raw secret key bytes.
/// Arrange: an Aes256CtrError carrying SecretWrapperError::EmptyDigestKey alongside a single-use piece-group key containing sentinel ASCII bytes "TOP_SECRET_PIECE_GROUP_KEY_32!!!", plus a direct KeyLengthMismatch error.
/// Act: evaluate size_of, Send + Sync + 'static bounds, Error::source, Debug, and Display.
/// Assert: size_of equals size_of::<usize>() <= 64, Send + Sync + 'static holds across all owned types, Error::source downcasts to SecretWrapperError::EmptyDigestKey on the upstream error and returns None on the direct error, and Debug/Display include "aes_256_ctr" while omitting "TOP_SECRET_PIECE_GROUP_KEY".
#[test]
fn error_source_diagnostics_thread_safety_and_pointer_sized_stack_layout() {
    // Arrange
    assert_send_sync_static::<Aes256CtrErrorKind>();
    assert_send_sync_static::<Aes256CtrErrorReason>();
    assert_send_sync_static::<Aes256CtrErrorConstructorParams>();
    assert_send_sync_static::<Aes256CtrDeclarationErrorParams>();
    assert_send_sync_static::<Aes256CtrErrorParts>();
    assert_send_sync_static::<Aes256CtrError>();

    let sentinel_key = b"TOP_SECRET_PIECE_GROUP_KEY_32!!!".to_vec();
    let upstream_error = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: Some(Aes256CtrErrorReason::SecretWrapper(
            SecretWrapperError::EmptyDigestKey,
        )),
        unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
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
                                    secret_bytes: Some(sentinel_key),
                                },
                            )),
                            ..PieceGroupKeyViewOverrides::default()
                        })),
                    },
                ))),
                initialization_vector: None,
            },
        )),
    });
    let direct_error = build_aes_256_ctr_error(Aes256CtrErrorOverrides {
        reason: Some(Aes256CtrErrorReason::KeyLengthMismatch {
            expected_bytes: AES_256_CTR_KEY_BYTES,
            actual_bytes: 16,
        }),
        unconsumed_inputs: None,
    });

    // Act
    let stack_bytes = std::mem::size_of::<Aes256CtrError>();
    let upstream_source = upstream_error
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let direct_source = direct_error.source();
    let debug_text = format!("{upstream_error:?}");
    let display_text = upstream_error.to_string();

    // Assert
    assert_eq!(AES_256_CTR_ERROR_MAX_STACK_BYTES, 64);
    assert_eq!(stack_bytes, std::mem::size_of::<usize>());
    assert!(stack_bytes <= AES_256_CTR_ERROR_MAX_STACK_BYTES);
    assert_eq!(upstream_source, Some(SecretWrapperError::EmptyDigestKey));
    assert!(direct_source.is_none());
    assert!(debug_text.contains("aes_256_ctr"));
    assert!(display_text.contains("aes_256_ctr"));
    assert!(!debug_text.contains("TOP_SECRET_PIECE_GROUP_KEY"));
    assert!(!display_text.contains("TOP_SECRET_PIECE_GROUP_KEY"));
} // error_source_diagnostics_thread_safety_and_pointer_sized_stack_layout
