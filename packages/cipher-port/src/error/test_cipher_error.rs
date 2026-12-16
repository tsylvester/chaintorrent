//! Unit tests proving `CipherError` construction, nested opaque member-source downcasting, `std::error::Error::source` traversal, secret-free diagnostics, consuming single-use extraction, and outer equality for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, SecretWrapperError,
    build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyViewOverrides,
    SingleUsePieceGroupKeyProductConstructorParamsOverrides, build_piece_group_key_view,
    build_single_use_piece_group_key_product,
};

use crate::declaration::{CipherIdentifier, CipherInputSlot};

use super::{
    CipherCause, CipherCauseKind, CipherDisposition, CipherError,
    CipherErrorConstructorParamsOverrides, CipherErrorPartsOverrides, CipherReceiptRefusalReason,
    CipherRecoveredSingleUseInputsOverrides, CipherRefusalDetail, CipherRefusalKind,
    SampleCipherMemberError, SampleCipherMemberErrorOverrides, build_cipher_error,
    build_cipher_error_constructor_params, build_cipher_error_parts,
    build_cipher_recovered_single_use_inputs, build_sample_cipher_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct NestedMemberError {
    inner: CipherError,
}

impl Display for NestedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "nested member error wrapping {}", self.inner)
    }
}

impl Error for NestedMemberError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner)
    }
}

/// Covers: CR-01@v2, CR-07@v2, BRANCH-TRY-NEW-VALID@v2, BRANCH-ERROR-INSPECT-AND-OPAQUE-MEMBER-DOWNCAST, BRANCH-ERROR-INTO-UNCONSUMED-SINGLE-USE-AND-PARTS, BRANCH-ERROR-OUTER-EQUALITY, BRANCH-ERROR-STD-SOURCE-AND-SECRET-SAFE-DIAGNOSTICS
/// Contract: CipherError::try_new constructs valid MemberSource and FamilyRefusal errors, downcasts nested opaque member sources and Error::source references, renders secret-free diagnostics, compares outer equality by disposition, cause, and slot form descriptors while CipherErrorParts compares constant-time wrapped contents, and moves unconsumed single-use inputs out via into_unconsumed_single_use_inputs and into_parts.
/// Arrange: nested MemberSource CipherError wrapping SampleCipherMemberError(77) with sentinel secret key b"SECRET_PIECE_GROUP_KEY_BYTES_32!", a second MemberSource CipherError with SampleCipherMemberError(88) and alternate secret key bytes under the same form, and a FamilyRefusal CipherError carrying SecretWrapperError::EmptyDigestKey.
/// Act: construct via CipherError::try_new, inspect all accessors, downcast NestedMemberError and nested SampleCipherMemberError, inspect Error::source, format Debug and Display, evaluate outer PartialEq on CipherError, CipherCause, and CipherErrorParts, and consume via into_unconsumed_single_use_inputs and into_parts.
/// Assert: MemberSource and FamilyRefusal accessors project expected dispositions, cause/refusal kinds, identifiers, member_source presence, and single-use key form, nested member source downcasts via direct and Error::source paths to SampleCipherMemberError(77), FamilyRefusal downcasts Error::source to SecretWrapperError::EmptyDigestKey while returning None from downcast_member_source_ref, Debug/Display name "value_refusal" and "aes_256_ctr" while omitting "SECRET_PIECE_GROUP_KEY", outer CipherError and CipherCause equality holds across distinct opaque sources and secret bytes of identical form while failing across distinct arms/forms and under CipherErrorParts constant-time comparison, and consuming extractors return intact single-use wrappers.
#[test]
fn cipher_error_inspects_nested_downcast_recovers_single_use_and_compares_outer_equality() {
    // Arrange
    let expected_inner_sample =
        build_sample_cipher_member_error(SampleCipherMemberErrorOverrides {
            failure_sequence: Some(77),
        });
    let inner_member_error = build_cipher_error(CipherErrorConstructorParamsOverrides {
        disposition: Some(CipherDisposition::PreEffectFailure),
        cause: Some(CipherCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(expected_inner_sample),
        }),
        unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides {
                piece_group_key: Some(None),
                initialization_vector: Some(None),
            },
        )),
    });
    let outer_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::ValueRefusal),
            cause: Some(CipherCause::MemberSource {
                member_identifier: CipherIdentifier::Aes256Ctr,
                source: Box::new(NestedMemberError {
                    inner: inner_member_error,
                }),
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
                    initialization_vector: None,
                },
            )),
        });
    let expected_recovered_inputs =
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
            initialization_vector: None,
        });

    let distinct_opaque_same_form = build_cipher_error(CipherErrorConstructorParamsOverrides {
        disposition: Some(CipherDisposition::ValueRefusal),
        cause: Some(CipherCause::MemberSource {
            member_identifier: CipherIdentifier::Aes256Ctr,
            source: Box::new(build_sample_cipher_member_error(
                SampleCipherMemberErrorOverrides {
                    failure_sequence: Some(88),
                },
            )),
        }),
        unconsumed_inputs: None,
    });
    let no_single_use_error = build_cipher_error(CipherErrorConstructorParamsOverrides {
        disposition: Some(CipherDisposition::ValueRefusal),
        cause: None,
        unconsumed_inputs: Some(build_cipher_recovered_single_use_inputs(
            CipherRecoveredSingleUseInputsOverrides {
                piece_group_key: Some(None),
                initialization_vector: Some(None),
            },
        )),
    });
    let family_refusal_params =
        build_cipher_error_constructor_params(CipherErrorConstructorParamsOverrides {
            disposition: Some(CipherDisposition::ValueRefusal),
            cause: Some(CipherCause::FamilyRefusal(
                CipherRefusalDetail::ReceiptFormRefusal {
                    slot: CipherInputSlot::PieceGroupKey,
                    reason: CipherReceiptRefusalReason::SecretWrapper(
                        SecretWrapperError::EmptyDigestKey,
                    ),
                },
            )),
            unconsumed_inputs: None,
        });

    // Act
    let outer_error = match CipherError::try_new(outer_params) {
        Ok(err) => err,
        Err(unexpected) => panic!("expected valid outer CipherError, got {unexpected:?}"),
    };
    let family_error = match CipherError::try_new(family_refusal_params) {
        Ok(err) => err,
        Err(unexpected) => panic!("expected valid family CipherError, got {unexpected:?}"),
    };

    let nested_downcast = outer_error
        .downcast_member_source_ref::<NestedMemberError>()
        .and_then(|nested| {
            nested
                .inner
                .downcast_member_source_ref::<SampleCipherMemberError>()
        })
        .copied();
    let std_nested_downcast = outer_error
        .source()
        .and_then(|src| src.downcast_ref::<NestedMemberError>())
        .and_then(|nested| {
            nested
                .inner
                .downcast_member_source_ref::<SampleCipherMemberError>()
        })
        .copied();
    let family_std_source = family_error
        .source()
        .and_then(|src| src.downcast_ref::<SecretWrapperError>())
        .copied();
    let outer_debug = format!("{outer_error:?}");
    let outer_display = outer_error.to_string();

    let outer_matches_same_form = outer_error == distinct_opaque_same_form;
    let outer_differs_from_empty_slots = outer_error != no_single_use_error;
    let outer_differs_from_family_arm = outer_error != family_error;
    let cause_differs_across_arms = outer_error.cause() != family_error.cause();

    // Assert
    assert_eq!(outer_error.disposition(), CipherDisposition::ValueRefusal);
    assert_eq!(outer_error.cause_kind(), CipherCauseKind::MemberSource);
    assert_eq!(
        outer_error.member_identifier(),
        Some(CipherIdentifier::Aes256Ctr)
    );
    assert_eq!(outer_error.refusal_detail(), None);
    assert_eq!(outer_error.refusal_kind(), None);
    assert!(outer_error.member_source().is_some());
    assert!(outer_error.has_unconsumed_single_use_inputs());
    assert_eq!(
        outer_error.unconsumed_inputs().piece_group_key_form(),
        Some(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour)
    );
    assert_eq!(nested_downcast, Some(expected_inner_sample));
    assert_eq!(std_nested_downcast, Some(expected_inner_sample));

    assert_eq!(family_error.cause_kind(), CipherCauseKind::FamilyRefusal);
    assert_eq!(family_error.member_identifier(), None);
    assert_eq!(
        family_error.refusal_kind(),
        Some(CipherRefusalKind::ReceiptFormRefusal)
    );
    assert_eq!(
        family_error.downcast_member_source_ref::<SecretWrapperError>(),
        None
    );
    assert_eq!(family_std_source, Some(SecretWrapperError::EmptyDigestKey));

    assert!(outer_debug.contains("value_refusal"));
    assert!(!outer_debug.contains("SECRET_PIECE_GROUP_KEY"));
    assert!(outer_display.contains("value_refusal"));
    assert!(outer_display.contains("aes_256_ctr"));
    assert!(!outer_display.contains("SECRET_PIECE_GROUP_KEY"));

    assert!(outer_matches_same_form);
    assert!(outer_differs_from_empty_slots);
    assert!(outer_differs_from_family_arm);
    assert!(cause_differs_across_arms);

    let recovered_from_outer = outer_error.into_unconsumed_single_use_inputs();
    assert_eq!(recovered_from_outer, expected_recovered_inputs);

    let expected_default_parts = build_cipher_error_parts(CipherErrorPartsOverrides::default());
    let decomposed_distinct_parts = distinct_opaque_same_form.into_parts();
    assert_eq!(decomposed_distinct_parts, expected_default_parts);
    let sentinel_parts = build_cipher_error_parts(CipherErrorPartsOverrides {
        disposition: None,
        cause: None,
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
                                    secret_bytes: Some(
                                        b"SECRET_PIECE_GROUP_KEY_BYTES_32!".to_vec(),
                                    ),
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
    assert_ne!(sentinel_parts, decomposed_distinct_parts);
} // cipher_error_inspects_nested_downcast_recovers_single_use_and_compares_outer_equality
