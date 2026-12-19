//! Unit tests for [`super::AtRestCipherError`] opaque member-source downcasting, refusal-detail inspection, and consuming secret/single-use recovery and split.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::EncapsulatedKeyFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyFormDescriptor;

use crate::declaration::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCustodySubjectOverrides, AtRestPlaintextFormDescriptor, AtRestRecoverableInputOverrides,
    build_at_rest_custody_subject, build_at_rest_recoverable_input,
};

use super::{
    AtRestCipherCause, AtRestCipherCauseKind, AtRestCipherDisposition,
    AtRestCipherErrorConstructorParamsOverrides, AtRestCipherErrorSplitOverrides,
    AtRestCipherRefusalDetail, AtRestReceiptSlot, AtRestRecoverableInputDescriptorsOverrides,
    SampleAtRestMemberError, SampleAtRestMemberErrorOverrides, build_at_rest_cipher_error,
    build_at_rest_cipher_error_split, build_at_rest_recoverable_input_descriptors,
    build_opaque_at_rest_member_source, build_sample_at_rest_member_error,
};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct DistinctBoxedMemberError {
    pub(super) label: &'static str,
}

impl Display for DistinctBoxedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "distinct member fault: {}", self.label)
    }
}

impl Error for DistinctBoxedMemberError {}

/// Covers: CR-07@v2, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT
/// Contract: an AtRestCipherError carrying AtRestCipherCause::MemberSource exposes its outer metadata, Some(member_identifier), None refusal_detail, thread-safe member_source and Error::source borrows, and reference downcasting to the concrete member error type.
/// Arrange: build an AtRestCipherError under PreEffectFailure Open carrying a boxed SampleAtRestMemberError on Ciphertext.
/// Act: query disposition, operation, cause, cause_kind, source_member_identifier, refusal_detail, member_source, Error::source, and downcast_member_source::<SampleAtRestMemberError>.
/// Assert: every metadata projection matches, refusal_detail is None, member_source and Error::source are Some, and downcast_member_source recovers Some(&expected_member_error).
#[test]
fn member_source_error_inspects_metadata_and_downcasts_matching_member_error() {
    // Arrange
    let member_overrides = SampleAtRestMemberErrorOverrides {
        member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        operation: Some(AtRestCipherOperation::Open),
        offending_slot: Some(AtRestReceiptSlot::Ciphertext),
    };
    let expected_member_err = build_sample_at_rest_member_error(member_overrides);
    let err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::PreEffectFailure),
        operation: Some(AtRestCipherOperation::Open),
        cause: Some(AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(member_overrides),
        }),
        recoverable_input: Some(None),
    });

    // Act
    let downcast = err.downcast_member_source::<SampleAtRestMemberError>();

    // Assert
    assert_eq!(err.disposition(), AtRestCipherDisposition::PreEffectFailure);
    assert_eq!(err.operation(), AtRestCipherOperation::Open);
    assert_eq!(err.cause_kind(), AtRestCipherCauseKind::MemberSource);
    assert_eq!(
        err.cause(),
        &AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(member_overrides),
        }
    );
    assert_eq!(
        err.source_member_identifier(),
        Some(AtRestCipherIdentifier::Aes256Gcm)
    );
    assert_eq!(err.refusal_detail(), None);
    assert!(err.member_source().is_some());
    assert!(err.source().is_some());
    assert_eq!(downcast, Some(&expected_member_err));
} // member_source_error_inspects_metadata_and_downcasts_matching_member_error

/// Covers: CR-07@v2, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH
/// Contract: downcast_member_source returns None without altering the boxed source whenever the requested error type differs from the dynamic member error type.
/// Arrange: build an AtRestCipherError carrying a boxed SampleAtRestMemberError.
/// Act: invoke downcast_member_source::<DistinctBoxedMemberError> and then downcast_member_source::<SampleAtRestMemberError>.
/// Assert: the mismatched downcast returns None while the boxed SampleAtRestMemberError remains intact and recoverable.
#[test]
fn downcast_member_source_returns_none_for_mismatched_error_type() {
    // Arrange
    let err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides::default());

    // Act
    let wrong_downcast = err.downcast_member_source::<DistinctBoxedMemberError>();
    let matching_downcast = err.downcast_member_source::<SampleAtRestMemberError>();

    // Assert
    assert_eq!(wrong_downcast, None);
    assert_eq!(
        matching_downcast,
        Some(&build_sample_at_rest_member_error(
            SampleAtRestMemberErrorOverrides::default()
        ))
    );
} // downcast_member_source_returns_none_for_mismatched_error_type

/// Covers: CR-07@v2, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL-WITHOUT-SOURCE
/// Contract: an AtRestCipherError carrying AtRestCipherCause::RefusalDetail reports RefusalDetail cause_kind and borrows Some(detail) while returning None for source_member_identifier, member_source, downcast_member_source, and Error::source.
/// Arrange: build an AtRestCipherError carrying AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput on Open.
/// Act: inspect cause_kind, refusal_detail, source_member_identifier, member_source, downcast_member_source, and Error::source.
/// Assert: refusal_detail returns Some(&AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput) and every member-source inspector returns None.
#[test]
fn refusal_detail_error_projects_detail_without_member_source() {
    // Arrange
    let err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Open),
        cause: Some(AtRestCipherCause::RefusalDetail(
            AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput,
        )),
        recoverable_input: Some(None),
    });

    // Act
    let detail = err.refusal_detail();

    // Assert
    assert_eq!(err.cause_kind(), AtRestCipherCauseKind::RefusalDetail);
    assert_eq!(
        detail,
        Some(&AtRestCipherRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert_eq!(err.source_member_identifier(), None);
    assert!(err.member_source().is_none());
    assert_eq!(
        err.downcast_member_source::<SampleAtRestMemberError>(),
        None
    );
    assert!(err.source().is_none());
} // refusal_detail_error_projects_detail_without_member_source

/// Covers: CR-07@v2, BRANCH-ERROR-RECOVERABLE-INPUT-PRESENT-INSPECT-AND-EXTRACT@v2
/// Contract: when recoverable_input is Some, non-consuming inspectors report presence, single-use classification, and 3-arm form descriptors, into_unconsumed_input extracts the wrappers by move, and split_unconsumed_input extracts the wrappers while preserving the stripped error and its downcastable MemberSource.
/// Arrange: a single-use EncapsulatedKey error with a 32-byte pairwise session key for split_unconsumed_input, and a multi-use EnvelopeSecretKey error for into_unconsumed_input.
/// Act: inspect both errors, split the single-use error via split_unconsumed_input, and consume the multi-use error via into_unconsumed_input.
/// Assert: non-consuming inspectors match single-use vs multi-use descriptors, split equals the expected AtRestCipherErrorSplit while preserving SampleAtRestMemberError downcasting on split.error, and into_unconsumed_input returns the multi-use EnvelopeSecretKey intact.
#[test]
fn recoverable_input_present_inspects_descriptors_and_extracts_or_splits_wrappers_intact() {
    // Arrange
    let single_use_form = AtRestPlaintextFormDescriptor::EncapsulatedKey {
        encapsulated_key_form: EncapsulatedKeyFormDescriptor::BonehBoyenBn254Asset,
        single_use: true,
    };
    let multi_use_form = AtRestPlaintextFormDescriptor::EnvelopeSecretKey {
        key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
    };
    let session_key_form = SecretFormDescriptor::DerivedKeyMaterial {
        declared_byte_length: AT_REST_AES_256_KEY_BYTES,
    };
    let member_overrides = SampleAtRestMemberErrorOverrides {
        member_identifier: Some(AtRestCipherIdentifier::Aes256Gcm),
        operation: Some(AtRestCipherOperation::Seal),
        offending_slot: Some(AtRestReceiptSlot::PairwiseSessionKey),
    };
    let single_use_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::ValueRefusal),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::MemberSource {
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: build_opaque_at_rest_member_source(member_overrides),
        }),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(single_use_form),
                    },
                )),
                pairwise_session_key: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(session_key_form),
                        secret_bytes: None,
                    },
                )),
            },
        ))),
    });
    let expected_split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        error: Some(build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides {
                disposition: Some(AtRestCipherDisposition::ValueRefusal),
                operation: Some(AtRestCipherOperation::Seal),
                cause: Some(AtRestCipherCause::MemberSource {
                    member_identifier: AtRestCipherIdentifier::Aes256Gcm,
                    source: build_opaque_at_rest_member_source(member_overrides),
                }),
                recoverable_input: Some(None),
            },
        )),
        unconsumed_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(single_use_form),
                    },
                )),
                pairwise_session_key: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(session_key_form),
                        secret_bytes: None,
                    },
                )),
            },
        ))),
    });
    let multi_use_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::PreEffectFailure),
        operation: Some(AtRestCipherOperation::Seal),
        cause: Some(AtRestCipherCause::RefusalDetail(
            AtRestCipherRefusalDetail::ReceiptFormRefusal {
                expected_slot: AtRestReceiptSlot::PlaintextSubject,
            },
        )),
        recoverable_input: Some(Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(multi_use_form),
                    },
                )),
                pairwise_session_key: None,
            },
        ))),
    });

    // Act
    let single_has_input = single_use_err.has_recoverable_input();
    let single_is_single_use = single_use_err.has_single_use_recoverable_subject();
    let single_descriptors = single_use_err.recoverable_input_descriptors();
    let split = single_use_err.split_unconsumed_input();
    let multi_has_input = multi_use_err.has_recoverable_input();
    let multi_is_single_use = multi_use_err.has_single_use_recoverable_subject();
    let extracted_multi = multi_use_err.into_unconsumed_input();

    // Assert
    assert!(single_has_input);
    assert!(single_is_single_use);
    assert_eq!(
        single_descriptors,
        Some(build_at_rest_recoverable_input_descriptors(
            AtRestRecoverableInputDescriptorsOverrides {
                descriptors: None,
                subject_form: Some(single_use_form),
                pairwise_session_key_form: Some(session_key_form),
            }
        ))
    );
    assert_eq!(split, expected_split);
    assert!(!split.error.has_recoverable_input());
    assert_eq!(
        split
            .error
            .downcast_member_source::<SampleAtRestMemberError>(),
        Some(&build_sample_at_rest_member_error(member_overrides))
    );
    assert!(multi_has_input);
    assert!(!multi_is_single_use);
    assert_eq!(
        extracted_multi,
        Some(build_at_rest_recoverable_input(
            AtRestRecoverableInputOverrides {
                recoverable_input: None,
                subject: Some(build_at_rest_custody_subject(
                    AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(multi_use_form),
                    },
                )),
                pairwise_session_key: None,
            }
        ))
    );
} // recoverable_input_present_inspects_descriptors_and_extracts_or_splits_wrappers_intact

/// Covers: CR-07@v2, BRANCH-ERROR-RECOVERABLE-INPUT-ABSENT-INSPECT-AND-EXTRACT
/// Contract: when recoverable_input is None, non-consuming inspectors return false and None, into_unconsumed_input returns None, and split_unconsumed_input preserves the error with unconsumed_input == None.
/// Arrange: two AtRestCipherError instances carrying recoverable_input: None on Erase.
/// Act: inspect and consume the first via into_unconsumed_input and split the second via split_unconsumed_input.
/// Assert: has_recoverable_input and has_single_use_recoverable_subject are false, recoverable_input_descriptors and into_unconsumed_input are None, and split matches expected_split with unconsumed_input == None.
#[test]
fn recoverable_input_absent_reports_none_and_preserves_error_across_split() {
    // Arrange
    let first_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
        operation: Some(AtRestCipherOperation::Erase),
        recoverable_input: Some(None),
        ..Default::default()
    });
    let second_err = build_at_rest_cipher_error(AtRestCipherErrorConstructorParamsOverrides {
        disposition: Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
        operation: Some(AtRestCipherOperation::Erase),
        recoverable_input: Some(None),
        ..Default::default()
    });
    let expected_split = build_at_rest_cipher_error_split(AtRestCipherErrorSplitOverrides {
        error: Some(build_at_rest_cipher_error(
            AtRestCipherErrorConstructorParamsOverrides {
                disposition: Some(AtRestCipherDisposition::AmbiguousInFlightFailure),
                operation: Some(AtRestCipherOperation::Erase),
                recoverable_input: Some(None),
                ..Default::default()
            },
        )),
        unconsumed_input: Some(None),
    });

    // Act
    let has_input = first_err.has_recoverable_input();
    let has_single_use = first_err.has_single_use_recoverable_subject();
    let descriptors = first_err.recoverable_input_descriptors();
    let extracted = first_err.into_unconsumed_input();
    let split = second_err.split_unconsumed_input();

    // Assert
    assert!(!has_input);
    assert!(!has_single_use);
    assert_eq!(descriptors, None);
    assert_eq!(extracted, None);
    assert_eq!(split, expected_split);
} // recoverable_input_absent_reports_none_and_preserves_error_across_split
