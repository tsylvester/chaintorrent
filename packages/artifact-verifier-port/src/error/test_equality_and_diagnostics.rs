//! Unit tests for outer equality, secret-free `Debug`/`Display` diagnostics, `std::error::Error::source`, and thread safety in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{ArtifactVerifierIdentifier, SignedArtifactBundleFormDescriptor};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorAdmissionError,
    ArtifactVerifierErrorCause, ArtifactVerifierErrorConstructionError,
    ArtifactVerifierRefusalDetail, ArtifactVerifierSlotForm,
};
use super::mock::{
    ArtifactVerifierErrorConstructorParamsOverrides, SampleArtifactVerifierMemberError,
    SampleArtifactVerifierMemberErrorOverrides, build_artifact_verifier_error,
    build_sample_artifact_verifier_member_error,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, S30, BRANCH-ERROR-EQUALITY-MEMBER-SOURCE-OPAQUE-BOUNDARY
/// Contract: ArtifactVerifierError PartialEq stops at the opaque member-source boundary while comparing disposition, verifier, and unconsumed_single_use_ticket, and returns false across MemberSource vs RefusalDetail or differing verifier/disposition/ticket.
/// Arrange: two MemberSource errors with different SampleArtifactVerifierMemberError detail_codes under identical disposition/verifier/ticket, plus variants differing by verifier, disposition, ticket content, and RefusalDetail cause.
/// Act: compare the error pairs via PartialEq and verify thread-safety trait bounds.
/// Assert: matching disposition/verifier/ticket MemberSource errors compare equal despite distinct inner member codes, while every mismatch compares unequal.
#[test]
fn outer_equality_stops_at_opaque_member_source_and_compares_outer_fields() {
    // Arrange
    let err_a = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
        cause: Some(ArtifactVerifierErrorCause::MemberSource {
            verifier: ArtifactVerifierIdentifier::Sigstore,
            source: Box::new(build_sample_artifact_verifier_member_error(
                SampleArtifactVerifierMemberErrorOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    detail_code: Some(101),
                },
            )),
        }),
        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 16,
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        }),
                        secret_bytes: Some(b"TICKET_PAYLOAD_A".to_vec()),
                    },
                ))),
            },
        ))),
    });
    let err_b_different_inner =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides {
                        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                        detail_code: Some(999),
                    },
                )),
            }),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"TICKET_PAYLOAD_A".to_vec()),
                        },
                    ))),
                },
            ))),
        });
    let err_diff_verifier =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Authenticode,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides::default(),
                )),
            }),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"TICKET_PAYLOAD_A".to_vec()),
                        },
                    ))),
                },
            ))),
        });
    let err_diff_disposition =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides::default(),
                )),
            }),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"TICKET_PAYLOAD_A".to_vec()),
                        },
                    ))),
                },
            ))),
        });
    let err_diff_ticket_bytes =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::Sigstore,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides::default(),
                )),
            }),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"TICKET_PAYLOAD_B".to_vec()),
                        },
                    ))),
                },
            ))),
        });
    let err_refusal_arm =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                    identifier: ArtifactVerifierIdentifier::Sigstore,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(b"TICKET_PAYLOAD_A".to_vec()),
                        },
                    ))),
                },
            ))),
        });

    // Act
    assert_send_sync_static::<ArtifactVerifierError>();
    assert_send_sync_static::<ArtifactVerifierErrorCause>();
    assert_send_sync_static::<ArtifactVerifierErrorAdmissionError>();
    assert_send_sync_static::<ArtifactVerifierErrorConstructionError>();
    assert_send_sync_static::<SampleArtifactVerifierMemberError>();
    let equal_across_opaque = err_a == err_b_different_inner;
    let equal_diff_verifier = err_a == err_diff_verifier;
    let equal_diff_disposition = err_a == err_diff_disposition;
    let equal_diff_ticket = err_a == err_diff_ticket_bytes;
    let equal_diff_arm = err_a == err_refusal_arm;

    // Assert
    assert!(equal_across_opaque);
    assert!(!equal_diff_verifier);
    assert!(!equal_diff_disposition);
    assert_ne!(err_a, err_diff_disposition);
    assert!(!equal_diff_ticket);
    assert!(!equal_diff_arm);
} // outer_equality_stops_at_opaque_member_source_and_compares_outer_fields

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-EQUALITY-REFUSAL-DETAIL-AND-TICKET
/// Contract: ArtifactVerifierError PartialEq compares RefusalDetail values (including SlotForm and ObservedSettlementOutcome) and constant-time SingleUseWrapper equality under test configuration.
/// Arrange: pairs of ReceiptFormRefusal and ReplayedFailure errors matching and differing by slot form, outcome fencing token, and ticket bytes.
/// Act: evaluate equality across matching and mismatching pairs.
/// Assert: identical RefusalDetail and ticket pairs compare equal while slot-form, outcome, and ticket-byte mismatches compare unequal.
#[test]
fn outer_equality_compares_refusal_details_outcomes_and_tickets() {
    // Arrange
    let slot_a = ArtifactVerifierSlotForm::SignedBundle {
        received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
    };
    let slot_b = ArtifactVerifierSlotForm::SignedBundle {
        received_form: SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
    };
    let receipt_a1 =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: slot_a,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 16,
                    }),
                    material: Some(SingleUseMaterial::Public(b"NONCE_SAME_00001".to_vec())),
                },
            ))),
        });
    let receipt_a2 =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: slot_a,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 16,
                    }),
                    material: Some(SingleUseMaterial::Public(b"NONCE_SAME_00001".to_vec())),
                },
            ))),
        });
    let receipt_diff_slot =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: slot_b,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 16,
                    }),
                    material: Some(SingleUseMaterial::Public(b"NONCE_SAME_00001".to_vec())),
                },
            ))),
        });
    let receipt_diff_ticket =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                    slot_form: slot_a,
                },
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 16,
                    }),
                    material: Some(SingleUseMaterial::Public(b"NONCE_DIFF_00002".to_vec())),
                },
            ))),
        });
    let replayed_1 =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides {
                            fencing_token: Some(build_fencing_token(
                                FencingTokenConstructorParamsOverrides::default(),
                            )),
                            ..Default::default()
                        },
                    ),
                },
            )),
            unconsumed_single_use_ticket: Some(None),
        });
    let replayed_2 =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides {
                            fencing_token: Some(build_fencing_token(
                                FencingTokenConstructorParamsOverrides { sequence: Some(2) },
                            )),
                            ..Default::default()
                        },
                    ),
                },
            )),
            unconsumed_single_use_ticket: Some(None),
        });

    // Act
    let same_receipts_equal = receipt_a1 == receipt_a2;
    let diff_slot_equal = receipt_a1 == receipt_diff_slot;
    let diff_ticket_equal = receipt_a1 == receipt_diff_ticket;
    let diff_outcome_equal = replayed_1 == replayed_2;

    // Assert
    assert!(same_receipts_equal);
    assert_eq!(receipt_a1, receipt_a2);
    assert!(!diff_slot_equal);
    assert_ne!(receipt_a1, receipt_diff_slot);
    assert!(!diff_ticket_equal);
    assert_ne!(receipt_a1, receipt_diff_ticket);
    assert!(!diff_outcome_equal);
    assert_ne!(replayed_1, replayed_2);
} // outer_equality_compares_refusal_details_outcomes_and_tickets

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-DIAGNOSTICS-AND-SOURCE-MEMBER
/// Contract: MemberSource ArtifactVerifierError formats secret-free Debug and Display rendering artifact-verifier-port, verifier name, disposition name, recovery action name, member source text, and SingleUseFormDescriptor metadata alone, while Error::source returns Some(source).
/// Arrange: MemberSource ArtifactVerifierError carrying SampleArtifactVerifierMemberError and a secret SingleUseWrapper with distinctive ASCII marker bytes "TOP_SECRET_VERIFIER_KEY".
/// Act: format via Debug and Display and inspect std::error::Error::source().
/// Assert: Debug and Display include closed identifiers, recovery action, member text, and form descriptor, exclude raw secret marker bytes and bypass wording, and Error::source returns Some matching the sample member error.
#[test]
fn member_source_diagnostics_are_secret_free_and_chain_error_source() {
    // Arrange
    let secret_marker = b"TOP_SECRET_VERIFIER_KEY";
    let err = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
        cause: Some(ArtifactVerifierErrorCause::MemberSource {
            verifier: ArtifactVerifierIdentifier::Authenticode,
            source: Box::new(build_sample_artifact_verifier_member_error(
                SampleArtifactVerifierMemberErrorOverrides {
                    verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                    detail_code: Some(4_505),
                },
            )),
        }),
        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: secret_marker.len(),
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: secret_marker.len(),
                        }),
                        secret_bytes: Some(secret_marker.to_vec()),
                    },
                ))),
            },
        ))),
    });

    // Act
    let display_text = format!("{err}");
    let debug_text = format!("{err:?}");
    let source = err.source();

    // Assert
    assert!(display_text.contains("artifact-verifier-port"));
    assert!(display_text.contains("authenticode"));
    assert!(display_text.contains("value_refusal"));
    assert!(display_text.contains("fetch_authentic_compatible_artifact"));
    assert!(display_text.contains("sample_artifact_verifier_member_error"));
    assert!(display_text.contains("verification_secret:memory_only:23B"));
    assert!(!display_text.contains("TOP_SECRET_VERIFIER_KEY"));
    assert!(!display_text.contains("bypass"));
    assert!(debug_text.contains("artifact-verifier-port"));
    assert!(debug_text.contains("authenticode"));
    assert!(debug_text.contains("value_refusal"));
    assert!(debug_text.contains("fetch_authentic_compatible_artifact"));
    assert!(debug_text.contains("verification_secret:memory_only:23B"));
    assert!(!debug_text.contains("TOP_SECRET_VERIFIER_KEY"));
    assert_eq!(
        source.and_then(|s| s.downcast_ref::<SampleArtifactVerifierMemberError>()),
        Some(&build_sample_artifact_verifier_member_error(
            SampleArtifactVerifierMemberErrorOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                detail_code: Some(4_505),
            },
        ))
    );
} // member_source_diagnostics_are_secret_free_and_chain_error_source
