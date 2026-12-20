//! Unit tests for consuming single-use ticket extraction and splitting in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::ArtifactVerifierIdentifier;

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause, ArtifactVerifierErrorTicketSplit,
};
use super::mock::{
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierErrorTicketSplitOverrides,
    SampleArtifactVerifierMemberError, SampleArtifactVerifierMemberErrorOverrides,
    build_artifact_verifier_error, build_artifact_verifier_error_ticket_split,
    build_sample_artifact_verifier_member_error,
};

/// Covers: XA-04, S30, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT, BRANCH-EXTRACT-UNCONSUMED-TICKET-ABSENT
/// Contract: into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket move out Some(ticket) while keeping error_without_ticket intact with its opaque member source, and return None when absent without synthesizing a ticket.
/// Arrange: four MemberSource errors: two carrying secret tickets (for into_ and split_) and two carrying None tickets (for into_ and split_).
/// Act: call into_unconsumed_single_use_ticket and split_unconsumed_single_use_ticket on both ticket-present and ticket-absent errors.
/// Assert: ticket-present calls extract the identical SingleUseWrapper while split matches the whole expected ArtifactVerifierErrorTicketSplit and leaves error_without_ticket downcastable; ticket-absent calls return None cleanly and match the whole expected ArtifactVerifierErrorTicketSplit.
#[test]
fn ticket_extraction_and_splitting_preserve_opaque_source_and_handle_absent_tickets() {
    // Arrange
    let error_for_into_present =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::AppleNotarization,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides {
                        verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                        detail_code: Some(4_301),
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
                            secret_bytes: Some(vec![0x81_u8; 16]),
                        },
                    ))),
                },
            ))),
        });
    let error_for_split_present =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                verifier: ArtifactVerifierIdentifier::AppleNotarization,
                source: Box::new(build_sample_artifact_verifier_member_error(
                    SampleArtifactVerifierMemberErrorOverrides {
                        verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                        detail_code: Some(4_301),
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
                            secret_bytes: Some(vec![0x82_u8; 16]),
                        },
                    ))),
                },
            ))),
        });
    let error_for_into_absent =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: None,
            unconsumed_single_use_ticket: Some(None),
        });
    let error_for_split_absent =
        build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: None,
            unconsumed_single_use_ticket: Some(None),
        });

    // Act
    let extracted_present = error_for_into_present.into_unconsumed_single_use_ticket();
    let split_present: ArtifactVerifierErrorTicketSplit =
        error_for_split_present.split_unconsumed_single_use_ticket();
    let extracted_absent = error_for_into_absent.into_unconsumed_single_use_ticket();
    let split_absent: ArtifactVerifierErrorTicketSplit =
        error_for_split_absent.split_unconsumed_single_use_ticket();

    // Assert
    assert_eq!(
        extracted_present,
        Some(build_single_use_wrapper(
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
                        secret_bytes: Some(vec![0x81_u8; 16]),
                    },
                ))),
            },
        ))
    );
    assert_eq!(
        split_present,
        build_artifact_verifier_error_ticket_split(ArtifactVerifierErrorTicketSplitOverrides {
            error_without_ticket: Some(build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                    cause: Some(ArtifactVerifierErrorCause::MemberSource {
                        verifier: ArtifactVerifierIdentifier::AppleNotarization,
                        source: Box::new(build_sample_artifact_verifier_member_error(
                            SampleArtifactVerifierMemberErrorOverrides {
                                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                                detail_code: Some(4_301),
                            },
                        )),
                    }),
                    unconsumed_single_use_ticket: Some(None),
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
                            secret_bytes: Some(vec![0x82_u8; 16]),
                        },
                    ))),
                },
            ))),
        })
    );
    assert_eq!(
        split_present
            .error_without_ticket
            .downcast_member_source_ref::<SampleArtifactVerifierMemberError>(),
        Some(&build_sample_artifact_verifier_member_error(
            SampleArtifactVerifierMemberErrorOverrides {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                detail_code: Some(4_301),
            },
        ))
    );
    assert_eq!(extracted_absent, None);
    assert_eq!(
        split_absent,
        build_artifact_verifier_error_ticket_split(ArtifactVerifierErrorTicketSplitOverrides {
            error_without_ticket: Some(build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: None,
                    unconsumed_single_use_ticket: Some(None),
                },
            )),
            unconsumed_single_use_ticket: Some(None),
        })
    );
} // ticket_extraction_and_splitting_preserve_opaque_source_and_handle_absent_tickets
