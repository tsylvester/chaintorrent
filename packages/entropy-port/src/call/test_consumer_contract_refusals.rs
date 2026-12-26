//! Unit tests proving [`super::run_entropy_consumer_contract`] boundary and malformed-encoding violation branches and [`super::EntropyConsumerContractErrorReturn`] secret-free `Display` and `std::error::Error::source` branches.

use std::error::Error;
use std::sync::Arc;

use crate::acceptance::EntropyCompositionRefusal;
use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
    ENTROPY_REQUEST_ENCODING_TAG, EncodeEntropyRequestParamsOverrides,
    EntropyDeclarationConstructorParamsOverrides, EntropyDeclarationError,
    EntropyDrawFormDescriptorOverrides, EntropyIdentifier, EntropyOutputFormsOverrides,
    EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_output_forms,
    build_entropy_request_form_descriptor, build_entropy_request_product,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, EntropySlot, build_entropy_member_source_params,
    build_entropy_refusal_params,
};

use super::consumer_contract::execute_entropy_consumer_contract;
use super::interface::{EntropyConsumerContractErrorReturn, EntropyMemberMap};
use super::interface_contract::{BoundaryRefusalFixture, ConsumerContractExecutionPayload};
use super::mock::{
    EntropyCallDepsOverrides, EntropyContractParamsOverrides, EntropyContractPayloadOverrides,
    build_entropy_call_deps, build_entropy_contract_params, build_entropy_contract_payload,
};
use super::run_entropy_consumer_contract;
use super::test::{TestEntropyMemberPort, TestMemberFault, poll_future_to_completion};

const fn assert_error_bounds<
    T: std::fmt::Debug + PartialEq + Eq + Error + Send + Sync + 'static,
>() {
}

/// Covers: CR-05@v3, BRANCH-CONSUMER-CONTRACT-BOUNDARY-ACCEPTED-BY-FOLD, BRANCH-CONSUMER-CONTRACT-BOUNDARY-ACCEPTED-BY-MEMBER, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-BOUNDARY-ERROR, BRANCH-CONSUMER-CONTRACT-MALFORMED-ENCODING-ACCEPTED, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-MALFORMED-DISPOSITION
/// Contract: consumer contract verification detects missing pre-run fold refusals as BoundaryAcceptedByFold, drops secret outputs and reports BoundaryAcceptedByMember when a member accepts an out-of-bounds receipt, reports UnexpectedBoundaryError when a member refuses an out-of-bounds receipt with a non-ValueRefusal disposition or wrong refusal detail, drops secret outputs and reports MalformedEncodingAccepted when a member accepts a corrupt canonical request frame, and reports UnexpectedMalformedDisposition when a member rejects a corrupt request frame with a non-ValueRefusal disposition.
/// Arrange: narrowed [16, 64] EntropyDeclaration, built EntropyContractParams (0 interior samples) and EntropyContractPayload, an admitted 32-byte BoundaryRefusalFixture for fold-acceptance detection, and four faulty TestEntropyMemberPort configurations covering AcceptOutOfBoundsBoundary, BoundaryErrorWithPreEffectDisposition, AcceptMalformedEncoding, and MalformedErrorWithPreEffectDisposition.
/// Act: poll execute_entropy_consumer_contract on the admitted boundary fixture and poll run_entropy_consumer_contract on each faulty port configuration.
/// Assert: fold acceptance returns Err(BoundaryAcceptedByFold) at 32B; member boundary acceptance returns Err(BoundaryAcceptedByMember) at 15B; wrong boundary disposition returns Err(UnexpectedBoundaryError) at 15B; member malformed acceptance returns Err(MalformedEncodingAccepted) at FreshDraw(16); wrong malformed disposition returns Err(UnexpectedMalformedDisposition) at FreshDraw(16) preserving downcast_member_source.
#[test]
fn consumer_contract_detects_fold_and_member_boundary_and_malformed_encoding_violations() {
    // Arrange
    let narrowed_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    let mut clean_members = EntropyMemberMap::new();
    clean_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x71_u8,
            false,
            TestMemberFault::None,
        )),
    );
    let clean_deps = build_entropy_call_deps(clean_members, EntropyCallDepsOverrides::default());

    let mut accept_boundary_members = EntropyMemberMap::new();
    accept_boundary_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x72_u8,
            false,
            TestMemberFault::AcceptOutOfBoundsBoundary,
        )),
    );
    let accept_boundary_deps =
        build_entropy_call_deps(accept_boundary_members, EntropyCallDepsOverrides::default());

    let mut bad_boundary_err_members = EntropyMemberMap::new();
    bad_boundary_err_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x73_u8,
            false,
            TestMemberFault::BoundaryErrorWithPreEffectDisposition,
        )),
    );
    let bad_boundary_err_deps = build_entropy_call_deps(
        bad_boundary_err_members,
        EntropyCallDepsOverrides::default(),
    );

    let mut accept_malformed_members = EntropyMemberMap::new();
    accept_malformed_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x74_u8,
            false,
            TestMemberFault::AcceptMalformedEncoding,
        )),
    );
    let accept_malformed_deps = build_entropy_call_deps(
        accept_malformed_members,
        EntropyCallDepsOverrides::default(),
    );

    let mut bad_malformed_err_members = EntropyMemberMap::new();
    bad_malformed_err_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x75_u8,
            false,
            TestMemberFault::MalformedErrorWithPreEffectDisposition,
        )),
    );
    let bad_malformed_err_deps = build_entropy_call_deps(
        bad_malformed_err_members,
        EntropyCallDepsOverrides::default(),
    );

    let admitted_32_request =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(32),
        });

    // Act
    let fold_accepted_outcome = poll_future_to_completion(execute_entropy_consumer_contract(
        &clean_deps,
        params,
        ConsumerContractExecutionPayload {
            idempotency_key: payload.idempotency_key,
            accepted_widths: Vec::new(),
            boundary_fixtures: vec![BoundaryRefusalFixture {
                plan_draw_byte_length: 32,
                request_product: build_entropy_request_product(
                    EncodeEntropyRequestParamsOverrides {
                        form_descriptor: Some(admitted_32_request),
                        ..Default::default()
                    },
                ),
            }],
            malformed_cases: Vec::new(),
        },
    ));
    let member_accepted_boundary = poll_future_to_completion(run_entropy_consumer_contract(
        &accept_boundary_deps,
        params,
        payload,
    ));
    let unexpected_boundary_err = poll_future_to_completion(run_entropy_consumer_contract(
        &bad_boundary_err_deps,
        params,
        payload,
    ));
    let malformed_accepted = poll_future_to_completion(run_entropy_consumer_contract(
        &accept_malformed_deps,
        params,
        payload,
    ));
    let unexpected_malformed_err = poll_future_to_completion(run_entropy_consumer_contract(
        &bad_malformed_err_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        fold_accepted_outcome,
        Err(EntropyConsumerContractErrorReturn::BoundaryAcceptedByFold {
            plan_draw_byte_length: 32,
            request_form: admitted_32_request,
            computed_output: build_entropy_output_forms(EntropyOutputFormsOverrides {
                random_bytes: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(32),
                    }
                )),
            }),
        })
    );

    let below_16_request =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(15),
        });
    assert_eq!(
        member_accepted_boundary,
        Err(
            EntropyConsumerContractErrorReturn::BoundaryAcceptedByMember {
                plan_draw_byte_length: 15,
                request_form: below_16_request,
                output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(15),
                        }
                    )),
                }),
            }
        )
    );

    assert_eq!(
        unexpected_boundary_err,
        Err(
            EntropyConsumerContractErrorReturn::UnexpectedBoundaryError {
                plan_draw_byte_length: 15,
                request_form: below_16_request,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::ReceiptFormRefusal {
                            expected_slot: EntropySlot::Request,
                        }),
                    }
                )),
            }
        )
    );

    let accepted_16_request =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(16),
        });
    assert_eq!(
        malformed_accepted,
        Err(
            EntropyConsumerContractErrorReturn::MalformedEncodingAccepted {
                accepted_form: accepted_16_request,
                output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(16),
                        }
                    )),
                }),
            }
        )
    );

    let expected_first_regression_decode_err =
        EntropyDeclarationError::InvalidRequestEncodingLength {
            expected_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
            actual_byte_length: [ENTROPY_REQUEST_ENCODING_TAG].len(),
        };
    let actual_malformed_err =
        unexpected_malformed_err.expect_err("non-ValueRefusal on malformed request frame");
    if let EntropyConsumerContractErrorReturn::UnexpectedMalformedDisposition { error, .. } =
        &actual_malformed_err
    {
        assert_eq!(
            error.downcast_member_source::<EntropyDeclarationError>(),
            Some(&expected_first_regression_decode_err)
        );
    }
    assert_eq!(
        actual_malformed_err,
        EntropyConsumerContractErrorReturn::UnexpectedMalformedDisposition {
            accepted_form: accepted_16_request,
            error: EntropyError::from_member_source(build_entropy_member_source_params(
                expected_first_regression_decode_err,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                }
            )),
        }
    );
} // consumer_contract_detects_fold_and_member_boundary_and_malformed_encoding_violations

struct ConsumerErrorTraitCase {
    label: &'static str,
    error: EntropyConsumerContractErrorReturn,
    expected_substring: &'static str,
    expects_source: bool,
}

/// Covers: CR-05@v3, BRANCH-CONSUMER-CONTRACT-ERROR-DISPLAY-SECRET-FREE, BRANCH-CONSUMER-CONTRACT-ERROR-SOURCE-DELEGATE, BRANCH-CONSUMER-CONTRACT-ERROR-SOURCE-LOCAL
/// Contract: EntropyConsumerContractErrorReturn formats all eleven variants with secret-free Display diagnostics, returns Some(&(dyn Error + 'static)) from Error::source on the six delegating variants (FixturePreparation, UnexpectedCompositionRefusal, AcceptedSampleCall, AcceptedSampleReceiptDecode, UnexpectedBoundaryError, UnexpectedMalformedDisposition), returns None on the five local variants (InteriorSampleCountExceedsMaximum, AcceptedSampleOutputFormMismatch, BoundaryAcceptedByFold, BoundaryAcceptedByMember, MalformedEncodingAccepted), and satisfies Debug + Eq + Error + Send + Sync + 'static.
/// Arrange: eleven-row ConsumerErrorTraitCase table covering every closed EntropyConsumerContractErrorReturn variant constructed from builders.
/// Act: format each variant through std::fmt::Display and inspect std::error::Error::source.
/// Assert: Display contains expected non-secret diagnostic facts, Error::source.is_some() equals expects_source across all eleven variants, and compile-time trait bounds hold.
#[test]
fn consumer_contract_error_display_and_source_format_secret_free_diagnostics_and_delegate_sources()
{
    // Arrange
    assert_error_bounds::<EntropyConsumerContractErrorReturn>();
    let form_32_req =
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides::default());
    let form_32_out = build_entropy_output_forms(EntropyOutputFormsOverrides::default());
    let cases = [
        ConsumerErrorTraitCase {
            label: "InteriorSampleCountExceedsMaximum",
            error: EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 72,
                max_count: 64,
            },
            expected_substring: "72",
            expects_source: false,
        },
        ConsumerErrorTraitCase {
            label: "FixturePreparation",
            error: EntropyConsumerContractErrorReturn::FixturePreparation(
                EntropyDeclarationError::ZeroDrawByteLength,
            ),
            expected_substring: "at least 1",
            expects_source: true,
        },
        ConsumerErrorTraitCase {
            label: "UnexpectedCompositionRefusal",
            error: EntropyConsumerContractErrorReturn::UnexpectedCompositionRefusal(
                EntropyCompositionRefusal::ZeroRequestDrawByteLength {
                    identifier: EntropyIdentifier::Os,
                },
            ),
            expected_substring: "entropy member 'os'",
            expects_source: true,
        },
        ConsumerErrorTraitCase {
            label: "AcceptedSampleCall",
            error: EntropyConsumerContractErrorReturn::AcceptedSampleCall {
                draw_byte_length: 48,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    },
                )),
            },
            expected_substring: "48",
            expects_source: true,
        },
        ConsumerErrorTraitCase {
            label: "AcceptedSampleOutputFormMismatch",
            error: EntropyConsumerContractErrorReturn::AcceptedSampleOutputFormMismatch {
                expected: form_32_out,
                actual: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(64),
                        },
                    )),
                }),
            },
            expected_substring: "entropy_draw:secret_random_bytes:32B",
            expects_source: false,
        },
        ConsumerErrorTraitCase {
            label: "AcceptedSampleReceiptDecode",
            error: EntropyConsumerContractErrorReturn::AcceptedSampleReceiptDecode {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(32),
                    },
                ),
                error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                    actual_byte_length: 4,
                    header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
                },
            },
            expected_substring: "entropy_draw:secret_random_bytes:32B",
            expects_source: true,
        },
        ConsumerErrorTraitCase {
            label: "BoundaryAcceptedByFold",
            error: EntropyConsumerContractErrorReturn::BoundaryAcceptedByFold {
                plan_draw_byte_length: 0,
                request_form: form_32_req,
                computed_output: form_32_out,
            },
            expected_substring: "entropy_request:fresh_draw:32B",
            expects_source: false,
        },
        ConsumerErrorTraitCase {
            label: "BoundaryAcceptedByMember",
            error: EntropyConsumerContractErrorReturn::BoundaryAcceptedByMember {
                plan_draw_byte_length: 4097,
                request_form: form_32_req,
                output_forms: form_32_out,
            },
            expected_substring: "4097",
            expects_source: false,
        },
        ConsumerErrorTraitCase {
            label: "UnexpectedBoundaryError",
            error: EntropyConsumerContractErrorReturn::UnexpectedBoundaryError {
                plan_draw_byte_length: 15,
                request_form: form_32_req,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    },
                )),
            },
            expected_substring: "15",
            expects_source: true,
        },
        ConsumerErrorTraitCase {
            label: "MalformedEncodingAccepted",
            error: EntropyConsumerContractErrorReturn::MalformedEncodingAccepted {
                accepted_form: form_32_req,
                output_forms: form_32_out,
            },
            expected_substring: "entropy_request:fresh_draw:32B",
            expects_source: false,
        },
        ConsumerErrorTraitCase {
            label: "UnexpectedMalformedDisposition",
            error: EntropyConsumerContractErrorReturn::UnexpectedMalformedDisposition {
                accepted_form: form_32_req,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::KeyPayloadMismatch),
                    },
                )),
            },
            expected_substring: "entropy_request:fresh_draw:32B",
            expects_source: true,
        },
    ];

    for case in cases {
        // Act
        let rendered = format!("{}", case.error);
        let has_source = case.error.source().is_some();

        // Assert
        assert!(
            rendered.contains(case.expected_substring),
            "{}: {rendered}",
            case.label
        );
        assert_eq!(has_source, case.expects_source, "{}", case.label);
    }
} // consumer_contract_error_display_and_source_format_secret_free_diagnostics_and_delegate_sources
