//! Unit tests proving [`super::run_entropy_producer_contract`], [`super::EntropyProducerContractErrorReturn`] secret-free `Display` and `std::error::Error::source` branches, and producer contract `test-support` builders and mock.

use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::acceptance::EntropyCompositionRefusal;
use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyDrawProduct, EntropyDrawView, EntropyIdentifier,
    EntropyOutputFormsOverrides, build_entropy_declaration, build_entropy_draw_bounds,
    build_entropy_draw_form_descriptor, build_entropy_output_forms,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, build_entropy_member_source_params,
    build_entropy_refusal_params,
};

use super::interface::{
    EntropyMemberMap, EntropyProducerContractErrorReturn, EntropyProducerContractFn,
    MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};
use super::interface_contract::{
    ProducerContractExecutionParams, ProducerContractExecutionPayload, RenderedDrawDiagnostics,
};
use super::mock::{
    EntropyCallDepsOverrides, EntropyContractParamsOverrides, EntropyContractPayloadOverrides,
    EntropyProducerContractSuccessReturnOverrides, build_entropy_call_deps,
    build_entropy_contract_params, build_entropy_contract_payload,
    build_entropy_producer_contract_success_return, mock_run_entropy_producer_contract,
};
use super::producer_contract::{
    execute_entropy_producer_contract, render_canonical_draw_diagnostics,
};
use super::run_entropy_producer_contract;
use super::test::{
    TestEntropyMemberPort, TestMemberFault, TestMemberRngError, poll_future_to_completion,
};

const fn assert_error_bounds<
    T: std::fmt::Debug + PartialEq + Eq + Error + Send + Sync + 'static,
>() {
}

/// Covers: CR-05@v3, BRANCH-PRODUCER-CONTRACT-ALL-SAMPLES-VERIFIED
/// Contract: run_entropy_producer_contract and mock_run_entropy_producer_contract satisfy EntropyProducerContractFn, verify lower-bound, upper-bound, and seeded interior FreshDraw samples across full, narrowed, and singleton member declarations through accept_entropy, call_entropy, EntropyDrawProduct::decode_receipt, and canonical descriptor-only diagnostics, and tally verified_sample_count via checked addition.
/// Arrange: EntropyProducerContractFn bindings to run_entropy_producer_contract and mock_run_entropy_producer_contract, conformant suspending TestEntropyMemberPort instances for full [1, 4096], narrowed [16, 64], and singleton [24, 24] declarations, and built EntropyContractParams and EntropyContractPayload fixtures.
/// Act: poll run_entropy_producer_contract across full (default 8 interior samples), narrowed (4 interior samples), and singleton (4 requested interior samples, 0 distinct interior widths) configurations, and poll mock_run_entropy_producer_contract.
/// Assert: full run returns Ok(verified_sample_count: 10), narrowed run returns Ok(verified_sample_count: 6), singleton run returns Ok(verified_sample_count: 1), member invocation counts match verified_sample_count, and mock_run_entropy_producer_contract returns the built default Ok(verified_sample_count: 10).
#[test]
fn producer_contract_verifies_boundary_and_seeded_interior_samples_across_full_narrowed_and_singleton_bounds()
 {
    // Arrange
    let runner_fn: EntropyProducerContractFn = run_entropy_producer_contract;
    let mock_fn: EntropyProducerContractFn = mock_run_entropy_producer_contract;

    let full_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x5A_u8,
        true,
        TestMemberFault::None,
    ));
    let mut full_members = EntropyMemberMap::new();
    let full_dyn: Arc<dyn crate::port::IEntropyPort> = full_port.clone();
    full_members.insert(EntropyIdentifier::Os, full_dyn);
    let full_deps = build_entropy_call_deps(full_members, EntropyCallDepsOverrides::default());
    let full_params = build_entropy_contract_params(EntropyContractParamsOverrides::default());
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    let narrowed_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let narrowed_port = Arc::new(TestEntropyMemberPort::new(
        narrowed_declaration,
        0x3C_u8,
        false,
        TestMemberFault::None,
    ));
    let mut narrowed_members = EntropyMemberMap::new();
    let narrowed_dyn: Arc<dyn crate::port::IEntropyPort> = narrowed_port.clone();
    narrowed_members.insert(EntropyIdentifier::Os, narrowed_dyn);
    let narrowed_deps =
        build_entropy_call_deps(narrowed_members, EntropyCallDepsOverrides::default());
    let narrowed_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration),
        seed: Some(0xABCD_1234_5678_90EF),
        interior_sample_count: Some(4),
    });

    let singleton_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(24),
            max_draw_byte_length: Some(24),
            ..Default::default()
        });
    let singleton_port = Arc::new(TestEntropyMemberPort::new(
        singleton_declaration,
        0x91_u8,
        false,
        TestMemberFault::None,
    ));
    let mut singleton_members = EntropyMemberMap::new();
    let singleton_dyn: Arc<dyn crate::port::IEntropyPort> = singleton_port.clone();
    singleton_members.insert(EntropyIdentifier::Os, singleton_dyn);
    let singleton_deps =
        build_entropy_call_deps(singleton_members, EntropyCallDepsOverrides::default());
    let singleton_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(singleton_declaration),
        interior_sample_count: Some(4),
        ..Default::default()
    });

    // Act
    let full_result = poll_future_to_completion(runner_fn(&full_deps, full_params, payload));
    let narrowed_result =
        poll_future_to_completion(runner_fn(&narrowed_deps, narrowed_params, payload));
    let singleton_result =
        poll_future_to_completion(runner_fn(&singleton_deps, singleton_params, payload));
    let mock_result =
        poll_future_to_completion(mock_fn(&singleton_deps, singleton_params, payload));

    // Assert
    assert_eq!(
        full_result,
        Ok(build_entropy_producer_contract_success_return(
            EntropyProducerContractSuccessReturnOverrides::default()
        ))
    );
    assert_eq!(full_port.invocation_count.load(Ordering::SeqCst), 10);
    assert_eq!(
        narrowed_result,
        Ok(build_entropy_producer_contract_success_return(
            EntropyProducerContractSuccessReturnOverrides {
                verified_sample_count: Some(6),
            }
        ))
    );
    assert_eq!(narrowed_port.invocation_count.load(Ordering::SeqCst), 6);
    assert_eq!(
        singleton_result,
        Ok(build_entropy_producer_contract_success_return(
            EntropyProducerContractSuccessReturnOverrides {
                verified_sample_count: Some(1),
            }
        ))
    );
    assert_eq!(singleton_port.invocation_count.load(Ordering::SeqCst), 1);
    assert_eq!(
        mock_result,
        Ok(build_entropy_producer_contract_success_return(
            EntropyProducerContractSuccessReturnOverrides::default()
        ))
    );
} // producer_contract_verifies_boundary_and_seeded_interior_samples_across_full_narrowed_and_singleton_bounds

/// Covers: CR-05@v3, BRANCH-PRODUCER-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM, BRANCH-PRODUCER-CONTRACT-CALL-ERROR, BRANCH-PRODUCER-CONTRACT-OUTPUT-FORM-MISMATCH, BRANCH-PRODUCER-CONTRACT-RECEIPT-CONFORMANCE-FAILURE
/// Contract: run_entropy_producer_contract rejects interior_sample_count > 64 prior to invocation, wraps call_entropy failures with their failing draw_byte_length in CallInvocation, rejects mismatched output form descriptors with OutputFormMismatch, and surfaces receipt-decoder failures in DrawReceiptConformance.
/// Arrange: four faulty or out-of-bounds producer contract configurations built via build_entropy_call_deps, build_entropy_contract_params, and build_entropy_contract_payload covering interior_sample_count 65, member failure at 4096 bytes, mismatched 16-byte output form for 1-byte draw, and truncated 3-byte draw receipt header for 1-byte draw.
/// Act: poll run_entropy_producer_contract on each configuration.
/// Assert: excessive sample count returns InteriorSampleCountExceedsMaximum { requested_count: 65, max_count: 64 } with zero port calls; call error returns CallInvocation at 4096 bytes preserving downcast_member_source; mismatched form returns OutputFormMismatch(1B vs 16B); corrupt draw frame returns DrawReceiptConformance(TruncatedDrawEncodingHeader).
#[test]
fn producer_contract_refuses_excessive_sample_count_call_errors_form_mismatches_and_corrupt_receipts()
 {
    // Arrange
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    let uncalled_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x11_u8,
        false,
        TestMemberFault::None,
    ));
    let mut uncalled_members = EntropyMemberMap::new();
    let uncalled_dyn: Arc<dyn crate::port::IEntropyPort> = uncalled_port.clone();
    uncalled_members.insert(EntropyIdentifier::Os, uncalled_dyn);
    let uncalled_deps =
        build_entropy_call_deps(uncalled_members, EntropyCallDepsOverrides::default());
    let oversized_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        interior_sample_count: Some(MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT.saturating_add(1)),
        ..Default::default()
    });

    let mut failing_members = EntropyMemberMap::new();
    failing_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x22_u8,
            false,
            TestMemberFault::FailOnWidthWithSource {
                trigger_width: 4096,
                source: TestMemberRngError::DeviceReadIoFailure,
            },
        )),
    );
    let failing_deps =
        build_entropy_call_deps(failing_members, EntropyCallDepsOverrides::default());
    let zero_interior_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        interior_sample_count: Some(0),
        ..Default::default()
    });

    let mut mismatch_members = EntropyMemberMap::new();
    mismatch_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x33_u8,
            false,
            TestMemberFault::MismatchedOutputFormWidth { actual_width: 16 },
        )),
    );
    let mismatch_deps =
        build_entropy_call_deps(mismatch_members, EntropyCallDepsOverrides::default());

    let mut corrupt_members = EntropyMemberMap::new();
    corrupt_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x44_u8,
            false,
            TestMemberFault::CorruptDrawReceiptHeader,
        )),
    );
    let corrupt_deps =
        build_entropy_call_deps(corrupt_members, EntropyCallDepsOverrides::default());

    // Act
    let oversized_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &uncalled_deps,
        oversized_params,
        payload,
    ));
    let call_error_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &failing_deps,
        zero_interior_params,
        payload,
    ));
    let mismatch_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &mismatch_deps,
        zero_interior_params,
        payload,
    ));
    let corrupt_outcome = poll_future_to_completion(run_entropy_producer_contract(
        &corrupt_deps,
        zero_interior_params,
        payload,
    ));

    // Assert
    assert_eq!(uncalled_port.invocation_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        oversized_outcome,
        Err(
            EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 65,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            }
        )
    );

    let expected_call_error = EntropyError::from_member_source(build_entropy_member_source_params(
        TestMemberRngError::DeviceReadIoFailure,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));
    let actual_call_err = call_error_outcome.expect_err("member failure on 4096B");
    if let EntropyProducerContractErrorReturn::CallInvocation { error, .. } = &actual_call_err {
        assert_eq!(
            error.downcast_member_source::<TestMemberRngError>(),
            Some(&TestMemberRngError::DeviceReadIoFailure)
        );
    }
    assert_eq!(
        actual_call_err,
        EntropyProducerContractErrorReturn::CallInvocation {
            draw_byte_length: 4096,
            error: expected_call_error,
        }
    );

    assert_eq!(
        mismatch_outcome,
        Err(EntropyProducerContractErrorReturn::OutputFormMismatch {
            expected: build_entropy_output_forms(EntropyOutputFormsOverrides {
                random_bytes: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(1),
                    }
                )),
            }),
            actual: build_entropy_output_forms(EntropyOutputFormsOverrides {
                random_bytes: Some(build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(16),
                    }
                )),
            }),
        })
    );

    assert_eq!(
        corrupt_outcome,
        Err(EntropyProducerContractErrorReturn::DrawReceiptConformance {
            expected_form: build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
                draw_byte_length: Some(1),
            }),
            error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                actual_byte_length: 3,
                header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
            },
        })
    );
} // producer_contract_refuses_excessive_sample_count_call_errors_form_mismatches_and_corrupt_receipts

fn render_non_canonical_product_display(
    product: &EntropyDrawProduct,
    view: &EntropyDrawView,
) -> RenderedDrawDiagnostics {
    RenderedDrawDiagnostics {
        product_debug: format!("{product:?}"),
        product_display: String::from("EntropyDrawProduct(non_canonical_summary)"),
        view_debug: format!("{view:?}"),
        view_display: format!("{view}"),
    }
}

/// Covers: CR-05@v3, BRANCH-PRODUCER-CONTRACT-REQUEST-SAMPLE-ENCODING-FAILURE, BRANCH-PRODUCER-CONTRACT-UNEXPECTED-COMPOSITION-REFUSAL, BRANCH-PRODUCER-CONTRACT-NON-CANONICAL-DIAGNOSTIC
/// Contract: producer contract execution aborts with RequestSampleEncoding before member invocation when request sample encoding fails, surfaces UnexpectedCompositionRefusal before member invocation when accept_entropy rejects a sample against narrowed member bounds, and returns NonCanonicalDescriptorDiagnostic without leaking secret bytes when product or view diagnostic summaries deviate from canonical form-descriptor-only output.
/// Arrange: narrowed [16, 64] EntropyDeclaration with a registered TestEntropyMemberPort, built EntropyContractParams and idempotency key, out-of-range sample width [0] for encoding failure, outside-declared-bounds sample width [8] for composition refusal, and admitted sample width [16] paired with a non-canonical diagnostic renderer.
/// Act: poll execute_entropy_producer_contract across the encoding-failure, composition-refusal, and non-canonical-diagnostic execution payloads.
/// Assert: encoding failure returns Err(RequestSampleEncoding(ZeroDrawByteLength)) with zero port calls; composition refusal returns Err(UnexpectedCompositionRefusal(PlanDrawByteLengthOutsideDeclaredBounds)) with zero port calls; non-canonical diagnostic returns Err(NonCanonicalDescriptorDiagnostic { expected_form: SecretRandomBytes(16) }) after 1 port call.
#[test]
fn producer_contract_execution_surfaces_encoding_refusal_composition_refusal_and_non_canonical_diagnostic()
 {
    // Arrange
    let narrowed_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let port = Arc::new(TestEntropyMemberPort::new(
        narrowed_declaration,
        0x77_u8,
        false,
        TestMemberFault::None,
    ));
    let mut members = EntropyMemberMap::new();
    let port_dyn: Arc<dyn crate::port::IEntropyPort> = port.clone();
    members.insert(EntropyIdentifier::Os, port_dyn);
    let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    let contract_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let contract_payload =
        build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    // Act
    let encoding_err = poll_future_to_completion(execute_entropy_producer_contract(
        &deps,
        ProducerContractExecutionParams {
            contract_params,
            render_diagnostics: render_canonical_draw_diagnostics,
        },
        ProducerContractExecutionPayload {
            idempotency_key: contract_payload.idempotency_key,
            sample_widths: vec![0],
        },
    ));
    let calls_after_encoding_err = port.invocation_count.load(Ordering::SeqCst);

    let composition_err = poll_future_to_completion(execute_entropy_producer_contract(
        &deps,
        ProducerContractExecutionParams {
            contract_params,
            render_diagnostics: render_canonical_draw_diagnostics,
        },
        ProducerContractExecutionPayload {
            idempotency_key: contract_payload.idempotency_key,
            sample_widths: vec![8],
        },
    ));
    let calls_after_composition_err = port.invocation_count.load(Ordering::SeqCst);

    let diagnostic_err = poll_future_to_completion(execute_entropy_producer_contract(
        &deps,
        ProducerContractExecutionParams {
            contract_params,
            render_diagnostics: render_non_canonical_product_display,
        },
        ProducerContractExecutionPayload {
            idempotency_key: contract_payload.idempotency_key,
            sample_widths: vec![16],
        },
    ));
    let calls_after_diagnostic_err = port.invocation_count.load(Ordering::SeqCst);

    // Assert
    assert_eq!(calls_after_encoding_err, 0);
    assert_eq!(
        encoding_err,
        Err(EntropyProducerContractErrorReturn::RequestSampleEncoding(
            EntropyDeclarationError::ZeroDrawByteLength
        ))
    );
    assert_eq!(calls_after_composition_err, 0);
    assert_eq!(
        composition_err,
        Err(
            EntropyProducerContractErrorReturn::UnexpectedCompositionRefusal(
                EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds {
                    identifier: EntropyIdentifier::Os,
                    plan_draw_byte_length: 8,
                    declared_bounds: build_entropy_draw_bounds(
                        EntropyDrawBoundsConstructorParamsOverrides {
                            min_draw_byte_length: Some(16),
                            max_draw_byte_length: Some(64),
                        }
                    ),
                }
            )
        )
    );
    assert_eq!(calls_after_diagnostic_err, 1);
    assert_eq!(
        diagnostic_err,
        Err(
            EntropyProducerContractErrorReturn::NonCanonicalDescriptorDiagnostic {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(16),
                    }
                ),
            }
        )
    );
} // producer_contract_execution_surfaces_encoding_refusal_composition_refusal_and_non_canonical_diagnostic

struct ProducerErrorTraitCase {
    label: &'static str,
    error: EntropyProducerContractErrorReturn,
    expected_substring: &'static str,
    expects_source: bool,
}

/// Covers: CR-05@v3, BRANCH-PRODUCER-CONTRACT-ERROR-DISPLAY-SECRET-FREE, BRANCH-PRODUCER-CONTRACT-ERROR-SOURCE-DELEGATE, BRANCH-PRODUCER-CONTRACT-ERROR-SOURCE-LOCAL
/// Contract: EntropyProducerContractErrorReturn formats every variant with secret-free Display diagnostics, returns Some(&(dyn Error + 'static)) from Error::source on RequestSampleEncoding, UnexpectedCompositionRefusal, CallInvocation, and DrawReceiptConformance, returns None on InteriorSampleCountExceedsMaximum, OutputFormMismatch, and NonCanonicalDescriptorDiagnostic, and satisfies Debug + Eq + Error + Send + Sync + 'static.
/// Arrange: seven-row ProducerErrorTraitCase table covering every closed EntropyProducerContractErrorReturn variant constructed from builders.
/// Act: format each variant through std::fmt::Display and inspect std::error::Error::source.
/// Assert: Display contains expected non-secret diagnostic facts, Error::source.is_some() equals expects_source across all four delegating and three local variants, and compile-time trait bounds hold.
#[test]
fn producer_contract_error_display_and_source_format_secret_free_diagnostics_and_delegate_sources()
{
    // Arrange
    assert_error_bounds::<EntropyProducerContractErrorReturn>();
    let cases = [
        ProducerErrorTraitCase {
            label: "InteriorSampleCountExceedsMaximum",
            error: EntropyProducerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 80,
                max_count: 64,
            },
            expected_substring: "80",
            expects_source: false,
        },
        ProducerErrorTraitCase {
            label: "RequestSampleEncoding",
            error: EntropyProducerContractErrorReturn::RequestSampleEncoding(
                EntropyDeclarationError::ZeroDrawByteLength,
            ),
            expected_substring: "at least 1",
            expects_source: true,
        },
        ProducerErrorTraitCase {
            label: "UnexpectedCompositionRefusal",
            error: EntropyProducerContractErrorReturn::UnexpectedCompositionRefusal(
                EntropyCompositionRefusal::ZeroPlanDrawByteLength {
                    identifier: EntropyIdentifier::Os,
                },
            ),
            expected_substring: "entropy member 'os'",
            expects_source: true,
        },
        ProducerErrorTraitCase {
            label: "CallInvocation",
            error: EntropyProducerContractErrorReturn::CallInvocation {
                draw_byte_length: 48,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::PreEffectFailure),
                        detail: Some(EntropyRefusalDetail::UnselectedIdentifier {
                            identifier: EntropyIdentifier::Os,
                        }),
                    },
                )),
            },
            expected_substring: "48",
            expects_source: true,
        },
        ProducerErrorTraitCase {
            label: "OutputFormMismatch",
            error: EntropyProducerContractErrorReturn::OutputFormMismatch {
                expected: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(32),
                        },
                    )),
                }),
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
        ProducerErrorTraitCase {
            label: "DrawReceiptConformance",
            error: EntropyProducerContractErrorReturn::DrawReceiptConformance {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(24),
                    },
                ),
                error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                    actual_byte_length: 2,
                    header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
                },
            },
            expected_substring: "entropy_draw:secret_random_bytes:24B",
            expects_source: true,
        },
        ProducerErrorTraitCase {
            label: "NonCanonicalDescriptorDiagnostic",
            error: EntropyProducerContractErrorReturn::NonCanonicalDescriptorDiagnostic {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(16),
                    },
                ),
            },
            expected_substring: "entropy_draw:secret_random_bytes:16B",
            expects_source: false,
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
} // producer_contract_error_display_and_source_format_secret_free_diagnostics_and_delegate_sources
