//! Unit tests proving [`super::run_entropy_consumer_contract`] accepted-sample verification, sample-count bounds, fixture-preparation and composition refusals, and accepted-sample member error branches alongside consumer contract `test-support` builders and mock.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::acceptance::EntropyCompositionRefusal;
use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawBoundsConstructorParamsOverrides,
    EntropyDrawFormDescriptorOverrides, EntropyIdentifier, EntropyOutputFormsOverrides,
    build_entropy_declaration, build_entropy_draw_bounds, build_entropy_draw_form_descriptor,
    build_entropy_output_forms,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides,
    build_entropy_member_source_params,
};

use super::consumer_contract::execute_entropy_consumer_contract;
use super::interface::{
    EntropyConsumerContractErrorReturn, EntropyConsumerContractFn, EntropyMemberMap,
    MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
};
use super::interface_contract::ConsumerContractExecutionPayload;
use super::mock::{
    EntropyCallDepsOverrides, EntropyConsumerContractSuccessReturnOverrides,
    EntropyContractParamsOverrides, EntropyContractPayloadOverrides, build_entropy_call_deps,
    build_entropy_consumer_contract_success_return, build_entropy_contract_params,
    build_entropy_contract_payload, mock_run_entropy_consumer_contract,
};
use super::run_entropy_consumer_contract;
use super::test::{
    TestEntropyMemberPort, TestMemberFault, TestMemberRngError, poll_future_to_completion,
};

/// Covers: CR-05@v3, BRANCH-CONSUMER-CONTRACT-ALL-CASES-VERIFIED
/// Contract: run_entropy_consumer_contract and mock_run_entropy_consumer_contract satisfy EntropyConsumerContractFn, verify accepted FreshDraw samples across min/max/interior bounds, pre-run and receipt ValueRefusal ReceiptFormRefusal { expected_slot: Request } just outside bounds and on cross-slot mismatches, and ValueRefusal on persisted regression and seeded malformed canonical request encodings, tallying all three counts via checked addition.
/// Arrange: EntropyConsumerContractFn bindings to run_entropy_consumer_contract and mock_run_entropy_consumer_contract, conformant TestEntropyMemberPort instances for full [1, 4096], narrowed [32, 64] (excluding width 16), and singleton [24, 24] declarations, and built EntropyContractParams and EntropyContractPayload fixtures.
/// Act: poll run_entropy_consumer_contract across full (default 8 interior samples), narrowed (4 interior samples), and singleton (0 interior samples) configurations, and poll mock_run_entropy_consumer_contract.
/// Assert: full run returns Ok((10, 3, 13)) matching default build_entropy_consumer_contract_success_return, narrowed [32, 64] run returns Ok((6, 3, 9)), singleton [24, 24] run returns Ok((1, 2, 9)), and mock_run_entropy_consumer_contract returns built default Ok((10, 3, 13)).
#[test]
fn consumer_contract_verifies_accepted_samples_boundary_refusals_and_malformed_encodings_across_bounds()
 {
    // Arrange
    let runner_fn: EntropyConsumerContractFn = run_entropy_consumer_contract;
    let mock_fn: EntropyConsumerContractFn = mock_run_entropy_consumer_contract;
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    let full_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x61_u8,
        true,
        TestMemberFault::None,
    ));
    let mut full_members = EntropyMemberMap::new();
    let full_dyn: Arc<dyn crate::port::IEntropyPort> = full_port.clone();
    full_members.insert(EntropyIdentifier::Os, full_dyn);
    let full_deps = build_entropy_call_deps(full_members, EntropyCallDepsOverrides::default());
    let full_params = build_entropy_contract_params(EntropyContractParamsOverrides::default());

    let narrowed_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(32),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let mut narrowed_members = EntropyMemberMap::new();
    narrowed_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            narrowed_declaration,
            0x62_u8,
            false,
            TestMemberFault::None,
        )),
    );
    let narrowed_deps =
        build_entropy_call_deps(narrowed_members, EntropyCallDepsOverrides::default());
    let narrowed_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration),
        seed: Some(0x1122_3344_5566_7788),
        interior_sample_count: Some(4),
    });

    let singleton_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(24),
            max_draw_byte_length: Some(24),
            ..Default::default()
        });
    let mut singleton_members = EntropyMemberMap::new();
    singleton_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            singleton_declaration,
            0x63_u8,
            false,
            TestMemberFault::None,
        )),
    );
    let singleton_deps =
        build_entropy_call_deps(singleton_members, EntropyCallDepsOverrides::default());
    let singleton_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(singleton_declaration),
        interior_sample_count: Some(0),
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
        Ok(build_entropy_consumer_contract_success_return(
            EntropyConsumerContractSuccessReturnOverrides::default()
        ))
    );
    assert_eq!(full_port.invocation_count.load(Ordering::SeqCst), 26);
    assert_eq!(
        narrowed_result,
        Ok(build_entropy_consumer_contract_success_return(
            EntropyConsumerContractSuccessReturnOverrides {
                verified_accepted_sample_count: Some(6),
                verified_boundary_refusal_count: Some(3),
                verified_malformed_refusal_count: Some(9),
            }
        ))
    );
    assert_eq!(
        singleton_result,
        Ok(build_entropy_consumer_contract_success_return(
            EntropyConsumerContractSuccessReturnOverrides {
                verified_accepted_sample_count: Some(1),
                verified_boundary_refusal_count: Some(2),
                verified_malformed_refusal_count: Some(9),
            }
        ))
    );
    assert_eq!(
        mock_result,
        Ok(build_entropy_consumer_contract_success_return(
            EntropyConsumerContractSuccessReturnOverrides::default()
        ))
    );
} // consumer_contract_verifies_accepted_samples_boundary_refusals_and_malformed_encodings_across_bounds

/// Covers: CR-05@v3, BRANCH-CONSUMER-CONTRACT-SAMPLE-COUNT-EXCEEDS-MAXIMUM, BRANCH-CONSUMER-CONTRACT-ACCEPTED-SAMPLE-CALL-ERROR, BRANCH-CONSUMER-CONTRACT-ACCEPTED-OUTPUT-FORM-MISMATCH, BRANCH-CONSUMER-CONTRACT-ACCEPTED-RECEIPT-DECODE-FAILURE
/// Contract: run_entropy_consumer_contract rejects interior_sample_count > 64 prior to fixture construction or member calls, surfaces call_entropy errors on accepted samples as AcceptedSampleCall preserving opaque sources, rejects mismatched accepted-sample output forms as AcceptedSampleOutputFormMismatch, and surfaces accepted-sample draw receipt decode failures as AcceptedSampleReceiptDecode.
/// Arrange: built EntropyContractPayload and four configurations covering interior_sample_count 65, accepted-sample member error at 4096B, mismatched 16B output form for 1B draw, and truncated 3B draw receipt header for 1B draw.
/// Act: poll run_entropy_consumer_contract on all four configurations.
/// Assert: excessive sample count returns InteriorSampleCountExceedsMaximum(65, 64) with zero port calls; accepted-sample error returns AcceptedSampleCall at 4096B preserving downcast_member_source; mismatched form returns AcceptedSampleOutputFormMismatch(1B vs 16B); corrupt draw receipt returns AcceptedSampleReceiptDecode(TruncatedDrawEncodingHeader).
#[test]
fn consumer_contract_refuses_excessive_sample_count_and_accepted_sample_call_form_and_decode_failures()
 {
    // Arrange
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    let uncalled_port = Arc::new(TestEntropyMemberPort::new(
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
        0x10_u8,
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

    let zero_interior_params = build_entropy_contract_params(EntropyContractParamsOverrides {
        interior_sample_count: Some(0),
        ..Default::default()
    });

    let mut call_err_members = EntropyMemberMap::new();
    call_err_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x20_u8,
            false,
            TestMemberFault::FailOnWidthWithSource {
                trigger_width: 4096,
                source: TestMemberRngError::OsPoolNotSeeded,
            },
        )),
    );
    let call_err_deps =
        build_entropy_call_deps(call_err_members, EntropyCallDepsOverrides::default());

    let mut mismatch_members = EntropyMemberMap::new();
    mismatch_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x30_u8,
            false,
            TestMemberFault::MismatchedOutputFormWidth { actual_width: 16 },
        )),
    );
    let mismatch_deps =
        build_entropy_call_deps(mismatch_members, EntropyCallDepsOverrides::default());

    let mut decode_err_members = EntropyMemberMap::new();
    decode_err_members.insert(
        EntropyIdentifier::Os,
        Arc::new(TestEntropyMemberPort::new(
            build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default()),
            0x40_u8,
            false,
            TestMemberFault::CorruptDrawReceiptHeader,
        )),
    );
    let decode_err_deps =
        build_entropy_call_deps(decode_err_members, EntropyCallDepsOverrides::default());

    // Act
    let oversized_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &uncalled_deps,
        oversized_params,
        payload,
    ));
    let call_err_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &call_err_deps,
        zero_interior_params,
        payload,
    ));
    let mismatch_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &mismatch_deps,
        zero_interior_params,
        payload,
    ));
    let decode_err_outcome = poll_future_to_completion(run_entropy_consumer_contract(
        &decode_err_deps,
        zero_interior_params,
        payload,
    ));

    // Assert
    assert_eq!(uncalled_port.invocation_count.load(Ordering::SeqCst), 0);
    assert_eq!(
        oversized_outcome,
        Err(
            EntropyConsumerContractErrorReturn::InteriorSampleCountExceedsMaximum {
                requested_count: 65,
                max_count: MAX_ENTROPY_CONTRACT_INTERIOR_SAMPLE_COUNT,
            }
        )
    );

    let expected_call_error = EntropyError::from_member_source(build_entropy_member_source_params(
        TestMemberRngError::OsPoolNotSeeded,
        EntropyMemberSourceParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
        },
    ));
    let actual_call_err = call_err_outcome.expect_err("accepted sample call error at 4096B");
    if let EntropyConsumerContractErrorReturn::AcceptedSampleCall { error, .. } = &actual_call_err {
        assert_eq!(
            error.downcast_member_source::<TestMemberRngError>(),
            Some(&TestMemberRngError::OsPoolNotSeeded)
        );
    }
    assert_eq!(
        actual_call_err,
        EntropyConsumerContractErrorReturn::AcceptedSampleCall {
            draw_byte_length: 4096,
            error: expected_call_error,
        }
    );

    assert_eq!(
        mismatch_outcome,
        Err(
            EntropyConsumerContractErrorReturn::AcceptedSampleOutputFormMismatch {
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
            }
        )
    );

    assert_eq!(
        decode_err_outcome,
        Err(
            EntropyConsumerContractErrorReturn::AcceptedSampleReceiptDecode {
                expected_form: build_entropy_draw_form_descriptor(
                    EntropyDrawFormDescriptorOverrides {
                        draw_byte_length: Some(1),
                    }
                ),
                error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                    actual_byte_length: 3,
                    header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
                },
            }
        )
    );
} // consumer_contract_refuses_excessive_sample_count_and_accepted_sample_call_form_and_decode_failures

/// Covers: CR-05@v3, BRANCH-CONSUMER-CONTRACT-FIXTURE-PREPARATION-FAILURE, BRANCH-CONSUMER-CONTRACT-UNEXPECTED-COMPOSITION-REFUSAL
/// Contract: consumer contract execution aborts with FixturePreparation before member invocation when encoding an accepted sample fails, and surfaces UnexpectedCompositionRefusal before member invocation when accept_entropy refuses a sample against narrowed member bounds.
/// Arrange: narrowed [16, 64] EntropyDeclaration with a registered TestEntropyMemberPort, built EntropyContractParams and idempotency key, out-of-range accepted_widths [0] for fixture preparation failure, and outside-declared-bounds accepted_widths [8] for composition refusal.
/// Act: poll execute_entropy_consumer_contract on both execution payloads.
/// Assert: fixture preparation failure returns Err(FixturePreparation(ZeroDrawByteLength)) with zero port calls; composition refusal returns Err(UnexpectedCompositionRefusal(PlanDrawByteLengthOutsideDeclaredBounds)) with zero port calls.
#[test]
fn consumer_contract_execution_surfaces_fixture_preparation_and_unexpected_composition_refusals() {
    // Arrange
    let narrowed_declaration =
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            min_draw_byte_length: Some(16),
            max_draw_byte_length: Some(64),
            ..Default::default()
        });
    let port = Arc::new(TestEntropyMemberPort::new(
        narrowed_declaration,
        0x55_u8,
        false,
        TestMemberFault::None,
    ));
    let mut members = EntropyMemberMap::new();
    let port_dyn: Arc<dyn crate::port::IEntropyPort> = port.clone();
    members.insert(EntropyIdentifier::Os, port_dyn);
    let deps = build_entropy_call_deps(members, EntropyCallDepsOverrides::default());
    let params = build_entropy_contract_params(EntropyContractParamsOverrides {
        declaration: Some(narrowed_declaration),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let payload = build_entropy_contract_payload(EntropyContractPayloadOverrides::default());

    // Act
    let fixture_err = poll_future_to_completion(execute_entropy_consumer_contract(
        &deps,
        params,
        ConsumerContractExecutionPayload {
            idempotency_key: payload.idempotency_key,
            accepted_widths: vec![0],
            boundary_fixtures: Vec::new(),
            malformed_cases: Vec::new(),
        },
    ));
    let calls_after_fixture_err = port.invocation_count.load(Ordering::SeqCst);

    let composition_err = poll_future_to_completion(execute_entropy_consumer_contract(
        &deps,
        params,
        ConsumerContractExecutionPayload {
            idempotency_key: payload.idempotency_key,
            accepted_widths: vec![8],
            boundary_fixtures: Vec::new(),
            malformed_cases: Vec::new(),
        },
    ));
    let calls_after_composition_err = port.invocation_count.load(Ordering::SeqCst);

    // Assert
    assert_eq!(calls_after_fixture_err, 0);
    assert_eq!(
        fixture_err,
        Err(EntropyConsumerContractErrorReturn::FixturePreparation(
            EntropyDeclarationError::ZeroDrawByteLength
        ))
    );
    assert_eq!(calls_after_composition_err, 0);
    assert_eq!(
        composition_err,
        Err(
            EntropyConsumerContractErrorReturn::UnexpectedCompositionRefusal(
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
} // consumer_contract_execution_surfaces_fixture_preparation_and_unexpected_composition_refusals
