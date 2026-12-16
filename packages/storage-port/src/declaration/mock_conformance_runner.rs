//! Execution engine for [`run_storage_declaration_form_conformance`] replaying persisted regression fixtures and
//! `FileFailurePersistence::SourceParallel("proptest-regressions")` ahead of empty-encoding, unsupported-version,
//! boundary sample batches, and seeded `proptest` checks.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use proptest::prelude::BoxedStrategy;
use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestError, TestRng, TestRunner,
};

use super::interface_forms::{
    StorageCheckpointForm, StorageCheckpointResultForm, StorageTransactionForm,
    StorageTransactionResultForm,
};
use super::interface_products::{
    StorageCheckpointRequestProduct, StorageCheckpointResponseProduct,
    StorageTransactionRequestProduct, StorageTransactionResponseProduct,
};
use super::mock_conformance::{
    InternalConformanceCountReturn, InternalConformanceStepReturn, StorageFormConformanceCheck,
    StorageFormConformanceDeps, StorageFormConformanceError, StorageFormConformanceParams,
    StorageFormConformancePayload, StorageFormConformanceReturn,
    StorageFormConformanceSuccessReturn,
};
use super::mock_conformance_checks::{
    verify_cp_request_case, verify_cp_response_case, verify_single_use_ticket_borrowed,
    verify_subject, verify_tx_request_case, verify_tx_response_case,
};
use super::mock_malformed::{
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_checkpoint_response_for_form,
    arb_malformed_storage_transaction_request_for_form,
    arb_malformed_storage_transaction_response_for_form,
};
use super::mock_proptest::{
    StorageFormSampleParams, arb_single_use_storage_checkpoint_ticket_for_form,
    arb_storage_checkpoint_request_for_form, arb_storage_checkpoint_response_for_form,
    arb_storage_transaction_request_for_form, arb_storage_transaction_response_for_form,
    build_storage_checkpoint_request_form_samples, build_storage_checkpoint_response_form_samples,
    build_storage_transaction_request_form_samples,
    build_storage_transaction_response_form_samples, ticket_bearing_checkpoint_forms,
};

fn run_seeded_strategy<T, F>(
    check: StorageFormConformanceCheck,
    params: StorageFormConformanceParams,
    strategy: BoxedStrategy<T>,
    check_fn: F,
) -> InternalConformanceCountReturn
where
    T: std::fmt::Debug + 'static,
    F: Fn(&T) -> InternalConformanceStepReturn,
{
    let cases = usize::try_from(params.proptest_cases).expect("u32 proptest_cases fits in usize");
    let config = Config {
        cases: params.proptest_cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.seed);
    let mut runner = TestRunner::new_with_rng(config, rng);
    match runner.run(&strategy, |sample| {
        check_fn(&sample).map_err(|err| TestCaseError::fail(err.to_string()))
    }) {
        Ok(()) => Ok(cases),
        Err(TestError::Fail(reason, shrunk)) => {
            check_fn(&shrunk)?;
            Err(StorageFormConformanceError {
                check,
                detail: reason.to_string(),
                decode_error: None,
            })
        }
        Err(TestError::Abort(reason)) => Err(StorageFormConformanceError {
            check,
            detail: reason.to_string(),
            decode_error: None,
        }),
    }
}

/// Replays persisted regression fixtures and executes valid round-trip, deterministic re-encoding,
/// empty-encoding, unsupported-version, and shrinking malformed-encoding refusal checks across all
/// closed form variants of all five owned storage boundary product wrappers.
pub fn run_storage_declaration_form_conformance(
    _deps: &StorageFormConformanceDeps,
    params: StorageFormConformanceParams,
    payload: StorageFormConformancePayload,
) -> StorageFormConformanceReturn {
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        verify_subject(
            &regression.subject,
            regression.expect_valid,
            &regression.case_label,
        )?;
        cases_verified = cases_verified.saturating_add(1);
    }

    let sample_params = StorageFormSampleParams {
        seeded_cases: 1,
        seed: params.seed,
    };

    for form in StorageTransactionForm::ALL {
        verify_tx_request_case(
            form,
            &StorageTransactionRequestProduct {
                form,
                canonical_bytes: Vec::new(),
            },
            false,
            "tx_request_empty",
        )?;
        for bad_ver in [0_u8, 2_u8, u8::MAX] {
            verify_tx_request_case(
                form,
                &StorageTransactionRequestProduct {
                    form,
                    canonical_bytes: vec![bad_ver, 0xAA_u8],
                },
                false,
                "tx_request_bad_version",
            )?;
        }
        cases_verified = cases_verified.saturating_add(4);
        for sample in build_storage_transaction_request_form_samples(form, sample_params) {
            verify_tx_request_case(form, &sample, true, "tx_request_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::ValidRoundTrip,
            params,
            arb_storage_transaction_request_for_form(form),
            |s| verify_tx_request_case(form, s, true, "tx_request_valid_proptest"),
        )?);
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::MalformedRejected,
            params,
            arb_malformed_storage_transaction_request_for_form(form),
            |s| verify_tx_request_case(form, s, false, "tx_request_malformed_proptest"),
        )?);
    }

    for form in StorageTransactionResultForm::ALL {
        verify_tx_response_case(
            form,
            None,
            &StorageTransactionResponseProduct {
                form,
                canonical_bytes: Vec::new(),
            },
            false,
            "tx_response_empty",
        )?;
        for bad_ver in [0_u8, 2_u8, u8::MAX] {
            verify_tx_response_case(
                form,
                None,
                &StorageTransactionResponseProduct {
                    form,
                    canonical_bytes: vec![bad_ver, 0xBB_u8],
                },
                false,
                "tx_response_bad_version",
            )?;
        }
        cases_verified = cases_verified.saturating_add(4);
        for sample in build_storage_transaction_response_form_samples(form, sample_params) {
            verify_tx_response_case(form, None, &sample, true, "tx_response_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::ValidRoundTrip,
            params,
            arb_storage_transaction_response_for_form(form),
            |s| verify_tx_response_case(form, None, s, true, "tx_response_valid_proptest"),
        )?);
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::MalformedRejected,
            params,
            arb_malformed_storage_transaction_response_for_form(form),
            |s| verify_tx_response_case(form, None, s, false, "tx_response_malformed_proptest"),
        )?);
    }

    for form in ticket_bearing_checkpoint_forms() {
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::ValidRoundTrip,
            params,
            arb_single_use_storage_checkpoint_ticket_for_form(form),
            |s| verify_single_use_ticket_borrowed(form, s, true, "ticket_valid_proptest"),
        )?);
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::MalformedRejected,
            params,
            arb_malformed_single_use_storage_checkpoint_ticket_for_form(form),
            |s| verify_single_use_ticket_borrowed(form, s, false, "ticket_malformed_proptest"),
        )?);
    }

    for form in StorageCheckpointForm::ALL {
        verify_cp_request_case(
            form,
            &StorageCheckpointRequestProduct {
                form,
                canonical_bytes: Vec::new(),
            },
            false,
            "cp_request_empty",
        )?;
        for bad_ver in [0_u8, 2_u8, u8::MAX] {
            verify_cp_request_case(
                form,
                &StorageCheckpointRequestProduct {
                    form,
                    canonical_bytes: vec![bad_ver, 0xCC_u8],
                },
                false,
                "cp_request_bad_version",
            )?;
        }
        cases_verified = cases_verified.saturating_add(4);
        for sample in build_storage_checkpoint_request_form_samples(form, sample_params) {
            verify_cp_request_case(form, &sample, true, "cp_request_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::ValidRoundTrip,
            params,
            arb_storage_checkpoint_request_for_form(form),
            |s| verify_cp_request_case(form, s, true, "cp_request_valid_proptest"),
        )?);
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::MalformedRejected,
            params,
            arb_malformed_storage_checkpoint_request_for_form(form),
            |s| verify_cp_request_case(form, s, false, "cp_request_malformed_proptest"),
        )?);
    }

    for form in StorageCheckpointResultForm::ALL {
        verify_cp_response_case(
            form,
            None,
            &StorageCheckpointResponseProduct {
                form,
                canonical_bytes: Vec::new(),
            },
            false,
            "cp_response_empty",
        )?;
        for bad_ver in [0_u8, 2_u8, u8::MAX] {
            verify_cp_response_case(
                form,
                None,
                &StorageCheckpointResponseProduct {
                    form,
                    canonical_bytes: vec![bad_ver, 0xDD_u8],
                },
                false,
                "cp_response_bad_version",
            )?;
        }
        cases_verified = cases_verified.saturating_add(4);
        for sample in build_storage_checkpoint_response_form_samples(form, sample_params) {
            verify_cp_response_case(form, None, &sample, true, "cp_response_sample")?;
            cases_verified = cases_verified.saturating_add(1);
        }
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::ValidRoundTrip,
            params,
            arb_storage_checkpoint_response_for_form(form),
            |s| verify_cp_response_case(form, None, s, true, "cp_response_valid_proptest"),
        )?);
        cases_verified = cases_verified.saturating_add(run_seeded_strategy(
            StorageFormConformanceCheck::MalformedRejected,
            params,
            arb_malformed_storage_checkpoint_response_for_form(form),
            |s| verify_cp_response_case(form, None, s, false, "cp_response_malformed_proptest"),
        )?);
    }

    Ok(StorageFormConformanceSuccessReturn { cases_verified })
}
