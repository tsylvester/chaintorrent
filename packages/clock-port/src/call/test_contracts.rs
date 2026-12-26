//! Unit tests proving `run_clock_producer_contract`, `run_clock_consumer_contract`, `ClockContractViolation` diagnostics and `Error::source`, and contract-runner builders.

use std::collections::BTreeMap;
use std::error::Error;
use std::future::ready;
use std::num::NonZeroUsize;

use crate::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationError, ClockDeclarationOverrides,
    ClockIdentifier, ClockRequestForm, ClockRequestView, ClockTimestampForm,
    ClockTimestampProductOverrides, FreshnessWindowBoundsOverrides, MAX_REPRESENTABLE_CLOCK_MILLIS,
    MAX_RETRY_CEILING_MILLIS, build_clock_declaration, build_clock_timestamp_product,
    build_freshness_window_bounds, wrap_raw_clock_timestamp_encoding_for_test,
};
use crate::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParamsOverrides,
    SyntheticClockMemberError, SyntheticClockMemberErrorOverrides, build_clock_error,
    build_synthetic_clock_member_error,
};
use crate::port::{
    ClockCallFuture, ClockInvocationEnvelope, ClockPortParams, ClockPortPayload, ClockPortReturn,
    IClockPort,
};

use super::interface::{
    ClockConsumerContractDeps, ClockConsumerContractFuture, ClockConsumerContractParams,
    ClockConsumerContractPayload, ClockConsumerContractReport, ClockConsumerContractReturn,
    ClockContractViolation, ClockProducerContractDeps, ClockProducerContractFuture,
    ClockProducerContractParams, ClockProducerContractPayload, ClockProducerContractReport,
    ClockProducerContractReturn, DEFAULT_CLOCK_CONTRACT_SEED, RunClockConsumerContractFn,
    RunClockProducerContractFn,
};
use super::mock::{
    CallClockDepsOverrides, ClockConsumerContractDepsOverrides,
    ClockConsumerContractParamsOverrides, ClockConsumerContractPayloadOverrides,
    ClockProducerContractDepsOverrides, ClockProducerContractParamsOverrides,
    ClockProducerContractPayloadOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_clock_consumer_contract_deps, build_clock_consumer_contract_params,
    build_clock_consumer_contract_payload, build_clock_producer_contract_deps,
    build_clock_producer_contract_params, build_clock_producer_contract_payload,
    build_wired_clock_member,
};
use super::test::{ScriptedOutcomeClockPort, TestCohesiveClockPort, poll_future_ready};
use super::{run_clock_consumer_contract, run_clock_producer_contract};

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}
const fn assert_send<T: Send>() {}

#[derive(Clone, Copy)]
enum DefectiveBehavior {
    CorruptEmittedTimestampBytes,
    PermitUnacceptedDescriptor,
    PermitAuthorityWidening,
    PermitResumeByKey,
    RejectMaxFreshnessAnchorBound,
    MisclassifyMalformedAsPreEffect,
    AcceptMalformedPayload,
}

struct DefectiveClockPort {
    inner: TestCohesiveClockPort,
    declaration: ClockDeclaration,
    behavior: DefectiveBehavior,
}

impl DefectiveClockPort {
    fn new(declaration: ClockDeclaration, behavior: DefectiveBehavior) -> Self {
        let inner = TestCohesiveClockPort::new(
            declaration.clone(),
            1_700_000_020_000_u64,
            50_000_u64,
            MAX_RETRY_CEILING_MILLIS,
            None,
        );
        Self {
            inner,
            declaration,
            behavior,
        }
    }
}

impl DefectiveClockPort {
    fn defect_override(
        &self,
        params: &ClockPortParams,
        payload: &ClockPortPayload,
    ) -> Option<ClockPortReturn> {
        let requested_form = params.plan_params.requested_form;
        match self.behavior {
            DefectiveBehavior::CorruptEmittedTimestampBytes => {
                Some(Ok(wrap_raw_clock_timestamp_encoding_for_test(
                    requested_form.expected_output_form(),
                    vec![0_u8, 1_u8],
                )))
            }
            DefectiveBehavior::PermitUnacceptedDescriptor => {
                if !self.declaration.accepts_request_form(requested_form) {
                    return Some(Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(requested_form.expected_output_form()),
                            view: None,
                        },
                    )));
                }
                None
            }
            DefectiveBehavior::PermitAuthorityWidening => {
                if self.declaration.accepts_request_form(requested_form)
                    && !self
                        .declaration
                        .granted_authority_scope()
                        .permits_scope(params.plan_params.required_authority_scope)
                {
                    return Some(Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(requested_form.expected_output_form()),
                            view: None,
                        },
                    )));
                }
                None
            }
            DefectiveBehavior::PermitResumeByKey => {
                if matches!(payload.envelope, ClockInvocationEnvelope::ResumeByKey) {
                    return Some(Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(requested_form.expected_output_form()),
                            view: None,
                        },
                    )));
                }
                None
            }
            DefectiveBehavior::RejectMaxFreshnessAnchorBound => {
                if let ClockInvocationEnvelope::Fresh(ref product) = payload.envelope
                    && let Ok(ClockRequestView::FreshnessWindowCheck {
                        anchor_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                        ..
                    }) = product.decode_receipt(requested_form)
                {
                    return Some(Err(build_clock_error(
                        ClockErrorConstructorParamsOverrides {
                            disposition: Some(ClockDisposition::ValueRefusal),
                            cause: Some(ClockErrorCause::from_member_error(
                                ClockDeclarationError::TimestampExceedsMaximum {
                                    actual_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                                    max_millis: MAX_REPRESENTABLE_CLOCK_MILLIS,
                                },
                            )),
                        },
                    )));
                }
                None
            }
            DefectiveBehavior::MisclassifyMalformedAsPreEffect => {
                if let ClockInvocationEnvelope::Fresh(ref product) = payload.envelope
                    && self.declaration.accepts_request_form(requested_form)
                    && product.form() == requested_form
                    && product.decode_receipt(requested_form).is_err()
                {
                    return Some(Err(build_clock_error(
                        ClockErrorConstructorParamsOverrides {
                            disposition: Some(ClockDisposition::PreEffectFailure),
                            cause: Some(ClockErrorCause::from_member_error(
                                build_synthetic_clock_member_error(
                                    SyntheticClockMemberErrorOverrides::default(),
                                ),
                            )),
                        },
                    )));
                }
                None
            }
            DefectiveBehavior::AcceptMalformedPayload => {
                if let ClockInvocationEnvelope::Fresh(ref product) = payload.envelope
                    && self.declaration.accepts_request_form(requested_form)
                    && product.form() == requested_form
                    && product.decode_receipt(requested_form).is_err()
                {
                    return Some(Ok(build_clock_timestamp_product(
                        ClockTimestampProductOverrides {
                            form: Some(requested_form.expected_output_form()),
                            view: None,
                        },
                    )));
                }
                None
            }
        }
    }
}

impl IClockPort for DefectiveClockPort {
    fn read(&self, params: ClockPortParams, payload: ClockPortPayload) -> ClockPortReturn {
        if let Some(overridden) = self.defect_override(&params, &payload) {
            return overridden;
        }
        self.inner.read(params, payload)
    }

    fn wait_retry<'a>(
        &'a self,
        params: ClockPortParams,
        payload: ClockPortPayload,
    ) -> ClockCallFuture<'a> {
        if let Some(overridden) = self.defect_override(&params, &payload) {
            return Box::pin(ready(overridden));
        }
        self.inner.wait_retry(params, payload)
    }
}

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-SUCCESS, BRANCH-WAIT-CLOCK-RETRY-SUCCESS, BRANCH-READ-CLOCK-UNSELECTED-IDENTIFIER, BRANCH-READ-CLOCK-PORT-ERROR-PROPAGATED
/// Contract: run_clock_producer_contract satisfies RunClockProducerContractFn, verifies every accepted form of a cohesive OsClock member deterministically across valid samples, and surfaces UnwiredTargetIdentifier, ProducerInvocationErrored, and EmittedReceiptDecodeFailed on defective setups.
/// Arrange: (1) cohesive four-form OsClock member with max-ceiling deadline, (2) empty CallClockDeps, (3) scripted port returning PreEffectFailure, and (4) defective port emitting a 2-byte truncated timestamp product under WallClock.
/// Act: invoke run_clock_producer_contract via RunClockProducerContractFn twice on setup 1 with identical seeds and once on setups 2, 3, and 4.
/// Assert: setup 1 returns identical Ok(ClockProducerContractReport) across both runs with verified_member OsClock, verified_form_count 4, and verified_sample_count > 16; setup 2 returns Err(UnwiredTargetIdentifier { identifier: OsClock }); setup 3 returns Err(ProducerInvocationErrored) whose Error::source downcasts to the expected PreEffectFailure ClockError and whose nested member_source downcasts to the expected SyntheticClockMemberError; and setup 4 returns Err(EmittedReceiptDecodeFailed) with TruncatedProductHeader { actual_byte_length: 2 }.
#[test]
fn producer_contract_runner_verifies_all_declared_forms_and_detects_violations() {
    // Arrange
    let runner_fn: RunClockProducerContractFn = run_clock_producer_contract;
    let four_samples = NonZeroUsize::MIN.saturating_add(3);
    let full_declaration = build_clock_declaration(ClockDeclarationOverrides::default());
    let valid_deps = build_clock_producer_contract_deps(
        build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(TestCohesiveClockPort::new(
                        full_declaration.clone(),
                        1_700_000_020_000_u64,
                        50_000_u64,
                        MAX_RETRY_CEILING_MILLIS,
                        None,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(full_declaration),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        ),
        ClockProducerContractDepsOverrides::default(),
    );
    let contract_params =
        build_clock_producer_contract_params(ClockProducerContractParamsOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            sample_count_per_form: Some(four_samples),
            deterministic_seed: Some(DEFAULT_CLOCK_CONTRACT_SEED),
        });
    let contract_payload =
        build_clock_producer_contract_payload(ClockProducerContractPayloadOverrides::default());

    let unwired_deps = build_clock_producer_contract_deps(
        build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default()),
        ClockProducerContractDepsOverrides::default(),
    );

    let wall_only_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let errored_deps = build_clock_producer_contract_deps(
        build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(ScriptedOutcomeClockPort::once(
                        Err(build_clock_error(ClockErrorConstructorParamsOverrides {
                            disposition: Some(ClockDisposition::PreEffectFailure),
                            cause: Some(ClockErrorCause::from_member_error(
                                build_synthetic_clock_member_error(
                                    SyntheticClockMemberErrorOverrides::default(),
                                ),
                            )),
                        })),
                        false,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_only_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        ),
        ClockProducerContractDepsOverrides::default(),
    );
    let corrupt_output_deps = build_clock_producer_contract_deps(
        build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(DefectiveClockPort::new(
                        wall_only_decl.clone(),
                        DefectiveBehavior::CorruptEmittedTimestampBytes,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(wall_only_decl),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        ),
        ClockProducerContractDepsOverrides::default(),
    );

    // Act
    let first_valid = poll_future_ready(runner_fn(&valid_deps, contract_params, contract_payload));
    let second_valid = poll_future_ready(runner_fn(&valid_deps, contract_params, contract_payload));
    let unwired_outcome =
        poll_future_ready(runner_fn(&unwired_deps, contract_params, contract_payload));
    let errored_outcome =
        poll_future_ready(runner_fn(&errored_deps, contract_params, contract_payload));
    let corrupt_outcome = poll_future_ready(runner_fn(
        &corrupt_output_deps,
        contract_params,
        contract_payload,
    ));

    // Assert
    let report = first_valid.expect("cohesive four-form OsClock must pass producer contract");
    assert_eq!(Ok(report), second_valid);
    assert_eq!(report.verified_member, ClockIdentifier::OsClock);
    assert_eq!(report.verified_form_count, 4_usize);
    assert!(report.verified_sample_count > 16_usize);

    assert_eq!(
        unwired_outcome,
        Err(ClockContractViolation::UnwiredTargetIdentifier {
            identifier: ClockIdentifier::OsClock,
        })
    );

    let expected_producer_member =
        build_synthetic_clock_member_error(SyntheticClockMemberErrorOverrides::default());
    let expected_producer_error = build_clock_error(ClockErrorConstructorParamsOverrides {
        disposition: Some(ClockDisposition::PreEffectFailure),
        cause: Some(ClockErrorCause::from_member_error(expected_producer_member)),
    });
    let errored_violation = errored_outcome.expect_err("port error must fail producer contract");
    assert_eq!(
        errored_violation,
        ClockContractViolation::ProducerInvocationErrored {
            form: ClockRequestForm::WallClockSample,
            error: build_clock_error(ClockErrorConstructorParamsOverrides {
                disposition: Some(ClockDisposition::PreEffectFailure),
                cause: Some(ClockErrorCause::from_member_error(expected_producer_member)),
            }),
        }
    );
    let recovered_clock_error = errored_violation
        .source()
        .and_then(|cause| cause.downcast_ref::<ClockError>())
        .expect("ProducerInvocationErrored::source must downcast to ClockError");
    assert_eq!(recovered_clock_error, &expected_producer_error);
    assert_eq!(
        recovered_clock_error.downcast_member_source::<SyntheticClockMemberError>(),
        Some(&expected_producer_member)
    );

    assert_eq!(
        corrupt_outcome,
        Err(ClockContractViolation::EmittedReceiptDecodeFailed {
            expected_form: ClockTimestampForm::WallClock,
            decode_error: ClockDeclarationError::TruncatedProductHeader {
                actual_byte_length: 2_usize,
            },
        })
    );
} // producer_contract_runner_verifies_all_declared_forms_and_detects_violations

/// Covers: XA-06@v3, XA-10@v3, BRANCH-READ-CLOCK-SUCCESS, BRANCH-WAIT-CLOCK-RETRY-SUCCESS, BRANCH-READ-CLOCK-RESUME-BY-KEY-REFUSED, BRANCH-READ-CLOCK-INPUT-FORM-REFUSED, BRANCH-READ-CLOCK-PORT-ERROR-PROPAGATED, BRANCH-READ-CLOCK-WAIT-FORM-REFUSED, BRANCH-WAIT-CLOCK-RETRY-READ-FORM-REFUSED
/// Contract: run_clock_consumer_contract satisfies RunClockConsumerContractFn, verifies accepted samples, unaccepted descriptors, authority widening, ResumeByKey, boundary extremes, and malformed ValueRefusal outcomes across four-form and restricted-scope members, and detects every defective port classification.
/// Arrange: cohesive four-form and WallClockReadOnly OsClock setups alongside seven defective setups (unwired target, unaccepted descriptor permitted, authority widening permitted, ResumeByKey permitted, boundary extreme rejected, malformed payload misclassified as PreEffectFailure, and malformed payload accepted).
/// Act: invoke run_clock_consumer_contract across both valid setups and all seven defective setups.
/// Assert: both valid setups return Ok(ClockConsumerContractReport) with non-zero accepted_sample_count, refused_descriptor_count, boundary_case_count, and malformed_refusal_count, and each defective setup returns its exact whole-error ClockContractViolation variant.
#[test]
fn consumer_contract_runner_verifies_acceptance_boundaries_malformed_refusals_and_detects_defects()
{
    // Arrange
    assert_send_sync_static::<ClockProducerContractDeps>();
    assert_send_sync_static::<ClockProducerContractParams>();
    assert_send_sync_static::<ClockProducerContractPayload>();
    assert_send_sync_static::<ClockProducerContractReport>();
    assert_send_sync_static::<ClockProducerContractReturn>();
    assert_send::<ClockProducerContractFuture<'_>>();
    assert_send_sync_static::<ClockConsumerContractDeps>();
    assert_send_sync_static::<ClockConsumerContractParams>();
    assert_send_sync_static::<ClockConsumerContractPayload>();
    assert_send_sync_static::<ClockConsumerContractReport>();
    assert_send_sync_static::<ClockConsumerContractReturn>();
    assert_send::<ClockConsumerContractFuture<'_>>();

    let runner_fn: RunClockConsumerContractFn = run_clock_consumer_contract;
    let two_samples = NonZeroUsize::MIN.saturating_add(1);
    let params = build_clock_consumer_contract_params(ClockConsumerContractParamsOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        sample_count_per_form: Some(two_samples),
        deterministic_seed: Some(DEFAULT_CLOCK_CONTRACT_SEED),
    });
    let payload =
        build_clock_consumer_contract_payload(ClockConsumerContractPayloadOverrides::default());

    let full_decl = build_clock_declaration(ClockDeclarationOverrides::default());
    let full_valid_deps = build_clock_consumer_contract_deps(
        build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(TestCohesiveClockPort::new(
                        full_decl.clone(),
                        1_700_000_020_000_u64,
                        50_000_u64,
                        MAX_RETRY_CEILING_MILLIS,
                        None,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(full_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        ),
        ClockConsumerContractDepsOverrides::default(),
    );

    let restricted_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallClockReadOnly),
        accepted_request_forms: Some(std::collections::BTreeSet::from([
            ClockRequestForm::WallClockSample,
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let restricted_valid_deps = build_clock_consumer_contract_deps(
        build_call_clock_deps(
            BTreeMap::from([(
                ClockIdentifier::OsClock,
                build_wired_clock_member(
                    Box::new(TestCohesiveClockPort::new(
                        restricted_decl.clone(),
                        1_700_000_020_000_u64,
                        50_000_u64,
                        MAX_RETRY_CEILING_MILLIS,
                        None,
                    )),
                    WiredClockMemberOverrides {
                        declaration: Some(restricted_decl.clone()),
                    },
                ),
            )]),
            CallClockDepsOverrides::default(),
        ),
        ClockConsumerContractDepsOverrides::default(),
    );

    let unwired_deps = build_clock_consumer_contract_deps(
        build_call_clock_deps(BTreeMap::new(), CallClockDepsOverrides::default()),
        ClockConsumerContractDepsOverrides::default(),
    );

    let defective_cases = [
        (
            restricted_decl.clone(),
            DefectiveBehavior::PermitUnacceptedDescriptor,
        ),
        (
            restricted_decl.clone(),
            DefectiveBehavior::PermitAuthorityWidening,
        ),
        (
            restricted_decl.clone(),
            DefectiveBehavior::PermitResumeByKey,
        ),
        (full_decl, DefectiveBehavior::RejectMaxFreshnessAnchorBound),
        (
            restricted_decl.clone(),
            DefectiveBehavior::MisclassifyMalformedAsPreEffect,
        ),
        (restricted_decl, DefectiveBehavior::AcceptMalformedPayload),
    ];

    // Act
    let full_report = poll_future_ready(runner_fn(&full_valid_deps, params, payload))
        .expect("four-form OsClock must pass consumer contract");
    let restricted_report = poll_future_ready(runner_fn(&restricted_valid_deps, params, payload))
        .expect("WallClockReadOnly OsClock must pass consumer contract");
    let unwired_err = poll_future_ready(runner_fn(&unwired_deps, params, payload));
    let mut defective_outcomes = Vec::with_capacity(defective_cases.len());
    for (decl, behavior) in defective_cases {
        let deps = build_clock_consumer_contract_deps(
            build_call_clock_deps(
                BTreeMap::from([(
                    ClockIdentifier::OsClock,
                    build_wired_clock_member(
                        Box::new(DefectiveClockPort::new(decl.clone(), behavior)),
                        WiredClockMemberOverrides {
                            declaration: Some(decl),
                        },
                    ),
                )]),
                CallClockDepsOverrides::default(),
            ),
            ClockConsumerContractDepsOverrides::default(),
        );
        defective_outcomes.push(poll_future_ready(runner_fn(&deps, params, payload)));
    }

    // Assert
    assert_eq!(full_report.verified_member, ClockIdentifier::OsClock);
    assert!(full_report.accepted_sample_count > 8_usize);
    assert!(full_report.refused_descriptor_count >= 6_usize);
    assert!(full_report.boundary_case_count >= 16_usize);
    assert!(full_report.malformed_refusal_count >= 16_usize);

    assert_eq!(restricted_report.verified_member, ClockIdentifier::OsClock);
    assert!(restricted_report.accepted_sample_count >= 3_usize);
    assert!(restricted_report.refused_descriptor_count >= 7_usize);
    assert!(restricted_report.boundary_case_count >= 3_usize);
    assert!(restricted_report.malformed_refusal_count >= 8_usize);

    assert_eq!(
        unwired_err,
        Err(ClockContractViolation::UnwiredTargetIdentifier {
            identifier: ClockIdentifier::OsClock,
        })
    );
    assert_eq!(
        defective_outcomes[0],
        Err(ClockContractViolation::UnacceptedDescriptorPermitted {
            attempted_form: ClockRequestForm::MonotonicSample,
        })
    );
    assert_eq!(
        defective_outcomes[1],
        Err(ClockContractViolation::AuthorityWideningAllowed {
            requested_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
        })
    );
    assert_eq!(
        defective_outcomes[2],
        Err(ClockContractViolation::ResumeEnvelopeNotRejected)
    );
    assert_eq!(
        defective_outcomes[3],
        Err(ClockContractViolation::BoundaryExtremeViolated {
            checked_form: ClockRequestForm::FreshnessWindowCheck(build_freshness_window_bounds(
                FreshnessWindowBoundsOverrides::default()
            )),
        })
    );
    assert_eq!(
        defective_outcomes[4],
        Err(ClockContractViolation::MalformedPayloadMisclassified {
            accepted_form: ClockRequestForm::WallClockSample,
            actual_outcome_disposition: Some(ClockDisposition::PreEffectFailure),
        })
    );
    assert_eq!(
        defective_outcomes[5],
        Err(ClockContractViolation::MalformedPayloadMisclassified {
            accepted_form: ClockRequestForm::WallClockSample,
            actual_outcome_disposition: None,
        })
    );
} // consumer_contract_runner_verifies_acceptance_boundaries_malformed_refusals_and_detects_defects
