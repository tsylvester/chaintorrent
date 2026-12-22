//! Failure-detection unit tests for [`run_publisher_proof_port_contract`] covering setup refusals, valid/repeat rejections, verdict drift, secret leaks, policy/revocation failures, outer-edge failures, and cancel-safe drop in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::call::{PublisherProofCallDeps, PublisherProofRegisteredMember};
use crate::declaration::{PublisherProofDeclarationError, PublisherProofIdentifier};
use crate::error::PublisherProofDisposition;

use super::contract_runner::run_publisher_proof_port_contract;
use super::interface::{
    PublisherProofOuterEdgeScenario, PublisherProofPortContractCheck,
    PublisherProofPortRefusalScenario,
};
use super::interface_contract::{
    PublisherProofPortContractDeps, PublisherProofPortContractError,
    PublisherProofPortContractPayload, PublisherProofPortContractRefusalCase,
};
use super::mock::{
    PublisherProofPortContractDepsOverrides, build_publisher_proof_port_contract_deps,
};
use super::test_harness::{FaultyPort, FaultyPortBehavior, declaration_for, poll_ready};
use super::test_port_contract::build_contract_suite_for;

/// Covers: PC-01, PC-02, PC-03, BRANCH-PORT-CONTRACT-MEMBER-NOT-REGISTERED, BRANCH-PORT-CONTRACT-EMPTY-CASES, BRANCH-PORT-CONTRACT-MISSING-OUTER-EDGE-PORT
/// Contract: run_publisher_proof_port_contract refuses unregistered/miskeyed members, empty valid/refusal lists, and missing outer-edge scenario ports ahead of running verification checks.
/// Arrange: contract suites with missing member, miskeyed member, empty valid_cases, empty revoked_or_invalid_cases, and each outer-edge scenario removed.
/// Act: invoke run_publisher_proof_port_contract on each misconfigured suite.
/// Assert: returns exact MemberNotRegistered, EmptyValidCases, EmptyRefusalCases, and MissingOuterEdgeScenarioPort errors.
#[test]
fn port_contract_refuses_setup_and_fixture_violations() {
    // Arrange
    let (sub, base_deps, params, base_payload) =
        build_contract_suite_for(PublisherProofIdentifier::Provenance);
    let empty_deps = build_publisher_proof_port_contract_deps(
        PublisherProofPortContractDepsOverrides::default(),
    );
    let miskeyed_deps = PublisherProofPortContractDeps {
        call_deps: PublisherProofCallDeps {
            members: BTreeMap::from([(
                PublisherProofIdentifier::Provenance,
                PublisherProofRegisteredMember {
                    declaration: declaration_for(PublisherProofIdentifier::MaintainerOauth),
                    port: sub,
                },
            )]),
        },
        outer_edge_refusal_ports: base_deps.outer_edge_refusal_ports.clone(),
    };

    // Act
    let r_missing = poll_ready(run_publisher_proof_port_contract(
        &empty_deps,
        params,
        base_payload.clone(),
    ));
    let r_miskeyed = poll_ready(run_publisher_proof_port_contract(
        &miskeyed_deps,
        params,
        base_payload.clone(),
    ));
    let r_empty_valid = poll_ready(run_publisher_proof_port_contract(
        &base_deps,
        params,
        PublisherProofPortContractPayload {
            valid_cases: Vec::new(),
            ..base_payload.clone()
        },
    ));
    let r_empty_refusal = poll_ready(run_publisher_proof_port_contract(
        &base_deps,
        params,
        PublisherProofPortContractPayload {
            revoked_or_invalid_cases: Vec::new(),
            ..base_payload.clone()
        },
    ));
    let missing_edge_results: Vec<_> = PublisherProofOuterEdgeScenario::ALL
        .iter()
        .copied()
        .map(|scenario| {
            let mut partial = base_deps.clone();
            let _ = partial.outer_edge_refusal_ports.remove(&scenario);
            (
                scenario,
                poll_ready(run_publisher_proof_port_contract(
                    &partial,
                    params,
                    base_payload.clone(),
                )),
            )
        })
        .collect();

    // Assert
    assert_eq!(
        r_missing,
        Ok(Err(PublisherProofPortContractError::MemberNotRegistered {
            identifier: PublisherProofIdentifier::Provenance,
        }))
    );
    assert_eq!(
        r_miskeyed,
        Ok(Err(PublisherProofPortContractError::MemberNotRegistered {
            identifier: PublisherProofIdentifier::Provenance,
        }))
    );
    assert_eq!(
        r_empty_valid,
        Ok(Err(PublisherProofPortContractError::EmptyValidCases))
    );
    assert_eq!(
        r_empty_refusal,
        Ok(Err(PublisherProofPortContractError::EmptyRefusalCases))
    );
    for (scenario, outcome) in missing_edge_results {
        assert_eq!(
            outcome,
            Ok(Err(
                PublisherProofPortContractError::MissingOuterEdgeScenarioPort { scenario }
            ))
        );
    }
} // port_contract_refuses_setup_and_fixture_violations

/// Covers: PC-01, PC-02, PC-03, BRANCH-PORT-CONTRACT-VALID-CASE-REJECTED, BRANCH-PORT-CONTRACT-VERDICT-DECODE-OR-INVARIANT-FAILED, BRANCH-PORT-CONTRACT-DIAGNOSTIC-SECRET-LEAK
/// Contract: run_publisher_proof_port_contract detects rejected valid/repeat calls, corrupt verdicts, invariant drift, non-deterministic repeat verdicts, and raw/hex OAuth token leaks across both valid verification and per-case authority-posture checks.
/// Arrange: FaultyPort adapters simulating first-call rejection, second-call rejection, corrupt verdict bytes, tampered package name, oversized validity window, non-deterministic repeat verdict, UTF-8 / lowercase-hex token leakage, and second-case token leakage during authority-posture separation.
/// Act: invoke run_publisher_proof_port_contract over each faulty adapter.
/// Assert: each returns its exact whole PublisherProofPortContractError variant and check identifier.
#[test]
fn port_contract_detects_valid_rejection_verdict_drift_and_secret_leaks() {
    // Arrange
    let (sub, base_deps, params, payload) =
        build_contract_suite_for(PublisherProofIdentifier::Provenance);
    let decl = sub.declaration().clone();
    let ev_form = payload.valid_cases[0].evidence.form_descriptor();
    let expected_verdict_form = ev_form.emitted_verdict_form();
    let make_faulty_deps = |behavior: FaultyPortBehavior| PublisherProofPortContractDeps {
        call_deps: PublisherProofCallDeps {
            members: BTreeMap::from([(
                PublisherProofIdentifier::Provenance,
                PublisherProofRegisteredMember {
                    declaration: decl.clone(),
                    port: FaultyPort::handle(Arc::clone(&sub), behavior),
                },
            )]),
        },
        outer_edge_refusal_ports: base_deps.outer_edge_refusal_ports.clone(),
    };
    let leaked_utf8 = "error leaked VALID_GH_TOKEN_PROVENANCE_0001 token".to_owned();
    let mut leaked_hex = String::new();
    for &b in b"VALID_GH_TOKEN_PROVENANCE_0001" {
        use std::fmt::Write as _;
        let _ = write!(&mut leaked_hex, "{b:02x}");
    }

    // Act
    let r_first_rej = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::AlwaysReject(
            PublisherProofDisposition::PreEffectFailure,
        )),
        params,
        payload.clone(),
    ));
    let r_repeat_rej = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::RejectOnSecondCall(
            PublisherProofDisposition::PreEffectFailure,
        )),
        params,
        payload.clone(),
    ));
    let r_corrupt = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::CorruptVerdict),
        params,
        payload.clone(),
    ));
    let r_tampered = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::TamperedPackageName),
        params,
        payload.clone(),
    ));
    let r_oversized = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::OversizedWindow),
        params,
        payload.clone(),
    ));
    let r_nondet = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::NonDeterministicRepeat),
        params,
        payload.clone(),
    ));
    let r_leak_utf8 = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::LeakDiagnosticText(leaked_utf8)),
        params,
        payload.clone(),
    ));
    let r_leak_hex = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::LeakDiagnosticText(leaked_hex)),
        params,
        payload.clone(),
    ));
    let r_leak_posture_second_case = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_deps(FaultyPortBehavior::LeakOnPurposeMismatch(
            "leaked VALID_GH_TOKEN_PROVENANCE_0002 in posture check".to_owned(),
        )),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        r_first_rej,
        Ok(Err(PublisherProofPortContractError::ValidCaseRejected {
            check: PublisherProofPortContractCheck::ValidVerification,
            evidence_form: ev_form,
            disposition: PublisherProofDisposition::PreEffectFailure,
        }))
    );
    assert_eq!(
        r_repeat_rej,
        Ok(Err(PublisherProofPortContractError::ValidCaseRejected {
            check: PublisherProofPortContractCheck::IdempotentRepeatability,
            evidence_form: ev_form,
            disposition: PublisherProofDisposition::PreEffectFailure,
        }))
    );
    assert_eq!(
        r_corrupt,
        Ok(Err(PublisherProofPortContractError::VerdictDecodeFailed {
            check: PublisherProofPortContractCheck::ValidVerification,
            expected_form: expected_verdict_form,
            error: PublisherProofDeclarationError::UnsupportedEncodingVersion {
                wire_code: 0xFF_u8,
            },
        }))
    );
    assert_eq!(
        r_tampered,
        Ok(Err(
            PublisherProofPortContractError::VerdictInvariantViolation {
                check: PublisherProofPortContractCheck::ValidVerification,
                expected_form: expected_verdict_form,
            }
        ))
    );
    assert_eq!(
        r_oversized,
        Ok(Err(
            PublisherProofPortContractError::VerdictInvariantViolation {
                check: PublisherProofPortContractCheck::ValidVerification,
                expected_form: expected_verdict_form,
            }
        ))
    );
    assert_eq!(
        r_nondet,
        Ok(Err(
            PublisherProofPortContractError::NonDeterministicRepeatVerdict {
                evidence_form: ev_form,
            }
        ))
    );
    assert_eq!(
        r_leak_utf8,
        Ok(Err(
            PublisherProofPortContractError::SecretMaterialLeakedInDiagnostics {
                check: PublisherProofPortContractCheck::ValidVerification,
            }
        ))
    );
    assert_eq!(
        r_leak_hex,
        Ok(Err(
            PublisherProofPortContractError::SecretMaterialLeakedInDiagnostics {
                check: PublisherProofPortContractCheck::ValidVerification,
            }
        ))
    );
    assert_eq!(
        r_leak_posture_second_case,
        Ok(Err(
            PublisherProofPortContractError::SecretMaterialLeakedInDiagnostics {
                check: PublisherProofPortContractCheck::AuthorityPostureSeparation,
            }
        ))
    );
} // port_contract_detects_valid_rejection_verdict_drift_and_secret_leaks

/// Covers: PC-01, PC-02, PC-03, BRANCH-PORT-CONTRACT-STRENGTH-OR-POSTURE-ADMITTED, BRANCH-PORT-CONTRACT-REVOKED-OR-INVALID-ADMITTED, BRANCH-PORT-CONTRACT-OUTER-EDGE-SCENARIO-FAILED, BRANCH-PORT-CONTRACT-UNSELECTED-OR-CANCEL-FAILED
/// Contract: run_publisher_proof_port_contract detects fail-open strength/posture/revoked ports, wrong refusal dispositions, missing opaque outer-edge sources, and cancel-unsafe drop failures.
/// Arrange: FaultyPort adapters wired for wrong refusal disposition, fail-open outer-edge port, wrong outer-edge disposition, outer-edge without opaque source, and FailAfterFirstDrop.
/// Act: invoke run_publisher_proof_port_contract over each faulty configuration.
/// Assert: each returns its exact PublisherProofPortContractError variant and check identifier.
#[test]
fn port_contract_detects_policy_revocation_outer_edge_and_cancel_failures() {
    // Arrange
    let (sub, base_deps, params, payload) =
        build_contract_suite_for(PublisherProofIdentifier::MaintainerOauth);
    let decl = sub.declaration().clone();
    let ev_form = payload.valid_cases[0].evidence.form_descriptor();
    let make_faulty_main = |behavior: FaultyPortBehavior| PublisherProofPortContractDeps {
        call_deps: PublisherProofCallDeps {
            members: BTreeMap::from([(
                PublisherProofIdentifier::MaintainerOauth,
                PublisherProofRegisteredMember {
                    declaration: decl.clone(),
                    port: FaultyPort::handle(Arc::clone(&sub), behavior),
                },
            )]),
        },
        outer_edge_refusal_ports: base_deps.outer_edge_refusal_ports.clone(),
    };

    let mut outer_admits = base_deps.clone();
    outer_admits.outer_edge_refusal_ports.insert(
        PublisherProofOuterEdgeScenario::UpstreamUnavailable,
        FaultyPort::handle(Arc::clone(&sub), FaultyPortBehavior::FailOpenOnAll),
    );
    let mut outer_wrong_disp = base_deps.clone();
    outer_wrong_disp.outer_edge_refusal_ports.insert(
        PublisherProofOuterEdgeScenario::DeadlineExceeded,
        FaultyPort::handle(
            Arc::clone(&sub),
            FaultyPortBehavior::AlwaysReject(PublisherProofDisposition::ValueRefusal),
        ),
    );
    let mut outer_no_source = base_deps.clone();
    outer_no_source.outer_edge_refusal_ports.insert(
        PublisherProofOuterEdgeScenario::AuthoritativeRefusal,
        FaultyPort::handle(
            Arc::clone(&sub),
            FaultyPortBehavior::OuterEdgeWithoutMemberSource(
                PublisherProofDisposition::ValueRefusal,
            ),
        ),
    );

    // Act
    let r_wrong_strength_disp = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_main(FaultyPortBehavior::WrongRefusalDisposition(
            PublisherProofDisposition::PreEffectFailure,
        )),
        params,
        payload.clone(),
    ));
    let mut revoked_admitted_payload = payload.clone();
    revoked_admitted_payload.revoked_or_invalid_cases =
        vec![PublisherProofPortContractRefusalCase {
            scenario: PublisherProofPortRefusalScenario::RevokedAuthority,
            plan_params: payload.valid_cases[0].plan_params,
            evidence: payload.valid_cases[0].evidence.clone(),
        }];
    let r_revoked_admitted = poll_ready(run_publisher_proof_port_contract(
        &base_deps,
        params,
        revoked_admitted_payload,
    ));
    let r_outer_admits = poll_ready(run_publisher_proof_port_contract(
        &outer_admits,
        params,
        payload.clone(),
    ));
    let r_outer_wrong_disp = poll_ready(run_publisher_proof_port_contract(
        &outer_wrong_disp,
        params,
        payload.clone(),
    ));
    let r_outer_no_source = poll_ready(run_publisher_proof_port_contract(
        &outer_no_source,
        params,
        payload.clone(),
    ));
    let r_cancel_failed = poll_ready(run_publisher_proof_port_contract(
        &make_faulty_main(FaultyPortBehavior::FailAfterFirstDrop),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        r_wrong_strength_disp,
        Ok(Err(
            PublisherProofPortContractError::UnexpectedFailureDisposition {
                check: PublisherProofPortContractCheck::StrengthAndAvailabilityEnforcement,
                expected_disposition: PublisherProofDisposition::ValueRefusal,
                actual_disposition: PublisherProofDisposition::PreEffectFailure,
            }
        ))
    );
    assert_eq!(
        r_revoked_admitted,
        Ok(Err(PublisherProofPortContractError::InvalidCaseAdmitted {
            check: PublisherProofPortContractCheck::RevokedAndInvalidRefusal,
            evidence_form: ev_form,
        }))
    );
    assert_eq!(
        r_outer_admits,
        Ok(Err(PublisherProofPortContractError::InvalidCaseAdmitted {
            check: PublisherProofPortContractCheck::OuterEdgeScenarioHandling,
            evidence_form: ev_form,
        }))
    );
    assert_eq!(
        r_outer_wrong_disp,
        Ok(Err(
            PublisherProofPortContractError::UnexpectedFailureDisposition {
                check: PublisherProofPortContractCheck::OuterEdgeScenarioHandling,
                expected_disposition: PublisherProofDisposition::PreEffectFailure,
                actual_disposition: PublisherProofDisposition::ValueRefusal,
            }
        ))
    );
    assert_eq!(
        r_outer_no_source,
        Ok(Err(
            PublisherProofPortContractError::MissingOpaqueMemberSource {
                scenario: PublisherProofOuterEdgeScenario::AuthoritativeRefusal,
            }
        ))
    );
    assert_eq!(
        r_cancel_failed,
        Ok(Err(PublisherProofPortContractError::ValidCaseRejected {
            check: PublisherProofPortContractCheck::CancelSafeDrop,
            evidence_form: ev_form,
            disposition: PublisherProofDisposition::PreEffectFailure,
        }))
    );
} // port_contract_detects_policy_revocation_outer_edge_and_cancel_failures
