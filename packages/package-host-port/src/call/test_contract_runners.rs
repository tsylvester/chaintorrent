//! Unit tests covering [`super::run_package_host_producer_contract`] and [`super::run_package_host_consumer_contract`] happy paths and fail-closed violation paths.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use crate::declaration::{
    AliasEvidencePolicy, LoopbackInboundRequestViewOverrides, PackageHostDeclarationError,
    PackageHostIdentifier, PackageHostMemberDeclarationConstructorParamsOverrides,
    PackageHostOperationKind, PackageHostOutputSlot, ValidatedPackageAliasKeyParamsOverrides,
    build_loopback_inbound_request_view, build_package_alias_key,
    build_package_host_member_declaration,
};
use crate::error::{
    PackageHostDisposition, PackageHostError, PackageHostSlot, PreEffectMemberErrorParams,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams, SamplePackageHostMemberError,
};

use super::interface::{
    EmptyPackageHostCallDepsParams, MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM,
    PackageHostCallDeps, PackageHostConsumerContractCheck, PackageHostContractRunnerDeps,
    PackageHostContractViolation, PackageHostProducerContractCheck,
    RunPackageHostConsumerContractFn, RunPackageHostProducerContractFn,
};
use super::mock::{
    PackageHostCallDepsOverrides, PackageHostConsumerContractPayloadOverrides,
    PackageHostContractRunnerDepsOverrides, PackageHostContractRunnerParamsOverrides,
    PackageHostContractSeedCorpusOverrides, PackageHostProducerContractPayloadOverrides,
    PackageHostRegisteredMemberOverrides, build_package_host_call_deps,
    build_package_host_consumer_contract_payload, build_package_host_contract_runner_deps,
    build_package_host_contract_runner_params, build_package_host_contract_seed_corpus,
    build_package_host_producer_contract_payload, build_package_host_registered_member,
};
use super::test_harness::{InMemoryTestPort, TestPortFaultMode, poll_ready};
use super::{run_package_host_consumer_contract, run_package_host_producer_contract};

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-PRODUCER-CONTRACT-ALL-FORMS-AND-BOUNDS-VERIFIED
/// Contract: run_package_host_producer_contract verifies pre-run admission, accepted calls across all three operations and declared ceiling boundaries, output receipt conformance, fingerprinting, order-independent PR-02 alias resolution, and PR-09 canonical portability.
/// Arrange: compliant InMemoryTestPort registered under PackageHostIdentifier::Npm, valid default PackageHostContractSeedCorpus, and cases_per_form = 2.
/// Act: execute run_package_host_producer_contract and poll the returned Send future.
/// Assert: report succeeds with identifier == Npm, cases_verified >= 6, and verified_checks == PackageHostProducerContractCheck::ALL.
#[test]
fn producer_contract_verifies_all_forms_and_bounds_on_compliant_port() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let runner_fn: RunPackageHostProducerContractFn = run_package_host_producer_contract;
    let deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let params =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(2),
            ..Default::default()
        });
    let payload = build_package_host_producer_contract_payload(
        PackageHostProducerContractPayloadOverrides::default(),
    );

    // Act
    let report = poll_ready(runner_fn(&deps, params, payload))??;

    // Assert
    assert_eq!(report.identifier, PackageHostIdentifier::Npm);
    assert!(report.cases_verified >= 6);
    assert_eq!(
        report.verified_checks,
        PackageHostProducerContractCheck::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
    Ok(())
} // producer_contract_verifies_all_forms_and_bounds_on_compliant_port

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-PRODUCER-CONTRACT-CORPUS-OR-MEMBER-VIOLATION
/// Contract: run_package_host_producer_contract fails closed on out-of-bounds cases_per_form, zero observation timestamp, empty fingerprint key, unregistered member, empty corpus, sample encoding error, refused accepted case, non-conforming output, wrong loopback route, and order-dependent alias mismatch.
/// Arrange: parameter/corpus violations plus fault-injecting test ports covering OpaquePreEffectMemberError, WrongOutputSlot, WrongLoopbackRoute, and OrderDependentAliasMismatch.
/// Act: execute run_package_host_producer_contract across each faulty configuration.
/// Assert: each run matches the exact whole expected PackageHostContractViolation via assert_eq! and opaque member errors downcast to the exact SamplePackageHostMemberError label.
#[test]
fn producer_contract_reports_exact_violations_on_corpus_and_member_faults()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let compliant_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let empty_deps = PackageHostContractRunnerDeps {
        call_deps: PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {}),
    };
    let params =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });

    // Act
    let bad_count = poll_ready(run_package_host_producer_contract(
        &compliant_deps,
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(0),
            ..Default::default()
        }),
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;
    let zero_ts = poll_ready(run_package_host_producer_contract(
        &compliant_deps,
        params,
        build_package_host_producer_contract_payload(PackageHostProducerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    observed_at_unix_millis: Some(0),
                    ..Default::default()
                },
            )),
        }),
    ))?;
    let empty_key = poll_ready(run_package_host_producer_contract(
        &compliant_deps,
        params,
        build_package_host_producer_contract_payload(PackageHostProducerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    fingerprint_digest_key: Some(Vec::new()),
                    ..Default::default()
                },
            )),
        }),
    ))?;
    let unregistered = poll_ready(run_package_host_producer_contract(
        &empty_deps,
        params,
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;
    let empty_corpus = poll_ready(run_package_host_producer_contract(
        &compliant_deps,
        params,
        build_package_host_producer_contract_payload(PackageHostProducerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    loopback_requests: Some(Vec::new()),
                    ..Default::default()
                },
            )),
        }),
    ))?;
    let bad_encode = poll_ready(run_package_host_producer_contract(
        &compliant_deps,
        params,
        build_package_host_producer_contract_payload(PackageHostProducerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    loopback_requests: Some(vec![build_loopback_inbound_request_view(
                        LoopbackInboundRequestViewOverrides {
                            raw_byte_length: Some(0),
                            ..Default::default()
                        },
                    )]),
                    ..Default::default()
                },
            )),
        }),
    ))?;
    let refused_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::OpaquePreEffectMemberError),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let refused = poll_ready(run_package_host_producer_contract(
        &refused_deps,
        params,
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;
    let wrong_slot_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::WrongOutputSlot),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let wrong_slot = poll_ready(run_package_host_producer_contract(
        &wrong_slot_deps,
        params,
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;
    let wrong_route_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::WrongLoopbackRoute),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let wrong_route = poll_ready(run_package_host_producer_contract(
        &wrong_route_deps,
        params,
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;
    let order_dep_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::OrderDependentAliasMismatch),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let order_dep = poll_ready(run_package_host_producer_contract(
        &order_dep_deps,
        params,
        build_package_host_producer_contract_payload(
            PackageHostProducerContractPayloadOverrides::default(),
        ),
    ))?;

    // Assert
    assert_eq!(
        bad_count,
        Err(PackageHostContractViolation::CasesPerFormOutOfBounds {
            cases_per_form: 0,
            min_allowed: MIN_CONTRACT_CASES_PER_FORM,
            max_allowed: MAX_CONTRACT_CASES_PER_FORM,
        })
    );
    assert_eq!(
        zero_ts,
        Err(PackageHostContractViolation::ZeroObservedTimestamp)
    );
    assert_eq!(
        empty_key,
        Err(PackageHostContractViolation::EmptyFingerprintDigestKey)
    );
    assert_eq!(
        unregistered,
        Err(PackageHostContractViolation::UnregisteredTargetMember {
            identifier: PackageHostIdentifier::Npm,
        })
    );
    assert_eq!(
        empty_corpus,
        Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        })
    );
    assert_eq!(
        bad_encode,
        Err(PackageHostContractViolation::SampleEncoding {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source: PackageHostDeclarationError::EmptyRawRequest,
        })
    );
    let expected_refused_source =
        PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
            member: PackageHostIdentifier::Npm,
            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
            source: Box::new(SamplePackageHostMemberError {
                label: "opaque_pre_effect_test_error".to_owned(),
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    assert_eq!(
        refused,
        Err(PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source: expected_refused_source,
        })
    );
    let Err(PackageHostContractViolation::AcceptedCaseRefused {
        source: refused_err,
        ..
    }) = refused
    else {
        return Err("expected AcceptedCaseRefused violation".into());
    };
    assert_eq!(
        refused_err.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&SamplePackageHostMemberError {
            label: "opaque_pre_effect_test_error".to_owned(),
        })
    );
    assert_eq!(
        wrong_slot,
        Err(PackageHostContractViolation::AcceptedCaseRefused {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            source: PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Output(
                        PackageHostOutputSlot::LoopbackOutboundResponse,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        })
    );
    assert_eq!(
        wrong_route,
        Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            }
        )
    );
    assert_eq!(
        order_dep,
        Err(
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            }
        )
    );
    Ok(())
} // producer_contract_reports_exact_violations_on_corpus_and_member_faults

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_package_host_consumer_contract replays persisted regressions ahead of seeded proptest malformed samples, verifies accepted forms, unaccepted descriptor refusals (including unadmitted AliasEvidencePolicy variants), outside-bound refusals, competing PR-02 alias roots, dangling online PR-09 packuments, and secret+public single-use pre-effect move recovery.
/// Arrange: compliant InMemoryTestPort registered under Npm with default dual-policy declaration and a strict SignedStatementOnly declaration, default PackageHostConsumerContractPayload, and cases_per_form = 2.
/// Act: execute run_package_host_consumer_contract against both declarations and poll the returned Send futures.
/// Assert: both reports succeed with identifier == Npm, recovered_single_use_cases == 2, and verified_checks == PackageHostConsumerContractCheck::ALL; dual-policy verifies 6 accepted and 25 refusal cases while strict SignedStatementOnly verifies 5 accepted and 25 refusal cases (proving the +1 unadmitted AliasEvidencePolicy refusal offsets the -1 competing-alias refusal).
#[test]
fn consumer_contract_verifies_all_six_checks_on_compliant_port() -> Result<(), Box<dyn Error>> {
    // Arrange
    let runner_fn: RunPackageHostConsumerContractFn = run_package_host_consumer_contract;
    let deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let strict_declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides {
            admitted_evidence_policies: Some(BTreeSet::from([
                AliasEvidencePolicy::SignedStatementOnly,
            ])),
            ..Default::default()
        },
    );
    let strict_member = build_package_host_registered_member(
        InMemoryTestPort::compliant(),
        PackageHostRegisteredMemberOverrides {
            declaration: Some(strict_declaration),
        },
    );
    let strict_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides {
            call_deps: Some(build_package_host_call_deps(PackageHostCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    PackageHostIdentifier::Npm,
                    strict_member,
                )])),
            })),
        },
    );
    let params =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(2),
            ..Default::default()
        });
    let payload = build_package_host_consumer_contract_payload(
        PackageHostConsumerContractPayloadOverrides::default(),
    );
    let strict_payload = build_package_host_consumer_contract_payload(
        PackageHostConsumerContractPayloadOverrides::default(),
    );

    // Act
    let report = poll_ready(runner_fn(&deps, params, payload))??;
    let strict_report = poll_ready(runner_fn(&strict_deps, params, strict_payload))??;

    // Assert
    let expected_checks: BTreeSet<PackageHostConsumerContractCheck> =
        PackageHostConsumerContractCheck::ALL.into_iter().collect();
    assert_eq!(report.identifier, PackageHostIdentifier::Npm);
    assert_eq!(report.accepted_cases_verified, 6);
    assert_eq!(report.refusal_cases_verified, 25);
    assert_eq!(report.recovered_single_use_cases, 2);
    assert_eq!(report.verified_checks, expected_checks);
    assert_eq!(strict_report.identifier, PackageHostIdentifier::Npm);
    assert_eq!(strict_report.accepted_cases_verified, 5);
    assert_eq!(strict_report.refusal_cases_verified, 25);
    assert_eq!(strict_report.recovered_single_use_cases, 2);
    assert_eq!(strict_report.verified_checks, expected_checks);
    Ok(())
} // consumer_contract_verifies_all_six_checks_on_compliant_port

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_package_host_consumer_contract fails closed on invalid bounds, missing competing-alias or dangling-packument corpus coverage, unexpectedly admitted malformed samples, wrong refusal disposition on malformed samples, and competing-alias refusals omitting CompetingAssetRoots detail.
/// Arrange: corpus violations plus fault-injecting test ports covering AdmitMalformedLoopbackAsOk, PreEffectDispositionOnMalformed, and CompetingRootsWithoutDetail.
/// Act: execute run_package_host_consumer_contract across each faulty configuration.
/// Assert: each run matches the exact whole expected PackageHostContractViolation via assert_eq! and opaque member errors downcast to the exact SamplePackageHostMemberError label.
#[test]
fn consumer_contract_reports_exact_violations_on_faulty_ports_and_corpus()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let compliant_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let params =
        build_package_host_contract_runner_params(PackageHostContractRunnerParamsOverrides {
            cases_per_form: Some(1),
            ..Default::default()
        });

    // Act
    let missing_competing = poll_ready(run_package_host_consumer_contract(
        &compliant_deps,
        params,
        build_package_host_consumer_contract_payload(PackageHostConsumerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    competing_alias_queries: Some(BTreeMap::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;
    let missing_dangling = poll_ready(run_package_host_consumer_contract(
        &compliant_deps,
        params,
        build_package_host_consumer_contract_payload(PackageHostConsumerContractPayloadOverrides {
            corpus: Some(build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides {
                    dangling_online_packument_inputs: Some(Vec::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))?;
    let admit_malformed_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::AdmitMalformedLoopbackAsOk),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let admitted_malformed = poll_ready(run_package_host_consumer_contract(
        &admit_malformed_deps,
        params,
        build_package_host_consumer_contract_payload(
            PackageHostConsumerContractPayloadOverrides::default(),
        ),
    ))?;
    let wrong_disp_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::PreEffectDispositionOnMalformed),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let wrong_disp = poll_ready(run_package_host_consumer_contract(
        &wrong_disp_deps,
        params,
        build_package_host_consumer_contract_payload(
            PackageHostConsumerContractPayloadOverrides::default(),
        ),
    ))?;
    let no_competing_detail_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::with_mode(TestPortFaultMode::CompetingRootsWithoutDetail),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let no_competing_detail = poll_ready(run_package_host_consumer_contract(
        &no_competing_detail_deps,
        params,
        build_package_host_consumer_contract_payload(
            PackageHostConsumerContractPayloadOverrides::default(),
        ),
    ))?;

    // Assert
    assert_eq!(
        missing_competing,
        Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
        })
    );
    assert_eq!(
        missing_dangling,
        Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        })
    );
    assert_eq!(
        admitted_malformed,
        Err(
            PackageHostContractViolation::InvalidInputUnexpectedlyAdmitted {
                check: PackageHostConsumerContractCheck::MalformedOrCompetingValueDisposition,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            }
        )
    );
    let expected_wrong_disp_source =
        PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
            member: PackageHostIdentifier::Npm,
            disposition: PreEffectPackageHostDisposition::PreEffectFailure,
            source: Box::new(SamplePackageHostMemberError {
                label: "wrong_disposition_on_malformed".to_owned(),
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    assert_eq!(
        wrong_disp,
        Err(PackageHostContractViolation::WrongRefusalDisposition {
            check: PackageHostConsumerContractCheck::MalformedOrCompetingValueDisposition,
            expected: PackageHostDisposition::ValueRefusal,
            actual: PackageHostDisposition::PreEffectFailure,
            source: expected_wrong_disp_source,
        })
    );
    let Err(PackageHostContractViolation::WrongRefusalDisposition {
        source: wrong_disp_err,
        ..
    }) = wrong_disp
    else {
        return Err("expected WrongRefusalDisposition violation".into());
    };
    assert_eq!(
        wrong_disp_err.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&SamplePackageHostMemberError {
            label: "wrong_disposition_on_malformed".to_owned(),
        })
    );
    let expected_alias_key =
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    assert_eq!(
        no_competing_detail,
        Err(PackageHostContractViolation::MissingCompetingRootsDetail {
            alias_key: expected_alias_key.clone(),
            source: PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
                    alias_key: expected_alias_key,
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        })
    );
    Ok(())
} // consumer_contract_reports_exact_violations_on_faulty_ports_and_corpus
