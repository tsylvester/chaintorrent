//! Unit tests for `TransportContractDomain`, `TransportContractPhase`, contract parameter and return ordering, secret-free `Debug` on contract runner `Deps`, and `TransportContractViolation` `Display` and `std::error::Error::source` (`SW-01`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};

use crate::acceptance::{
    TransportAcceptedCompositionOverrides, TransportCompositionRefusal,
    build_transport_accepted_composition,
};
use crate::declaration::{
    TransportDeclarationError, TransportFormSampleParamsOverrides, TransportIdentifier,
    build_transport_declaration, build_transport_form_sample_params,
    build_transport_stage_plan_params,
};
use crate::error::{
    SyntheticTransportMemberError, SyntheticTransportMemberErrorOverrides, TransportDisposition,
    TransportError, TransportMemberSourceErrorParams, build_synthetic_transport_member_error,
};
use crate::port::SharedTransportPort;

use super::test::{ConformantTestTransportPort, TestPortBehavior, drive_bounded_future};
use super::{
    RunTransportConsumerContractDepsOverrides, RunTransportConsumerContractFn,
    RunTransportConsumerContractParamsOverrides, RunTransportConsumerContractPayloadOverrides,
    RunTransportConsumerContractSuccessReturnOverrides, RunTransportProducerContractDepsOverrides,
    RunTransportProducerContractFn, RunTransportProducerContractParamsOverrides,
    RunTransportProducerContractPayloadOverrides,
    RunTransportProducerContractSuccessReturnOverrides, TransportCallDepsOverrides,
    TransportContractDomain, TransportContractPhase, TransportContractViolation,
    build_run_transport_consumer_contract_deps, build_run_transport_consumer_contract_params,
    build_run_transport_consumer_contract_payload,
    build_run_transport_consumer_contract_success_return,
    build_run_transport_producer_contract_deps, build_run_transport_producer_contract_params,
    build_run_transport_producer_contract_payload,
    build_run_transport_producer_contract_success_return, build_transport_call_deps,
    mock_run_transport_consumer_contract, mock_run_transport_producer_contract,
};

/// Covers: SW-01@v2, BRANCH-CONTRACT-IDENTIFIER-METADATA-AND-ORDER
/// Contract: TransportContractDomain and TransportContractPhase map every closed variant to distinct lowercase snake-case spellings and nonzero wire codes in strictly ascending ALL and Ord order, and contract parameter and success-return records order deterministically.
/// Arrange: TransportContractDomain::ALL, TransportContractPhase::ALL, paired RunTransportProducerContract* and RunTransportConsumerContract* parameter and success-return records, and function mocks.
/// Act: inspect name, wire_code, and reversed BTreeSet ordering across all closed sets and contract records, and invoke mock_run_transport_producer_contract and mock_run_transport_consumer_contract.
/// Assert: spellings and nonzero wire codes match declared values (0_u8 absent), reversed BTreeSet collection reproduces ALL, contract records rank deterministically by declared field order, and both function mocks resolve to Ok.
#[test]
fn contract_identifiers_and_records_project_metadata_and_canonical_order() {
    // Arrange
    let expected_domains = [
        (TransportContractDomain::Domain, "domain", 1_u8),
        (
            TransportContractDomain::ContractPhase,
            "contract_phase",
            2_u8,
        ),
    ];
    let expected_phases = [
        (
            TransportContractPhase::PreRunAcceptance,
            "pre_run_acceptance",
            1_u8,
        ),
        (
            TransportContractPhase::FixturePreparation,
            "fixture_preparation",
            2_u8,
        ),
        (
            TransportContractPhase::ProducerDispatch,
            "producer_dispatch",
            3_u8,
        ),
        (
            TransportContractPhase::ProducerOutputConformance,
            "producer_output_conformance",
            4_u8,
        ),
        (
            TransportContractPhase::ConsumerAcceptedDispatch,
            "consumer_accepted_dispatch",
            5_u8,
        ),
        (
            TransportContractPhase::ConsumerFingerprintDeterminism,
            "consumer_fingerprint_determinism",
            6_u8,
        ),
        (
            TransportContractPhase::ConsumerUnacceptedFormRefusal,
            "consumer_unaccepted_form_refusal",
            7_u8,
        ),
        (
            TransportContractPhase::ConsumerOutOfBoundsRefusal,
            "consumer_out_of_bounds_refusal",
            8_u8,
        ),
        (
            TransportContractPhase::ConsumerMalformedPayloadRefusal,
            "consumer_malformed_payload_refusal",
            9_u8,
        ),
    ];

    let low_samples = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let high_samples = build_transport_form_sample_params(TransportFormSampleParamsOverrides {
        samples_per_form: Some(3),
        ..Default::default()
    });
    let prod_params_low =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            sample_params: Some(low_samples),
            ..Default::default()
        });
    let prod_params_high =
        build_run_transport_producer_contract_params(RunTransportProducerContractParamsOverrides {
            sample_params: Some(high_samples),
            ..Default::default()
        });
    let prod_ret_low = build_run_transport_producer_contract_success_return(
        RunTransportProducerContractSuccessReturnOverrides {
            verified_admitted_form_count: Some(1),
            ..Default::default()
        },
    );
    let prod_ret_high = build_run_transport_producer_contract_success_return(
        RunTransportProducerContractSuccessReturnOverrides {
            verified_admitted_form_count: Some(4),
            ..Default::default()
        },
    );
    let cons_params_low =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            sample_params: Some(low_samples),
            ..Default::default()
        });
    let cons_params_high =
        build_run_transport_consumer_contract_params(RunTransportConsumerContractParamsOverrides {
            sample_params: Some(high_samples),
            ..Default::default()
        });
    let cons_ret_low = build_run_transport_consumer_contract_success_return(
        RunTransportConsumerContractSuccessReturnOverrides {
            verified_accepted_sample_count: Some(2),
            ..Default::default()
        },
    );
    let cons_ret_high = build_run_transport_consumer_contract_success_return(
        RunTransportConsumerContractSuccessReturnOverrides {
            verified_accepted_sample_count: Some(8),
            ..Default::default()
        },
    );

    let call_deps = build_transport_call_deps(BTreeMap::new(), TransportCallDepsOverrides);
    let prod_deps = build_run_transport_producer_contract_deps(
        call_deps.clone(),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let cons_deps = build_run_transport_consumer_contract_deps(
        call_deps,
        RunTransportConsumerContractDepsOverrides::default(),
    );
    let prod_mock: RunTransportProducerContractFn = mock_run_transport_producer_contract;
    let cons_mock: RunTransportConsumerContractFn = mock_run_transport_consumer_contract;

    // Act
    let reversed_domains: Vec<TransportContractDomain> = TransportContractDomain::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reversed_phases: Vec<TransportContractPhase> = TransportContractPhase::ALL
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let prod_mock_res = drive_bounded_future(prod_mock(
        &prod_deps,
        prod_params_low.clone(),
        build_run_transport_producer_contract_payload(
            RunTransportProducerContractPayloadOverrides::default(),
        ),
    ));
    let cons_mock_res = drive_bounded_future(cons_mock(
        &cons_deps,
        cons_params_low.clone(),
        build_run_transport_consumer_contract_payload(
            RunTransportConsumerContractPayloadOverrides::default(),
        ),
    ));

    // Assert
    assert_eq!(TransportContractDomain::ALL.len(), expected_domains.len());
    for (variant, expected_name, expected_code) in expected_domains {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_ne!(variant.wire_code(), 0_u8);
    }
    assert_eq!(TransportContractPhase::ALL.len(), expected_phases.len());
    for (variant, expected_name, expected_code) in expected_phases {
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
        assert_ne!(variant.wire_code(), 0_u8);
    }
    assert_eq!(reversed_domains, TransportContractDomain::ALL.to_vec());
    assert_eq!(reversed_phases, TransportContractPhase::ALL.to_vec());
    assert!(prod_params_low < prod_params_high);
    assert!(prod_ret_low < prod_ret_high);
    assert!(cons_params_low < cons_params_high);
    assert!(cons_ret_low < cons_ret_high);
    assert_eq!(
        prod_mock_res.expect("producer contract mock returns Ok"),
        build_run_transport_producer_contract_success_return(
            RunTransportProducerContractSuccessReturnOverrides::default(),
        )
    );
    assert_eq!(
        cons_mock_res.expect("consumer contract mock returns Ok"),
        build_run_transport_consumer_contract_success_return(
            RunTransportConsumerContractSuccessReturnOverrides::default(),
        )
    );
} // contract_identifiers_and_records_project_metadata_and_canonical_order

/// Covers: SW-01@v2, BRANCH-CONTRACT-IDENTIFIER-BOUNDARY-ADMISSION
/// Contract: TransportContractDomain and TransportContractPhase admit exact spellings and nonzero wire codes via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuse unrecognized spellings or 0_u8 and out-of-range wire codes fail-closed.
/// Arrange: all variants of TransportContractDomain::ALL and TransportContractPhase::ALL, plus unknown spellings ("", "DOMAIN", "bogus_phase") and invalid wire codes (0_u8, 3_u8, 10_u8, u8::MAX).
/// Act: evaluate try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across valid and invalid inputs.
/// Assert: every valid spelling and wire code returns Ok(variant), unknown spellings return Err(UnknownIdentifierName) naming the refusing domain, and 0_u8 / out-of-range codes return Err(UnknownWireCode).
#[test]
fn contract_identifiers_admit_known_spellings_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let invalid_domain_names = ["", "DOMAIN", "unknown_domain"];
    let invalid_domain_codes = [0_u8, 3_u8, u8::MAX];
    let invalid_phase_names = ["", "PRE_RUN_ACCEPTANCE", "bogus_phase"];
    let invalid_phase_codes = [0_u8, 10_u8, u8::MAX];

    // Act & Assert
    for domain in TransportContractDomain::ALL {
        // Act
        let by_name = TransportContractDomain::try_from_name(domain.name());
        let by_try_name = TransportContractDomain::try_from(domain.name());
        let by_code = TransportContractDomain::try_from_wire_code(domain.wire_code());
        let by_try_code = TransportContractDomain::try_from(domain.wire_code());

        // Assert
        assert_eq!(by_name, Ok(domain));
        assert_eq!(by_try_name, Ok(domain));
        assert_eq!(by_code, Ok(domain));
        assert_eq!(by_try_code, Ok(domain));
    }
    for bad_name in invalid_domain_names {
        let expected = Err(TransportContractViolation::UnknownIdentifierName {
            domain: TransportContractDomain::Domain,
            unrecognized_name: bad_name.to_owned(),
        });

        // Act
        let by_name = TransportContractDomain::try_from_name(bad_name);
        let by_try_name = TransportContractDomain::try_from(bad_name);

        // Assert
        assert_eq!(by_name, expected);
        assert_eq!(by_try_name, expected);
    }
    for bad_code in invalid_domain_codes {
        let expected = Err(TransportContractViolation::UnknownWireCode {
            domain: TransportContractDomain::Domain,
            wire_code: bad_code,
        });

        // Act
        let by_code = TransportContractDomain::try_from_wire_code(bad_code);
        let by_try_code = TransportContractDomain::try_from(bad_code);

        // Assert
        assert_eq!(by_code, expected);
        assert_eq!(by_try_code, expected);
    }

    for phase in TransportContractPhase::ALL {
        // Act
        let by_name = TransportContractPhase::try_from_name(phase.name());
        let by_try_name = TransportContractPhase::try_from(phase.name());
        let by_code = TransportContractPhase::try_from_wire_code(phase.wire_code());
        let by_try_code = TransportContractPhase::try_from(phase.wire_code());

        // Assert
        assert_eq!(by_name, Ok(phase));
        assert_eq!(by_try_name, Ok(phase));
        assert_eq!(by_code, Ok(phase));
        assert_eq!(by_try_code, Ok(phase));
    }
    for bad_name in invalid_phase_names {
        let expected = Err(TransportContractViolation::UnknownIdentifierName {
            domain: TransportContractDomain::ContractPhase,
            unrecognized_name: bad_name.to_owned(),
        });

        // Act
        let by_name = TransportContractPhase::try_from_name(bad_name);
        let by_try_name = TransportContractPhase::try_from(bad_name);

        // Assert
        assert_eq!(by_name, expected);
        assert_eq!(by_try_name, expected);
    }
    for bad_code in invalid_phase_codes {
        let expected = Err(TransportContractViolation::UnknownWireCode {
            domain: TransportContractDomain::ContractPhase,
            wire_code: bad_code,
        });

        // Act
        let by_code = TransportContractPhase::try_from_wire_code(bad_code);
        let by_try_code = TransportContractPhase::try_from(bad_code);

        // Assert
        assert_eq!(by_code, expected);
        assert_eq!(by_try_code, expected);
    }
} // contract_identifiers_admit_known_spellings_and_wire_codes_and_refuse_unknowns

/// Covers: SW-01@v2, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: RunTransportProducerContractDeps and RunTransportConsumerContractDeps format secret-free member spellings and peer_seed_port presence via Debug, and TransportContractViolation renders secret-free Display text across all 16 variants while exposing intact Error::source causes for downcasting.
/// Arrange: contract runner Deps with None and Some(peer_seed_port), and all 16 TransportContractViolation variants carrying live TransportCompositionRefusal, TransportError (with SyntheticTransportMemberError), and TransportDeclarationError causes.
/// Act: format Deps via Debug, format each TransportContractViolation via Display, and query std::error::Error::source with reference downcasting.
/// Assert: Deps Debug reflects boolean peer_seed_port presence and leaks zero private adapter state, every Display output is non-empty and secret-free, and source() yields downcastable causes on the 5 cause-bearing variants and None on the 11 local variants.
#[test]
fn contract_violation_formats_secret_free_diagnostics_and_preserves_cause_downcasting() {
    fn assert_send_sync_static<E: Error + Send + Sync + 'static>() {}
    assert_send_sync_static::<TransportContractViolation>();

    // Arrange
    let port: SharedTransportPort = Arc::new(ConformantTestTransportPort::new(
        build_transport_declaration(Default::default()),
        None,
        TestPortBehavior::Conformant,
    ));
    let call_deps = build_transport_call_deps(
        BTreeMap::from([(TransportIdentifier::Rqbit, Arc::clone(&port))]),
        TransportCallDepsOverrides,
    );
    let prod_deps_none = build_run_transport_producer_contract_deps(
        call_deps.clone(),
        RunTransportProducerContractDepsOverrides::default(),
    );
    let prod_deps_some = build_run_transport_producer_contract_deps(
        call_deps.clone(),
        RunTransportProducerContractDepsOverrides {
            peer_seed_port: Some(Some(Arc::clone(&port))),
        },
    );
    let cons_deps_none = build_run_transport_consumer_contract_deps(
        call_deps.clone(),
        RunTransportConsumerContractDepsOverrides::default(),
    );
    let cons_deps_some = build_run_transport_consumer_contract_deps(
        call_deps,
        RunTransportConsumerContractDepsOverrides {
            peer_seed_port: Some(Some(port)),
        },
    );

    let plan_params = build_transport_stage_plan_params(Default::default());
    let output_form = plan_params.computed_output_form();
    let member_err =
        build_synthetic_transport_member_error(SyntheticTransportMemberErrorOverrides {
            label: Some("source_recovery_probe"),
            detail_code: Some(777),
        });
    let make_transport_error = || {
        TransportError::from_member_source(TransportMemberSourceErrorParams {
            disposition: TransportDisposition::PreEffectFailure,
            member_identifier: TransportIdentifier::Rqbit,
            operation_kind: Some(plan_params.operation_kind()),
            idempotency_key: None,
            source: Box::new(member_err.clone()),
        })
    };
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0xAB_u8; 64]),
        })),
    });

    let local_variants = [
        TransportContractViolation::UnknownIdentifierName {
            domain: TransportContractDomain::ContractPhase,
            unrecognized_name: String::from("UNTRUSTED_SECRET_CANDIDATE"),
        },
        TransportContractViolation::UnknownWireCode {
            domain: TransportContractDomain::Domain,
            wire_code: 0_u8,
        },
        TransportContractViolation::DeclarationIdentifierMismatch {
            expected_identifier: TransportIdentifier::Rqbit,
            declared_identifier: TransportIdentifier::Rqbit,
        },
        TransportContractViolation::ZeroSamplesPerFormConfigured {
            identifier: TransportIdentifier::Rqbit,
        },
        TransportContractViolation::NoAdmittedStageForms {
            identifier: TransportIdentifier::Rqbit,
        },
        TransportContractViolation::UnacceptedCompositionPermitted {
            phase: TransportContractPhase::ConsumerUnacceptedFormRefusal,
            identifier: TransportIdentifier::Rqbit,
            accepted: Box::new(build_transport_accepted_composition(
                TransportAcceptedCompositionOverrides::default(),
            )),
        },
        TransportContractViolation::EmittedOutputFormDisagreement {
            phase: TransportContractPhase::ProducerOutputConformance,
            expected_form: output_form,
            actual_form: output_form,
        },
        TransportContractViolation::InvalidPayloadAcceptedByPort {
            phase: TransportContractPhase::ConsumerMalformedPayloadRefusal,
            stage_plan_params: Box::new(plan_params),
            output_form,
        },
        TransportContractViolation::NonDeterministicEnvelopeFingerprint {
            identifier: TransportIdentifier::Rqbit,
            first_fingerprint: Box::new(fp_a),
            second_fingerprint: Box::new(fp_b),
        },
        TransportContractViolation::CollidingFingerprintsAcrossPayloads {
            identifier: TransportIdentifier::Rqbit,
            colliding_fingerprint: Box::new(fp_a),
        },
        TransportContractViolation::CheckedCounterOverflow {
            phase: TransportContractPhase::ConsumerAcceptedDispatch,
        },
    ];

    let acceptance_violation = TransportContractViolation::AdmittedFormRejectedByAcceptance {
        phase: TransportContractPhase::PreRunAcceptance,
        stage_plan_params: Box::new(plan_params),
        refusal: Box::new(TransportCompositionRefusal::ZeroProvenanceLineageId),
    };
    let dispatch_violation = TransportContractViolation::AcceptedDispatchFailed {
        phase: TransportContractPhase::ProducerDispatch,
        stage_plan_params: Box::new(plan_params),
        error: Box::new(make_transport_error()),
    };
    let conformance_violation = TransportContractViolation::OutputConformanceRejected {
        phase: TransportContractPhase::ProducerOutputConformance,
        output_form,
        error: Box::new(TransportDeclarationError::OutputTargetMismatch),
    };
    let wrong_disp_violation = TransportContractViolation::WrongRefusalDisposition {
        phase: TransportContractPhase::ConsumerOutOfBoundsRefusal,
        expected_disposition: TransportDisposition::ValueRefusal,
        actual_disposition: TransportDisposition::PreEffectFailure,
        error: Box::new(make_transport_error()),
    };
    let fp_violation = TransportContractViolation::FingerprintComputationFailed {
        identifier: TransportIdentifier::Rqbit,
        error: Box::new(TransportDeclarationError::CheckedArithmeticOverflow),
    };

    // Act
    let prod_none_dbg = format!("{prod_deps_none:?}");
    let prod_some_dbg = format!("{prod_deps_some:?}");
    let cons_none_dbg = format!("{cons_deps_none:?}");
    let cons_some_dbg = format!("{cons_deps_some:?}");
    let local_diagnostics: Vec<(String, bool)> = local_variants
        .iter()
        .map(|local| (local.to_string(), local.source().is_none()))
        .collect();
    let acceptance_text = acceptance_violation.to_string();
    let dispatch_text = dispatch_violation.to_string();
    let conformance_text = conformance_violation.to_string();
    let wrong_disp_text = wrong_disp_violation.to_string();
    let fp_text = fp_violation.to_string();

    // Assert
    assert!(prod_none_dbg.contains("false"));
    assert!(prod_some_dbg.contains("true"));
    assert!(cons_none_dbg.contains("false"));
    assert!(cons_some_dbg.contains("true"));
    assert!(!prod_some_dbg.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));
    assert!(!cons_some_dbg.contains("PRIVATE_ADAPTER_SECRET_SENTINEL_DO_NOT_LOG"));

    for (rendered, has_no_source) in &local_diagnostics {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains("UNTRUSTED_SECRET_CANDIDATE"));
        assert!(*has_no_source);
    }

    assert!(!acceptance_text.is_empty());
    assert_eq!(
        acceptance_violation
            .source()
            .and_then(|src| src.downcast_ref::<TransportCompositionRefusal>()),
        Some(&TransportCompositionRefusal::ZeroProvenanceLineageId)
    );

    assert!(!dispatch_text.is_empty());
    let recovered_dispatch = dispatch_violation
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("AcceptedDispatchFailed exposes TransportError source");
    assert_eq!(
        recovered_dispatch.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&member_err)
    );

    assert!(!conformance_text.is_empty());
    assert_eq!(
        conformance_violation
            .source()
            .and_then(|src| src.downcast_ref::<TransportDeclarationError>()),
        Some(&TransportDeclarationError::OutputTargetMismatch)
    );

    assert!(!wrong_disp_text.is_empty());
    let recovered_wrong_disp = wrong_disp_violation
        .source()
        .and_then(|src| src.downcast_ref::<TransportError>())
        .expect("WrongRefusalDisposition exposes TransportError source");
    assert_eq!(
        recovered_wrong_disp.downcast_member_source_ref::<SyntheticTransportMemberError>(),
        Some(&member_err)
    );

    assert!(!fp_text.is_empty());
    assert_eq!(
        fp_violation
            .source()
            .and_then(|src| src.downcast_ref::<TransportDeclarationError>()),
        Some(&TransportDeclarationError::CheckedArithmeticOverflow)
    );
} // contract_violation_formats_secret_free_diagnostics_and_preserves_cause_downcasting
