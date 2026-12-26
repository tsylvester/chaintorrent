//! Unit tests for `test-support` closed contract identifiers, presence-nonce fixture reconstruction, contract error formatting/size, and standalone function mocks in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallDeclarationError, FirewallIdentifier, FirewallPresenceSlotFormDescriptor,
};

use super::interface::{
    FirewallBoundaryProbeKind, FirewallConsumerContractCheck, FirewallConsumerContractError,
    FirewallContractDomain, FirewallContractIdentifierError, FirewallPortHandle,
    FirewallProducerContractCheck, FirewallProducerContractError, FirewallRegisteredMemberMap,
    InvokeFirewallFn, MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM, RunFirewallConsumerContractFn,
    RunFirewallProducerContractFn,
};
use super::interface_contract::InternalContractIdentifierReturn;
use super::mock::{
    FirewallCallDepsConstructorParamsOverrides, FirewallCallParamsOverrides,
    FirewallCallPayloadOverrides, FirewallConsumerContractDepsOverrides,
    FirewallConsumerContractFailureDetailOverrides, FirewallConsumerContractParamsOverrides,
    FirewallConsumerContractPayloadOverrides, FirewallConsumerContractSuccessReturnOverrides,
    FirewallPresenceNonceSampleOverrides, FirewallProducerContractDepsOverrides,
    FirewallProducerContractFailureDetailOverrides, FirewallProducerContractParamsOverrides,
    FirewallProducerContractPayloadOverrides, FirewallProducerContractSuccessReturnOverrides,
    FirewallRegisteredMemberParamsOverrides, build_firewall_call_deps, build_firewall_call_params,
    build_firewall_call_payload, build_firewall_consumer_contract_deps,
    build_firewall_consumer_contract_failure_detail, build_firewall_consumer_contract_params,
    build_firewall_consumer_contract_payload, build_firewall_consumer_contract_success_return,
    build_firewall_presence_nonce_sample, build_firewall_producer_contract_deps,
    build_firewall_producer_contract_failure_detail, build_firewall_producer_contract_params,
    build_firewall_producer_contract_payload, build_firewall_producer_contract_success_return,
    build_firewall_registered_member, mock_invoke_firewall, mock_run_firewall_consumer_contract,
    mock_run_firewall_producer_contract,
};
use super::test_harness::{LocalTestFirewallPort, TestPortFaultMode, block_on_ready};

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CONTRACT-CLOSED-SET-ORDER, BRANCH-CONTRACT-IDENTIFIER-SPELLING, BRANCH-CONTRACT-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CONTRACT-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: all four contract identifier closed sets preserve strictly ascending Ord order in ALL, expose distinct canonical snake-case spellings, round-trip via try_from_name/TryFrom, refuse unknown names with domain-attributed FirewallContractIdentifierError, and order contract params/success records deterministically.
/// Arrange: ALL slices of FirewallContractDomain, FirewallProducerContractCheck, FirewallConsumerContractCheck, and FirewallBoundaryProbeKind, plus sample contract params/success records varying across identifier and secondary count fields.
/// Act: verify strict ascending Ord, spelling uniqueness, try_from_name/TryFrom round-trips, unknown-name refusals, Display/source on FirewallContractIdentifierError, and BTreeSet ordering of params/success records.
/// Assert: every ALL slice matches BTreeSet order, every spelling is distinct and round-trips, unknown names return exact UnknownIdentifierName with secret-free Display and None source, and contract records order deterministically by field declaration order.
#[test]
fn contract_identifiers_all_ordering_spellings_admission_and_error_diagnostics() {
    fn assert_closed_set<T>(
        all: &[T],
        domain: FirewallContractDomain,
        name_fn: fn(T) -> &'static str,
        admit_fn: fn(&str) -> InternalContractIdentifierReturn<T>,
    ) where
        T: Copy
            + Ord
            + std::fmt::Debug
            + TryFrom<&'static str, Error = FirewallContractIdentifierError>,
    {
        let ordered: Vec<T> = all
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(ordered.as_slice(), all);
        let mut seen = BTreeSet::new();
        for &variant in all {
            let spelling = name_fn(variant);
            assert!(seen.insert(spelling), "duplicate spelling {spelling}");
            assert_eq!(admit_fn(spelling), Ok(variant));
            assert_eq!(T::try_from(spelling), Ok(variant));
        }
        let err = admit_fn("unrecognized_identifier_name").expect_err("unknown spelling refused");
        assert_eq!(
            err,
            FirewallContractIdentifierError::UnknownIdentifierName {
                domain,
                unrecognized_name: "unrecognized_identifier_name".to_owned(),
            }
        );
        let display = err.to_string();
        assert!(display.contains(domain.name()));
        assert!(display.contains("unrecognized_identifier_name"));
        assert!(err.source().is_none());
    }

    // Arrange
    let p_win = build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
        identifier: Some(FirewallIdentifier::Windows),
        samples_per_form: Some(1),
        ..Default::default()
    });
    let p_lin_small =
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(1),
            ..Default::default()
        });
    let p_lin_large =
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(4),
            ..Default::default()
        });

    let ps_win = build_firewall_producer_contract_success_return(
        FirewallProducerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Windows),
            replayed_regression_cases: Some(0),
            ..Default::default()
        },
    );
    let ps_lin_zero = build_firewall_producer_contract_success_return(
        FirewallProducerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            replayed_regression_cases: Some(0),
            ..Default::default()
        },
    );
    let ps_lin_two = build_firewall_producer_contract_success_return(
        FirewallProducerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            replayed_regression_cases: Some(2),
            ..Default::default()
        },
    );

    let c_win = build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
        identifier: Some(FirewallIdentifier::Windows),
        samples_per_form: Some(1),
        ..Default::default()
    });
    let c_lin_small =
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(1),
            ..Default::default()
        });
    let c_lin_large =
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            samples_per_form: Some(3),
            ..Default::default()
        });

    let cs_win = build_firewall_consumer_contract_success_return(
        FirewallConsumerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Windows),
            replayed_regression_cases: Some(0),
            ..Default::default()
        },
    );
    let cs_lin_zero = build_firewall_consumer_contract_success_return(
        FirewallConsumerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            replayed_regression_cases: Some(0),
            ..Default::default()
        },
    );
    let cs_lin_two = build_firewall_consumer_contract_success_return(
        FirewallConsumerContractSuccessReturnOverrides {
            identifier: Some(FirewallIdentifier::Linux),
            replayed_regression_cases: Some(2),
            ..Default::default()
        },
    );

    // Act
    let ordered_producer_params: Vec<_> = BTreeSet::from([p_lin_large, p_win, p_lin_small])
        .into_iter()
        .collect();
    let ordered_producer_success: Vec<_> = BTreeSet::from([ps_lin_two, ps_win, ps_lin_zero])
        .into_iter()
        .collect();
    let ordered_consumer_params: Vec<_> = BTreeSet::from([c_lin_large, c_win, c_lin_small])
        .into_iter()
        .collect();
    let ordered_consumer_success: Vec<_> = BTreeSet::from([cs_lin_two, cs_win, cs_lin_zero])
        .into_iter()
        .collect();

    // Assert
    assert_closed_set(
        &FirewallContractDomain::ALL,
        FirewallContractDomain::Domain,
        FirewallContractDomain::name,
        FirewallContractDomain::try_from_name,
    );
    assert_closed_set(
        &FirewallProducerContractCheck::ALL,
        FirewallContractDomain::ProducerCheck,
        FirewallProducerContractCheck::name,
        FirewallProducerContractCheck::try_from_name,
    );
    assert_closed_set(
        &FirewallConsumerContractCheck::ALL,
        FirewallContractDomain::ConsumerCheck,
        FirewallConsumerContractCheck::name,
        FirewallConsumerContractCheck::try_from_name,
    );
    assert_closed_set(
        &FirewallBoundaryProbeKind::ALL,
        FirewallContractDomain::BoundaryProbeKind,
        FirewallBoundaryProbeKind::name,
        FirewallBoundaryProbeKind::try_from_name,
    );
    assert_eq!(
        ordered_producer_params,
        vec![p_win, p_lin_small, p_lin_large]
    );
    assert_eq!(
        ordered_producer_success,
        vec![ps_win, ps_lin_zero, ps_lin_two]
    );
    assert_eq!(
        ordered_consumer_params,
        vec![c_win, c_lin_small, c_lin_large]
    );
    assert_eq!(
        ordered_consumer_success,
        vec![cs_win, cs_lin_zero, cs_lin_two]
    );
} // contract_identifiers_all_ordering_spellings_admission_and_error_diagnostics

/// Covers: SI-19@v2, BRANCH-PRESENCE-SAMPLE-REBUILD-VALID, BRANCH-PRESENCE-SAMPLE-REBUILD-REFUSED
/// Contract: FirewallPresenceNonceSample::rebuild_nonce reconstructs fresh move-only 32-byte and 64-byte FirewallPresenceNonce instances and surfaces FirewallDeclarationError on all-zero or mismatched-length buffers.
/// Arrange: valid 32-byte and 64-byte samples, an all-zero 32-byte sample, and a wrong-length 64-byte sample.
/// Act: call rebuild_nonce() on each sample and format Debug on valid sample.
/// Assert: valid samples rebuild matching FirewallPresenceNonce wrappers with exact bytes, invalid samples fail with exact AllZeroPresenceNonce and SingleUseWrapper(ByteLengthMismatch) whole errors, and Debug hides raw nonce bytes.
#[test]
fn presence_nonce_sample_rebuilds_valid_nonces_and_refuses_invalid_bytes() {
    // Arrange
    let bytes32 = vec![0x7E_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let bytes64 = vec![0x91_u8; FIREWALL_PRESENCE_NONCE_WIDE_BYTES];
    let sample32 = build_firewall_presence_nonce_sample(FirewallPresenceNonceSampleOverrides {
        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce32),
        nonce_bytes: Some(bytes32.clone()),
    });
    let sample64 = build_firewall_presence_nonce_sample(FirewallPresenceNonceSampleOverrides {
        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce64),
        nonce_bytes: Some(bytes64.clone()),
    });
    let zero_sample = build_firewall_presence_nonce_sample(FirewallPresenceNonceSampleOverrides {
        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce32),
        nonce_bytes: Some(vec![0_u8; FIREWALL_PRESENCE_NONCE_BYTES]),
    });
    let short_sample = build_firewall_presence_nonce_sample(FirewallPresenceNonceSampleOverrides {
        active_form: Some(FirewallActivePresenceForm::SingleUsePresenceNonce64),
        nonce_bytes: Some(vec![0x11_u8; 16]),
    });

    // Act
    let nonce32 = sample32.rebuild_nonce().expect("32-byte sample rebuilds");
    let nonce64 = sample64.rebuild_nonce().expect("64-byte sample rebuilds");
    let sample_debug = format!("{sample32:?}");
    let zero_result = zero_sample.rebuild_nonce();
    let short_result = short_sample.rebuild_nonce();

    // Assert
    assert_eq!(
        nonce32.active_form(),
        FirewallActivePresenceForm::SingleUsePresenceNonce32
    );
    assert_eq!(
        nonce32
            .inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce32)
            .expect("32-byte nonce inspects cleanly"),
        bytes32.as_slice()
    );
    assert_eq!(
        nonce64.active_form(),
        FirewallActivePresenceForm::SingleUsePresenceNonce64
    );
    assert_eq!(
        nonce64
            .inspect_for_receipt(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64)
            .expect("64-byte nonce inspects cleanly"),
        bytes64.as_slice()
    );
    assert!(!sample_debug.to_lowercase().contains("7e7e7e"));
    assert_eq!(
        zero_result,
        Err(FirewallDeclarationError::AllZeroPresenceNonce {
            declared_byte_length: FIREWALL_PRESENCE_NONCE_BYTES,
        })
    );
    assert_eq!(
        short_result,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::ByteLengthMismatch {
                declared_byte_length: FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
                actual_byte_length: 16,
            }
        ))
    );
} // presence_nonce_sample_rebuilds_valid_nonces_and_refuses_invalid_bytes

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: FirewallProducerContractError and FirewallConsumerContractError stay strictly under 128 bytes, render secret-free Display text across all variants, and return None from std::error::Error::source.
/// Arrange: all four variants of FirewallProducerContractError and FirewallConsumerContractError (including both Some and None boundary_probe on CheckFailed).
/// Act: measure size_of, format Display, and query Error::source on every variant.
/// Assert: both enum sizes are < 128 bytes, every Display string includes its canonical identifier/bounds without raw nonce hex, and source() is None for all variants.
#[test]
fn contract_errors_stay_under_128_bytes_format_secret_free_and_return_none_source() {
    // Arrange
    let producer_variants = [
        FirewallProducerContractError::SampleCountOutOfBounds {
            actual: 0,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        },
        FirewallProducerContractError::UnregisteredTargetIdentifier {
            identifier: FirewallIdentifier::Macos,
        },
        FirewallProducerContractError::SampleGenerationFailed {
            detail: "nonce rebuild failed".to_owned(),
        },
        FirewallProducerContractError::CheckFailed(Box::new(
            build_firewall_producer_contract_failure_detail(
                FirewallProducerContractFailureDetailOverrides {
                    check: Some(FirewallProducerContractCheck::OutputKeyedDigestDeterminism),
                    diagnostic: Some("digest mismatch".to_owned()),
                    ..Default::default()
                },
            ),
        )),
    ];
    let consumer_variants = [
        FirewallConsumerContractError::SampleCountOutOfBounds {
            actual: 65,
            min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
        },
        FirewallConsumerContractError::UnregisteredTargetIdentifier {
            identifier: FirewallIdentifier::Windows,
        },
        FirewallConsumerContractError::SampleGenerationFailed {
            detail: "proptest strategy exhausted".to_owned(),
        },
        FirewallConsumerContractError::CheckFailed(Box::new(
            build_firewall_consumer_contract_failure_detail(
                FirewallConsumerContractFailureDetailOverrides {
                    check: Some(FirewallConsumerContractCheck::OutsideDeclaredBoundRefused),
                    boundary_probe: Some(Some(FirewallBoundaryProbeKind::BelowMinUnprivilegedPort)),
                    diagnostic: Some("privileged port accepted".to_owned()),
                    ..Default::default()
                },
            ),
        )),
        FirewallConsumerContractError::CheckFailed(Box::new(
            build_firewall_consumer_contract_failure_detail(
                FirewallConsumerContractFailureDetailOverrides {
                    check: Some(FirewallConsumerContractCheck::MalformedPrincipalValueRefused),
                    boundary_probe: Some(None),
                    diagnostic: Some("malformed principal accepted".to_owned()),
                    ..Default::default()
                },
            ),
        )),
    ];

    // Act
    let producer_size = std::mem::size_of::<FirewallProducerContractError>();
    let consumer_size = std::mem::size_of::<FirewallConsumerContractError>();
    let producer_rendered: Vec<String> =
        producer_variants.iter().map(ToString::to_string).collect();
    let consumer_rendered: Vec<String> =
        consumer_variants.iter().map(ToString::to_string).collect();

    // Assert
    assert!(producer_size < 128);
    assert!(consumer_size < 128);
    for (err, rendered) in producer_variants.iter().zip(producer_rendered.iter()) {
        assert!(!rendered.is_empty());
        assert!(!rendered.to_lowercase().contains("5a5a5a5a"));
        assert!(err.source().is_none());
    }
    assert!(producer_rendered[1].contains("macos"));
    assert!(producer_rendered[3].contains("output_keyed_digest_determinism"));

    for (err, rendered) in consumer_variants.iter().zip(consumer_rendered.iter()) {
        assert!(!rendered.is_empty());
        assert!(!rendered.to_lowercase().contains("5a5a5a5a"));
        assert!(err.source().is_none());
    }
    assert!(consumer_rendered[1].contains("windows"));
    assert!(consumer_rendered[3].contains("outside_declared_bound_refused"));
    assert!(consumer_rendered[3].contains("below_min_unprivileged_port"));
    assert!(consumer_rendered[4].contains("malformed_principal_value_refused"));
    assert!(!consumer_rendered[4].contains("probe '"));
} // contract_errors_stay_under_128_bytes_format_secret_free_and_return_none_source

/// Covers: SI-19@v2, ST-06@v2, BRANCH-CALL-PORT-SUCCESS@v2
/// Contract: mock_invoke_firewall, mock_run_firewall_producer_contract, and mock_run_firewall_consumer_contract coerce directly to their production Fn aliases and return ready Ok outcomes.
/// Arrange: a valid FirewallCallDeps and function pointers assigned from the three mock functions.
/// Act: invoke each function pointer via block_on_ready.
/// Assert: all three resolve to Ok with matching member identifier metadata.
#[test]
fn standalone_function_mocks_satisfy_production_function_pointer_signatures() {
    // Arrange
    let invoke_fn: InvokeFirewallFn = mock_invoke_firewall;
    let producer_fn: RunFirewallProducerContractFn = mock_run_firewall_producer_contract;
    let consumer_fn: RunFirewallConsumerContractFn = mock_run_firewall_consumer_contract;

    let port: FirewallPortHandle =
        LocalTestFirewallPort::new(FirewallIdentifier::Linux, TestPortFaultMode::Healthy);
    let member =
        build_firewall_registered_member(port, FirewallRegisteredMemberParamsOverrides::default());
    let mut members = FirewallRegisteredMemberMap::new();
    members.insert(FirewallIdentifier::Linux, member);
    let call_deps = build_firewall_call_deps(members, FirewallCallDepsConstructorParamsOverrides);
    let prod_deps = build_firewall_producer_contract_deps(
        call_deps.clone(),
        FirewallProducerContractDepsOverrides,
    );
    let cons_deps = build_firewall_consumer_contract_deps(
        call_deps.clone(),
        FirewallConsumerContractDepsOverrides,
    );

    // Act
    let call_out = block_on_ready(invoke_fn(
        &call_deps,
        build_firewall_call_params(FirewallCallParamsOverrides::default()),
        build_firewall_call_payload(FirewallCallPayloadOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(IdempotencyScopeKind::StageExecution),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
    ))
    .expect("mock_invoke_firewall returns Ok");
    let prod_out = block_on_ready(producer_fn(
        &prod_deps,
        build_firewall_producer_contract_params(FirewallProducerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Macos),
            ..Default::default()
        }),
        build_firewall_producer_contract_payload(
            FirewallProducerContractPayloadOverrides::default(),
        ),
    ))
    .expect("mock_run_firewall_producer_contract returns Ok");
    let cons_out = block_on_ready(consumer_fn(
        &cons_deps,
        build_firewall_consumer_contract_params(FirewallConsumerContractParamsOverrides {
            identifier: Some(FirewallIdentifier::Windows),
            ..Default::default()
        }),
        build_firewall_consumer_contract_payload(
            FirewallConsumerContractPayloadOverrides::default(),
        ),
    ))
    .expect("mock_run_firewall_consumer_contract returns Ok");

    // Assert
    assert_eq!(
        call_out.output_form().base().platform,
        FirewallIdentifier::Linux
    );
    assert_eq!(prod_out.identifier, FirewallIdentifier::Macos);
    assert_eq!(cons_out.identifier, FirewallIdentifier::Windows);
} // standalone_function_mocks_satisfy_production_function_pointer_signatures
