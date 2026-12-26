//! Unit tests covering [`super::PublisherProofContractCheck`], [`super::PublisherProofContractError`], and all `test-support` builders and function mocks.

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PublisherProofDeclarationError, PublisherProofEvidenceFormDescriptor, PublisherProofIdentifier,
    PublisherProofPurpose, PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
    build_publisher_proof_member_declaration,
};
use crate::error::PublisherProofDisposition;

use super::interface_contract::{PublisherProofContractCheck, PublisherProofContractError};
use super::mock::{
    PublisherProofCallDepsOverrides, PublisherProofCallParamsOverrides,
    PublisherProofCallPayloadOverrides, PublisherProofConsumerContractParamsOverrides,
    PublisherProofContractDepsOverrides, PublisherProofContractPayloadOverrides,
    PublisherProofContractSuccessReturnOverrides, PublisherProofProducerContractParamsOverrides,
    PublisherProofRegisteredMemberOverrides, build_publisher_proof_call_deps,
    build_publisher_proof_call_params, build_publisher_proof_call_payload,
    build_publisher_proof_consumer_contract_params, build_publisher_proof_contract_deps,
    build_publisher_proof_contract_payload, build_publisher_proof_contract_success_return,
    build_publisher_proof_producer_contract_params, build_publisher_proof_registered_member,
    mock_call_publisher_proof, mock_run_publisher_proof_consumer_contract,
    mock_run_publisher_proof_producer_contract,
};
use super::test_harness::{StubPortMode, StubPublisherProofPort, poll_ready};

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONTRACT-CHECK-ORDER-SPELLING-AND-CODE
/// Contract: PublisherProofContractCheck::ALL ranks all seven closed variants in strictly ascending derived Ord and nonzero wire_code order (1..=7) with distinct lowercase snake-case names.
/// Arrange: PublisherProofContractCheck::ALL and expected (variant, name, wire_code) table.
/// Act: insert ALL reversed into a BTreeSet and inspect name() and wire_code() for every variant.
/// Assert: BTreeSet iteration order matches ALL, adjacent pairs ascend strictly in Ord and wire_code, and every spelling and wire code matches the specification.
#[test]
fn contract_check_order_spellings_and_wire_codes_match_specification() {
    // Arrange
    let expected: [(PublisherProofContractCheck, &str, u8); 7] = [
        (
            PublisherProofContractCheck::ProducerAcceptedFormVerdict,
            "producer_accepted_form_verdict",
            1_u8,
        ),
        (
            PublisherProofContractCheck::ProducerVerdictReencodeDeterminism,
            "producer_verdict_reencode_determinism",
            2_u8,
        ),
        (
            PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
            "consumer_accepted_form_success",
            3_u8,
        ),
        (
            PublisherProofContractCheck::ConsumerUnacceptedFormRefusal,
            "consumer_unaccepted_form_refusal",
            4_u8,
        ),
        (
            PublisherProofContractCheck::ConsumerDeclaredBoundAdmitted,
            "consumer_declared_bound_admitted",
            5_u8,
        ),
        (
            PublisherProofContractCheck::ConsumerOutOfBoundRefused,
            "consumer_out_of_bound_refused",
            6_u8,
        ),
        (
            PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
            "consumer_malformed_encoding_refusal",
            7_u8,
        ),
    ];

    // Act
    let ordered: Vec<PublisherProofContractCheck> = PublisherProofContractCheck::ALL
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered.as_slice(), &PublisherProofContractCheck::ALL);
    for pair in PublisherProofContractCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for (index, (variant, expected_name, expected_code)) in expected.into_iter().enumerate() {
        assert_eq!(PublisherProofContractCheck::ALL[index], variant);
        assert_eq!(variant.name(), expected_name);
        assert_eq!(variant.wire_code(), expected_code);
    }
} // contract_check_order_spellings_and_wire_codes_match_specification

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: PublisherProofContractError formats every variant with canonical snake-case names and exposes Error::source solely on VerdictDecodeFailed.
/// Arrange: construct all nine PublisherProofContractError variants.
/// Act: format each variant via Display and query std::error::Error::source.
/// Assert: every Display string contains its canonical identifier/form spellings without Debug-style enum casing, VerdictDecodeFailed returns Some source, and all other 8 variants return None.
#[test]
fn contract_error_display_and_source_cover_every_variant() {
    // Arrange
    let ev_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let cases: [(PublisherProofContractError, &str, bool); 9] = [
        (
            PublisherProofContractError::InvalidSampleCount {
                check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                requested_samples: 0,
            },
            "producer_accepted_form_verdict",
            false,
        ),
        (
            PublisherProofContractError::MemberNotRegistered {
                identifier: PublisherProofIdentifier::MaintainerOauth,
            },
            "maintainer_oauth",
            false,
        ),
        (
            PublisherProofContractError::AcceptedFormRejected {
                check: PublisherProofContractCheck::ConsumerAcceptedFormSuccess,
                evidence_form: ev_form,
                disposition: PublisherProofDisposition::PreEffectFailure,
            },
            "pre_effect_failure",
            false,
        ),
        (
            PublisherProofContractError::VerdictDecodeFailed {
                check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                expected_form: verdict_form,
                error: PublisherProofDeclarationError::EmptyProductEncoding,
            },
            "verified_provenance",
            true,
        ),
        (
            PublisherProofContractError::VerdictInvariantViolation {
                check: PublisherProofContractCheck::ProducerAcceptedFormVerdict,
                expected_form: verdict_form,
            },
            "verified_provenance",
            false,
        ),
        (
            PublisherProofContractError::NonDeterministicVerdictReencode {
                check: PublisherProofContractCheck::ProducerVerdictReencodeDeterminism,
                verdict_form,
            },
            "producer_verdict_reencode_determinism",
            false,
        ),
        (
            PublisherProofContractError::UnacceptedFormAdmitted {
                check: PublisherProofContractCheck::ConsumerUnacceptedFormRefusal,
                evidence_form: ev_form,
            },
            "sigstore_provenance",
            false,
        ),
        (
            PublisherProofContractError::UnexpectedRefusalDisposition {
                check: PublisherProofContractCheck::ConsumerOutOfBoundRefused,
                evidence_form: ev_form,
                expected_disposition: PublisherProofDisposition::ValueRefusal,
                actual_disposition: PublisherProofDisposition::PreEffectFailure,
            },
            "value_refusal",
            false,
        ),
        (
            PublisherProofContractError::MalformedEvidenceAdmitted {
                check: PublisherProofContractCheck::ConsumerMalformedEncodingRefusal,
                evidence_form: ev_form,
            },
            "consumer_malformed_encoding_refusal",
            false,
        ),
    ];

    // Act
    let observed: Vec<(String, &str, bool, bool)> = cases
        .into_iter()
        .map(|(err, expected_token, expect_source)| {
            (
                err.to_string(),
                expected_token,
                err.source().is_some(),
                expect_source,
            )
        })
        .collect();

    // Assert
    let forbidden_debug_tokens = [
        "ProducerAcceptedFormVerdict",
        "ProducerVerdictReencodeDeterminism",
        "ConsumerAcceptedFormSuccess",
        "ConsumerUnacceptedFormRefusal",
        "ConsumerOutOfBoundRefused",
        "ConsumerMalformedEncodingRefusal",
        "MaintainerOauth",
        "SigstoreProvenance",
        "PreEffectFailure",
        "ValueRefusal",
    ];
    for (rendered, expected_token, has_source, expect_source) in observed {
        assert!(rendered.contains(expected_token));
        for forbidden in forbidden_debug_tokens {
            assert!(!rendered.contains(forbidden));
        }
        assert_eq!(has_source, expect_source);
    }
} // contract_error_display_and_source_cover_every_variant

/// Covers: PC-01@v2, PC-02@v2, PC-03@v2
/// Contract: all test-support builders construct valid defaults and accept overrides, and all three production-typed function mocks resolve to Ok.
/// Arrange: construct every owned struct via its default builder and invoke each function mock.
/// Act: poll mock_call_publisher_proof, mock_run_publisher_proof_producer_contract, and mock_run_publisher_proof_consumer_contract to Ready.
/// Assert: every builder produces expected defaults and every function mock resolves to Ok with matching descriptors and counts.
#[test]
fn builders_and_function_mocks_construct_valid_defaults() -> Result<(), &'static str> {
    // Arrange
    let decl = build_publisher_proof_member_declaration(Default::default());
    let (port, _) = StubPublisherProofPort::handle_with_counter(decl, StubPortMode::Conformant);
    let registered = build_publisher_proof_registered_member(
        port,
        PublisherProofRegisteredMemberOverrides::default(),
    );
    let call_deps = build_publisher_proof_call_deps(PublisherProofCallDepsOverrides::default());
    let call_params =
        build_publisher_proof_call_params(PublisherProofCallParamsOverrides::default());
    let oauth_params = build_publisher_proof_call_params(PublisherProofCallParamsOverrides {
        identifier: Some(PublisherProofIdentifier::MaintainerOauth),
        plan_params: None,
    });
    let call_payload =
        build_publisher_proof_call_payload(PublisherProofCallPayloadOverrides::default());
    let contract_deps =
        build_publisher_proof_contract_deps(PublisherProofContractDepsOverrides::default());
    let producer_params = build_publisher_proof_producer_contract_params(
        PublisherProofProducerContractParamsOverrides::default(),
    );
    let consumer_params = build_publisher_proof_consumer_contract_params(
        PublisherProofConsumerContractParamsOverrides::default(),
    );
    let contract_payload =
        build_publisher_proof_contract_payload(PublisherProofContractPayloadOverrides::default());
    let summary = build_publisher_proof_contract_success_return(
        PublisherProofContractSuccessReturnOverrides::default(),
    );

    // Act
    let call_res = poll_ready(mock_call_publisher_proof(
        &call_deps,
        call_params,
        call_payload.clone(),
    ))?;
    let producer_res = poll_ready(mock_run_publisher_proof_producer_contract(
        &contract_deps,
        producer_params,
        contract_payload.clone(),
    ))?;
    let consumer_res = poll_ready(mock_run_publisher_proof_consumer_contract(
        &contract_deps,
        consumer_params,
        contract_payload.clone(),
    ))?;

    // Assert
    let expected_provenance = PublisherProofIdentifier::Provenance;
    let expected_evidence_form = PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    let expected_verdict_form = PublisherProofVerdictFormDescriptor::Provenance {
        purpose: PublisherProofPurpose::ExplicitPublishing,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        transparency_policy: SigstoreTransparencyPolicy::FulcioAndRekorVerified,
    };
    assert_eq!(registered.declaration.identifier(), expected_provenance);
    assert!(call_deps.members.is_empty());
    assert_eq!(call_params.identifier, expected_provenance);
    assert!(call_params.plan_params.admits_member(expected_provenance));
    assert_eq!(
        oauth_params.identifier,
        PublisherProofIdentifier::MaintainerOauth
    );
    assert!(
        oauth_params
            .plan_params
            .admits_member(PublisherProofIdentifier::MaintainerOauth)
    );
    assert_eq!(
        call_payload.evidence.form_descriptor(),
        expected_evidence_form
    );
    assert!(contract_deps.call_deps.members.is_empty());
    assert_eq!(producer_params.identifier, expected_provenance);
    assert_eq!(producer_params.samples_per_form, 4);
    assert_eq!(consumer_params.identifier, expected_provenance);
    assert_eq!(consumer_params.samples_per_form, 4);
    assert_eq!(consumer_params.malformed_samples_per_form, 4);
    assert!(contract_payload.persisted_valid_regressions.is_empty());
    assert!(contract_payload.persisted_malformed_regressions.is_empty());
    assert_eq!(summary.identifier, expected_provenance);
    assert_eq!(summary.cases_verified, 1);
    assert_eq!(summary.forms_verified, 1);
    let Ok(mock_verdict) = call_res else {
        return Err("expected Ok verdict from mock_call_publisher_proof");
    };
    assert_eq!(mock_verdict.form_descriptor(), expected_verdict_form);
    assert_eq!(producer_res, Ok(summary));
    assert_eq!(consumer_res, Ok(summary));
    Ok(())
} // builders_and_function_mocks_construct_valid_defaults
