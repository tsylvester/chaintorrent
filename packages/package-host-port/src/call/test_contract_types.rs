//! Unit tests covering contract-check spellings, secret-free `Debug`, `PackageHostContractViolation` `Display`/`Error::source`, and standalone function mocks in [`super`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::build_public_single_use_wrapper;

use crate::acceptance::PackageHostCompositionRefusal;
use crate::declaration::{
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageHostOperationKind, PackageHostOutputSlot, PackageHostStagePlanParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_host_stage_plan_params,
};
use crate::error::{PackageHostDisposition, build_package_host_error};

use super::interface::{
    CallPackageHostFn, MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM,
    PackageHostConsumerContractCheck, PackageHostContractRunnerDeps, PackageHostContractViolation,
    PackageHostProducerContractCheck, RunPackageHostConsumerContractFn,
    RunPackageHostProducerContractFn,
};
use super::mock::{
    PackageHostCallDepsOverrides, PackageHostCallParamsOverrides, PackageHostCallPayloadOverrides,
    PackageHostConsumerContractPayloadOverrides, PackageHostContractRunnerDepsOverrides,
    PackageHostContractRunnerParamsOverrides, PackageHostContractSeedCorpusOverrides,
    PackageHostProducerContractPayloadOverrides, build_package_host_call_deps,
    build_package_host_call_params, build_package_host_call_payload,
    build_package_host_consumer_contract_payload, build_package_host_contract_runner_deps,
    build_package_host_contract_runner_params, build_package_host_contract_seed_corpus,
    build_package_host_producer_contract_payload, mock_call_package_host,
    mock_run_package_host_consumer_contract, mock_run_package_host_producer_contract,
};
use super::test_harness::{InMemoryTestPort, poll_ready};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CONTRACT-CHECK-SPELLING-AND-DEBUG
/// Contract: PackageHostProducerContractCheck::name and PackageHostConsumerContractCheck::name return distinct snake-case spellings, and Debug on PackageHostContractRunnerDeps and PackageHostContractSeedCorpus renders member/form metadata without raw secret bytes.
/// Arrange: ALL variants of both check enums, PackageHostContractRunnerDeps, and PackageHostContractSeedCorpus carrying a sentinel SecretWrapper and digest key.
/// Act: collect name() spellings and render Debug on runner deps and seed corpus.
/// Assert: all spellings match declared names uniquely and Debug omits both secret and digest-key sentinel bytes while showing member and secret form metadata.
#[test]
fn contract_check_names_and_secret_free_debug_match_contract() {
    // Arrange
    assert_send_sync_static::<PackageHostContractRunnerDeps>();
    let sentinel_secret = b"SECRET-CORPUS-SENTINEL-BYTES-001";
    let sentinel_key = b"DIGEST-KEY-SENTINEL-BYTES-002";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel_secret.len(),
    };
    let runner_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let corpus = build_package_host_contract_seed_corpus(PackageHostContractSeedCorpusOverrides {
        fingerprint_secret: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel_secret.to_vec()),
            },
        ))),
        fingerprint_digest_key: Some(sentinel_key.to_vec()),
        ..Default::default()
    });

    // Act
    let prod_names =
        PackageHostProducerContractCheck::ALL.map(PackageHostProducerContractCheck::name);
    let cons_names =
        PackageHostConsumerContractCheck::ALL.map(PackageHostConsumerContractCheck::name);
    let deps_debug = format!("{runner_deps:?}");
    let corpus_debug = format!("{corpus:?}");

    // Assert
    assert_eq!(
        prod_names,
        [
            "pre_run_composition_admission",
            "accepted_call_dispatch",
            "output_receipt_conformance",
            "fingerprint_and_portability_semantics",
        ]
    );
    assert_eq!(
        cons_names,
        [
            "persisted_regression_replay",
            "accepted_forms_and_bounds",
            "unaccepted_descriptor_refusal",
            "outside_declared_bound",
            "malformed_or_competing_value_disposition",
            "single_use_pre_effect_recovery",
        ]
    );
    assert!(deps_debug.contains("PackageHostContractRunnerDeps"));
    assert!(deps_debug.contains("npm"));
    assert!(corpus_debug.contains("PackageHostContractSeedCorpus"));
    assert!(corpus_debug.contains("IdentitySigningKey"));
    assert!(!corpus_debug.contains("SECRET-CORPUS-SENTINEL-BYTES-001"));
    assert!(!corpus_debug.contains("DIGEST-KEY-SENTINEL-BYTES-002"));
} // contract_check_names_and_secret_free_debug_match_contract

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CONTRACT-VIOLATION-DISPLAY-AND-SOURCE
/// Contract: every PackageHostContractViolation variant formats secret-free canonical diagnostics on Display and returns Some(&inner) on the seven wrapping variants and None on the nine local assertion variants from Error::source.
/// Arrange: all 16 PackageHostContractViolation variants covering both source-wrapping and local variants.
/// Act: format each variant via Display and inspect Error::source.
/// Assert: Display contains each variant's canonical spelling, wrapping variants return Some source, and local variants return None.
#[test]
fn contract_violation_display_and_error_source_cover_all_variants() {
    // Arrange
    assert_send_sync_static::<PackageHostContractViolation>();
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let public_form = build_public_single_use_wrapper(Default::default()).form_descriptor();
    let expected_forms =
        BTreeMap::from([(PackageHostInputSlot::LoopbackInboundRequest, public_form)]);
    let alias_key_str = alias_key.opaque_key_string();
    let cases: Vec<(PackageHostContractViolation, bool, &str)> = vec![
        (
            PackageHostContractViolation::CasesPerFormOutOfBounds {
                cases_per_form: 0,
                min_allowed: MIN_CONTRACT_CASES_PER_FORM,
                max_allowed: MAX_CONTRACT_CASES_PER_FORM,
            },
            false,
            "cases_per_form",
        ),
        (
            PackageHostContractViolation::ZeroObservedTimestamp,
            false,
            "observed_at_unix_millis",
        ),
        (
            PackageHostContractViolation::EmptyFingerprintDigestKey,
            false,
            "fingerprint_digest_key",
        ),
        (
            PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            },
            false,
            "serve_loopback_request",
        ),
        (
            PackageHostContractViolation::UnregisteredTargetMember {
                identifier: PackageHostIdentifier::Npm,
            },
            false,
            "npm",
        ),
        (
            PackageHostContractViolation::SampleEncoding {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                source: PackageHostDeclarationError::EmptyProductEncoding,
            },
            true,
            "resolve_client_evidence_alias",
        ),
        (
            PackageHostContractViolation::DeclarationRejectedByAcceptance {
                refusal: PackageHostCompositionRefusal::DisallowedIdempotencyKeyScope {
                    actual_scope: IdempotencyScopeKind::SagaRun,
                },
            },
            true,
            "disallowed_idempotency_key_scope",
        ),
        (
            PackageHostContractViolation::AcceptedCaseRefused {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
                source: build_package_host_error(Default::default()),
            },
            true,
            "synthesize_portable_packument",
        ),
        (
            PackageHostContractViolation::OutputFormMismatch {
                expected_slot: PackageHostOutputSlot::LoopbackOutboundResponse,
                actual_slot: PackageHostOutputSlot::AliasResolutionRecord,
            },
            false,
            "loopback_outbound_response",
        ),
        (
            PackageHostContractViolation::OutputConformance {
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                source: build_package_host_error(Default::default()),
            },
            true,
            "serve_loopback_request",
        ),
        (
            PackageHostContractViolation::FingerprintCheck {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                source: build_package_host_error(Default::default()),
            },
            true,
            "resolve_client_evidence_alias",
        ),
        (
            PackageHostContractViolation::PortabilityOrEvidenceSemantics {
                check: PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics,
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            },
            false,
            "fingerprint_and_portability_semantics",
        ),
        (
            PackageHostContractViolation::InvalidInputUnexpectedlyAdmitted {
                check: PackageHostConsumerContractCheck::UnacceptedDescriptorRefusal,
                operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
            },
            false,
            "unaccepted_descriptor_refusal",
        ),
        (
            PackageHostContractViolation::WrongRefusalDisposition {
                check: PackageHostConsumerContractCheck::MalformedOrCompetingValueDisposition,
                expected: PackageHostDisposition::ValueRefusal,
                actual: PackageHostDisposition::PreEffectFailure,
                source: build_package_host_error(Default::default()),
            },
            true,
            "value_refusal",
        ),
        (
            PackageHostContractViolation::MissingCompetingRootsDetail {
                alias_key,
                source: build_package_host_error(Default::default()),
            },
            true,
            alias_key_str.as_str(),
        ),
        (
            PackageHostContractViolation::SingleUseRecoveryMismatch {
                expected_forms,
                actual_forms: BTreeMap::new(),
            },
            false,
            "single_use",
        ),
    ];

    // Act & Assert
    for (violation, expects_source, expected_substr) in cases {
        let rendered = format!("{violation}");
        assert!(
            rendered.contains(expected_substr),
            "expected Display `{rendered}` to contain `{expected_substr}`"
        );
        assert_eq!(
            violation.source().is_some(),
            expects_source,
            "source presence for `{rendered}`"
        );
    }
} // contract_violation_display_and_error_source_cover_all_variants

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3
/// Contract: standalone function mocks mock_call_package_host, mock_run_package_host_producer_contract, and mock_run_package_host_consumer_contract conform to their exact Fn aliases and resolve to valid outputs/reports.
/// Arrange: function pointers bound to CallPackageHostFn, RunPackageHostProducerContractFn, and RunPackageHostConsumerContractFn alongside built deps, params, and payloads.
/// Act: invoke all three mocks across all three PackageHostOperationKind variants and poll their ready futures.
/// Assert: mock_call_package_host returns matching PackageHostOutput variants and both contract runner mocks return Ok reports carrying PackageHostIdentifier::Npm.
#[test]
fn standalone_function_mocks_implement_fn_aliases_and_return_valid_values()
-> Result<(), Box<dyn Error>> {
    // Arrange
    let call_fn: CallPackageHostFn = mock_call_package_host;
    let prod_fn: RunPackageHostProducerContractFn = mock_run_package_host_producer_contract;
    let cons_fn: RunPackageHostConsumerContractFn = mock_run_package_host_consumer_contract;
    let call_deps = build_package_host_call_deps(PackageHostCallDepsOverrides::default());
    let runner_deps = build_package_host_contract_runner_deps(
        InMemoryTestPort::compliant(),
        PackageHostContractRunnerDepsOverrides::default(),
    );
    let runner_params = build_package_host_contract_runner_params(
        PackageHostContractRunnerParamsOverrides::default(),
    );
    let prod_payload = build_package_host_producer_contract_payload(
        PackageHostProducerContractPayloadOverrides::default(),
    );
    let cons_payload = build_package_host_consumer_contract_payload(
        PackageHostConsumerContractPayloadOverrides::default(),
    );

    // Act
    let loopback_out = poll_ready(call_fn(
        &call_deps,
        build_package_host_call_params(PackageHostCallParamsOverrides::default()),
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))??;
    let alias_out = poll_ready(call_fn(
        &call_deps,
        build_package_host_call_params(PackageHostCallParamsOverrides {
            plan_params: Some(build_package_host_stage_plan_params(
                PackageHostStagePlanParamsOverrides {
                    operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))??;
    let packument_out = poll_ready(call_fn(
        &call_deps,
        build_package_host_call_params(PackageHostCallParamsOverrides {
            plan_params: Some(build_package_host_stage_plan_params(
                PackageHostStagePlanParamsOverrides {
                    operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))??;
    let prod_report = poll_ready(prod_fn(&runner_deps, runner_params, prod_payload))??;
    let cons_report = poll_ready(cons_fn(&runner_deps, runner_params, cons_payload))??;

    // Assert
    assert_eq!(
        loopback_out.output_slot(),
        PackageHostOutputSlot::LoopbackOutboundResponse
    );
    assert_eq!(
        alias_out.output_slot(),
        PackageHostOutputSlot::AliasResolutionRecord
    );
    assert_eq!(
        packument_out.output_slot(),
        PackageHostOutputSlot::AssembledPortablePackument
    );
    assert_eq!(prod_report.identifier, PackageHostIdentifier::Npm);
    assert_eq!(cons_report.identifier, PackageHostIdentifier::Npm);
    let _ = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    Ok(())
} // standalone_function_mocks_implement_fn_aliases_and_return_valid_values
