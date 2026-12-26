//! Unit tests covering standalone function-pointer mocks and cross-slot coherent default builders in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{ArtifactVerifierIdentifier, VerifiedArtifactAttestationFormDescriptor};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault, poll_send_future};
use super::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, ArtifactVerifierConsumerContractDepsOverrides,
    ArtifactVerifierConsumerContractParamsOverrides,
    ArtifactVerifierConsumerContractPayloadOverrides,
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    ArtifactVerifierProducerContractDepsOverrides, ArtifactVerifierProducerContractParamsOverrides,
    ArtifactVerifierProducerContractPayloadOverrides,
    ArtifactVerifierProducerContractSuccessReturnOverrides, CallArtifactVerifierFn,
    RegisteredArtifactVerifierMemberOverrides, RunArtifactVerifierConsumerContractFn,
    RunArtifactVerifierProducerContractFn, build_artifact_verifier_call_deps,
    build_artifact_verifier_call_params, build_artifact_verifier_call_payload,
    build_artifact_verifier_consumer_contract_deps,
    build_artifact_verifier_consumer_contract_params,
    build_artifact_verifier_consumer_contract_payload,
    build_artifact_verifier_consumer_contract_success_return,
    build_artifact_verifier_producer_contract_deps,
    build_artifact_verifier_producer_contract_params,
    build_artifact_verifier_producer_contract_payload,
    build_artifact_verifier_producer_contract_success_return,
    build_registered_artifact_verifier_member, call_artifact_verifier, mock_call_artifact_verifier,
    mock_run_artifact_verifier_consumer_contract, mock_run_artifact_verifier_producer_contract,
    run_artifact_verifier_consumer_contract, run_artifact_verifier_producer_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3
/// Contract: standalone `mock_call_artifact_verifier`, `mock_run_artifact_verifier_producer_contract`, and `mock_run_artifact_verifier_consumer_contract` match their exact function-pointer aliases and resolve cleanly as `Send` futures.
/// Arrange: function-pointer bindings for `CallArtifactVerifierFn`, `RunArtifactVerifierProducerContractFn`, and `RunArtifactVerifierConsumerContractFn` with default built arguments.
/// Act: invoke each function pointer and poll its returned `Send` future to completion.
/// Assert: `mock_call_artifact_verifier` emits `FreshInstallActivation`, producer mock returns `(1, 0)`, and consumer mock returns `(1, 1, 1, 1, 0)`.
#[test]
fn standalone_function_mocks_match_function_pointer_signatures() {
    // Arrange
    let call_fn: CallArtifactVerifierFn = mock_call_artifact_verifier;
    let prod_fn: RunArtifactVerifierProducerContractFn =
        mock_run_artifact_verifier_producer_contract;
    let cons_fn: RunArtifactVerifierConsumerContractFn =
        mock_run_artifact_verifier_consumer_contract;
    let call_deps = build_artifact_verifier_call_deps(
        ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
    );
    let call_params =
        build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default());
    let call_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides::default());
    let prod_deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides::default(),
    );
    let prod_params = build_artifact_verifier_producer_contract_params(
        ArtifactVerifierProducerContractParamsOverrides::default(),
    );
    let prod_payload = build_artifact_verifier_producer_contract_payload(
        ArtifactVerifierProducerContractPayloadOverrides::default(),
    );
    let cons_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides::default(),
    );
    let cons_params = build_artifact_verifier_consumer_contract_params(
        ArtifactVerifierConsumerContractParamsOverrides::default(),
    );
    let cons_payload = build_artifact_verifier_consumer_contract_payload(
        ArtifactVerifierConsumerContractPayloadOverrides::default(),
    );

    // Act
    let call_res = poll_send_future(call_fn(&call_deps, call_params, call_payload));
    let prod_res = poll_send_future(prod_fn(&prod_deps, prod_params, prod_payload));
    let cons_res = poll_send_future(cons_fn(&cons_deps, cons_params, cons_payload));

    // Assert
    let output = call_res.expect("mock_call_artifact_verifier returns Ok");
    assert_eq!(
        output.output_forms().attestation_form,
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
    );
    assert_eq!(
        prod_res.expect("mock producer contract returns Ok"),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides::default(),
        )
    );
    assert_eq!(
        cons_res.expect("mock consumer contract returns Ok"),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
        )
    );
} // standalone_function_mocks_match_function_pointer_signatures

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED@v3, BRANCH-PRODUCER-CONTRACT-ALL-CASES-VERIFIED, BRANCH-CONSUMER-CONTRACT-ALL-OBLIGATIONS-VERIFIED
/// Contract: default `build_artifact_verifier_call_payload`, `build_artifact_verifier_producer_contract_payload`, and `build_artifact_verifier_consumer_contract_payload` builders emit cross-slot coherent suite and signer commitments accepted by a conforming `Sigstore` verifier.
/// Arrange: `ArtifactVerifierCallDeps` built around a conforming `Sigstore` port alongside zero-override `call_artifact_verifier`, producer-contract, and consumer-contract parameters and payloads.
/// Act: execute `call_artifact_verifier`, `run_artifact_verifier_producer_contract`, and `run_artifact_verifier_consumer_contract` over those default built inputs.
/// Assert: `call_artifact_verifier` emits `FreshInstallActivation` with `None` commit receipt, producer contract returns `(1, 0)`, and consumer contract returns `(1, 1, 1, 1, 0)`.
#[test]
fn contract_case_and_call_payload_builders_produce_cross_slot_coherent_defaults() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let member = build_registered_artifact_verifier_member(
        port,
        RegisteredArtifactVerifierMemberOverrides::default(),
    );
    let call_deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                member,
            )])),
        });
    let call_params =
        build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides::default());
    let call_payload =
        build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides::default());
    let prod_deps = build_artifact_verifier_producer_contract_deps(
        ArtifactVerifierProducerContractDepsOverrides {
            call_deps: Some(call_deps.clone()),
        },
    );
    let prod_params = build_artifact_verifier_producer_contract_params(
        ArtifactVerifierProducerContractParamsOverrides::default(),
    );
    let prod_payload = build_artifact_verifier_producer_contract_payload(
        ArtifactVerifierProducerContractPayloadOverrides::default(),
    );
    let cons_deps = build_artifact_verifier_consumer_contract_deps(
        ArtifactVerifierConsumerContractDepsOverrides {
            call_deps: Some(call_deps.clone()),
        },
    );
    let cons_params = build_artifact_verifier_consumer_contract_params(
        ArtifactVerifierConsumerContractParamsOverrides::default(),
    );
    let cons_payload = build_artifact_verifier_consumer_contract_payload(
        ArtifactVerifierConsumerContractPayloadOverrides::default(),
    );

    // Act
    let call_res = poll_send_future(call_artifact_verifier(
        &call_deps,
        call_params,
        call_payload,
    ));
    let prod_res = poll_send_future(run_artifact_verifier_producer_contract(
        &prod_deps,
        prod_params,
        prod_payload,
    ));
    let cons_res = poll_send_future(run_artifact_verifier_consumer_contract(
        &cons_deps,
        cons_params,
        cons_payload,
    ));

    // Assert
    let output = call_res.expect("default built call payload must pass conforming Sigstore port");
    assert_eq!(
        output.output_forms().attestation_form,
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
    );
    assert_eq!(output.single_use_commit_receipt, None);
    assert_eq!(
        prod_res.expect("default built producer contract payload must pass"),
        build_artifact_verifier_producer_contract_success_return(
            ArtifactVerifierProducerContractSuccessReturnOverrides::default(),
        )
    );
    assert_eq!(
        cons_res.expect("default built consumer contract payload must pass"),
        build_artifact_verifier_consumer_contract_success_return(
            ArtifactVerifierConsumerContractSuccessReturnOverrides::default(),
        )
    );
} // contract_case_and_call_payload_builders_produce_cross_slot_coherent_defaults
