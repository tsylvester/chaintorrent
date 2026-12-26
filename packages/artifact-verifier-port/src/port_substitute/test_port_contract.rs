//! Unit tests for `run_artifact_verifier_port_contract` success across `Sigstore` (`TracksSeenExecutionKeys` and `StatelessAcrossCalls`) and `mock_run_artifact_verifier_port_contract`.

#![allow(clippy::expect_used)]

use crate::call::{
    ArtifactVerifierConsumerContractSuccessReturnOverrides,
    build_artifact_verifier_consumer_contract_success_return,
};
use crate::declaration::ArtifactVerifierIdentifier;

use super::test::poll_send_future;
use super::{
    ArtifactVerifierKeyReplayContractCaseOverrides, ArtifactVerifierPortContractDepsOverrides,
    ArtifactVerifierPortContractParamsOverrides, ArtifactVerifierPortContractPayloadOverrides,
    ArtifactVerifierPortContractSuccessReturnOverrides, KeyFingerprintTrackingExpectation,
    RunArtifactVerifierPortContractFn, build_artifact_verifier_key_replay_contract_case,
    build_artifact_verifier_port_contract_deps, build_artifact_verifier_port_contract_params,
    build_artifact_verifier_port_contract_payload,
    build_artifact_verifier_port_contract_success_return, mock_run_artifact_verifier_port_contract,
    run_artifact_verifier_port_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-ALL-OBLIGATIONS-VERIFIED
/// Contract: run_artifact_verifier_port_contract passes for Sigstore under both TracksSeenExecutionKeys and StatelessAcrossCalls, and matches RunArtifactVerifierPortContractFn alongside mock_run_artifact_verifier_port_contract.
/// Arrange: default port-contract deps and payloads for Sigstore tracked and stateless modes.
/// Act: invoke run_artifact_verifier_port_contract under both tracking modes and invoke mock_run_artifact_verifier_port_contract through RunArtifactVerifierPortContractFn.
/// Assert: every call returns Ok equal to the exact expected ArtifactVerifierPortContractSuccessReturn.
#[test]
fn port_contract_passes_for_sigstore_stateless_and_function_mock() {
    // Arrange
    let real_fn: RunArtifactVerifierPortContractFn = run_artifact_verifier_port_contract;
    let mock_fn: RunArtifactVerifierPortContractFn = mock_run_artifact_verifier_port_contract;
    let tracked_deps = build_artifact_verifier_port_contract_deps(
        ArtifactVerifierPortContractDepsOverrides::default(),
    );
    let stateless_deps = build_artifact_verifier_port_contract_deps(
        ArtifactVerifierPortContractDepsOverrides::default(),
    );
    let stateless_params =
        build_artifact_verifier_port_contract_params(ArtifactVerifierPortContractParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            fingerprint_tracking: Some(KeyFingerprintTrackingExpectation::StatelessAcrossCalls),
        });

    // Act
    let tracked_summary = poll_send_future(real_fn(
        &tracked_deps,
        build_artifact_verifier_port_contract_params(
            ArtifactVerifierPortContractParamsOverrides::default(),
        ),
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect("Sigstore tracked port contract must pass");
    let stateless_summary = poll_send_future(real_fn(
        &stateless_deps,
        stateless_params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides {
                idempotent_key_replay_cases: Some(vec![
                    build_artifact_verifier_key_replay_contract_case(
                        ArtifactVerifierKeyReplayContractCaseOverrides {
                            conflicting_fingerprint_case: Some(None),
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        ),
    ))
    .expect("stateless port contract succeeds without conflicting_fingerprint_case");
    let mock_summary = poll_send_future(mock_fn(
        &stateless_deps,
        stateless_params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect("mock_run_artifact_verifier_port_contract returns Ok");

    // Assert
    assert_eq!(
        tracked_summary,
        build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides {
                consumer_summary: Some(build_artifact_verifier_consumer_contract_success_return(
                    ArtifactVerifierConsumerContractSuccessReturnOverrides {
                        recovered_single_use_ticket_count: Some(2),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }
        )
    );
    assert_eq!(
        stateless_summary,
        build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides {
                consumer_summary: Some(build_artifact_verifier_consumer_contract_success_return(
                    ArtifactVerifierConsumerContractSuccessReturnOverrides {
                        recovered_single_use_ticket_count: Some(2),
                        ..Default::default()
                    },
                )),
                recovered_port_single_use_ticket_count: Some(3),
                ..Default::default()
            }
        )
    );
    assert_eq!(
        mock_summary,
        build_artifact_verifier_port_contract_success_return(
            ArtifactVerifierPortContractSuccessReturnOverrides::default()
        )
    );
} // port_contract_passes_for_sigstore_stateless_and_function_mock
