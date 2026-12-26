//! Unit tests for `run_artifact_verifier_port_contract` pre-execution registration, empty-group, and fixture-arrangement refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{KeyedDigestOverrides, build_keyed_digest};

use crate::call::{
    ArtifactVerifierAcceptedContractCaseOverrides,
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierInputDecodeFailure,
    build_artifact_verifier_accepted_contract_case, build_artifact_verifier_call_deps,
};
use crate::declaration::{
    ArtifactProvenanceBundleReceiptParamsOverrides, ArtifactProvenanceFormDescriptor,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleReceiptParamsOverrides,
    arb_malformed_artifact_provenance_bundle, arb_malformed_signed_artifact_bundle,
    build_artifact_provenance_bundle_receipt_params, build_artifact_verifier_execution_context,
    build_signed_artifact_bundle_receipt_params,
};

use super::test::{poll_send_future, sample_from_strategy};
use super::{
    ArtifactVerifierKeyReplayContractCaseOverrides, ArtifactVerifierPortContractCaseGroup,
    ArtifactVerifierPortContractDepsOverrides, ArtifactVerifierPortContractError,
    ArtifactVerifierPortContractParamsOverrides, ArtifactVerifierPortContractPayloadOverrides,
    KeyFingerprintTrackingExpectation, build_artifact_verifier_key_replay_contract_case,
    build_artifact_verifier_port_contract_deps, build_artifact_verifier_port_contract_params,
    build_artifact_verifier_port_contract_payload, run_artifact_verifier_port_contract,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-PORT-CONTRACT-UNREGISTERED-OR-EMPTY-GROUP-REFUSED
/// Contract: run_artifact_verifier_port_contract refuses unregistered operational or pre-effect verifiers and any empty mandatory port-contract group ahead of execution.
/// Arrange: empty operational deps, empty pre-effect deps, and payloads emptying each group across ArtifactVerifierPortContractCaseGroup::ALL.
/// Act: invoke run_artifact_verifier_port_contract across both missing-verifier setups and loop across ArtifactVerifierPortContractCaseGroup::ALL.
/// Assert: returns exact UnregisteredOperationalVerifier, UnregisteredPreEffectVerifier, and EmptyCaseGroup for each of the five groups.
#[test]
fn port_contract_refuses_unregistered_verifiers_and_empty_case_groups() {
    // Arrange
    let params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let missing_op =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
            )),
            ..Default::default()
        });
    let missing_pre =
        build_artifact_verifier_port_contract_deps(ArtifactVerifierPortContractDepsOverrides {
            pre_effect_failure_call_deps: Some(build_artifact_verifier_call_deps(
                ArtifactVerifierCallDepsConstructorParamsOverrides::default(),
            )),
            ..Default::default()
        });
    let valid_deps = build_artifact_verifier_port_contract_deps(
        ArtifactVerifierPortContractDepsOverrides::default(),
    );

    // Act
    let op_err = poll_send_future(run_artifact_verifier_port_contract(
        &missing_op,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered operational verifier must be refused");
    let pre_err = poll_send_future(run_artifact_verifier_port_contract(
        &missing_pre,
        params,
        build_artifact_verifier_port_contract_payload(
            ArtifactVerifierPortContractPayloadOverrides::default(),
        ),
    ))
    .expect_err("unregistered pre-effect verifier must be refused");

    // Assert
    assert_eq!(
        op_err,
        ArtifactVerifierPortContractError::UnregisteredOperationalVerifier {
            verifier: ArtifactVerifierIdentifier::Sigstore,
        }
    );
    assert_eq!(
        pre_err,
        ArtifactVerifierPortContractError::UnregisteredPreEffectVerifier {
            verifier: ArtifactVerifierIdentifier::Sigstore,
        }
    );

    for group in ArtifactVerifierPortContractCaseGroup::ALL {
        let overrides = match group {
            ArtifactVerifierPortContractCaseGroup::HistoricalRotatedKey => {
                ArtifactVerifierPortContractPayloadOverrides {
                    historical_rotated_key_cases: Some(Vec::new()),
                    ..Default::default()
                }
            }
            ArtifactVerifierPortContractCaseGroup::RevokedOrExpiredSigner => {
                ArtifactVerifierPortContractPayloadOverrides {
                    revoked_or_expired_signer_cases: Some(Vec::new()),
                    ..Default::default()
                }
            }
            ArtifactVerifierPortContractCaseGroup::ForgedOrTamperedArtifact => {
                ArtifactVerifierPortContractPayloadOverrides {
                    forged_or_tampered_artifact_cases: Some(Vec::new()),
                    ..Default::default()
                }
            }
            ArtifactVerifierPortContractCaseGroup::IdempotentKeyReplay => {
                ArtifactVerifierPortContractPayloadOverrides {
                    idempotent_key_replay_cases: Some(Vec::new()),
                    ..Default::default()
                }
            }
            ArtifactVerifierPortContractCaseGroup::OuterEdgePreEffectFailure => {
                ArtifactVerifierPortContractPayloadOverrides {
                    pre_effect_failure_cases: Some(Vec::new()),
                    ..Default::default()
                }
            }
        };
        let err = poll_send_future(run_artifact_verifier_port_contract(
            &valid_deps,
            params,
            build_artifact_verifier_port_contract_payload(overrides),
        ))
        .expect_err("empty mandatory case group must be refused");
        assert_eq!(
            err,
            ArtifactVerifierPortContractError::EmptyCaseGroup { group },
            "empty case group {}",
            group.name()
        );
    }
} // port_contract_refuses_unregistered_verifiers_and_empty_case_groups

/// Covers: SI-04@v3, XA-08@v3, BRANCH-PORT-CONTRACT-FIXTURE-ARRANGEMENT-REFUSED
/// Contract: run_artifact_verifier_port_contract refuses misarranged historical-rotated-key and key-replay fixtures ahead of execution.
/// Arrange: valid deps and payloads with malformed historical bundle/provenance, active-signer historical fixture, missing/unexpected conflict case, mismatched replay execution contexts, and same-fingerprint conflict case.
/// Act: invoke run_artifact_verifier_port_contract on each misarranged fixture.
/// Assert: returns exact HistoricalFixtureDecode, HistoricalFixtureNotRetiredHistorical, MissingConflictingFingerprintCase, UnexpectedConflictingFingerprintCase, and ReplayKeyMismatchInFixture errors.
#[test]
fn port_contract_refuses_misarranged_historical_and_replay_fixtures() {
    // Arrange
    let deps = build_artifact_verifier_port_contract_deps(
        ArtifactVerifierPortContractDepsOverrides::default(),
    );
    let tracked_params = build_artifact_verifier_port_contract_params(
        ArtifactVerifierPortContractParamsOverrides::default(),
    );
    let stateless_params =
        build_artifact_verifier_port_contract_params(ArtifactVerifierPortContractParamsOverrides {
            fingerprint_tracking: Some(KeyFingerprintTrackingExpectation::StatelessAcrossCalls),
            ..Default::default()
        });

    let malformed_bundle = sample_from_strategy(arb_malformed_signed_artifact_bundle(
        SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
    ));
    let expected_bundle_decode_err = malformed_bundle
        .decode_receipt(build_signed_artifact_bundle_receipt_params(
            SignedArtifactBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed bundle fails decode_receipt");
    let mut bad_hist_bundle = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides::default(),
    );
    bad_hist_bundle.historical_rotated_key_cases[0]
        .input
        .signed_bundle = malformed_bundle;

    let malformed_prov = sample_from_strategy(arb_malformed_artifact_provenance_bundle(
        ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
    ));
    let expected_prov_decode_err = malformed_prov
        .decode_receipt(build_artifact_provenance_bundle_receipt_params(
            ArtifactProvenanceBundleReceiptParamsOverrides::default(),
        ))
        .expect_err("malformed provenance fails decode_receipt");
    let mut bad_hist_prov = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides::default(),
    );
    bad_hist_prov.historical_rotated_key_cases[0]
        .input
        .provenance_bundle = malformed_prov;

    let active_not_hist = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides {
            historical_rotated_key_cases: Some(vec![
                build_artifact_verifier_accepted_contract_case(
                    ArtifactVerifierAcceptedContractCaseOverrides::default(),
                ),
            ]),
            ..Default::default()
        },
    );

    let missing_conflict = build_artifact_verifier_port_contract_payload(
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
    );

    let unexpected_conflict = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides::default(),
    );

    let mut mismatched_replay_ctx = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides::default(),
    );
    mismatched_replay_ctx.idempotent_key_replay_cases[0]
        .matching_replay_case
        .execution_context = build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    correlation_id: Some([0xEE; CORRELATION_ID_BYTE_LENGTH]),
                    stage_identity_digest: Some([0xEE; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                    ..Default::default()
                },
            )),
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0xEF; 64]),
                    })),
                },
            )),
        },
    );

    let mut same_fp_conflict = build_artifact_verifier_port_contract_payload(
        ArtifactVerifierPortContractPayloadOverrides::default(),
    );
    let initial_ctx = same_fp_conflict.idempotent_key_replay_cases[0]
        .initial_accepted_case
        .execution_context;
    same_fp_conflict.idempotent_key_replay_cases[0]
        .conflicting_fingerprint_case
        .as_mut()
        .expect("default replay fixture has conflict case")
        .execution_context = initial_ctx;

    // Act
    let bad_bundle_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        bad_hist_bundle,
    ))
    .expect_err("malformed historical bundle must fail");
    let bad_prov_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        bad_hist_prov,
    ))
    .expect_err("malformed historical provenance must fail");
    let not_hist_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        active_not_hist,
    ))
    .expect_err("active signer in historical fixture must fail");
    let missing_conf_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        missing_conflict,
    ))
    .expect_err("missing conflict case under TracksSeenExecutionKeys must fail");
    let unexp_conf_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        stateless_params,
        unexpected_conflict,
    ))
    .expect_err("present conflict case under StatelessAcrossCalls must fail");
    let mismatch_replay_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        mismatched_replay_ctx,
    ))
    .expect_err("mismatched replay context must fail");
    let same_fp_err = poll_send_future(run_artifact_verifier_port_contract(
        &deps,
        tracked_params,
        same_fp_conflict,
    ))
    .expect_err("identical fingerprint conflict case must fail");

    // Assert
    assert_eq!(
        bad_bundle_err,
        ArtifactVerifierPortContractError::HistoricalFixtureDecode {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::SignedBundle(expected_bundle_decode_err),
        }
    );
    assert_eq!(
        bad_prov_err,
        ArtifactVerifierPortContractError::HistoricalFixtureDecode {
            case_index: 0,
            detail: ArtifactVerifierInputDecodeFailure::ProvenanceBundle(expected_prov_decode_err),
        }
    );
    assert_eq!(
        not_hist_err,
        ArtifactVerifierPortContractError::HistoricalFixtureNotRetiredHistorical { case_index: 0 }
    );
    assert_eq!(
        missing_conf_err,
        ArtifactVerifierPortContractError::MissingConflictingFingerprintCase { case_index: 0 }
    );
    assert_eq!(
        unexp_conf_err,
        ArtifactVerifierPortContractError::UnexpectedConflictingFingerprintCase { case_index: 0 }
    );
    assert_eq!(
        mismatch_replay_err,
        ArtifactVerifierPortContractError::ReplayKeyMismatchInFixture { case_index: 0 }
    );
    assert_eq!(
        same_fp_err,
        ArtifactVerifierPortContractError::ReplayKeyMismatchInFixture { case_index: 0 }
    );
} // port_contract_refuses_misarranged_historical_and_replay_fixtures
