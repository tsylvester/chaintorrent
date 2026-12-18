//! `FileFailurePersistence`-backed multi-sample `proptest` form-conformance tests across [`DiscoveryLocatorQueryForm`], [`DiscoveryMemberOutputForm`], and [`DiscoveryCandidatePeerSetForm`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use protocol_products::swarm_locators::{
    CandidatePeerDeduplicationKey, DecodeCandidatePeerParams, DecodeSwarmLocatorParams,
    SwarmFormSampleParams, SwarmFormSampleParamsOverrides, build_swarm_form_sample_params,
};

use super::{
    DiscoveryCandidatePeerSet, DiscoveryCandidatePeerSetForm, DiscoveryIdentifier,
    DiscoveryLocatorQuery, DiscoveryLocatorQueryForm, DiscoveryMemberCandidateBatch,
    DiscoveryMemberOutputForm, MAX_AGGREGATED_CANDIDATE_PEERS, MAX_CANDIDATES_PER_SOURCE_LIMIT,
    MAX_CONFIGURED_DISCOVERY_SOURCES, MAX_DISCOVERY_LOCATORS_PER_QUERY,
    MIN_CONFIGURED_DISCOVERY_SOURCES, MIN_DISCOVERY_LOCATORS_PER_QUERY,
    arb_discovery_candidate_peer_set_for_form, arb_discovery_locator_query_for_form,
    arb_discovery_member_candidate_batch_for_form, build_discovery_candidate_peer_set_form_samples,
    build_discovery_locator_query_form_samples,
    build_discovery_member_candidate_batch_form_samples,
};

fn persistent_seeded_runner(cases: u32, seed_byte: u8) -> TestRunner {
    let config = Config {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::SourceParallel(
            "proptest-regressions",
        ))),
        source_file: Some(file!()),
        ..Config::default()
    };
    TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed_byte; 32]),
    )
}

fn verify_locator_query_conformance(
    query: &DiscoveryLocatorQuery,
    expected_form: DiscoveryLocatorQueryForm,
) -> Result<(), String> {
    if query.query_form() != expected_form {
        return Err(String::from("query_form mismatch"));
    }
    let locators = query.locators();
    if !(MIN_DISCOVERY_LOCATORS_PER_QUERY..=MAX_DISCOVERY_LOCATORS_PER_QUERY)
        .contains(&locators.len())
    {
        return Err(String::from("locator count out of bounds"));
    }
    let primary_decoded = locators[0]
        .decode_receipt(DecodeSwarmLocatorParams {
            accepted_form: expected_form.swarm_locator_form(),
        })
        .map_err(|err| err.to_string())?;
    let expected_root = *primary_decoded.view.target.object_root();
    for secondary in &locators[1..] {
        let sec_form = secondary.form();
        if sec_form.scope() != expected_form.scope()
            || sec_form.scheme_id() != expected_form.scheme_id()
        {
            return Err(String::from("secondary scope or scheme mismatch"));
        }
        let sec_decoded = secondary
            .decode_receipt(DecodeSwarmLocatorParams {
                accepted_form: sec_form,
            })
            .map_err(|err| err.to_string())?;
        if *sec_decoded.view.target.object_root() != expected_root {
            return Err(String::from("multi-homed MerkleRoot divergence"));
        }
    }
    Ok(())
}

fn verify_member_batch_conformance(
    batch: &DiscoveryMemberCandidateBatch,
    expected_form: DiscoveryMemberOutputForm,
) -> Result<(), String> {
    if batch.output_form() != expected_form || batch.source() != expected_form.source() {
        return Err(String::from("member batch form or source mismatch"));
    }
    if batch.candidates().len() > MAX_CANDIDATES_PER_SOURCE_LIMIT {
        return Err(String::from("member batch count exceeds ceiling"));
    }
    let accepted_peer_form = expected_form.candidate_peer_form();
    for candidate in batch.candidates() {
        let decoded = candidate
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: accepted_peer_form,
            })
            .map_err(|err| err.to_string())?;
        if decoded.view.source_id != expected_form.source_id() {
            return Err(String::from("member candidate source_id mismatch"));
        }
        if decoded.view.object_root.scheme_id() != expected_form.scheme_id() {
            return Err(String::from("member candidate scheme_id mismatch"));
        }
    }
    Ok(())
}

fn verify_candidate_peer_set_conformance(
    peer_set: &DiscoveryCandidatePeerSet,
    expected_form: DiscoveryCandidatePeerSetForm,
) -> Result<(), String> {
    if peer_set.output_form() != expected_form {
        return Err(String::from("stage output_form mismatch"));
    }
    if peer_set.candidates().len() > MAX_AGGREGATED_CANDIDATE_PEERS {
        return Err(String::from("stage candidate count exceeds ceiling"));
    }
    if peer_set.candidates().is_empty() {
        if !peer_set.contributing_sources().is_empty() {
            return Err(String::from(
                "empty sample expected zero contributing sources",
            ));
        }
        return Ok(());
    }
    let source_len = peer_set.contributing_sources().len();
    if !(MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES).contains(&source_len)
    {
        return Err(String::from("contributing_sources count out of 1..=5"));
    }
    let accepted_peer_form = expected_form.candidate_peer_form();
    let mut dedup_keys: BTreeSet<CandidatePeerDeduplicationKey> = BTreeSet::new();
    for candidate in peer_set.candidates() {
        let decoded = candidate
            .decode_receipt(DecodeCandidatePeerParams {
                accepted_form: accepted_peer_form,
            })
            .map_err(|err| err.to_string())?;
        let candidate_member = DiscoveryIdentifier::from_source_id(decoded.view.source_id);
        if !peer_set.contributing_sources().contains(&candidate_member) {
            return Err(String::from(
                "candidate source absent from contributing_sources",
            ));
        }
        if !dedup_keys.insert(decoded.view.deduplication_key()) {
            return Err(String::from(
                "duplicate CandidatePeerDeduplicationKey in stage set",
            ));
        }
    }
    Ok(())
}

/// Covers: SW-02@v2, BS16@v2, BS20@v2, BRANCH-LOCATOR-QUERY-VALID, BRANCH-MEMBER-BATCH-VALID, BRANCH-CANDIDATE-PEER-SET-VALID
/// Contract: multi-sample form builders and FileFailurePersistence-backed proptest strategies emit receipt-valid queries across all 24 DiscoveryLocatorQueryForm variants, member batches across all 60 DiscoveryMemberOutputForm variants, and endpoint-deduplicated peer sets across all 8 DiscoveryCandidatePeerSetForm variants covering all declared bounds.
/// Arrange: SwarmFormSampleParams with 2 seeded interior cases per form and deterministic FileFailurePersistence::SourceParallel("proptest-regressions") TestRunners.
/// Act: emit sample batches and execute proptest strategies across all 24 query forms, all 60 member output forms, and all 8 stage candidate-set forms.
/// Assert: every form covers its exact declared boundary extremes (1 and 16 locators; 0, 1, and 256 member candidates; 0/0, 1..=5 contributing sources, and 1280 deduplicated stage candidates) and every sample passes receipt decoding.
#[test]
fn multi_sample_form_builders_and_persisted_proptest_strategies_verify_all_query_batch_and_peer_set_forms()
 {
    // Arrange
    let sample_params: SwarmFormSampleParams =
        build_swarm_form_sample_params(SwarmFormSampleParamsOverrides {
            seeded_cases: Some(2),
            seed: Some([0x64_u8; 32]),
        });
    let mut query_runner = persistent_seeded_runner(2, 0x21);
    let mut batch_runner = persistent_seeded_runner(2, 0x22);
    let mut set_runner = persistent_seeded_runner(3, 0x23);

    // Act
    let query_form_total = DiscoveryLocatorQueryForm::ALL.len();
    let member_form_total = DiscoveryMemberOutputForm::ALL.len();
    let stage_form_total = DiscoveryCandidatePeerSetForm::ALL.len();

    // Assert
    assert_eq!(query_form_total, 24);
    assert_eq!(member_form_total, 60);
    assert_eq!(stage_form_total, 8);

    for query_form in DiscoveryLocatorQueryForm::ALL {
        let samples = build_discovery_locator_query_form_samples(query_form, sample_params);
        assert!(
            samples
                .iter()
                .any(|q| q.locators().len() == MIN_DISCOVERY_LOCATORS_PER_QUERY)
        );
        assert!(
            samples
                .iter()
                .any(|q| q.locators().len() == MAX_DISCOVERY_LOCATORS_PER_QUERY)
        );
        for sample in &samples {
            assert_eq!(verify_locator_query_conformance(sample, query_form), Ok(()));
        }
        let strat = arb_discovery_locator_query_for_form(query_form);
        query_runner
            .run(&strat, |generated| {
                verify_locator_query_conformance(&generated, query_form)
                    .map_err(TestCaseError::fail)
            })
            .expect("arb_discovery_locator_query_for_form passes conformance");
    }

    for member_form in DiscoveryMemberOutputForm::ALL {
        let samples =
            build_discovery_member_candidate_batch_form_samples(member_form, sample_params);
        assert!(samples.iter().any(|b| b.candidates().is_empty()));
        assert!(samples.iter().any(|b| b.candidates().len() == 1));
        assert!(
            samples
                .iter()
                .any(|b| b.candidates().len() == MAX_CANDIDATES_PER_SOURCE_LIMIT)
        );
        for sample in &samples {
            assert_eq!(verify_member_batch_conformance(sample, member_form), Ok(()));
        }
        let strat = arb_discovery_member_candidate_batch_for_form(member_form);
        batch_runner
            .run(&strat, |generated| {
                verify_member_batch_conformance(&generated, member_form)
                    .map_err(TestCaseError::fail)
            })
            .expect("arb_discovery_member_candidate_batch_for_form passes conformance");
    }

    for stage_form in DiscoveryCandidatePeerSetForm::ALL {
        let samples = build_discovery_candidate_peer_set_form_samples(stage_form, sample_params);
        assert!(
            samples
                .iter()
                .any(|s| s.candidates().is_empty() && s.contributing_sources().is_empty())
        );
        for expected_sources in MIN_CONFIGURED_DISCOVERY_SOURCES..=MAX_CONFIGURED_DISCOVERY_SOURCES
        {
            assert!(
                samples
                    .iter()
                    .any(|s| s.contributing_sources().len() == expected_sources)
            );
        }
        assert!(
            samples
                .iter()
                .any(|s| s.candidates().len() == MAX_AGGREGATED_CANDIDATE_PEERS)
        );
        for sample in &samples {
            assert_eq!(
                verify_candidate_peer_set_conformance(sample, stage_form),
                Ok(())
            );
        }
        let strat = arb_discovery_candidate_peer_set_for_form(stage_form);
        set_runner
            .run(&strat, |generated| {
                verify_candidate_peer_set_conformance(&generated, stage_form)
                    .map_err(TestCaseError::fail)
            })
            .expect("arb_discovery_candidate_peer_set_for_form passes conformance");
    }
} // multi_sample_form_builders_and_persisted_proptest_strategies_verify_all_query_batch_and_peer_set_forms
