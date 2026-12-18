//! Deterministic seeded `proptest` verification for `arb_derivation_context_form`, `arb_derivation_context_for_form`, `arb_derivation_context`, and `arb_disjoint_derivation_context_pair`.

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use proptest::test_runner::{
    Config, FileFailurePersistence, RngAlgorithm, TestCaseError, TestRng, TestRunner,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::CredentialForm;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};
use protocol_products::piece_geometry::CounterLayout;

use super::{
    DerivationContextForm, MAX_DERIVATION_TRANSCRIPT_BYTES, arb_derivation_context,
    arb_derivation_context_for_form, arb_derivation_context_form,
    arb_disjoint_derivation_context_pair,
};

const DERIVATION_CONTEXT_PROPTEST_SEED: [u8; 32] = [0x5B_u8; 32];

/// Covers: CR-05, CR-11, FF-04, BRANCH-CONTEXT-TRY-NEW-VALID, BRANCH-NONCE-DISJOINTNESS-DISTINCT-DEPLOYMENTS, BRANCH-NONCE-DISJOINTNESS-DISJOINT-GROUPS, BRANCH-NONCE-DISJOINTNESS-DUPLICATE-OR-SEPARATED-SLOT
/// Contract: seeded proptest strategies arb_derivation_context_form, arb_derivation_context_for_form, arb_derivation_context, and arb_disjoint_derivation_context_pair emit valid forms, u64::MAX / u32::MAX counter bounds, and symmetric disjoint context pairs.
/// Arrange: deterministic ChaCha-seeded proptest TestRunners with FileFailurePersistence("proptest-regressions") and explicit 64/64 and 96/32 forms.
/// Act: sample 96 generated forms, 96 any-form contexts, 48 per-layout contexts, and 96 disjoint context pairs.
/// Assert: every generated form validates, every generated context carries V1 canonical transcript <= 512B, 64/64 and 96/32 strategies reach u64::MAX and u32::MAX terminal block counters, and every disjoint pair verifies symmetrically.
#[test]
fn seeded_proptest_strategies_cover_forms_extreme_counter_bounds_and_disjoint_pairs() {
    // Arrange
    let make_runner = |cases: u32| {
        TestRunner::new_with_rng(
            Config {
                cases,
                failure_persistence: Some(Box::new(FileFailurePersistence::WithSource(
                    "proptest-regressions",
                ))),
                source_file: Some(file!()),
                ..Config::default()
            },
            TestRng::from_seed(RngAlgorithm::ChaCha, &DERIVATION_CONTEXT_PROPTEST_SEED),
        )
    };
    let form_64 = DerivationContextForm::DeploymentGroupKey {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let form_96 = DerivationContextForm::DeploymentGroupKey {
        credential_form: CredentialForm::C12MpCat5Asset,
        suite_kdf: SuiteKdfIdentifier::Kmac256,
        counter_layout: CounterLayout::NinetySixIvThirtyTwo,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };

    // Act
    let mut form_runner = make_runner(96);
    let form_res = form_runner.run(&arb_derivation_context_form(), |form| {
        form.validate()
            .map(|_| ())
            .map_err(|err| TestCaseError::fail(err.to_string()))
    });

    let mut ctx_runner = make_runner(96);
    let ctx_res = ctx_runner.run(&arb_derivation_context(), |ctx| {
        if ctx.canonical_transcript_bytes().is_empty()
            || ctx.canonical_transcript_bytes().len() > MAX_DERIVATION_TRANSCRIPT_BYTES
        {
            return Err(TestCaseError::fail("transcript length out of bounds"));
        }
        Ok(())
    });

    let saw_u64_max = std::cell::Cell::new(false);
    let mut runner_64 = make_runner(48);
    let res_64 = runner_64.run(&arb_derivation_context_for_form(form_64), |ctx| {
        if ctx
            .terminal_counter_block()
            .is_some_and(|b| b.block_index() == u64::MAX)
        {
            saw_u64_max.set(true);
        }
        Ok(())
    });

    let saw_u32_max = std::cell::Cell::new(false);
    let mut runner_96 = make_runner(48);
    let res_96 = runner_96.run(&arb_derivation_context_for_form(form_96), |ctx| {
        if ctx
            .terminal_counter_block()
            .is_some_and(|b| b.block_index() == u64::from(u32::MAX))
        {
            saw_u32_max.set(true);
        }
        Ok(())
    });

    let mut pair_runner = make_runner(96);
    let pair_res = pair_runner.run(&arb_disjoint_derivation_context_pair(), |pair| {
        let fwd = pair
            .left
            .verify_nonce_disjointness(&pair.right)
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        let rev = pair
            .right
            .verify_nonce_disjointness(&pair.left)
            .map_err(|err| TestCaseError::fail(err.to_string()))?;
        if fwd != pair.expected_classification || rev != pair.expected_classification {
            return Err(TestCaseError::fail(
                "asymmetric or unexpected disjointness classification",
            ));
        }
        Ok(())
    });

    // Assert
    assert_eq!(form_res, Ok(()));
    assert_eq!(ctx_res, Ok(()));
    assert_eq!(res_64, Ok(()));
    assert_eq!(res_96, Ok(()));
    assert!(saw_u64_max.get());
    assert!(saw_u32_max.get());
    assert_eq!(pair_res, Ok(()));
} // seeded_proptest_strategies_cover_forms_extreme_counter_bounds_and_disjoint_pairs
