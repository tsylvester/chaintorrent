//! Unit tests for `run_elgamal_envelope_conformance` and `run_cross_library_elgamal_envelope_parity`.

#![allow(clippy::expect_used, clippy::panic)]

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::PairingCurveIdentifier;

use super::test_support_alt_pairing::AltSyntheticPairingBackend;
use super::test_support_hasher::{SyntheticScalarHashBackend, SyntheticScalarHashFault};
use super::test_support_models::{SyntheticPairingBackend, SyntheticPairingFault};
use super::{
    CrossLibraryElGamalEnvelopeParityDepsOverrides,
    CrossLibraryElGamalEnvelopeParityParamsOverrides,
    CrossLibraryElGamalEnvelopeParityPayloadOverrides, ElGamalEnvelopeConformanceCheck,
    ElGamalEnvelopeConformanceDepsOverrides, ElGamalEnvelopeConformanceError,
    ElGamalEnvelopeConformanceParamsOverrides, ElGamalEnvelopeConformancePayloadOverrides,
    ElGamalEnvelopeRegressionCaseOverrides, build_cross_library_elgamal_envelope_parity_deps,
    build_cross_library_elgamal_envelope_parity_params,
    build_cross_library_elgamal_envelope_parity_payload, build_elgamal_envelope_conformance_deps,
    build_elgamal_envelope_conformance_params, build_elgamal_envelope_conformance_payload,
    build_elgamal_envelope_regression_case, run_cross_library_elgamal_envelope_parity,
    run_elgamal_envelope_conformance,
};

/// Covers: CR-04, LC-08, BRANCH-CONFORMANCE-RUNNER-PASS, BRANCH-CONFORMANCE-RUNNER-VIOLATION, BRANCH-CROSS-LIBRARY-PARITY-MISMATCH-OR-PASS
/// Contract: run_elgamal_envelope_conformance passes on healthy BN254 and BLS12-381 capability pairs across regression fixtures and seeded proptest samples and halts with ElGamalEnvelopeConformanceError on suite or algebraic faults, and run_cross_library_elgamal_envelope_parity confirms bit-for-bit parity across independent backends and refuses byte divergence.
/// Arrange: healthy and fault-injected BN254 and BLS12-381 SyntheticPairingBackend + AltSyntheticPairingBackend + SyntheticScalarHashBackend combinations.
/// Act: execute run_elgamal_envelope_conformance on healthy BN254, healthy BLS12-381, mismatched expected_curve, and faulty G1 MSM/pairing-product backends, and execute run_cross_library_elgamal_envelope_parity on matching and diverging backend pairs.
/// Assert: healthy conformance runs return Ok with cases_verified > 0, fault runs return exact ElGamalEnvelopeConformanceError values, matching parity runs return Ok on both curves, and diverging backends return exact Err(CrossLibraryByteParity).
#[test]
fn conformance_and_cross_library_parity_runners_pass_healthy_and_detect_violations() {
    // Arrange
    let hasher = SyntheticScalarHashBackend::healthy(HashToScalarAlgorithmId::CShake256Wide);
    let bn_deps = build_elgamal_envelope_conformance_deps(
        SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254),
        hasher,
        ElGamalEnvelopeConformanceDepsOverrides::default(),
    );
    let bls_deps = build_elgamal_envelope_conformance_deps(
        SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381),
        hasher,
        ElGamalEnvelopeConformanceDepsOverrides::default(),
    );
    let broken_pop_deps = build_elgamal_envelope_conformance_deps(
        SyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::FalsePairingProduct,
        ),
        hasher,
        ElGamalEnvelopeConformanceDepsOverrides::default(),
    );

    let parity_ok_bls = build_cross_library_elgamal_envelope_parity_deps(
        SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381),
        hasher,
        AltSyntheticPairingBackend::healthy(PairingCurveIdentifier::Bls12_381),
        hasher,
        CrossLibraryElGamalEnvelopeParityDepsOverrides::default(),
    );
    let parity_div_bn = build_cross_library_elgamal_envelope_parity_deps(
        SyntheticPairingBackend::healthy(PairingCurveIdentifier::Bn254),
        hasher,
        AltSyntheticPairingBackend::with_fault(
            PairingCurveIdentifier::Bn254,
            SyntheticPairingFault::DivergeEncodeG1,
        ),
        SyntheticScalarHashBackend::with_fault(
            HashToScalarAlgorithmId::CShake256Wide,
            SyntheticScalarHashFault::DivergeHashOutput,
        ),
        CrossLibraryElGamalEnvelopeParityDepsOverrides::default(),
    );

    // Act
    let bn_pass = run_elgamal_envelope_conformance(
        &bn_deps,
        build_elgamal_envelope_conformance_params(ElGamalEnvelopeConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            proptest_cases: Some(4),
            ..ElGamalEnvelopeConformanceParamsOverrides::default()
        }),
        build_elgamal_envelope_conformance_payload(
            ElGamalEnvelopeConformancePayloadOverrides::default(),
        ),
    );
    let bls_pass = run_elgamal_envelope_conformance(
        &bls_deps,
        build_elgamal_envelope_conformance_params(ElGamalEnvelopeConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(4),
            ..ElGamalEnvelopeConformanceParamsOverrides::default()
        }),
        build_elgamal_envelope_conformance_payload(
            ElGamalEnvelopeConformancePayloadOverrides::default(),
        ),
    );
    let suite_violation = run_elgamal_envelope_conformance(
        &bn_deps,
        build_elgamal_envelope_conformance_params(ElGamalEnvelopeConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            proptest_cases: Some(2),
            ..ElGamalEnvelopeConformanceParamsOverrides::default()
        }),
        build_elgamal_envelope_conformance_payload(
            ElGamalEnvelopeConformancePayloadOverrides::default(),
        ),
    );
    let pop_violation = run_elgamal_envelope_conformance(
        &broken_pop_deps,
        build_elgamal_envelope_conformance_params(ElGamalEnvelopeConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bn254),
            proptest_cases: Some(2),
            ..ElGamalEnvelopeConformanceParamsOverrides::default()
        }),
        build_elgamal_envelope_conformance_payload(
            ElGamalEnvelopeConformancePayloadOverrides::default(),
        ),
    );

    let parity_bls_pass = run_cross_library_elgamal_envelope_parity(
        &parity_ok_bls,
        build_cross_library_elgamal_envelope_parity_params(
            CrossLibraryElGamalEnvelopeParityParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            },
        ),
        build_cross_library_elgamal_envelope_parity_payload(
            CrossLibraryElGamalEnvelopeParityPayloadOverrides::default(),
        ),
    );
    let parity_bn_mismatch = run_cross_library_elgamal_envelope_parity(
        &parity_div_bn,
        build_cross_library_elgamal_envelope_parity_params(
            CrossLibraryElGamalEnvelopeParityParamsOverrides {
                expected_curve: Some(PairingCurveIdentifier::Bn254),
            },
        ),
        build_cross_library_elgamal_envelope_parity_payload(
            CrossLibraryElGamalEnvelopeParityPayloadOverrides::default(),
        ),
    );

    // Assert
    assert!(
        bn_pass
            .expect("healthy BN254 passes conformance")
            .cases_verified
            >= 4
    );
    assert!(
        bls_pass
            .expect("healthy BLS12-381 passes conformance")
            .cases_verified
            >= 4
    );
    assert_eq!(
        suite_violation,
        Err(ElGamalEnvelopeConformanceError {
            failed_check: ElGamalEnvelopeConformanceCheck::SuiteDeclarationAdmission,
            detail: String::from(
                "suite_declaration disagreed with expected_curve or expected_scalar_hash_algorithm",
            ),
            minimized_regression: None,
        })
    );
    assert_eq!(
        pop_violation,
        Err(ElGamalEnvelopeConformanceError {
            failed_check: ElGamalEnvelopeConformanceCheck::SchnorrPopCompletenessAndSoundness,
            detail: String::from(
                "verify_schnorr_pop rejected valid proof: Schnorr PoP verification equation failed in g2",
            ),
            minimized_regression: Some(Box::new(build_elgamal_envelope_regression_case(
                ElGamalEnvelopeRegressionCaseOverrides::default(),
            ))),
        })
    );
    assert_eq!(
        parity_bls_pass
            .expect("identical BLS12-381 backends match bit-for-bit")
            .cases_verified,
        2
    );
    assert_eq!(
        parity_bn_mismatch,
        Err(ElGamalEnvelopeConformanceError {
            failed_check: ElGamalEnvelopeConformanceCheck::CrossLibraryByteParity,
            detail: String::from(
                "public-key or secret-key encodings diverged between left and right backends",
            ),
            minimized_regression: Some(Box::new(build_elgamal_envelope_regression_case(
                ElGamalEnvelopeRegressionCaseOverrides::default(),
            ))),
        })
    );
} // conformance_and_cross_library_parity_runners_pass_healthy_and_detect_violations
