//! Unit tests for `test-support` builders, `mock_run_bb1_kem_conformance`, and `run_bb1_kem_conformance`.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::PairingCurveIdentifier;

use super::test_collaborators::{TestCyclicPairingCapability, TestPairingFault};
use super::test_scalar_hasher::TestPolynomialScalarHasher;
use super::{
    Bb1BoundIdentityOverrides, Bb1CheckCapsuleSuccessReturnOverrides,
    Bb1CheckCredentialSuccessReturnOverrides, Bb1DecapsulateSuccessReturnOverrides,
    Bb1DecapsulatedMaterialOverrides, Bb1DecodedParameterSetOverrides,
    Bb1EncapsulateSuccessReturnOverrides, Bb1EncapsulatedMaterialOverrides,
    Bb1IssueSuccessReturnOverrides, Bb1IssuedMaterialOverrides, Bb1KemConformanceCheck,
    Bb1KemConformanceDepsOverrides, Bb1KemConformanceErrorOverrides, Bb1KemConformanceFn,
    Bb1KemConformanceParamsOverrides, Bb1KemConformancePayloadOverrides,
    Bb1KemConformanceSuccessReturnOverrides, Bb1ReissueSuccessReturnOverrides,
    Bb1ReissuedMaterialOverrides, Bb1SetupSuccessReturnOverrides, build_bb1_bound_identity,
    build_bb1_check_capsule_success_return, build_bb1_check_credential_success_return,
    build_bb1_decapsulate_success_return, build_bb1_decapsulated_material,
    build_bb1_decoded_parameter_set, build_bb1_encapsulate_success_return,
    build_bb1_encapsulated_material, build_bb1_issue_success_return, build_bb1_issued_material,
    build_bb1_kem_conformance_deps, build_bb1_kem_conformance_error,
    build_bb1_kem_conformance_params, build_bb1_kem_conformance_payload,
    build_bb1_kem_conformance_success_return, build_bb1_reissue_success_return,
    build_bb1_reissued_material, build_bb1_setup_success_return, mock_run_bb1_kem_conformance,
    run_bb1_kem_conformance,
};

/// Covers: CR-08, BRANCH-TEST-BUILDERS-AND-MOCK
/// Contract: every test-support builder, Bb1KemConformanceCheck::name, and mock_run_bb1_kem_conformance constructs valid objects without Default bounds on P, H, or their associated types.
/// Arrange: !Clone !Default TestCyclicPairingCapability and TestPolynomialScalarHasher alongside default generic and parameter-free Overrides structs.
/// Act: invoke output/value/conformance builders, Bb1KemConformanceCheck::ALL.map(name), and mock_run_bb1_kem_conformance via Bb1KemConformanceFn.
/// Assert: every built value carries coherent defaults, all seven check spellings are distinct, and mock_run_bb1_kem_conformance returns Ok with checks_verified == 7.
#[test]
fn test_support_builders_and_mock_runner_construct_valid_values_without_default_bounds() {
    // Arrange
    let pairing = TestCyclicPairingCapability::healthy_bn254();
    let deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let params = build_bb1_kem_conformance_params(Bb1KemConformanceParamsOverrides::default());
    let payload = build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default());
    let mock_fn: Bb1KemConformanceFn<TestCyclicPairingCapability, TestPolynomialScalarHasher> =
        mock_run_bb1_kem_conformance;

    // Act
    let decoded_ps =
        build_bb1_decoded_parameter_set(&pairing, Bb1DecodedParameterSetOverrides::default());
    let setup_out =
        build_bb1_setup_success_return(&pairing, Bb1SetupSuccessReturnOverrides::default());
    let bound_id = build_bb1_bound_identity(&pairing, Bb1BoundIdentityOverrides::default());
    let issued_mat = build_bb1_issued_material(Bb1IssuedMaterialOverrides::default());
    let issue_out = build_bb1_issue_success_return(Bb1IssueSuccessReturnOverrides::default());
    let reissued_mat = build_bb1_reissued_material(Bb1ReissuedMaterialOverrides::default());
    let reissue_out = build_bb1_reissue_success_return(Bb1ReissueSuccessReturnOverrides::default());
    let cred_check = build_bb1_check_credential_success_return(
        Bb1CheckCredentialSuccessReturnOverrides::default(),
    );
    let enc_mat = build_bb1_encapsulated_material(Bb1EncapsulatedMaterialOverrides::default());
    let enc_out =
        build_bb1_encapsulate_success_return(Bb1EncapsulateSuccessReturnOverrides::default());
    let cap_check =
        build_bb1_check_capsule_success_return(Bb1CheckCapsuleSuccessReturnOverrides::default());
    let dec_mat = build_bb1_decapsulated_material(Bb1DecapsulatedMaterialOverrides::default());
    let dec_out =
        build_bb1_decapsulate_success_return(Bb1DecapsulateSuccessReturnOverrides::default());
    let conf_err = build_bb1_kem_conformance_error(Bb1KemConformanceErrorOverrides::default());
    let conf_ok = build_bb1_kem_conformance_success_return(
        Bb1KemConformanceSuccessReturnOverrides::default(),
    );
    let check_names = Bb1KemConformanceCheck::ALL.map(Bb1KemConformanceCheck::name);
    let mock_result = mock_fn(&deps, params, payload);

    // Assert
    assert_eq!(decoded_ps.curve, PairingCurveIdentifier::Bn254);
    assert_eq!(setup_out.curve, PairingCurveIdentifier::Bn254);
    assert_eq!(bound_id.curve, PairingCurveIdentifier::Bn254);
    assert_eq!(
        issued_mat
            .point_a_g1
            .form_descriptor()
            .declared_byte_length(),
        64
    );
    assert_eq!(
        reissued_mat
            .point_a_g1
            .form_descriptor()
            .declared_byte_length(),
        64
    );
    assert!(cred_check.is_valid);
    assert!(cap_check.is_valid);
    assert_eq!(enc_mat.compressed_capsule_bytes.len(), 128);
    assert_eq!(enc_out.compressed_capsule_bytes.len(), 128);
    assert_eq!(
        dec_mat
            .gt_key_material
            .form_descriptor()
            .declared_byte_length(),
        384
    );
    assert_eq!(
        issue_out.credential.form_descriptor(),
        reissue_out.credential.form_descriptor()
    );
    assert_eq!(
        dec_out.encapsulated_key.form_descriptor(),
        enc_out.encapsulated_key.form_descriptor()
    );
    assert!(!conf_err.to_string().is_empty());
    assert_eq!(mock_result, Ok(conf_ok));
    assert_eq!(
        check_names,
        [
            "collaborator_admission_and_curve_gating",
            "setup_and_issuance_secret_sealing",
            "identity_scope_binding_and_identity_point_rejection",
            "cross_holder_encapsulation_agreement",
            "unbounded_multi_hop_reissue_invariance",
            "holder_assisted_grant_scope_enforcement",
            "cross_entitlement_non_convertibility_and_capsule_rejection",
        ]
    );
} // test_support_builders_and_mock_runner_construct_valid_values_without_default_bounds

/// Covers: CR-08, CD-08, BRANCH-CONFORMANCE-RUNNER-VIOLATION, BRANCH-CONFORMANCE-RUNNER-PASS
/// Contract: run_bb1_kem_conformance halts at the exact failed Bb1KemConformanceCheck for each violated Boneh-Boyen or CD-08 invariant and passes across all seven checks for conformant BN254 and BLS12-381 collaborators.
/// Arrange: faulty collaborators targeting each of the seven Bb1KemConformanceCheck obligations plus healthy BN254/Keccak256 and BLS12-381/CShake256Wide collaborators.
/// Act: invoke run_bb1_kem_conformance on all seven faulty configurations and both healthy suites.
/// Assert: each faulty configuration returns Err(Bb1KemConformanceError) naming its exact Bb1KemConformanceCheck, and both healthy suites return Ok with checks_verified == 7.
#[test]
fn conformance_runner_detects_all_seven_check_violations_and_passes_healthy_suites() {
    // Arrange
    let healthy_bn_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::healthy_bn254(),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let healthy_bls_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::healthy_bls12_381(),
        TestPolynomialScalarHasher::healthy_cshake(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let corrupt_setup_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::CorruptG2Mul,
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let suppress_identity_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::SuppressG1IdentityCheck,
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let corrupt_dec_gt_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::CorruptTwoPairTargetEncoding,
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let corrupt_reissue_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::CorruptG2AddFromCall(0),
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let corrupt_grant_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::CorruptG2AddFromCall(4),
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let accept_invalid_pairing_deps = build_bb1_kem_conformance_deps(
        TestCyclicPairingCapability::new(
            PairingCurveIdentifier::Bn254,
            TestPairingFault::AlwaysAcceptPairingCheck,
        ),
        TestPolynomialScalarHasher::healthy_keccak(),
        Bb1KemConformanceDepsOverrides::default(),
    );
    let bn_params = build_bb1_kem_conformance_params(Bb1KemConformanceParamsOverrides {
        multi_hop_reissue_depth: Some(4),
        ..Default::default()
    });
    let mismatched_curve_params =
        build_bb1_kem_conformance_params(Bb1KemConformanceParamsOverrides {
            expected_curve: Some(PairingCurveIdentifier::Bls12_381),
            ..Default::default()
        });
    let bls_params = build_bb1_kem_conformance_params(Bb1KemConformanceParamsOverrides {
        expected_curve: Some(PairingCurveIdentifier::Bls12_381),
        expected_hash_algorithm: Some(HashToScalarAlgorithmId::CShake256Wide),
        multi_hop_reissue_depth: Some(3),
    });

    // Act
    let v1 = run_bb1_kem_conformance(
        &healthy_bn_deps,
        mismatched_curve_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("curve mismatch violates check 1");
    let v2 = run_bb1_kem_conformance(
        &corrupt_setup_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("corrupt g2_mul violates check 2");
    let v3 = run_bb1_kem_conformance(
        &suppress_identity_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("suppressed g1_is_identity violates check 3");
    let v4 = run_bb1_kem_conformance(
        &corrupt_dec_gt_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("corrupt 2-pair GT violates check 4");
    let v5 = run_bb1_kem_conformance(
        &corrupt_reissue_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("corrupt g2_add at hop 0 violates check 5");
    let v6 = run_bb1_kem_conformance(
        &corrupt_grant_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("corrupt g2_add after 4 hops violates check 6");
    let v7 = run_bb1_kem_conformance(
        &accept_invalid_pairing_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect_err("always-true pairing check violates check 7");

    let bn_pass = run_bb1_kem_conformance(
        &healthy_bn_deps,
        bn_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect("healthy BN254 suite passes conformance");
    let bls_pass = run_bb1_kem_conformance(
        &healthy_bls_deps,
        bls_params,
        build_bb1_kem_conformance_payload(Bb1KemConformancePayloadOverrides::default()),
    )
    .expect("healthy BLS12-381 suite passes conformance");

    // Assert
    assert_eq!(
        v1.failed_check,
        Bb1KemConformanceCheck::CollaboratorAdmissionAndCurveGating
    );
    assert_eq!(
        v2.failed_check,
        Bb1KemConformanceCheck::SetupAndIssuanceSecretSealing
    );
    assert_eq!(
        v3.failed_check,
        Bb1KemConformanceCheck::IdentityScopeBindingAndIdentityPointRejection
    );
    assert_eq!(
        v4.failed_check,
        Bb1KemConformanceCheck::CrossHolderEncapsulationAgreement
    );
    assert_eq!(
        v5.failed_check,
        Bb1KemConformanceCheck::UnboundedMultiHopReissueInvariance
    );
    assert_eq!(
        v6.failed_check,
        Bb1KemConformanceCheck::HolderAssistedGrantScopeEnforcement
    );
    assert_eq!(
        v7.failed_check,
        Bb1KemConformanceCheck::CrossEntitlementNonConvertibilityAndCapsuleRejection
    );
    assert_eq!(bn_pass.checks_verified, Bb1KemConformanceCheck::ALL.len());
    assert_eq!(bls_pass.checks_verified, Bb1KemConformanceCheck::ALL.len());
} // conformance_runner_detects_all_seven_check_violations_and_passes_healthy_suites
