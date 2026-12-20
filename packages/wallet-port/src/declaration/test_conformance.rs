//! Unit tests for `run_wallet_declaration_conformance`, `mock_run_wallet_declaration_conformance`, and multi-sample seeded property verification.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;

use super::{
    WalletDeclarationConformanceCheck, WalletDeclarationConformanceDepsOverrides,
    WalletDeclarationConformanceError, WalletDeclarationConformanceFn,
    WalletDeclarationConformanceParamsOverrides, WalletDeclarationConformancePayloadOverrides,
    WalletDeclarationRegressionCaseOverrides, WalletDeclarationSample, WalletIdentifier,
    WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    build_wallet_declaration_conformance_deps, build_wallet_declaration_conformance_params,
    build_wallet_declaration_conformance_payload, build_wallet_declaration_regression_case,
    mock_run_wallet_declaration_conformance, run_wallet_declaration_conformance,
};

/// Covers: IW-07, BS32, BRANCH-CONFORMANCE-REGRESSION-AND-SEEDED-PASS
/// Contract: run_wallet_declaration_conformance replays all persisted regression fixtures ahead of seeded proptest samples across all 9 checks and returns Ok(cases_verified); mock_run_wallet_declaration_conformance satisfies WalletDeclarationConformanceFn.
/// Arrange: built WalletDeclarationConformanceDeps, deterministic Params, and default regression Payload.
/// Act: call run_wallet_declaration_conformance and mock_run_wallet_declaration_conformance through WalletDeclarationConformanceFn.
/// Assert: production runner verifies all regression fixtures plus seeded samples with positive cases_verified, and the standalone mock returns built defaults.
#[test]
fn declaration_conformance_runner_passes_regressions_and_seeded_samples() {
    // Arrange
    let deps = build_wallet_declaration_conformance_deps(WalletDeclarationConformanceDepsOverrides);
    let params = build_wallet_declaration_conformance_params(
        WalletDeclarationConformanceParamsOverrides::default(),
    );
    let payload = build_wallet_declaration_conformance_payload(
        WalletDeclarationConformancePayloadOverrides::default(),
    );
    let regression_count = u64::try_from(payload.regression_cases.len()).expect("len fits in u64");
    let prod_fn: WalletDeclarationConformanceFn = run_wallet_declaration_conformance;
    let mock_fn: WalletDeclarationConformanceFn = mock_run_wallet_declaration_conformance;

    // Act
    let outcome = prod_fn(&deps, params, payload.clone())
        .expect("all regression cases and seeded samples satisfy wallet declaration invariants");
    let mock_outcome = mock_fn(&deps, params, payload)
        .expect("standalone function mock returns default conformance success");

    // Assert
    assert!(outcome.cases_verified > regression_count);
    assert_eq!(mock_outcome.cases_verified, 9);
} // declaration_conformance_runner_passes_regressions_and_seeded_samples

/// Covers: IW-07, BS32, BRANCH-CONFORMANCE-INVARIANT-OR-MALFORMED-FAILURE
/// Contract: run_wallet_declaration_conformance halts immediately with WalletDeclarationConformanceError naming the failing check and reduced sample when a regression case violates its invariant.
/// Arrange: regression payloads with broken samples for Caip10ValidRoundTrip, Caip10MalformedRejected, SigningOnlySecretIsolation, and Eip1193BaseOnlyNamespaceScoping.
/// Act: call run_wallet_declaration_conformance with zero seeded samples on each failing regression case.
/// Assert: each invocation returns Err(WalletDeclarationConformanceError) preserving the exact failing check and reduced sample.
#[test]
fn declaration_conformance_runner_reports_failing_check_and_reduced_sample() {
    // Arrange
    let deps = build_wallet_declaration_conformance_deps(WalletDeclarationConformanceDepsOverrides);
    let params =
        build_wallet_declaration_conformance_params(WalletDeclarationConformanceParamsOverrides {
            proptest_cases: Some(0),
            seed: None,
        });
    let failing_cases = [
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::Caip10ValidRoundTrip,
            sample: WalletDeclarationSample::Caip10Text("eip155:0:0x00".to_owned()),
            detail: "parse failed: CAIP-10 account length 13 outside [51, 159]".to_owned(),
        },),
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::Caip10MalformedRejected,
            sample: WalletDeclarationSample::Caip10Text(format!(
                "eip155:8453:0x{}",
                "24".repeat(20)
            )),
            detail: "malformed CAIP-10 string was accepted".to_owned(),
        },),
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::SessionBindingValidRoundTrip,
            sample: WalletDeclarationSample::SessionBindingFrame {
                form_descriptor: WalletSessionFormDescriptor::Eip1193BaseEip712,
                raw_bytes: vec![0_u8; 4],
            },
            detail: "untrusted decode failed: unsupported wallet encoding version wire code 0"
                .to_owned(),
        },),
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::SigningRequestValidRoundTrip,
            sample: WalletDeclarationSample::SigningRequestFrame {
                form_descriptor: WalletSigningRequestFormDescriptor::BaseEip712,
                raw_bytes: vec![0_u8; 4],
            },
            detail: "untrusted decode failed: unsupported wallet encoding version wire code 0"
                .to_owned(),
        },),
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            sample: WalletDeclarationSample::SecretForm(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            }),
            detail: "expected forbidden secret form to be refused by verify_secret_isolation"
                .to_owned(),
        },),
        (WalletDeclarationConformanceError {
            check: WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
            sample: WalletDeclarationSample::MemberNamespacePair {
                wallet_identifier: WalletIdentifier::WalletConnect,
                namespace: Caip2ChainNamespace::ChainPq,
            },
            detail: "expected unsupported (wallet_identifier, namespace) pair to be refused"
                .to_owned(),
        },),
    ];

    // Act
    let outcomes: Vec<_> = failing_cases
        .into_iter()
        .map(|(expected_err,)| {
            let payload = build_wallet_declaration_conformance_payload(
                WalletDeclarationConformancePayloadOverrides {
                    regression_cases: Some(vec![build_wallet_declaration_regression_case(
                        WalletDeclarationRegressionCaseOverrides {
                            label: Some("forced-failure".to_owned()),
                            check: Some(expected_err.check),
                            sample: Some(expected_err.sample.clone()),
                        },
                    )]),
                },
            );
            (
                expected_err,
                run_wallet_declaration_conformance(&deps, params, payload),
            )
        })
        .collect();

    // Assert
    for (expected_err, result) in outcomes {
        let formatted = expected_err.to_string();
        assert_eq!(result, Err(expected_err));
        assert!(!formatted.is_empty());
    }
} // declaration_conformance_runner_reports_failing_check_and_reduced_sample
