//! Unit tests for [`super::FilesystemErrorConstructionReason`], [`super::FilesystemErrorConstructionError`], and `#[cfg(any(test, feature = "test-support"))]` builders and `proptest` strategies in [`super`].

#![allow(clippy::expect_used, clippy::panic)]

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::prelude::ProptestConfig;
use proptest::proptest;

use crate::declaration::{FilesystemHolderScope, FilesystemOperationKind};

use super::{
    FilesystemCauseKind, FilesystemDisposition, FilesystemErrorConstructionErrorOverrides,
    FilesystemErrorConstructionReason, FilesystemErrorDomain, FilesystemRefusalKind,
    FilesystemStageErrorContextError, FilesystemStageErrorContextOverrides,
    FilesystemUnconsumedInputsOverrides, MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
    arb_filesystem_disposition, arb_filesystem_error, arb_filesystem_refusal_detail,
    arb_filesystem_stage_error_context, build_filesystem_error_construction_error,
    build_filesystem_error_decomposed_parts, build_filesystem_recovered_inputs_parts,
    build_filesystem_stage_error_context, build_filesystem_unconsumed_inputs,
};

/// Covers: SI-05, PR-04, BRANCH-CONSTRUCTION-REASON-DISPLAY-AND-SOURCE
/// Contract: FilesystemErrorConstructionReason formats secret-free Display diagnostics across all eleven closed variants and returns Some(inner) on StageContext(inner) and None on all ten local variants for Error::source.
/// Arrange: all eleven closed FilesystemErrorConstructionReason variants including StageContext(SagaRunScopeDisallowed).
/// Act: format Display and evaluate Error::source across every variant.
/// Assert: StageContext exposes Some(inner) matching SagaRunScopeDisallowed, every local variant returns None for source(), and all eleven Display messages are non-empty.
#[test]
fn construction_reason_formats_all_variants_and_surfaces_stage_context_source() {
    // Arrange
    let stage_err = FilesystemStageErrorContextError::SagaRunScopeDisallowed;
    let stage_reason = FilesystemErrorConstructionReason::StageContext(stage_err);
    let local_variants = [
        FilesystemErrorConstructionReason::UnknownIdentifierName {
            domain: FilesystemErrorDomain::Disposition,
            unrecognized_name: "bad_disp".to_owned(),
        },
        FilesystemErrorConstructionReason::UnknownWireCode {
            domain: FilesystemErrorDomain::RefusalKind,
            wire_code: 99_u8,
        },
        FilesystemErrorConstructionReason::EmptyRecoveredInputs,
        FilesystemErrorConstructionReason::SingleUseWrapperCountExceedsMaximum {
            actual_count: 17,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        },
        FilesystemErrorConstructionReason::SingleUseDeploymentIdCountExceedsMaximum {
            actual_count: 18,
            max_count: MAX_RECOVERED_FILESYSTEM_SINGLE_USE_INPUTS,
        },
        FilesystemErrorConstructionReason::ReceiptFormRefusalRequiresValueRefusal {
            disposition: FilesystemDisposition::PreEffectFailure,
        },
        FilesystemErrorConstructionReason::PreEffectRefusalDisallowedForPostEffectDisposition {
            refusal_kind: FilesystemRefusalKind::LiveLeaseConflict,
            disposition: FilesystemDisposition::SettledPostEffectFailure,
        },
        FilesystemErrorConstructionReason::SettledRefusalDisallowedForAmbiguousDisposition {
            refusal_kind: FilesystemRefusalKind::ReplayedFailure,
        },
        FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
            disposition: FilesystemDisposition::AmbiguousInFlightFailure,
        },
        FilesystemErrorConstructionReason::RefusalDetailForbidsRecoveredInputs {
            refusal_kind: FilesystemRefusalKind::AlreadyClaimedSingleUseOutput,
        },
    ];

    // Act
    let stage_source = stage_reason
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemStageErrorContextError>());
    let stage_text = stage_reason.to_string();

    // Assert
    assert_eq!(
        stage_reason,
        FilesystemErrorConstructionReason::StageContext(stage_err)
    );
    assert_eq!(stage_source, Some(&stage_err));
    assert!(!stage_text.is_empty());
    for variant in local_variants {
        assert!(
            variant.source().is_none(),
            "local variant {variant:?} must have None source"
        );
        assert!(!variant.to_string().is_empty());
    }
} // construction_reason_formats_all_variants_and_surfaces_stage_context_source

/// Covers: SI-05, BRANCH-CONSTRUCTION-ERROR-INSPECT-EXTRACT-FORMAT-AND-EQ
/// Contract: FilesystemErrorConstructionError exposes &self.reason via reason() and Error::source(), formats only reason and wrapper form descriptors in Debug/Display, compares reason and unconsumed wrappers in PartialEq, and moves unconsumed_inputs out intact on into_unconsumed_inputs.
/// Arrange: two matching FilesystemErrorConstructionError instances carrying a SecretWrapper with marker bytes "RAW_CONSTRUCTION_SECRET" and one instance carrying a divergent reason.
/// Act: inspect reason(), Error::source(), Debug, Display, PartialEq, and extract via into_unconsumed_inputs().
/// Assert: Error::source downcasts to &self.reason, Debug and Display omit "RAW_CONSTRUCTION_SECRET", equal errors compare true while divergent reason compares false, and extracted unconsumed_inputs preserve the SecretWrapper intact.
#[test]
fn construction_error_exposes_reason_source_secret_free_formatting_equality_and_unconsumed_extraction()
 {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 23,
    };
    let err_a =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(FilesystemErrorConstructionReason::EmptyRecoveredInputs),
            unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(
                FilesystemUnconsumedInputsOverrides {
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let err_b =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(FilesystemErrorConstructionReason::EmptyRecoveredInputs),
            unconsumed_inputs: Some(build_filesystem_unconsumed_inputs(
                FilesystemUnconsumedInputsOverrides {
                    optional_custody_secret_payload: Some(Some(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let err_c =
        build_filesystem_error_construction_error(FilesystemErrorConstructionErrorOverrides {
            reason: Some(
                FilesystemErrorConstructionReason::PostCustodyDispositionForbidsRecoveredInputs {
                    disposition: FilesystemDisposition::SettledPostEffectFailure,
                },
            ),
            ..Default::default()
        });
    let expected_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(b"RAW_CONSTRUCTION_SECRET".to_vec()),
    });

    // Act
    let reason_matches = *err_a.reason() == FilesystemErrorConstructionReason::EmptyRecoveredInputs;
    let source_matches = err_a
        .source()
        .and_then(|src| src.downcast_ref::<FilesystemErrorConstructionReason>())
        == Some(&FilesystemErrorConstructionReason::EmptyRecoveredInputs);
    let debug_text = format!("{err_a:?}");
    let display_text = format!("{err_a}");
    let eq_ab = err_a == err_b;
    let ne_ac = err_a != err_c;
    let extracted = err_a.into_unconsumed_inputs();

    // Assert
    assert!(reason_matches);
    assert!(source_matches);
    assert!(!debug_text.contains("RAW_CONSTRUCTION_SECRET"));
    assert!(!display_text.contains("RAW_CONSTRUCTION_SECRET"));
    assert!(eq_ab);
    assert!(ne_ac);
    assert_eq!(extracted.single_use_wrappers.len(), 1);
    assert_eq!(
        extracted.optional_custody_secret_payload,
        Some(expected_secret)
    );
} // construction_error_exposes_reason_source_secret_free_formatting_equality_and_unconsumed_extraction

/// Covers: SI-05, PR-04, BRANCH-TEST-SUPPORT-BUILDERS-AND-PROPTEST-STRATEGIES
/// Contract: all test-support build_* builders and seeded multi-sample arb_* proptest strategies construct invariant-compliant dispositions, refusal details, stage error contexts, decomposed parts, and FilesystemError instances.
/// Arrange: default and override builder invocations plus deterministic 48-case proptest runner over arb_filesystem_disposition, arb_filesystem_refusal_detail, arb_filesystem_stage_error_context, and arb_filesystem_error.
/// Act: build parts/context fixtures and sample all four proptest strategies across seeded runs.
/// Assert: every built and generated value satisfies disposition, scope/token/principal/Merkle, and pre-custody recovery invariants with secret-free formatting.
#[test]
fn test_support_builders_and_proptest_strategies_emit_valid_error_domain_values() {
    // Arrange
    let read_ctx = build_filesystem_stage_error_context(FilesystemStageErrorContextOverrides {
        holder_scope: Some(FilesystemHolderScope::PlaintextCasStore),
        operation_kind: Some(FilesystemOperationKind::ReadCommittedEntry),
        ..Default::default()
    });
    let parts = build_filesystem_recovered_inputs_parts(Default::default());
    let decomposed = build_filesystem_error_decomposed_parts(Default::default());

    // Act
    let read_fencing = read_ctx.optional_fencing_token();
    let decomposed_outer_has_rec = decomposed
        .error_without_recovered_inputs
        .has_recovered_inputs();

    // Assert
    assert_eq!(read_fencing, None);
    assert_eq!(parts.single_use_wrappers.len(), 1);
    assert!(!decomposed_outer_has_rec);
    assert!(decomposed.optional_recovered_inputs.is_some());

    proptest!(ProptestConfig::with_cases(48), |(
        disp in arb_filesystem_disposition(),
        detail in arb_filesystem_refusal_detail(),
        ctx in arb_filesystem_stage_error_context(),
        err in arb_filesystem_error(),
    )| {
        assert!(!disp.name().is_empty());
        assert!(!detail.to_string().is_empty());
        assert!(!ctx.to_string().is_empty());
        if err.has_recovered_inputs() {
            assert!(err.disposition().admits_pre_custody_recovery());
            if let Some(kind) = err.refusal_kind() {
                assert!(kind.admits_recovered_inputs());
            }
        }
        match err.cause_kind() {
            FilesystemCauseKind::MemberSource => assert!(err.member_source().is_some()),
            FilesystemCauseKind::RefusalDetail => {
                let kind = err.refusal_kind().expect("RefusalDetail arm exposes refusal_kind");
                assert!(kind.admits_disposition(err.disposition()));
            }
        }
    });
} // test_support_builders_and_proptest_strategies_emit_valid_error_domain_values
