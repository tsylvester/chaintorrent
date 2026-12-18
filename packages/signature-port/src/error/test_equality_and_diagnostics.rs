//! Unit tests for [`super::SignatureError`] outer equality across refusal details, opaque member-source boundaries, and single-use signing material (`CR-03@v2`).

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_observed_service_settlement,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use crate::declaration::{
    ML_DSA_SEED_SIGNING_KEY_BYTES, SignatureIdentifier, SignatureInputSlot, SignatureOperationKind,
    SignatureSignInputSlot, SigningKeyConstructorParamsOverrides, SigningKeyFormDescriptor,
    SigningKeyViewOverrides, build_signing_key_view, build_single_use_signing_material,
};

use super::{
    SignatureDisposition, SignatureError, SignatureErrorCause, SignatureErrorClassification,
    SignatureErrorConstructorParamsOverrides, SignatureErrorParamsOverrides,
    SignaturePreEffectDisposition, SignatureRecoverableSignCause, SignatureRefusalDetail,
    SignatureVerifyCause, build_signature_error, build_signature_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlphaConcreteError(u32);

impl Display for AlphaConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alpha concrete error {}", self.0)
    }
}

impl Error for AlphaConcreteError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BetaConcreteError(&'static str);

impl Display for BetaConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "beta concrete error {}", self.0)
    }
}

impl Error for BetaConcreteError {}

/// Covers: CR-03@v2, BRANCH-OUTER-EQUALITY-MATCH@v2
/// Contract: SignatureError::eq returns true across instances constructed via SignatureError::new and SignatureError::try_new when outer metadata, RefusalDetail (including ObservedSettlementOutcome on ReplayedFailure, or opaque MemberSource boundary regardless of concrete error payload), and constant-time SingleUseSigningMaterial match.
/// Arrange: ReceiptFormRefusal pair (new vs try_new) with identical SingleUseSigningMaterial, ReplayedFailure pair (new vs try_new) carrying equal ObservedSettlementOutcome, and MemberSource pair wrapping distinct AlphaConcreteError and BetaConcreteError values.
/// Act: compare each pair via PartialEq::eq.
/// Assert: all three pairs evaluate equal (==).
#[test]
fn signature_error_outer_equality_matches_refusal_details_opaque_boundary_and_signing_material() {
    // Arrange
    let detail_left = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::MlDsa87),
            classification: Some(SignatureErrorClassification::SignPreEffect {
                disposition: SignaturePreEffectDisposition::ValueRefusal,
                cause: SignatureRecoverableSignCause::ReceiptFormRefusal {
                    expected_slot: SignatureSignInputSlot::SigningKey,
                },
                unconsumed_signing_material: Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                )),
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let detail_right = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::ValueRefusal),
        member_identifier: Some(SignatureIdentifier::MlDsa87),
        operation: Some(SignatureOperationKind::Sign),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReceiptFormRefusal {
                expected_slot: SignatureInputSlot::SigningKey,
            },
        )),
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let observed_outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replay_left = SignatureError::new(build_signature_error_params(
        SignatureErrorParamsOverrides {
            member_identifier: Some(SignatureIdentifier::Secp256k1),
            classification: Some(SignatureErrorClassification::Verify {
                disposition: SignatureDisposition::SettledPostEffectFailure,
                cause: SignatureVerifyCause::ReplayedFailure {
                    outcome: observed_outcome.clone(),
                },
            }),
            ..SignatureErrorParamsOverrides::default()
        },
    ));
    let replay_right = build_signature_error(SignatureErrorConstructorParamsOverrides {
        disposition: Some(SignatureDisposition::SettledPostEffectFailure),
        member_identifier: Some(SignatureIdentifier::Secp256k1),
        operation: Some(SignatureOperationKind::Verify),
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReplayedFailure {
                outcome: observed_outcome,
            },
        )),
        unconsumed_signing_material: Some(None),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let member_left = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            AlphaConcreteError(10),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let member_right = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::MemberSource(Box::new(
            BetaConcreteError("different-opaque-payload"),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });

    // Act
    let detail_matches = detail_left == detail_right;
    let replay_matches = replay_left == replay_right;
    let member_matches = member_left == member_right;

    // Assert
    assert!(detail_matches);
    assert!(replay_matches);
    assert!(member_matches);
} // signature_error_outer_equality_matches_refusal_details_opaque_boundary_and_signing_material

/// Covers: CR-03@v2, BRANCH-OUTER-EQUALITY-MISMATCH@v2
/// Contract: SignatureError::eq returns false whenever disposition, member_identifier, operation, stage_idempotency_key, cause_kind, SignatureRefusalDetail value (including ObservedSettlementOutcome fields on ReplayedFailure), or SingleUseSigningMaterial presence/form/secret bytes differ.
/// Arrange: baseline Sign ValueRefusal error carrying MlDsa87IdentitySeed SingleUseSigningMaterial alongside nine single-dimension variants, plus two ReplayedFailure SignatureError values differing solely in ObservedSettlementOutcome fact_kind.
/// Act: compare the baseline against each variant and compare the distinct ReplayedFailure pair via PartialEq::eq.
/// Assert: every comparison returns false.
#[test]
fn signature_error_outer_equality_detects_mismatches_across_metadata_cause_and_secret_bytes() {
    // Arrange
    let baseline = build_signature_error(SignatureErrorConstructorParamsOverrides {
        unconsumed_signing_material: Some(Some(build_single_use_signing_material(
            SigningKeyConstructorParamsOverrides::default(),
        ))),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let replay_baseline = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            },
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let replay_distinct_outcome = build_signature_error(SignatureErrorConstructorParamsOverrides {
        cause: Some(SignatureErrorCause::RefusalDetail(
            SignatureRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides {
                        observation: Some(build_observed_service_settlement(
                            ObservedServiceSettlementConstructorParamsOverrides {
                                fact_kind: Some(
                                    ObservedSettlementFactKind::CounterpartyStateOccupied,
                                ),
                                ..ObservedServiceSettlementConstructorParamsOverrides::default()
                            },
                        )),
                        ..ObservedSettlementOutcomeConstructorParamsOverrides::default()
                    },
                ),
            },
        )),
        ..SignatureErrorConstructorParamsOverrides::default()
    });
    let alt_secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: ML_DSA_SEED_SIGNING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0x99_u8; ML_DSA_SEED_SIGNING_KEY_BYTES]),
    });
    let alt_view = build_signing_key_view(SigningKeyViewOverrides {
        signing_key_material: Some(alt_secret),
        ..SigningKeyViewOverrides::default()
    });
    let alt_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_700_999_999_000),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        });
    let mismatches = [
        (
            "disposition",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                disposition: Some(SignatureDisposition::PreEffectFailure),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "member_identifier",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                member_identifier: Some(SignatureIdentifier::Ed25519),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "operation_and_none_material",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                operation: Some(SignatureOperationKind::Verify),
                unconsumed_signing_material: Some(None),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "stage_idempotency_key",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                stage_idempotency_key: Some(Some(alt_stage_key)),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "cause_kind",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                cause: Some(SignatureErrorCause::MemberSource(Box::new(
                    AlphaConcreteError(1),
                ))),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "refusal_detail",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                cause: Some(SignatureErrorCause::RefusalDetail(
                    SignatureRefusalDetail::KeyPayloadMismatch,
                )),
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides::default(),
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "signing_material_presence",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                unconsumed_signing_material: Some(None),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "signing_material_form",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::Ed25519IdentitySeed),
                        ..SigningKeyConstructorParamsOverrides::default()
                    },
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
        (
            "signing_material_secret_bytes",
            build_signature_error(SignatureErrorConstructorParamsOverrides {
                unconsumed_signing_material: Some(Some(build_single_use_signing_material(
                    SigningKeyConstructorParamsOverrides {
                        form_descriptor: Some(SigningKeyFormDescriptor::MlDsa87IdentitySeed),
                        view: Some(alt_view),
                    },
                ))),
                ..SignatureErrorConstructorParamsOverrides::default()
            }),
        ),
    ];

    // Act
    let comparisons = mismatches
        .each_ref()
        .map(|(label, candidate)| (*label, &baseline == candidate));
    let replay_outcome_matches = replay_baseline == replay_distinct_outcome;

    // Assert
    for (label, matched) in comparisons {
        assert!(!matched, "{label}");
    }
    assert!(!replay_outcome_matches, "replayed_failure_outcome");
} // signature_error_outer_equality_detects_mismatches_across_metadata_cause_and_secret_bytes
