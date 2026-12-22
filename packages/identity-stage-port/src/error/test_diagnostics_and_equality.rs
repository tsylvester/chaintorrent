//! Unit tests proving [`super::IdentityStageError`] outer equality (`PartialEq`/`Eq`), secret-free concrete-independent `Display`/`Debug` diagnostics, thread safety (`Send + Sync + 'static`), and [`super::IdentityStageErrorIdentifierError`] formatting and `source()`.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageUnconsumedInputs,
};

use super::interface::{
    IdentityStageError, IdentityStageErrorDomain, IdentityStageErrorIdentifierError,
    IdentityStageFailedCapability, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRefusalDetail, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledRecoveryAction,
};
use super::mock::{
    IdentityStagePostEffectMemberErrorParamsOverrides,
    IdentityStagePreEffectMemberErrorParamsOverrides, IdentityStagePreEffectRefusalParamsOverrides,
    IdentityStageSettledOrInFlightRefusalParamsOverrides, StubIdentityStageMemberError,
    StubIdentityStageMemberErrorParamsOverrides,
    UnknownIdentityStageErrorIdentifierParamsOverrides, build_identity_stage_error,
    build_identity_stage_error_identifier_error, build_identity_stage_post_effect_member_error,
    build_identity_stage_post_effect_member_error_params,
    build_identity_stage_pre_effect_member_error,
    build_identity_stage_pre_effect_member_error_params,
    build_identity_stage_pre_effect_refusal_params,
    build_identity_stage_settled_or_in_flight_refusal_error,
    build_stub_identity_stage_member_error,
};

#[derive(Debug, PartialEq, Eq)]
struct SentinelConcreteMemberError {
    secret_marker: &'static str,
}

impl Display for SentinelConcreteMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SentinelConcreteMemberError(marker={})",
            self.secret_marker
        )
    }
}

impl Error for SentinelConcreteMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

struct RenderedDiagnostic {
    display: String,
    debug: String,
    disp_name: &'static str,
    cap_name: &'static str,
    rec_name: &'static str,
    guidance: &'static str,
    cause_marker: &'static str,
    form_markers: &'static [&'static str],
}

/// Covers: IW-04, IW-05, XA-04, BRANCH-ERROR-EQ-REFUSAL-DETAIL, BRANCH-ERROR-EQ-OPAQUE-MEMBER-SOURCE, BRANCH-ERROR-EQ-MISMATCH
/// Contract: IdentityStageError::eq compares disposition, failed_capability, recovery_action, unconsumed_input_form(), and cause arm identically in all builds, treating equal RefusalDetail arms equal, treating any two MemberSource arms equal regardless of concrete source type or fields, and distinguishing every outer-field, form, cause-arm, or refusal-detail mismatch.
/// Arrange: equal RefusalDetail pairs, equal-outer MemberSource pairs carrying distinct concrete error types, and mismatch pairs varying each of disposition, failed_capability, recovery_action, unconsumed_input_form, cause arm, and refusal detail.
/// Act: evaluate `==` and `!=` across all equal and mismatch pairs in both cause-arm orders.
/// Assert: IdentityStageError, IdentityStageErrorIdentifierError, and StubIdentityStageMemberError are Send + Sync + 'static; equal RefusalDetail and equal-outer MemberSource pairs compare equal; every single-dimension mismatch pair compares unequal in both cause-arm orders.
#[test]
fn error_outer_equality_compares_metadata_forms_and_cause_arm_while_ignoring_opaque_sources() {
    // Arrange
    let refusal_lhs =
        build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides::default());
    let refusal_rhs =
        build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides::default());

    let member_lhs = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(build_stub_identity_stage_member_error(
                StubIdentityStageMemberErrorParamsOverrides {
                    label: Some("member_a".to_owned()),
                    detail_code: Some(1),
                },
            ))),
            ..Default::default()
        },
    );
    let member_rhs = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(SentinelConcreteMemberError {
                secret_marker: "distinct_member_type",
            })),
            ..Default::default()
        },
    );

    let base_member = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
            ..Default::default()
        },
    );
    let diff_disposition = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
            ..Default::default()
        },
    );
    let diff_capability = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::EnvelopeKeyRegistration),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
            ..Default::default()
        },
    );
    let diff_recovery = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
            recovery_action: Some(
                IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
            ),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
            ..Default::default()
        },
    );
    let diff_form = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::ValueRefusal),
            failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
            recovery_action: Some(IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
            ..Default::default()
        },
    );
    let matching_refusal_arm =
        build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
            detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::BindIdentity,
                expected_slot: IdentityStageInputSlot::SignedIntent,
            }),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
        });
    let diff_refusal_detail =
        build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
            detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::BindIdentity,
                expected_slot: IdentityStageInputSlot::Principal,
            }),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
        });

    // Act
    let refusal_eq = refusal_lhs == refusal_rhs;
    let member_eq = member_lhs == member_rhs;
    let mismatch_disposition = base_member != diff_disposition;
    let mismatch_capability = base_member != diff_capability;
    let mismatch_recovery = base_member != diff_recovery;
    let mismatch_form = base_member != diff_form;
    let mismatch_cause_arm = base_member != matching_refusal_arm;
    let mismatch_cause_arm_reversed = matching_refusal_arm != base_member;
    let mismatch_refusal_detail = matching_refusal_arm != diff_refusal_detail;

    // Assert
    assert_send_sync_static::<IdentityStageError>();
    assert_send_sync_static::<IdentityStageErrorIdentifierError>();
    assert_send_sync_static::<StubIdentityStageMemberError>();
    assert!(refusal_eq);
    assert!(member_eq);
    assert!(mismatch_disposition);
    assert!(mismatch_capability);
    assert!(mismatch_recovery);
    assert!(mismatch_form);
    assert!(mismatch_cause_arm);
    assert!(mismatch_cause_arm_reversed);
    assert!(mismatch_refusal_detail);
} // error_outer_equality_compares_metadata_forms_and_cause_arm_while_ignoring_opaque_sources

/// Covers: IW-04, IW-05, XA-04, X33, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Display and Debug on IdentityStageError and move-only constructor parameter structs render closed identifier spellings, recovery guidance, unconsumed-input form descriptors, and refusal-detail metadata or `<opaque_member_source>` without exposing secret/single-use payload bytes, concrete member type names, or insecure bypasses.
/// Arrange: errors and move-only parameter structs built directly across all 6 RefusalDetail arms, MemberSource with SentinelConcreteMemberError, and all three IdentityStageUnconsumedInputs arms (None, SignedIntent, PairwisePairing with distinctive nonce bytes).
/// Act: format every error with Display and Debug and format every move-only constructor param struct with Debug.
/// Assert: formatted outputs include disposition/capability/recovery spellings, guidance, unconsumed-input form descriptors, and refusal-detail metadata or `<opaque_member_source>`, while omitting SentinelConcreteMemberError, its secret marker, distinctive nonce bytes, and bypass words.
#[test]
fn error_display_and_debug_render_secret_free_concrete_independent_diagnostics() {
    // Arrange
    let sentinel_marker = "TOP_SECRET_CONCRETE_MARKER_9911";
    let presence_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };

    let refusal_cases: [(IdentityStageError, &'static str, &'static [&'static str]); 6] = [
        (
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                    operation: IdentityStageOperationKind::BindIdentity,
                    expected_slot: IdentityStageInputSlot::SignedIntent,
                }),
                unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                    build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                        view: None,
                    }),
                ))),
            }),
            "receipt_form_refusal(operation=bind_identity, expected_slot=signed_intent)",
            &["PqNativeMlDsa87"],
        ),
        (
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                    identifier: IdentityStageIdentifier::AccountLifecycle,
                }),
                unconsumed_inputs: Some(IdentityStageUnconsumedInputs::None),
            }),
            "unselected_identifier(identifier=account_lifecycle)",
            &["None"],
        ),
        (
            build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                detail: Some(IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                    pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                        WrapCoinsProductConstructorParamsOverrides {
                            form_descriptor: Some(
                                WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                            ),
                            view: None,
                        },
                    )),
                    presence_confirmation: build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(presence_descriptor),
                            material: Some(SingleUseMaterial::Public(vec![0xDE_u8; 32])),
                        },
                    ),
                }),
            }),
            "key_payload_mismatch",
            &["MlKem1024PairwiseSecretSync", "PresenceConfirmationNonce"],
        ),
        (
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                            outcome: build_observed_settlement_outcome(
                                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                            ),
                        },
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                },
            ),
            "replayed_failure(record_version=",
            &["None"],
        ),
        (
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::CustodyInPlaceUpgrade),
                },
            ),
            "already_claimed_single_use_output",
            &["None"],
        ),
        (
            build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::IdempotencyCustody),
                },
            ),
            "live_lease_conflict",
            &["None"],
        ),
    ];

    let member_error = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(SentinelConcreteMemberError {
                secret_marker: sentinel_marker,
            })),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_descriptor),
                        material: Some(SingleUseMaterial::Public(vec![0xDE_u8; 32])),
                    },
                ),
            }),
            ..Default::default()
        },
    );
    let post_member_error = build_identity_stage_post_effect_member_error(
        IdentityStagePostEffectMemberErrorParamsOverrides {
            outcome: Some(IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                recovery_action:
                    IdentityStageSettledRecoveryAction::VerifyPrincipalAndAuthorityBindings,
            }),
            member_source: Some(Box::new(SentinelConcreteMemberError {
                secret_marker: sentinel_marker,
            })),
            ..Default::default()
        },
    );
    let pre_refusal_params = build_identity_stage_pre_effect_refusal_params(
        IdentityStagePreEffectRefusalParamsOverrides {
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_descriptor),
                        material: Some(SingleUseMaterial::Public(vec![0xDE_u8; 32])),
                    },
                ),
            }),
            ..Default::default()
        },
    );
    let pre_member_params = build_identity_stage_pre_effect_member_error_params(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(SentinelConcreteMemberError {
                secret_marker: sentinel_marker,
            })),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_descriptor),
                        material: Some(SingleUseMaterial::Public(vec![0xDE_u8; 32])),
                    },
                ),
            }),
            ..Default::default()
        },
    );
    let post_member_params = build_identity_stage_post_effect_member_error_params(
        IdentityStagePostEffectMemberErrorParamsOverrides {
            member_source: Some(Box::new(SentinelConcreteMemberError {
                secret_marker: sentinel_marker,
            })),
            ..Default::default()
        },
    );

    // Act
    let refusal_rendered: Vec<RenderedDiagnostic> = refusal_cases
        .iter()
        .map(|(err, refusal_marker, form_markers)| RenderedDiagnostic {
            display: format!("{err}"),
            debug: format!("{err:?}"),
            disp_name: err.disposition().name(),
            cap_name: err.failed_capability().name(),
            rec_name: err.recovery_action().name(),
            guidance: err.recovery_action().guidance(),
            cause_marker: refusal_marker,
            form_markers,
        })
        .collect();
    let member_rendered = [
        RenderedDiagnostic {
            display: format!("{member_error}"),
            debug: format!("{member_error:?}"),
            disp_name: member_error.disposition().name(),
            cap_name: member_error.failed_capability().name(),
            rec_name: member_error.recovery_action().name(),
            guidance: member_error.recovery_action().guidance(),
            cause_marker: "<opaque_member_source>",
            form_markers: &["MlKem1024PairwiseSecretSync", "PresenceConfirmationNonce"],
        },
        RenderedDiagnostic {
            display: format!("{post_member_error}"),
            debug: format!("{post_member_error:?}"),
            disp_name: post_member_error.disposition().name(),
            cap_name: post_member_error.failed_capability().name(),
            rec_name: post_member_error.recovery_action().name(),
            guidance: post_member_error.recovery_action().guidance(),
            cause_marker: "<opaque_member_source>",
            form_markers: &["None"],
        },
    ];
    let params_debugs = [
        format!("{pre_refusal_params:?}"),
        format!("{pre_member_params:?}"),
        format!("{post_member_params:?}"),
    ];

    // Assert
    for diag in refusal_rendered {
        for rendered in [&diag.display, &diag.debug] {
            assert!(rendered.contains(diag.disp_name));
            assert!(rendered.contains(diag.cap_name));
            assert!(rendered.contains(diag.rec_name));
            assert!(rendered.contains(diag.guidance));
            assert!(rendered.contains(diag.cause_marker));
            for &form_marker in diag.form_markers {
                assert!(rendered.contains(form_marker));
            }
            assert!(!rendered.contains("222, 222, 222"));
            assert!(!rendered.to_ascii_lowercase().contains("bypass"));
        }
    }
    for diag in member_rendered {
        for rendered in [&diag.display, &diag.debug] {
            assert!(rendered.contains(diag.disp_name));
            assert!(rendered.contains(diag.cap_name));
            assert!(rendered.contains(diag.rec_name));
            assert!(rendered.contains(diag.guidance));
            assert!(rendered.contains(diag.cause_marker));
            for &form_marker in diag.form_markers {
                assert!(rendered.contains(form_marker));
            }
            assert!(!rendered.contains("SentinelConcreteMemberError"));
            assert!(!rendered.contains(sentinel_marker));
            assert!(!rendered.contains("222, 222, 222"));
            assert!(!rendered.to_ascii_lowercase().contains("bypass"));
        }
    }
    for rendered in &params_debugs {
        assert!(!rendered.contains("SentinelConcreteMemberError"));
        assert!(!rendered.contains(sentinel_marker));
        assert!(!rendered.contains("222, 222, 222"));
    }
    assert!(params_debugs[0].contains("MlKem1024PairwiseSecretSync"));
    assert!(params_debugs[0].contains("PresenceConfirmationNonce"));
    assert!(params_debugs[1].contains("<opaque_member_source>"));
    assert!(params_debugs[1].contains("MlKem1024PairwiseSecretSync"));
    assert!(params_debugs[1].contains("PresenceConfirmationNonce"));
    assert!(params_debugs[2].contains("<opaque_member_source>"));
} // error_display_and_debug_render_secret_free_concrete_independent_diagnostics

/// Covers: XA-04, BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE
/// Contract: IdentityStageErrorIdentifierError exposes domain() and unrecognized_name(), formats domain.name() and unrecognized_name via Display without secret material, and returns None from std::error::Error::source.
/// Arrange: IdentityStageErrorIdentifierError built for IdentityStageErrorDomain::FailedCapability with unrecognized_name "bogus_capability" alongside a StubIdentityStageMemberError verifying mock accessors and Display.
/// Act: read domain(), unrecognized_name(), Display, and std::error::Error::source() on IdentityStageErrorIdentifierError, and label(), detail_code(), Display, and source() on StubIdentityStageMemberError.
/// Assert: domain() and unrecognized_name() match inputs, Display contains both "failed_capability" and "bogus_capability", Error::source() returns None, and StubIdentityStageMemberError accessors/Display/source match.
#[test]
fn identifier_error_display_and_source_render_domain_and_unrecognized_name() {
    // Arrange
    let id_error = build_identity_stage_error_identifier_error(
        UnknownIdentityStageErrorIdentifierParamsOverrides {
            domain: Some(IdentityStageErrorDomain::FailedCapability),
            unrecognized_name: Some("bogus_capability".to_owned()),
        },
    );
    let stub_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("stub_diag".to_owned()),
            detail_code: Some(77),
        });

    // Act
    let domain = id_error.domain();
    let unrecognized = id_error.unrecognized_name();
    let id_display = format!("{id_error}");
    let id_source_is_none = id_error.source().is_none();
    let stub_label = stub_member.label();
    let stub_code = stub_member.detail_code();
    let stub_display = format!("{stub_member}");
    let stub_source_is_none = stub_member.source().is_none();

    // Assert
    assert_eq!(domain, IdentityStageErrorDomain::FailedCapability);
    assert_eq!(unrecognized, "bogus_capability");
    assert!(id_display.contains("failed_capability"));
    assert!(id_display.contains("bogus_capability"));
    assert!(id_source_is_none);
    assert_eq!(stub_label, "stub_diag");
    assert_eq!(stub_code, 77);
    assert!(stub_display.contains("stub_diag"));
    assert!(stub_display.contains("77"));
    assert!(stub_source_is_none);
} // identifier_error_display_and_source_render_domain_and_unrecognized_name
