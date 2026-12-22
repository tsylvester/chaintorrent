//! Unit tests proving accessors, opaque member-source downcasting, single-use form inspection and move extraction, secret-free `Debug`/`Display`, and `Error::source` chains for [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::intent_and_voucher_forms::{
    EvmSignedIntentViewOverrides, SignedIntentConstructorParamsOverrides,
    SignedIntentFormDescriptor, SignedIntentView, build_evm_signed_intent_view,
    build_signed_intent_product,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionIdentifier, signed_intent_single_use_form_descriptor,
};

use super::interface::{
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SubmissionDisposition, SubmissionError, SubmissionErrorCauseKind, SubmissionMemberErrorOutcome,
    SubmissionRecoveryAction, SubmissionRefusalDetail, TypedSubmissionRefusal,
};
use super::mock::{
    SampleSubmissionMemberError, SampleSubmissionMemberErrorOverrides, SubmissionErrorOverrides,
    SubmissionErrorRecoverySplitOverrides, SubmissionMemberErrorParamsOverrides,
    SubmissionRefusalErrorParamsOverrides, TypedSubmissionMemberErrorParamsOverrides,
    TypedSubmissionRefusalErrorParamsOverrides, build_sample_submission_member_error,
    build_submission_error, build_submission_error_recovery_split,
    build_submission_member_error_params, build_submission_refusal_error_params,
    build_typed_submission_member_error_params, build_typed_submission_refusal_error_params,
};

/// Covers: XA-04, X33, BRANCH-ACCESSORS-AND-REPLAYED-SETTLEMENT, BRANCH-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST
/// Contract: `SubmissionError` accessors expose metadata and `replayed_observed_settlement` solely on `ReplayedFailure`; `member_source` and `downcast_member_source::<E>` recover `&E` solely on matching opaque member errors and return `None` on mismatch or `RefusalDetail`.
/// Arrange: a `MemberSource` error holding `SampleSubmissionMemberError`, a `ReplayedFailure` error holding `ObservedSettlementOutcome`, and a `KeyPayloadMismatch` error.
/// Act: invoke `cause_kind`, `refusal_detail`, `replayed_observed_settlement`, `member_source`, and `downcast_member_source` for matching and non-matching types across all three errors.
/// Assert: every accessor and downcast returns the exact expected `Some(...)` or `None`.
#[test]
fn accessors_replayed_settlement_and_opaque_member_downcast_behave_as_specified() {
    // Arrange
    let member = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
        label: Some("rpc-transport-timeout".to_owned()),
    });
    let member_err = build_submission_error(SubmissionErrorOverrides {
        member_source: Some(Box::new(member.clone())),
        ..Default::default()
    });
    let observed = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed_err = build_submission_error(SubmissionErrorOverrides {
        refusal_detail: Some(SubmissionRefusalDetail::ReplayedFailure {
            outcome: Box::new(observed.clone()),
        }),
        ..Default::default()
    });
    let mismatch_err = build_submission_error(SubmissionErrorOverrides {
        refusal_detail: Some(SubmissionRefusalDetail::KeyPayloadMismatch),
        ..Default::default()
    });

    // Act
    let member_downcast_ok = member_err.downcast_member_source::<SampleSubmissionMemberError>();
    let member_downcast_wrong = member_err.downcast_member_source::<SubmissionDeclarationError>();
    let refusal_downcast = replayed_err.downcast_member_source::<SampleSubmissionMemberError>();

    // Assert
    assert_eq!(
        member_err.cause_kind(),
        SubmissionErrorCauseKind::MemberSource
    );
    assert_eq!(member_err.refusal_detail(), None);
    assert_eq!(member_err.replayed_observed_settlement(), None);
    assert!(member_err.member_source().is_some());
    assert_eq!(member_downcast_ok, Some(&member));
    assert_eq!(member_downcast_wrong, None);

    assert_eq!(
        replayed_err.cause_kind(),
        SubmissionErrorCauseKind::RefusalDetail
    );
    assert_eq!(replayed_err.replayed_observed_settlement(), Some(&observed));
    assert!(replayed_err.member_source().is_none());
    assert_eq!(refusal_downcast, None);

    assert_eq!(mismatch_err.replayed_observed_settlement(), None);
    assert_eq!(
        mismatch_err.refusal_detail(),
        Some(&SubmissionRefusalDetail::KeyPayloadMismatch)
    );
} // accessors_replayed_settlement_and_opaque_member_downcast_behave_as_specified

/// Covers: LC-13, XA-04, X33, BRANCH-SINGLE-USE-FORM-INSPECTION, BRANCH-SINGLE-USE-RECOVERY-EXTRACTION
/// Contract: `has_unconsumed_signed_intent`, `unconsumed_signed_intent_form`, and `unconsumed_single_use_form` inspect without consuming, and `into_unconsumed_signed_intent` / `into_recovery_split` move any `SignedIntentProduct` out intact while preserving diagnostic metadata on `error_without_input`.
/// Arrange: errors carrying `None`, an `EvmEip712` `SignedIntentProduct`, and a `PqNativeMlDsa87` `SignedIntentProduct`.
/// Act: inspect form descriptors, then split one error via `into_recovery_split` and extract directly via `into_unconsumed_signed_intent` on the others.
/// Assert: form projections match `signed_intent_single_use_form_descriptor`, `into_recovery_split` preserves all outer fields and opaque source on `error_without_input` with `has_unconsumed_signed_intent() == false`, and extracted intents equal the original inputs.
#[test]
fn single_use_form_inspection_and_consuming_recovery_extraction_preserve_intent() {
    // Arrange
    let evm_expected =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let pq_expected = build_signed_intent_product(SignedIntentConstructorParamsOverrides {
        form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
        view: None,
    });
    let member = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
        label: Some("pre-effect-split".to_owned()),
    });
    let evm_err = build_submission_error(SubmissionErrorOverrides {
        disposition: Some(SubmissionDisposition::PreEffectFailure),
        identifier: Some(Some(SubmissionIdentifier::Relayer)),
        recovery_action: Some(SubmissionRecoveryAction::QueueUntilSponsorshipReturns),
        member_source: Some(Box::new(member.clone())),
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides::default(),
        ))),
        ..Default::default()
    });
    let pq_err = build_submission_error(SubmissionErrorOverrides {
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            },
        ))),
        ..Default::default()
    });
    let empty_err = build_submission_error(SubmissionErrorOverrides {
        unconsumed_signed_intent: Some(None),
        ..Default::default()
    });

    // Act
    let evm_form = evm_err.unconsumed_signed_intent_form();
    let evm_single_use = evm_err.unconsumed_single_use_form();
    let pq_form = pq_err.unconsumed_signed_intent_form();
    let pq_single_use = pq_err.unconsumed_single_use_form();
    let empty_has = empty_err.has_unconsumed_signed_intent();
    let empty_form = empty_err.unconsumed_signed_intent_form();
    let empty_single_use = empty_err.unconsumed_single_use_form();
    let split = evm_err.into_recovery_split();
    let extracted_pq = pq_err.into_unconsumed_signed_intent();
    let extracted_empty = empty_err.into_unconsumed_signed_intent();

    // Assert
    assert_eq!(evm_form, Some(SignedIntentFormDescriptor::EvmEip712));
    assert_eq!(
        evm_single_use,
        Some(signed_intent_single_use_form_descriptor(
            SignedIntentFormDescriptor::EvmEip712
        ))
    );
    assert_eq!(pq_form, Some(SignedIntentFormDescriptor::PqNativeMlDsa87));
    assert_eq!(
        pq_single_use,
        Some(signed_intent_single_use_form_descriptor(
            SignedIntentFormDescriptor::PqNativeMlDsa87
        ))
    );
    assert!(!empty_has);
    assert_eq!(empty_form, None);
    assert_eq!(empty_single_use, None);

    assert_eq!(
        split.error_without_input.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        split.error_without_input.identifier(),
        Some(SubmissionIdentifier::Relayer)
    );
    assert_eq!(
        split.error_without_input.recovery_action(),
        SubmissionRecoveryAction::QueueUntilSponsorshipReturns
    );
    assert!(!split.error_without_input.has_unconsumed_signed_intent());
    assert_eq!(
        split
            .error_without_input
            .downcast_member_source::<SampleSubmissionMemberError>(),
        Some(&member)
    );
    assert_eq!(split.unconsumed_signed_intent, Some(evm_expected));
    assert_eq!(extracted_pq, Some(pq_expected));
    assert_eq!(extracted_empty, None);
} // single_use_form_inspection_and_consuming_recovery_extraction_preserve_intent

/// Covers: XA-04, X33, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: `Debug` across all error/params/typed/split types renders `unconsumed_signed_intent` solely as `Option<SignedIntentFormDescriptor>` and opaque member sources as `"<opaque_member_source>"`; `Display` is secret-free `XA-04` text; `Error::source` returns `Some(member)` on `MemberSource`, `Some(decl_err)` on `DeclarationValidation`, and `None` otherwise.
/// Arrange: `SignedIntentProduct` fixtures embedding sentinel payload `b"SENTINEL-PAYLOAD-DO-NOT-LEAK"`, plus `SubmissionError` (with and without intent), params, typed sums, and split instances.
/// Act: format `Debug` across all 8 types, format `Display` on attributed/unattributed member and refusal errors with and without intent, and inspect `Error::source`.
/// Assert: zero formatted strings contain the sentinel payload, member-source `Debug` prints `"<opaque_member_source>"`, `Display` includes capability, disposition, identifier (`"unselected"` when `None`), recovery action, and optional form descriptor, and `Error::source` matches every arm.
#[test]
fn debug_display_are_secret_free_and_error_source_chain_matches_spec() {
    // Arrange
    let sentinel = "SENTINEL-PAYLOAD-DO-NOT-LEAK";
    let member_params =
        build_submission_member_error_params(SubmissionMemberErrorParamsOverrides {
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(sentinel.as_bytes().to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let refusal_params =
        build_submission_refusal_error_params(SubmissionRefusalErrorParamsOverrides {
            identifier: Some(None),
            refusal_detail: Some(SubmissionRefusalDetail::DeclarationValidation(Box::new(
                SubmissionDeclarationError::ZeroExpiryTimestamp,
            ))),
            unconsumed_signed_intent: Some(Some(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides {
                    view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                        EvmSignedIntentViewOverrides {
                            call_payload: Some(sentinel.as_bytes().to_vec()),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let typed_member_params =
        build_typed_submission_member_error_params(TypedSubmissionMemberErrorParamsOverrides {
            outcome: Some(SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(sentinel.as_bytes().to_vec()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            ..Default::default()
        });
    let typed_refusal_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::PreEffect {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: None,
                detail: PreEffectSubmissionRefusalDetail::KeyPayloadMismatch,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                            EvmSignedIntentViewOverrides {
                                call_payload: Some(sentinel.as_bytes().to_vec()),
                                ..Default::default()
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
        });
    let split = build_submission_error_recovery_split(SubmissionErrorRecoverySplitOverrides {
        unconsumed_signed_intent: Some(Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                view: Some(SignedIntentView::EvmEip712(build_evm_signed_intent_view(
                    EvmSignedIntentViewOverrides {
                        call_payload: Some(sentinel.as_bytes().to_vec()),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let member_no_intent = build_submission_error(SubmissionErrorOverrides {
        member_source: Some(Box::new(build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides::default(),
        ))),
        unconsumed_signed_intent: Some(None),
        ..Default::default()
    });
    let refusal_no_intent = build_submission_error(SubmissionErrorOverrides {
        unconsumed_signed_intent: Some(None),
        ..Default::default()
    });

    // Act
    let member_params_dbg = format!("{member_params:?}");
    let refusal_params_dbg = format!("{refusal_params:?}");
    let typed_member_dbg = format!("{typed_member_params:?}");
    let outcome_dbg = format!("{:?}", typed_member_params.outcome);
    let typed_refusal_params_dbg = format!("{typed_refusal_params:?}");
    let typed_refusal_dbg = format!("{:?}", typed_refusal_params.refusal);
    let split_dbg = format!("{split:?}");

    let member_err = SubmissionError::from_member_source(member_params)
        .expect("sentinel member params are valid");
    let decl_err = SubmissionError::from_refusal_detail(refusal_params)
        .expect("sentinel declaration refusal params are valid");
    let key_mismatch_err = SubmissionError::from_typed_refusal(typed_refusal_params);

    let member_err_dbg = format!("{member_err:?}");
    let member_err_disp = member_err.to_string();
    let decl_err_dbg = format!("{decl_err:?}");
    let decl_err_disp = decl_err.to_string();
    let member_no_intent_disp = member_no_intent.to_string();
    let refusal_no_intent_disp = refusal_no_intent.to_string();

    // Assert
    for rendered in [
        &member_params_dbg,
        &refusal_params_dbg,
        &typed_member_dbg,
        &outcome_dbg,
        &typed_refusal_params_dbg,
        &typed_refusal_dbg,
        &split_dbg,
        &member_err_dbg,
        &member_err_disp,
        &decl_err_dbg,
        &decl_err_disp,
        &member_no_intent_disp,
        &refusal_no_intent_disp,
    ] {
        assert!(!rendered.contains(sentinel));
    }
    assert!(member_params_dbg.contains("<opaque_member_source>"));
    assert!(typed_member_dbg.contains("<opaque_member_source>"));
    assert!(member_err_dbg.contains("<opaque_member_source>"));
    assert!(member_err_dbg.contains("EvmEip712"));
    assert!(member_err_disp.contains("submission"));
    assert!(member_err_disp.contains("pre_effect_failure"));
    assert!(member_err_disp.contains("self_funded"));
    assert!(member_err_disp.contains("correct_input_and_retry"));
    assert!(member_err_disp.contains("signed_intent_evm_eip712"));
    assert!(decl_err_disp.contains("unselected"));
    assert!(decl_err_disp.contains("value_refusal"));
    assert!(!member_no_intent_disp.contains("unconsumed_signed_intent="));
    assert!(!refusal_no_intent_disp.contains("unconsumed_signed_intent="));

    assert_eq!(
        member_err
            .source()
            .and_then(|s| s.downcast_ref::<SampleSubmissionMemberError>()),
        Some(&build_sample_submission_member_error(
            SampleSubmissionMemberErrorOverrides::default()
        ))
    );
    assert_eq!(
        decl_err
            .source()
            .and_then(|s| s.downcast_ref::<SubmissionDeclarationError>()),
        Some(&SubmissionDeclarationError::ZeroExpiryTimestamp)
    );
    assert!(key_mismatch_err.source().is_none());
} // debug_display_are_secret_free_and_error_source_chain_matches_spec
