//! Unit tests for [`super::call_kem`] `Setup`, `Issue`, and `Reissue` dispatch and secret-free structured `tracing` success events.

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use tracing::Level;

use crate::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::port::{
    KemIssueInputOverrides, KemPortInput, KemPortOutput, KemReissueInputOverrides,
    build_kem_issue_input, build_kem_reissue_input,
};

use super::test::{
    CallTelemetrySubscriber, CapturedCallTelemetry, RecordedEvent, RecordedSpan, poll_ready,
};
use super::{
    KemCallDepsOverrides, KemCallFn, KemCallParamsOverrides, KemCallPayloadOverrides,
    KemInvocationEnvelope, build_kem_call_deps, build_kem_call_params, build_kem_call_payload,
    call_kem, mock_call_kem,
};

pub(super) struct ExpectedOkStageTelemetry {
    pub(super) identifier: &'static str,
    pub(super) operation: &'static str,
    pub(super) identity_scope: &'static str,
    pub(super) delivery_purpose: Option<&'static str>,
}

pub(super) fn assert_ok_span_and_event(
    span: &RecordedSpan,
    event: &RecordedEvent,
    expected: &ExpectedOkStageTelemetry,
) {
    assert_eq!(event.level, Level::INFO);
    for fields in [&span.fields, &event.fields] {
        assert_eq!(fields.str_field("identifier"), Some(expected.identifier));
        assert_eq!(fields.str_field("operation"), Some(expected.operation));
        assert_eq!(
            fields.str_field("envelope_operation"),
            Some(expected.operation)
        );
        assert_eq!(
            fields.str_field("identity_scope"),
            Some(expected.identity_scope)
        );
        assert_eq!(
            fields.str_field("delivery_purpose"),
            expected.delivery_purpose
        );
    }
    assert_eq!(event.fields.str_field("outcome"), Some("ok"));
    assert_eq!(event.fields.str_field("disposition"), Some("ok"));
}

/// Covers: CR-08, BRANCH-CALL-DISPATCH-SETUP
/// Contract: call_kem dispatches KemOperation::Setup inside the kem_port.call boundary span to the selected member in deps.members, emits a secret-free structured INFO success event recording emitted Setup form descriptors, and returns Ok(KemPortOutput::Setup) matching KemCallFn.
/// Arrange: build KemCallDeps across all seven members, select DualC12Bls12_381 under IdentityScope::Entitlement, and build a Setup payload with an InnerFamilyCall StageIdempotencyKey ([0x34; 32], [0x56; 64], 1_700_000_099_000).
/// Act: invoke call_kem via KemCallFn inside CallTelemetrySubscriber::capture_ok_call and poll mock_call_kem via KemCallFn.
/// Assert: resolves to Ok(KemPortOutput::Setup) carrying AlternativeDDualEntitlement forms, mock_call_kem satisfies KemCallFn, and the kem_port.call span and INFO event record canonical identifiers, lowercase-hex idempotency metadata, and parameter_set_form, issuance_secret_form, and parameter_set_digest_form spellings.
#[test]
fn call_kem_dispatches_setup_to_selected_member() {
    // Arrange
    let fn_ptr: KemCallFn = call_kem;
    let mock_ptr: KemCallFn = mock_call_kem;
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::DualC12Bls12_381),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(None),
        })),
    });
    let payload = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                correlation_id: Some([0x34_u8; CORRELATION_ID_BYTE_LENGTH]),
                stage_identity_digest: Some([0x56_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
                issued_at_unix_millis: Some(1_700_000_099_000),
            },
        )),
        envelope: None,
    });

    // Act
    let CapturedCallTelemetry {
        outcome,
        span,
        event,
    } = CallTelemetrySubscriber::capture_ok_call(|| fn_ptr(&deps, params, payload));
    let mock_outcome = poll_ready(mock_ptr(
        &deps,
        build_kem_call_params(KemCallParamsOverrides::default()),
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect("mock_call_kem must return built Setup default");

    // Assert
    let KemPortOutput::Setup(setup_out) = outcome else {
        panic!("expected KemPortOutput::Setup");
    };
    assert_eq!(
        setup_out.parameter_set.form_descriptor(),
        ParameterSetFormDescriptor::AlternativeDDualEntitlement
    );
    assert_eq!(
        setup_out.issuance_secret.form_descriptor(),
        IssuanceSecretFormDescriptor::AlternativeDDualEntitlement
    );
    assert!(matches!(mock_outcome, KemPortOutput::Setup(_)));

    let expected_run_key = "34".repeat(CORRELATION_ID_BYTE_LENGTH);
    let expected_stage_id = "56".repeat(STAGE_IDENTITY_DIGEST_BYTE_LENGTH);
    for fields in [&span.fields, &event.fields] {
        assert_eq!(fields.str_field("run_key"), Some(expected_run_key.as_str()));
        assert_eq!(
            fields.str_field("idempotency_scope"),
            Some("inner_family_call")
        );
        assert_eq!(
            fields.str_field("stage_id"),
            Some(expected_stage_id.as_str())
        );
        assert_eq!(
            fields.u64_field("issued_at_unix_millis"),
            Some(1_700_000_099_000)
        );
    }
    assert_ok_span_and_event(
        &span,
        &event,
        &ExpectedOkStageTelemetry {
            identifier: "dual_c12_bls12_381",
            operation: "setup",
            identity_scope: "entitlement_scope",
            delivery_purpose: None,
        },
    );
    assert_eq!(
        event.fields.str_field("parameter_set_form"),
        Some("parameter_set_alternative_d_dual_entitlement")
    );
    assert_eq!(
        event.fields.str_field("issuance_secret_form"),
        Some("issuance_secret_alternative_d_dual_entitlement")
    );
    assert_eq!(
        event.fields.str_field("parameter_set_digest_form"),
        Some("parameter_set_digest_bytes64")
    );
} // call_kem_dispatches_setup_to_selected_member

/// Covers: CD-08, CR-08, BRANCH-CALL-DISPATCH-ISSUE
/// Contract: call_kem dispatches KemOperation::Issue inside the kem_port.call boundary span to the selected member, emits a structured INFO success event recording retained_issuance_secret_form, issued_credential_form, and reissue_witness_form, and returns Ok(KemPortOutput::Issue).
/// Arrange: run Setup on Bb1Bn254Arkworks under IdentityScope::Asset to obtain a related ParameterSetProduct and IssuanceSecretProduct, and build an Asset Mint Issue payload.
/// Act: invoke call_kem for KemOperation::Issue inside CallTelemetrySubscriber::capture_ok_call.
/// Assert: resolves to Ok(KemPortOutput::Issue) with BonehBoyenBn254Asset forms, OutputEmission commit mode, MintIssuance witness origin, and one INFO event in kem_port.call carrying the three emitted Issue form descriptor spellings.
#[test]
fn call_kem_dispatches_issue_and_commits_issuance_secret_with_retained_successor() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let setup_params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(None),
        })),
    });
    let KemPortOutput::Setup(setup_out) = poll_ready(call_kem(
        &deps,
        setup_params,
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect("Bb1Bn254Arkworks Setup succeeds") else {
        panic!("expected Setup output");
    };
    let issue_params = build_kem_call_params(KemCallParamsOverrides {
        identifier: Some(KemIdentifier::Bb1Bn254Arkworks),
        plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
        })),
    });
    let issue_payload = build_kem_call_payload(KemCallPayloadOverrides {
        idempotency_key: None,
        envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
            build_kem_issue_input(KemIssueInputOverrides {
                parameter_set: Some(setup_out.parameter_set),
                issuance_secret: Some(setup_out.issuance_secret),
                ..KemIssueInputOverrides::default()
            }),
        ))),
    });

    // Act
    let CapturedCallTelemetry {
        outcome,
        span,
        event,
    } = CallTelemetrySubscriber::capture_ok_call(|| call_kem(&deps, issue_params, issue_payload));

    // Assert
    let KemPortOutput::Issue(issue_out) = outcome else {
        panic!("expected KemPortOutput::Issue");
    };
    assert_eq!(
        issue_out.issuance_secret_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        issue_out.retained_issuance_secret.form_descriptor(),
        IssuanceSecretFormDescriptor::BonehBoyenBn254Asset
    );
    assert_eq!(
        issue_out.issued_credential.form_descriptor(),
        CredentialProductFormDescriptor::BonehBoyenBn254Asset
    );
    assert_eq!(
        issue_out.reissue_witness.form_descriptor().witness_origin(),
        WitnessOrigin::MintIssuance
    );
    assert_ok_span_and_event(
        &span,
        &event,
        &ExpectedOkStageTelemetry {
            identifier: "bb1_bn254_arkworks",
            operation: "issue",
            identity_scope: "asset_scope",
            delivery_purpose: Some("mint"),
        },
    );
    assert_eq!(
        event.fields.str_field("retained_issuance_secret_form"),
        Some("issuance_secret_boneh_boyen_bn254_asset")
    );
    assert_eq!(
        event.fields.str_field("issued_credential_form"),
        Some("credential_boneh_boyen_bn254_asset")
    );
    assert_eq!(
        event.fields.str_field("reissue_witness_form"),
        Some("reissue_witness_boneh_boyen_bn254_asset_mint")
    );
} // call_kem_dispatches_issue_and_commits_issuance_secret_with_retained_successor

/// Covers: CD-08, CR-08, BRANCH-CALL-DISPATCH-REISSUE
/// Contract: call_kem dispatches KemOperation::Reissue inside kem_port.call for Resale and CD-08 Asset-scope Grant, emitting structured INFO success events recording reissued_credential_form and reissue_witness_form while recording OutputEmission on Resale and HolderAssistedGrantEmission on Asset Grant.
/// Arrange: obtain an Asset-scoped C12MpCat5 credential via Setup + Issue, then build a Resale Reissue payload followed by a second-hop Asset Grant Reissue payload.
/// Act: invoke call_kem inside CallTelemetrySubscriber::capture_ok_call for Resale Reissue and then Asset Grant Reissue.
/// Assert: Resale records SingleUseCommitMode::OutputEmission and Asset Grant records SingleUseCommitMode::HolderAssistedGrantEmission with TransferReissue witnesses, and both kem_port.call spans and INFO events record delivery_purpose ("resale" then "grant"), reissued_credential_form, and reissue_witness_form.
#[test]
fn call_kem_dispatches_reissue_for_resale_and_asset_scope_grant() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let KemPortOutput::Setup(setup_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides::default()),
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect("C12MpCat5 Setup succeeds") else {
        panic!("expected Setup output");
    };
    let KemPortOutput::Issue(issue_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(KemIdentifier::C12MpCat5),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                build_kem_issue_input(KemIssueInputOverrides {
                    parameter_set: Some(setup_out.parameter_set.clone()),
                    issuance_secret: Some(setup_out.issuance_secret),
                    ..KemIssueInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect("C12MpCat5 Issue succeeds") else {
        panic!("expected Issue output");
    };
    let resale_source = issue_out
        .issued_credential
        .into_single_use()
        .expect("into_single_use succeeds");

    // Act
    let CapturedCallTelemetry {
        outcome: resale_outcome,
        span: resale_span,
        event: resale_event,
    } = CallTelemetrySubscriber::capture_ok_call(|| {
        call_kem(
            &deps,
            build_kem_call_params(KemCallParamsOverrides {
                identifier: Some(KemIdentifier::C12MpCat5),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(Some(DeliveryPurpose::Resale)),
                })),
            }),
            build_kem_call_payload(KemCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                    build_kem_reissue_input(KemReissueInputOverrides {
                        parameter_set: Some(setup_out.parameter_set.clone()),
                        source_credential: Some(resale_source),
                        ..KemReissueInputOverrides::default()
                    }),
                ))),
            }),
        )
    });
    let KemPortOutput::Reissue(resale_out) = resale_outcome else {
        panic!("expected Reissue output");
    };
    let grant_source = resale_out
        .reissued_credential
        .into_single_use()
        .expect("into_single_use succeeds");
    let CapturedCallTelemetry {
        outcome: grant_outcome,
        span: grant_span,
        event: grant_event,
    } = CallTelemetrySubscriber::capture_ok_call(|| {
        call_kem(
            &deps,
            build_kem_call_params(KemCallParamsOverrides {
                identifier: Some(KemIdentifier::C12MpCat5),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Reissue),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(Some(DeliveryPurpose::Grant)),
                })),
            }),
            build_kem_call_payload(KemCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Reissue(
                    build_kem_reissue_input(KemReissueInputOverrides {
                        parameter_set: Some(setup_out.parameter_set),
                        source_credential: Some(grant_source),
                        ..KemReissueInputOverrides::default()
                    }),
                ))),
            }),
        )
    });
    let KemPortOutput::Reissue(grant_out) = grant_outcome else {
        panic!("expected Reissue output");
    };

    // Assert
    assert_eq!(
        resale_out.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        grant_out.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
    assert_eq!(
        grant_out.reissue_witness.form_descriptor().witness_origin(),
        WitnessOrigin::TransferReissue
    );
    assert_ok_span_and_event(
        &resale_span,
        &resale_event,
        &ExpectedOkStageTelemetry {
            identifier: "c12_mp_cat5",
            operation: "reissue",
            identity_scope: "asset_scope",
            delivery_purpose: Some("resale"),
        },
    );
    assert_ok_span_and_event(
        &grant_span,
        &grant_event,
        &ExpectedOkStageTelemetry {
            identifier: "c12_mp_cat5",
            operation: "reissue",
            identity_scope: "asset_scope",
            delivery_purpose: Some("grant"),
        },
    );
    for event in [&resale_event, &grant_event] {
        assert_eq!(
            event.fields.str_field("reissued_credential_form"),
            Some("credential_c12_mp_cat5_asset")
        );
        assert_eq!(
            event.fields.str_field("reissue_witness_form"),
            Some("reissue_witness_c12_mp_cat5_asset_transfer")
        );
    }
} // call_kem_dispatches_reissue_for_resale_and_asset_scope_grant
