//! Unit tests for [`super::call_kem`] `Setup`, `Issue`, and `Reissue` dispatch.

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

use crate::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::port::{
    KemIssueInputOverrides, KemPortInput, KemPortOutput, KemReissueInputOverrides,
    build_kem_issue_input, build_kem_reissue_input,
};

use super::test::poll_ready;
use super::{
    KemCallDepsOverrides, KemCallFn, KemCallParamsOverrides, KemCallPayloadOverrides,
    KemInvocationEnvelope, build_kem_call_deps, build_kem_call_params, build_kem_call_payload,
    call_kem, mock_call_kem,
};

/// Covers: CR-08@v3, BRANCH-CALL-DISPATCH-SETUP@v3
/// Contract: call_kem dispatches KemOperation::Setup to the selected member in deps.members and returns Ok(KemPortOutput::Setup) matching KemCallFn.
/// Arrange: build KemCallDeps across all seven members, select DualC12Bls12_381 under IdentityScope::Entitlement, and build a Setup payload with an InnerFamilyCall StageIdempotencyKey ([0x34; 32], [0x56; 64], 1_700_000_099_000).
/// Act: invoke call_kem via KemCallFn and poll mock_call_kem via KemCallFn.
/// Assert: resolves to Ok(KemPortOutput::Setup) carrying AlternativeDDualEntitlement forms, and mock_call_kem satisfies KemCallFn.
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
    let outcome = poll_ready(fn_ptr(&deps, params, payload))
        .expect("call_kem Setup must succeed on DualC12Bls12_381");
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
} // call_kem_dispatches_setup_to_selected_member

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CALL-DISPATCH-ISSUE@v3
/// Contract: call_kem dispatches KemOperation::Issue to the selected member and returns Ok(KemPortOutput::Issue).
/// Arrange: run Setup on Bb1Bn254Arkworks under IdentityScope::Asset to obtain a related ParameterSetProduct and IssuanceSecretProduct, and build an Asset Mint Issue payload.
/// Act: invoke call_kem for KemOperation::Issue.
/// Assert: resolves to Ok(KemPortOutput::Issue) with BonehBoyenBn254Asset forms, OutputEmission commit mode, and MintIssuance witness origin.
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
    let outcome =
        poll_ready(call_kem(&deps, issue_params, issue_payload)).expect("call_kem Issue succeeds");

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
} // call_kem_dispatches_issue_and_commits_issuance_secret_with_retained_successor

/// Covers: CD-08@v3, CR-08@v3, BRANCH-CALL-DISPATCH-REISSUE@v3
/// Contract: call_kem dispatches KemOperation::Reissue for Resale and CD-08@v3 Asset-scope Grant, recording OutputEmission on Resale and HolderAssistedGrantEmission on Asset Grant.
/// Arrange: obtain an Asset-scoped C12MpCat5 credential via Setup + Issue, then build a Resale Reissue payload followed by a second-hop Asset Grant Reissue payload.
/// Act: invoke call_kem for Resale Reissue and then Asset Grant Reissue.
/// Assert: Resale records SingleUseCommitMode::OutputEmission and Asset Grant records SingleUseCommitMode::HolderAssistedGrantEmission with TransferReissue witnesses.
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
    let resale_outcome = poll_ready(call_kem(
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
    ))
    .expect("C12MpCat5 Resale Reissue succeeds");
    let KemPortOutput::Reissue(resale_out) = resale_outcome else {
        panic!("expected Reissue output");
    };
    let grant_source = resale_out
        .reissued_credential
        .into_single_use()
        .expect("into_single_use succeeds");
    let grant_outcome = poll_ready(call_kem(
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
    ))
    .expect("C12MpCat5 Asset Grant Reissue succeeds");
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
} // call_kem_dispatches_reissue_for_resale_and_asset_scope_grant
