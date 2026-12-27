//! Unit tests covering all 11 `IdentityStageOperationKind`s (`Fresh` and `ResumeByKey`), `X33` `ML-DSA-87` rotation guard, `EC-04` purge, `Compensable` custody upgrade, `Q17g` pairing, `IW-06` authority rotation, and lease-fenced replay/resume in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, build_execution_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use identity_stage_port::declaration::{
    IdentityStageFreshInput, IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams,
    IdentityStageOutputFormDescriptor, IdentityStagePayload, IdentityStagePortParams,
    IdentityStageUnconsumedInputs, IdentitySubmissionMode, RotatePqKeyCommitmentFreshInput,
    RotatePqKeyCommitmentPlanParams,
};
use identity_stage_port::error::IdentityStageDisposition;
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView, SignatureSchemeId,
};

use crate::error::{IdentityLifecycleError, LifecycleStageRefusal};

use super::test::{block_on_ready, build_real_stage_deps, make_evm_port_params};
use super::test_contracts_cases::build_all_eleven_contract_cases;
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    build_account_lifecycle_stage,
};

fn distinct_key(tag: u8) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
    })
}

/// Covers: `IW-01@v3`, `IW-02@v3`, `IW-03@v3`, `IW-04@v3`, `IW-05@v3`, `IW-06@v3`, `IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`, `BRANCH-INVOKE-FRESH-BIND-IDENTITY`, `BRANCH-INVOKE-FRESH-REGISTER-ENVELOPE-KEYS`, `BRANCH-INVOKE-FRESH-ROTATE-PQ-KEY-COMMITMENT`, `BRANCH-INVOKE-FRESH-COORDINATE-Q17G-PAIRING`, `BRANCH-INVOKE-FRESH-DEVICE-MUTATIONS`, `BRANCH-INVOKE-FRESH-PURGE-REVOKED-DEVICE-LOCAL-STATE`, `BRANCH-INVOKE-FRESH-UPGRADE-CUSTODY-IN-PLACE`, `BRANCH-INVOKE-FRESH-RECOVER-IDENTITY`, `BRANCH-INVOKE-FRESH-ROTATE-AUTHORITY`, `BRANCH-INVOKE-FRESH-CLOCK-OR-LEASE-ACQUIRE-REFUSED-OR-REPLAYED`, `BRANCH-INVOKE-RESUME-STORE-REFUSED-OR-REPLAYED`
/// Contract: `AccountLifecycleStage::invoke` executes all 11 `IdentityStageOperationKind`s on `Fresh` envelopes, replays idempotently via `ResumeByKey` for settled keys, and preserves exact output form descriptors.
/// Arrange: an `AccountLifecycleStage` wired with real declared crypto concretes and port substitutes, plus 11 distinct `Fresh` cases and 2 `ResumeByKey` cases.
/// Act: invoke all 11 `Fresh` cases under distinct execution keys, then invoke `ResumeByKey` on the settled `BindIdentity` and `RotateAuthority` keys.
/// Assert: every `Fresh` call emits the exact matching `IdentityStageOutputFormDescriptor` and both `ResumeByKey` replays succeed idempotently.
#[test]
fn invoke_executes_all_eleven_fresh_operations_and_replays_by_key() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let (fresh_cases, resume_cases) = build_all_eleven_contract_cases(0x00_u8);
    let expected_forms: Vec<IdentityStageOutputFormDescriptor> = fresh_cases
        .iter()
        .map(|case| {
            IdentityStageOutputFormDescriptor::from_operation_kind(
                case.plan_params.operation_kind(),
            )
        })
        .collect();

    // Act
    let mut actual_forms = Vec::new();
    for case in fresh_cases {
        let out = block_on_ready(stage.invoke(
            IdentityStagePortParams {
                plan_params: case.plan_params,
            },
            case.payload,
        ))
        .unwrap_or_else(|err| panic!("fresh case failed: {err}"));
        actual_forms.push(out.form_descriptor());
    }
    let mut resumed_forms = Vec::new();
    for case in resume_cases {
        let out = block_on_ready(stage.invoke(
            IdentityStagePortParams {
                plan_params: case.plan_params,
            },
            case.payload,
        ))
        .unwrap_or_else(|err| panic!("resume case failed: {err}"));
        resumed_forms.push(out.form_descriptor());
    }

    // Assert
    assert_eq!(actual_forms, expected_forms);
    assert_eq!(
        resumed_forms,
        vec![
            IdentityStageOutputFormDescriptor::BoundIdentity,
            IdentityStageOutputFormDescriptor::RotatedAuthority,
        ]
    );
} // invoke_executes_all_eleven_fresh_operations_and_replays_by_key

/// Covers: `X33@v3`, `LC-13@v3`, `BRANCH-INVOKE-FRESH-ROTATE-PQ-KEY-COMMITMENT`, `BRANCH-INVOKE-FRESH-RECEIPT-DECODE-OR-BOUND-REFUSED`
/// Contract: `RotatePqKeyCommitment` refuses a mismatched `previous_commitment` against `current_pq_key_commitment` with `ValueRefusal` and `LifecycleStageRefusal::PqRotationRequiresExistingAnchor`, returning the unconsumed `SignedIntent` intact.
/// Arrange: an `AccountLifecycleStage` and a `RotatePqKeyCommitment` input whose `next_pq_key_commitment.previous_commitment` differs from `current_pq_key_commitment`.
/// Act: invoke `AccountLifecycleStage::invoke`.
/// Assert: returns `Err` with `ValueRefusal`, downcast source `PqRotationRequiresExistingAnchor`, and intact `SignedIntent` unconsumed inputs.
#[test]
fn rotate_pq_key_commitment_refuses_anchor_mismatch() {
    // Arrange
    let stage =
        build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides::default());
    let params = make_evm_port_params(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
        RotatePqKeyCommitmentPlanParams {
            submission_mode: IdentitySubmissionMode::RelayerSubmitted,
        },
    ));
    let current = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .unwrap_or_else(|_| unreachable!());
    let mismatched_next = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
            new_commitment: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            explicit_rotation_nonce: 1_u64,
            authorizing_mldsa87_public_key: vec![0x31_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
            mldsa87_self_signature: vec![0x52_u8; ML_DSA_87_SIGNATURE_BYTES],
        }),
    })
    .unwrap_or_else(|_| unreachable!());
    let payload = IdentityStagePayload {
        idempotency_key: distinct_key(0x55_u8),
        envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::RotatePqKeyCommitment(RotatePqKeyCommitmentFreshInput {
                principal: build_principal_id(PrincipalIdConstructorParamsOverrides::default()),
                signed_intent: build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                ),
                current_pq_key_commitment: current,
                next_pq_key_commitment: mismatched_next,
            }),
        )),
    };

    // Act
    let err = block_on_ready(stage.invoke(params, payload)).unwrap_err();

    // Assert
    let expected = IdentityLifecycleError::LifecycleStage(
        LifecycleStageRefusal::PqRotationRequiresExistingAnchor,
    );
    assert_eq!(err.disposition(), IdentityStageDisposition::ValueRefusal);
    assert_eq!(
        err.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected)
    );
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(
                recovered.form_descriptor(),
                SignedIntentFormDescriptor::EvmEip712
            );
            let _receipt = recovered
                .commit(SingleUseCommitParams {
                    mode: SingleUseCommitMode::OutputEmission,
                })
                .unwrap_or_else(|_| unreachable!());
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected recovered SignedIntent single-use input");
        }
    }
} // rotate_pq_key_commitment_refuses_anchor_mismatch
