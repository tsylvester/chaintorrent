//! Unit tests for [`super`] covering `issue` and `reissue` across success, `CD-08` entitlement-grant refusal, cross-entitlement isolation, `R09` multi-hop reissuance, and single-use move recovery.

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use entropy_port::port_substitute::{EntropySubstituteFaultDirective, EntropySubstituteFaultKind};
use kem_port::declaration::{KemOperation, KemStagePlanParams};
use kem_port::error::KemDisposition;
use kem_port::port::{
    IKemPort, KemAssetIdentityBinding, KemEntitlementIdentityBinding, KemIdentityBinding,
    KemIssueInput, KemIssueParams, KemIssuePayload, KemReissueInput, KemReissueParams,
    KemReissuePayload, KemSetupInput, KemSetupParams, KemSetupPayload, KemSetupSeedSource,
};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, CredentialProductReceiptParams, IdentityScope,
    SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams, WitnessOrigin,
};
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdView, ProtocolBytes64EntitlementView,
};

use crate::error::{Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorKind};

use super::test::{
    make_healthy_concrete_and_entropy, poll_ready, test_deployment_id, test_entitlement_id,
    test_stage_key,
};

/// Covers: CR-08, CD-08, BRANCH-ISSUE-RECEIPT-ACCEPTANCE-REFUSAL-RECOVERED, BRANCH-ISSUE-PRE-COMMIT-DECODE-BIND-OR-ENTROPY-REFUSAL-RECOVERED, BRANCH-ISSUE-CAPABILITY-OR-COMMIT-REFUSAL-RECOVERED, BRANCH-ISSUE-SUCCESS
/// Contract: `issue` returns the unconsumed `IssuanceSecretProduct` intact on receipt, entropy, and cross-slot refusals and succeeds across `Mint` and `Replacement`.
/// Arrange: healthy concrete with fault-injectable entropy, two entitlement setups, a `ProtocolBytes64` entitlement ID, and a valid entitlement binding.
/// Act:     invoke `issue` through receipt refusal, injected entropy fault, cross-slot digest mismatch (recovering the secret each time), then valid `Mint` and `Replacement`.
/// Assert:  refusal dispositions and member error kinds match, and both `Mint` and `Replacement` emit `OutputEmission` receipts, entitlement credentials, and `MintIssuance` witness.
#[test]
fn issue_recovers_unconsumed_issuance_secret_on_refusals_and_succeeds_across_mints() {
    // Arrange
    let (concrete, entropy_sub) = make_healthy_concrete_and_entropy(101);
    let setup_a = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(10),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("setup A must succeed");
    let setup_b = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(11),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("setup B must succeed");
    let pq_entitlement_id = EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor: EntitlementIdFormDescriptor::ProtocolBytes64,
        view: EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView {
            bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
        }),
    })
    .expect("valid ProtocolBytes64 entitlement id");
    let valid_binding = KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
        deployment_id: test_deployment_id(1),
        entitlement_id: test_entitlement_id(2),
    });

    // Act
    let err_receipt = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(12),
            input: KemIssueInput {
                parameter_set: setup_a.parameter_set.clone(),
                issuance_secret: setup_a.issuance_secret,
                identity_binding: KemIdentityBinding::EntitlementToken(
                    KemEntitlementIdentityBinding {
                        deployment_id: test_deployment_id(1),
                        entitlement_id: pq_entitlement_id,
                    },
                ),
            },
        },
    ))
    .expect_err("ProtocolBytes64 entitlement ID must be refused on BLS12-381");
    let err_receipt_disposition = err_receipt.disposition();
    let recovered_1 = err_receipt
        .into_unconsumed_single_use()
        .expect("must recover issuance_secret")
        .try_into_issuance_secret()
        .expect("must be IssuanceSecret");

    entropy_sub
        .inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
            count: 1,
            fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        })
        .expect("inject fault");
    let err_entropy = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(13),
            input: KemIssueInput {
                parameter_set: setup_a.parameter_set.clone(),
                issuance_secret: recovered_1,
                identity_binding: valid_binding.clone(),
            },
        },
    ))
    .expect_err("entropy fault must fail issue");
    let err_entropy_disposition = err_entropy.disposition();
    let err_entropy_member_kind = err_entropy
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .map(Bb1Bls12_381ArkworksError::kind);
    let recovered_2 = err_entropy
        .into_unconsumed_single_use()
        .expect("must recover issuance_secret after entropy fault")
        .try_into_issuance_secret()
        .expect("must be IssuanceSecret");

    let err_mismatch = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(14),
            input: KemIssueInput {
                parameter_set: setup_b.parameter_set,
                issuance_secret: recovered_2,
                identity_binding: valid_binding.clone(),
            },
        },
    ))
    .expect_err("cross-slot parameter set digest mismatch must fail");
    let err_mismatch_disposition = err_mismatch.disposition();
    let err_mismatch_member_kind = err_mismatch
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .map(Bb1Bls12_381ArkworksError::kind);
    let recovered_3 = err_mismatch
        .into_unconsumed_single_use()
        .expect("must recover issuance_secret after mismatch")
        .try_into_issuance_secret()
        .expect("must be IssuanceSecret");

    let mint_out = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(15),
            input: KemIssueInput {
                parameter_set: setup_a.parameter_set.clone(),
                issuance_secret: recovered_3,
                identity_binding: valid_binding.clone(),
            },
        },
    ))
    .expect("valid mint issue must succeed");
    let repl_out = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Replacement),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(16),
            input: KemIssueInput {
                parameter_set: setup_a.parameter_set,
                issuance_secret: mint_out.retained_issuance_secret,
                identity_binding: valid_binding,
            },
        },
    ))
    .expect("replacement issue using retained secret must succeed");

    // Assert
    assert_eq!(err_receipt_disposition, KemDisposition::ValueRefusal);
    assert_eq!(err_entropy_disposition, KemDisposition::PreEffectFailure);
    assert_eq!(
        err_entropy_member_kind,
        Some(Bb1Bls12_381ArkworksErrorKind::Entropy)
    );
    assert_eq!(err_mismatch_disposition, KemDisposition::ValueRefusal);
    assert_eq!(
        err_mismatch_member_kind,
        Some(Bb1Bls12_381ArkworksErrorKind::CrossSlotBinding)
    );
    assert_eq!(
        mint_out.issuance_secret_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        mint_out.issued_credential.form_descriptor(),
        CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement
    );
    assert_eq!(
        mint_out.reissue_witness.form_descriptor().witness_origin(),
        WitnessOrigin::MintIssuance
    );
    assert_eq!(
        repl_out.issuance_secret_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
} // issue_recovers_unconsumed_issuance_secret_on_refusals_and_succeeds_across_mints

/// Covers: CR-08, CD-08, R09, BRANCH-REISSUE-RECEIPT-ACCEPTANCE-OR-CD08-GRANT-REFUSAL-RECOVERED, BRANCH-REISSUE-DECODE-BIND-OR-ENTROPY-REFUSAL-RECOVERED, BRANCH-REISSUE-INVALID-CREDENTIAL-OR-COMMIT-REFUSAL-RECOVERED, BRANCH-REISSUE-SUCCESS
/// Contract: `reissue` refuses `CD-08` entitlement grants, entropy faults, and cross-entitlement credentials with move recovery, and succeeds for entitlement `Resale` and asset `Grant`.
/// Arrange: healthy concrete with fault-injectable entropy, minted entitlement single-use credential with two bindings, and minted asset single-use credential.
/// Act:     invoke `reissue` for entitlement `Grant`, injected entropy fault, cross-entitlement binding (recovering the credential each time), valid entitlement `Resale`, and valid asset `Grant`.
/// Assert:  refusal dispositions and `PairingVerification` kind match, entitlement `Resale` commits under `OutputEmission` with `TransferReissue` witness, and asset `Grant` commits under `HolderAssistedGrantEmission`.
#[test]
fn reissue_enforces_cd08_entitlement_grant_refusal_cross_entitlement_isolation_and_r09_hops() {
    // Arrange
    let (concrete, entropy_sub) = make_healthy_concrete_and_entropy(202);
    let ent_setup = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(20),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("entitlement setup");
    let binding_1 = KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
        deployment_id: test_deployment_id(10),
        entitlement_id: test_entitlement_id(1),
    });
    let binding_2 = KemIdentityBinding::EntitlementToken(KemEntitlementIdentityBinding {
        deployment_id: test_deployment_id(10),
        entitlement_id: test_entitlement_id(2),
    });
    let issued = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(21),
            input: KemIssueInput {
                parameter_set: ent_setup.parameter_set.clone(),
                issuance_secret: ent_setup.issuance_secret,
                identity_binding: binding_1.clone(),
            },
        },
    ))
    .expect("mint entitlement credential");
    let cred_view = issued
        .issued_credential
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
        })
        .expect("decode issued credential");
    let su_cred =
        SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
            form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Entitlement,
            view: cred_view,
        })
        .expect("single-use credential");
    let asset_setup = poll_ready(concrete.setup(
        KemSetupParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Setup,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: None,
            },
        },
        KemSetupPayload {
            idempotency_key: test_stage_key(26),
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    ))
    .expect("asset setup");
    let asset_binding = KemIdentityBinding::AssetDeployment(KemAssetIdentityBinding {
        deployment_id: test_deployment_id(11),
    });
    let asset_issued = poll_ready(concrete.issue(
        KemIssueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Issue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Mint),
            },
        },
        KemIssuePayload {
            idempotency_key: test_stage_key(27),
            input: KemIssueInput {
                parameter_set: asset_setup.parameter_set.clone(),
                issuance_secret: asset_setup.issuance_secret,
                identity_binding: asset_binding.clone(),
            },
        },
    ))
    .expect("asset issue");
    let asset_su =
        SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
            form_descriptor: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
            view: asset_issued
                .issued_credential
                .decode_receipt(CredentialProductReceiptParams {
                    accepted_form: CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                })
                .expect("decode asset cred"),
        })
        .expect("asset single-use cred");

    // Act
    let err_grant = poll_ready(concrete.reissue(
        KemReissueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            },
        },
        KemReissuePayload {
            idempotency_key: test_stage_key(22),
            input: KemReissueInput {
                parameter_set: ent_setup.parameter_set.clone(),
                source_credential: su_cred,
                identity_binding: binding_1.clone(),
            },
        },
    ))
    .expect_err("CD-08 entitlement grant must be refused");
    let err_grant_disposition = err_grant.disposition();
    let recovered_1 = err_grant
        .into_unconsumed_single_use()
        .expect("must recover credential")
        .try_into_credential()
        .expect("must be Credential");

    entropy_sub
        .inject_fault(EntropySubstituteFaultDirective::FailNextDraws {
            count: 1,
            fault: EntropySubstituteFaultKind::KernelReadInterrupted,
        })
        .expect("inject fault");
    let err_ent = poll_ready(concrete.reissue(
        KemReissueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Resale),
            },
        },
        KemReissuePayload {
            idempotency_key: test_stage_key(23),
            input: KemReissueInput {
                parameter_set: ent_setup.parameter_set.clone(),
                source_credential: recovered_1,
                identity_binding: binding_1.clone(),
            },
        },
    ))
    .expect_err("entropy fault must fail reissue");
    let err_ent_disposition = err_ent.disposition();
    let recovered_2 = err_ent
        .into_unconsumed_single_use()
        .expect("must recover credential after entropy fault")
        .try_into_credential()
        .expect("must be Credential");

    let err_cross = poll_ready(concrete.reissue(
        KemReissueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Resale),
            },
        },
        KemReissuePayload {
            idempotency_key: test_stage_key(24),
            input: KemReissueInput {
                parameter_set: ent_setup.parameter_set.clone(),
                source_credential: recovered_2,
                identity_binding: binding_2,
            },
        },
    ))
    .expect_err("cross-entitlement reissue must fail pairing verification");
    let err_cross_member_kind = err_cross
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .map(Bb1Bls12_381ArkworksError::kind);
    let recovered_3 = err_cross
        .into_unconsumed_single_use()
        .expect("must recover credential after cross-entitlement refusal")
        .try_into_credential()
        .expect("must be Credential");

    let reissued = poll_ready(concrete.reissue(
        KemReissueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Entitlement,
                delivery_purpose: Some(DeliveryPurpose::Resale),
            },
        },
        KemReissuePayload {
            idempotency_key: test_stage_key(25),
            input: KemReissueInput {
                parameter_set: ent_setup.parameter_set,
                source_credential: recovered_3,
                identity_binding: binding_1,
            },
        },
    ))
    .expect("valid entitlement resale reissue must succeed");

    let asset_grant = poll_ready(concrete.reissue(
        KemReissueParams {
            plan_params: KemStagePlanParams {
                operation: KemOperation::Reissue,
                identity_scope: IdentityScope::Asset,
                delivery_purpose: Some(DeliveryPurpose::Grant),
            },
        },
        KemReissuePayload {
            idempotency_key: test_stage_key(28),
            input: KemReissueInput {
                parameter_set: asset_setup.parameter_set,
                source_credential: asset_su,
                identity_binding: asset_binding,
            },
        },
    ))
    .expect("asset grant reissue must succeed");

    // Assert
    assert_eq!(err_grant_disposition, KemDisposition::ValueRefusal);
    assert_eq!(err_ent_disposition, KemDisposition::PreEffectFailure);
    assert_eq!(
        err_cross_member_kind,
        Some(Bb1Bls12_381ArkworksErrorKind::PairingVerification)
    );
    assert_eq!(
        reissued.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        reissued.reissue_witness.form_descriptor().witness_origin(),
        WitnessOrigin::TransferReissue
    );
    assert_eq!(
        asset_grant.source_credential_commit_receipt.commit_mode,
        SingleUseCommitMode::HolderAssistedGrantEmission
    );
} // reissue_enforces_cd08_entitlement_grant_refusal_cross_entitlement_isolation_and_r09_hops
