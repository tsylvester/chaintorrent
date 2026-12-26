//! Full lifecycle tests for Category 5 `CauchySchwarz` (`E93`) and `PlantedBezoutNtt` (`E94`) profiles on [`super::C12MpCat5Kem`].

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use kem_port::port::{
    IKemPort, KemAssetIdentityBindingOverrides, KemDecapsulateInput, KemDecapsulateParams,
    KemDecapsulateParamsOverrides, KemDecapsulatePayload, KemEncapsulateCoinSource,
    KemEncapsulateInput, KemEncapsulateOutput, KemEncapsulateParams, KemEncapsulateParamsOverrides,
    KemEncapsulatePayload, KemIdentityBinding, KemIssueInput, KemIssueParams,
    KemIssueParamsOverrides, KemIssuePayload, KemReissueInput, KemReissueParams,
    KemReissueParamsOverrides, KemReissuePayload, KemSetupInput, KemSetupParams,
    KemSetupParamsOverrides, KemSetupPayload, KemSetupSeedSource, build_kem_asset_identity_binding,
    build_kem_decapsulate_params, build_kem_encapsulate_params, build_kem_issue_params,
    build_kem_reissue_params, build_kem_setup_params,
};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUseEncapsulatedKeyProductReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use subtle::ConstantTimeEq;

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{
    C12MpCat5Kem, C12MpCat5KemConstructorParamsOverrides, C12MpCat5ParameterProfile,
    build_c12_mp_cat5_kem,
};

struct ProfileLifecycleOutcome {
    encapsulated: KemEncapsulateOutput,
    decapsulated_issued: SingleUseEncapsulatedKeyProduct,
    decapsulated_reissued: SingleUseEncapsulatedKeyProduct,
}

struct ProfileLifecycleInputs<'a> {
    kem: &'a C12MpCat5Kem,
    key: StageIdempotencyKey,
    deployment_id: DeploymentId,
    binding: KemIdentityBinding,
    setup_params: KemSetupParams,
    issue_params: KemIssueParams,
    reissue_params: KemReissueParams,
    encaps_params: KemEncapsulateParams,
    decaps_params: KemDecapsulateParams,
}

fn run_profile_lifecycle(inputs: ProfileLifecycleInputs<'_>) -> ProfileLifecycleOutcome {
    let setup_out = poll_ready(pin!(inputs.kem.setup(
        inputs.setup_params,
        KemSetupPayload {
            idempotency_key: inputs.key,
            input: KemSetupInput {
                seed_source: KemSetupSeedSource::FreshEntropy,
            },
        },
    )))
    .expect("profile setup must succeed");
    let issue_out = poll_ready(pin!(inputs.kem.issue(
        inputs.issue_params,
        KemIssuePayload {
            idempotency_key: inputs.key,
            input: KemIssueInput {
                parameter_set: setup_out.parameter_set.clone(),
                issuance_secret: setup_out.issuance_secret,
                identity_binding: inputs.binding.clone(),
            },
        },
    )))
    .expect("profile issue must succeed");
    let su_cred = issue_out
        .issued_credential
        .clone()
        .into_single_use()
        .expect("issued credential converts to SingleUseCredentialProduct");
    let reissue_out = poll_ready(pin!(inputs.kem.reissue(
        inputs.reissue_params,
        KemReissuePayload {
            idempotency_key: inputs.key,
            input: KemReissueInput {
                parameter_set: setup_out.parameter_set.clone(),
                source_credential: su_cred,
                identity_binding: inputs.binding.clone(),
            },
        },
    )))
    .expect("profile reissue must succeed");
    let encapsulated = poll_ready(pin!(inputs.kem.encapsulate(
        inputs.encaps_params,
        KemEncapsulatePayload {
            idempotency_key: inputs.key,
            input: KemEncapsulateInput {
                parameter_set: setup_out.parameter_set.clone(),
                deployment_id: inputs.deployment_id,
                coin_source: KemEncapsulateCoinSource::FreshEntropy,
            },
        },
    )))
    .expect("profile encapsulate must succeed");
    let decapsulated_issued = poll_ready(pin!(inputs.kem.decapsulate(
        inputs.decaps_params,
        KemDecapsulatePayload {
            idempotency_key: inputs.key,
            input: KemDecapsulateInput {
                parameter_set: setup_out.parameter_set.clone(),
                credential: issue_out.issued_credential,
                capsule: encapsulated.capsule.clone(),
                identity_binding: inputs.binding.clone(),
            },
        },
    )))
    .expect("profile decapsulate must succeed for issued credential")
    .encapsulated_key;
    let decapsulated_reissued = poll_ready(pin!(inputs.kem.decapsulate(
        inputs.decaps_params,
        KemDecapsulatePayload {
            idempotency_key: inputs.key,
            input: KemDecapsulateInput {
                parameter_set: setup_out.parameter_set,
                credential: reissue_out.reissued_credential,
                capsule: encapsulated.capsule.clone(),
                identity_binding: inputs.binding,
            },
        },
    )))
    .expect("profile decapsulate must succeed for reissued credential")
    .encapsulated_key;

    ProfileLifecycleOutcome {
        encapsulated,
        decapsulated_issued,
        decapsulated_reissued,
    }
}

/// Covers: CD-08, CR-08@v3, E93, R01, R09, BRANCH-SETUP-SUCCESS@v3, BRANCH-ISSUE-SUCCESS-COMMITTED@v2, BRANCH-REISSUE-SUCCESS-COMMITTED@v2, BRANCH-ENCAPSULATE-SUCCESS@v2, BRANCH-DECAPSULATE-SUCCESS@v2
/// Contract: Category 5 CauchySchwarz (E93 zero-error) profile completes the full setup -> issue -> reissue -> encapsulate -> decapsulate lifecycle with exact 64-byte shared-key agreement across issued and reissued credentials.
/// Arrange: real C12MpCat5Kem configured with C12MpCat5ParameterProfile::CauchySchwarz alongside built stage key, DeploymentId, AssetDeployment binding, and per-operation stage parameters.
/// Act: run setup, Mint issue, Resale reissue, FreshEntropy encapsulate, and decapsulate for issued and reissued credentials.
/// Assert: both holders recover the identical 64-byte encapsulated key emitted by encapsulate.
#[test]
fn cauchy_schwarz_cat5_profile_completes_full_lifecycle() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            parameter_profile: Some(C12MpCat5ParameterProfile::CauchySchwarz),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let binding = KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides {
            deployment_id: Some(deployment_id.clone()),
        },
    ));

    // Act
    let outcome = run_profile_lifecycle(ProfileLifecycleInputs {
        kem: &kem,
        key,
        deployment_id,
        binding,
        setup_params: build_kem_setup_params(KemSetupParamsOverrides::default()),
        issue_params: build_kem_issue_params(KemIssueParamsOverrides::default()),
        reissue_params: build_kem_reissue_params(KemReissueParamsOverrides::default()),
        encaps_params: build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default()),
        decaps_params: build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default()),
    });

    // Assert
    let enc_key_view = outcome
        .encapsulated
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("encapsulated key decodes");
    for dec_key in [outcome.decapsulated_issued, outcome.decapsulated_reissued] {
        let dec_key_view = dec_key
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            })
            .expect("decapsulated key decodes");
        assert!(bool::from(
            enc_key_view.key_material.ct_eq(&dec_key_view.key_material)
        ));
    }
} // cauchy_schwarz_cat5_profile_completes_full_lifecycle

/// Covers: CD-08, CR-08@v3, E94, R01, R09, BRANCH-SETUP-SUCCESS@v3, BRANCH-ISSUE-SUCCESS-COMMITTED@v2, BRANCH-REISSUE-SUCCESS-COMMITTED@v2, BRANCH-ENCAPSULATE-SUCCESS@v2, BRANCH-DECAPSULATE-SUCCESS@v2
/// Contract: Category 5 PlantedBezoutNtt (E94 NTT-native CBD_2 + DLP14) profile completes the full setup -> issue -> reissue -> encapsulate -> decapsulate lifecycle with exact 64-byte shared-key agreement across issued and reissued credentials.
/// Arrange: real C12MpCat5Kem configured with C12MpCat5ParameterProfile::PlantedBezoutNtt alongside built stage key, DeploymentId, AssetDeployment binding, and per-operation stage parameters.
/// Act: run setup, Mint issue, Resale reissue, FreshEntropy encapsulate, and decapsulate for issued and reissued credentials.
/// Assert: both holders recover the identical 64-byte encapsulated key emitted by encapsulate.
#[test]
fn planted_bezout_ntt_cat5_profile_completes_full_lifecycle() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            parameter_profile: Some(C12MpCat5ParameterProfile::PlantedBezoutNtt),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let binding = KemIdentityBinding::AssetDeployment(build_kem_asset_identity_binding(
        KemAssetIdentityBindingOverrides {
            deployment_id: Some(deployment_id.clone()),
        },
    ));

    // Act
    let outcome = run_profile_lifecycle(ProfileLifecycleInputs {
        kem: &kem,
        key,
        deployment_id,
        binding,
        setup_params: build_kem_setup_params(KemSetupParamsOverrides::default()),
        issue_params: build_kem_issue_params(KemIssueParamsOverrides::default()),
        reissue_params: build_kem_reissue_params(KemReissueParamsOverrides::default()),
        encaps_params: build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default()),
        decaps_params: build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default()),
    });

    // Assert
    let enc_key_view = outcome
        .encapsulated
        .encapsulated_key
        .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
            accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
        })
        .expect("encapsulated key decodes");
    for dec_key in [outcome.decapsulated_issued, outcome.decapsulated_reissued] {
        let dec_key_view = dec_key
            .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
            })
            .expect("decapsulated key decodes");
        assert!(bool::from(
            enc_key_view.key_material.ct_eq(&dec_key_view.key_material)
        ));
    }
} // planted_bezout_ntt_cat5_profile_completes_full_lifecycle
