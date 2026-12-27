//! Producer and consumer contract conformance tests running `run_identity_stage_producer_contract` and `run_identity_stage_consumer_contract` from `identity-stage-port/call` against [`AccountLifecycleStage`].

use std::collections::BTreeMap;
use std::sync::Arc;

use identity_stage_port::call::{
    IdentityStageBindBaseline, IdentityStageCallDeps, IdentityStageConsumerBaselines,
    IdentityStageConsumerContractParams, IdentityStageConsumerContractPayload,
    IdentityStageContractDeps, IdentityStagePairingBaseline, IdentityStageProducerContractParams,
    IdentityStageProducerContractPayload, IdentityStageRegisterEnvelopeBaseline,
    IdentityStageRotateAuthorityBaseline, run_identity_stage_consumer_contract,
    run_identity_stage_producer_contract,
};
use identity_stage_port::declaration::{
    BindIdentityPlanParams, CoordinateQ17gPairingPlanParams, IdentityDeviceRole,
    IdentityStageIdentifier, IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentitySubmissionMode, Q17gPairingChannelMode, RegisterEnvelopeKeysPlanParams,
    RotateAuthorityPlanParams,
};
use identity_stage_port::port::IIdentityStagePort;
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, DeploymentAuthorityPosture,
    build_compatibility_statement_product,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    SettlementTierIdentifier, build_compatibility_suite_id, build_deployment_id,
    build_evm_bytes20_principal_view, build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, PopStatementFormDescriptor,
    PopStatementProductConstructorParamsOverrides, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    ML_DSA_87_PUBLIC_KEY_BYTES, ML_DSA_87_SIGNATURE_BYTES, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
    SignatureSchemeId, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};

use crate::declaration::account_lifecycle_member_declaration;
use crate::settings::{
    IdentityStageSettingsConstructorParamsOverrides, IdentityStageSettingsOverrides,
    build_identity_stage_settings,
};

use super::test_contracts_cases::{build_all_eleven_contract_cases, key_for};
use super::test_env::{block_on_ready, build_real_stage_deps, make_evm_port_params};
use super::{
    AccountLifecycleConstructorParamsOverrides, AccountLifecycleDepsOverrides,
    build_account_lifecycle_stage,
};

fn build_consumer_baselines() -> IdentityStageConsumerBaselines {
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let successor = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let next_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: [0x21_u8; BYTES64_IDENTIFIER_BYTES],
            new_commitment: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            explicit_rotation_nonce: 1_u64,
            authorizing_mldsa87_public_key: vec![0x31_u8; ML_DSA_87_PUBLIC_KEY_BYTES],
            mldsa87_self_signature: vec![0x52_u8; ML_DSA_87_SIGNATURE_BYTES],
        }),
    })
    .unwrap_or_else(|_| unreachable!());

    IdentityStageConsumerBaselines {
        bind_identity: Some(IdentityStageBindBaseline {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::BindIdentity(
                BindIdentityPlanParams {
                    handshake_form:
                        HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                    did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                    submission_mode: IdentitySubmissionMode::PaymasterSponsored,
                },
            ))
            .plan_params,
            idempotency_key: key_for(0xA1_u8),
            principal: principal.clone(),
            handshake_key_commitment: build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            ),
            pq_key_commitment: build_pq_key_commitment(
                PqKeyCommitmentConstructorParamsOverrides::default(),
            ),
            did_document_anchor: build_did_document_anchor(
                DidDocumentAnchorConstructorParamsOverrides::default(),
            ),
        }),
        register_envelope_keys: Some(IdentityStageRegisterEnvelopeBaseline {
            plan_params: make_evm_port_params(
                IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                    RegisterEnvelopeKeysPlanParams {
                        envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        credential_form: CredentialForm::C12MpCat5Asset,
                        submission_mode: IdentitySubmissionMode::PaymasterSponsored,
                    },
                ),
            )
            .plan_params,
            idempotency_key: key_for(0xA2_u8),
            principal: principal.clone(),
            envelope_public_key: build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                    view: None,
                },
            ),
            pop_statement: build_pop_statement_product(
                PopStatementProductConstructorParamsOverrides {
                    form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                    view: None,
                },
            ),
            compatibility_statement: build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides::default(),
            ),
        }),
        coordinate_q17g_pairing: Some(IdentityStagePairingBaseline {
            plan_params: make_evm_port_params(
                IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                    CoordinateQ17gPairingPlanParams {
                        channel_mode: Q17gPairingChannelMode::QrCommitment512,
                        pairwise_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
                        recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        target_device_role: IdentityDeviceRole::Reader,
                    },
                ),
            )
            .plan_params,
            idempotency_key: key_for(0xA3_u8),
            principal: principal.clone(),
            pairwise_public_key: build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    ),
                    view: None,
                },
            ),
            pairwise_pop: build_pop_statement_product(
                PopStatementProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                    ),
                    view: None,
                },
            ),
            recipient_envelope_secret: build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                    view: None,
                },
            ),
        }),
        rotate_authority: Some(IdentityStageRotateAuthorityBaseline {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::RotateAuthority(
                RotateAuthorityPlanParams {
                    authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                    successor_pq_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    submission_mode: IdentitySubmissionMode::PaymasterSponsored,
                },
            ))
            .plan_params,
            idempotency_key: key_for(0xA4_u8),
            current_authority: principal,
            successor_authority: successor,
            successor_pq_key_commitment: next_pq,
            preserved_parameter_set: build_parameter_set_digest(
                ParameterSetDigestConstructorParamsOverrides::default(),
            ),
            preserved_suite: build_compatibility_suite_id(
                CompatibilitySuiteIdConstructorParamsOverrides::default(),
            ),
            preserved_deployment: build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ),
        }),
    }
}

/// Covers: `IW-01@v3`, `IW-02@v3`, `IW-03@v3`, `IW-04@v3`, `IW-05@v3`, `IW-06@v3`, `IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`, `XA-04`
/// Contract: `AccountLifecycleStage` passes `run_identity_stage_producer_contract` from `identity-stage-port/call` across all 11 accepted operations and key-only resume cases.
/// Arrange: an `AccountLifecycleStage` registered in `IdentityStageCallDeps` under `AccountLifecycle`, its static `account_lifecycle_member_declaration()`, and 11 `Fresh` + 2 `ResumeByKey` contract cases.
/// Act: execute `run_identity_stage_producer_contract`.
/// Assert: resolves to `Ok(summary)` with `fresh_cases_verified == 11`, `resume_cases_verified == 2`, and all 11 `IdentityStageOperationKind` variants verified.
#[test]
fn account_lifecycle_stage_passes_producer_contract_runner() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let mut members: BTreeMap<IdentityStageIdentifier, Arc<dyn IIdentityStagePort>> =
        BTreeMap::new();
    let _ = members.insert(IdentityStageIdentifier::AccountLifecycle, Arc::new(stage));
    let call_deps = IdentityStageCallDeps { members };
    let declaration = account_lifecycle_member_declaration().unwrap_or_else(|_| unreachable!());
    let contract_deps = IdentityStageContractDeps {
        call_deps: &call_deps,
        declaration: &declaration,
    };
    let (fresh_cases, resume_cases) = build_all_eleven_contract_cases(0x10_u8);

    // Act
    let summary = block_on_ready(run_identity_stage_producer_contract(
        &contract_deps,
        IdentityStageProducerContractParams {
            identifier: IdentityStageIdentifier::AccountLifecycle,
        },
        IdentityStageProducerContractPayload {
            fresh_cases,
            resume_cases,
        },
    ))
    .unwrap_or_else(|err| panic!("producer contract failed: {err}"));

    // Assert
    assert_eq!(summary.fresh_cases_verified, 11_usize);
    assert_eq!(summary.resume_cases_verified, 2_usize);
    assert_eq!(
        summary.verified_operations.len(),
        IdentityStageOperationKind::ALL.len()
    );
} // account_lifecycle_stage_passes_producer_contract_runner

/// Covers: `IW-01@v3`, `IW-02@v3`, `IW-03@v3`, `IW-04@v3`, `IW-05@v3`, `IW-06@v3`, `IW-07@v3`, `EC-04@v3`, `LC-13@v3`, `X33@v3`, `XA-03@v4`, `XA-04`
/// Contract: `AccountLifecycleStage` passes `run_identity_stage_consumer_contract` from `identity-stage-port/call` across accepted cases, unaccepted closed-set variants, declared boundary checks, seeded malformed-encoding probes, and constant-time single-use move recovery.
/// Arrange: an `AccountLifecycleStage` configured with full declared settings ceilings, registered in `IdentityStageCallDeps` under `AccountLifecycle`, 11 accepted `Fresh` cases, 2 `ResumeByKey` cases, and all 4 consumer baselines.
/// Act: execute `run_identity_stage_consumer_contract` with `malformed_samples_per_slot = 2`.
/// Assert: resolves to `Ok(summary)` with `accepted_cases_verified == 11`, `resume_cases_verified == 2`, and positive counts for unaccepted refusals, bound checks, malformed refusals, and single-use recoveries.
#[test]
fn account_lifecycle_stage_passes_consumer_contract_runner() {
    // Arrange
    let stage = build_account_lifecycle_stage(AccountLifecycleConstructorParamsOverrides {
        settings: Some(build_identity_stage_settings(
            IdentityStageSettingsOverrides {
                params: IdentityStageSettingsConstructorParamsOverrides {
                    max_revocation_view_age_seconds: Some(
                        identity_stage_port::declaration::MAX_REVOCATION_VIEW_AGE_SECONDS,
                    ),
                    minimum_revocation_tier: Some(SettlementTierIdentifier::Soft),
                    ..IdentityStageSettingsConstructorParamsOverrides::default()
                },
            },
        )),
        deps: Some(build_real_stage_deps(
            AccountLifecycleDepsOverrides::default(),
        )),
        ..AccountLifecycleConstructorParamsOverrides::default()
    });
    let mut members: BTreeMap<IdentityStageIdentifier, Arc<dyn IIdentityStagePort>> =
        BTreeMap::new();
    let _ = members.insert(IdentityStageIdentifier::AccountLifecycle, Arc::new(stage));
    let call_deps = IdentityStageCallDeps { members };
    let declaration = account_lifecycle_member_declaration().unwrap_or_else(|_| unreachable!());
    let contract_deps = IdentityStageContractDeps {
        call_deps: &call_deps,
        declaration: &declaration,
    };
    let (accepted_cases, accepted_resume_cases) = build_all_eleven_contract_cases(0x30_u8);
    let baselines = build_consumer_baselines();

    // Act
    let summary = block_on_ready(run_identity_stage_consumer_contract(
        &contract_deps,
        IdentityStageConsumerContractParams {
            identifier: IdentityStageIdentifier::AccountLifecycle,
            seed: 0x4944_5354_4147_4531_u64,
            malformed_samples_per_slot: 2_u16,
        },
        IdentityStageConsumerContractPayload {
            accepted_cases,
            accepted_resume_cases,
            baselines,
        },
    ))
    .unwrap_or_else(|err| panic!("consumer contract failed: {err}"));

    // Assert
    assert_eq!(summary.accepted_cases_verified, 11_usize);
    assert_eq!(summary.resume_cases_verified, 2_usize);
    assert!(summary.unaccepted_variants_refused > 0_usize);
    assert!(summary.bound_checks_verified > 0_usize);
    assert!(summary.malformed_samples_refused > 0_usize);
    assert!(summary.single_use_recoveries_verified > 0_usize);
} // account_lifecycle_stage_passes_consumer_contract_runner
