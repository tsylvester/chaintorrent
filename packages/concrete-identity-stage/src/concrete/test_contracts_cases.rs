//! Shared 11-operation `Fresh`/`ResumeByKey` case and baseline builders for `identity-stage-port/call` producer and consumer contract tests in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use concrete_signature_ml_dsa_87::declaration::{
    MlDsa87Declaration, MlDsa87DeclarationFromSettingsParams,
};
use concrete_signature_ml_dsa_87::settings::{MlDsa87Settings, MlDsa87SettingsParams};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen, SerDes, Signer};
use identity_stage_port::call::IdentityStageContractCase;
use identity_stage_port::declaration::{
    AdmitDevicePlanParams, BindIdentityFreshInput, BindIdentityPlanParams,
    CoordinateQ17gPairingFreshInput, CoordinateQ17gPairingFreshInputConstructorParams,
    CoordinateQ17gPairingPlanParams, DeviceMutationFreshInput, IdentityDevicePermission,
    IdentityDeviceRole, IdentityLocalPurgeTarget, IdentityRecoveryMode, IdentityStageFreshInput,
    IdentityStageInvocationEnvelope, IdentityStageOperationPlanParams, IdentityStagePayload,
    IdentitySubmissionMode, MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInput,
    PurgeRevokedDeviceFreshInputConstructorParams, PurgeRevokedDevicePlanParams,
    Q17gPairingChannelMode, RecoverIdentityFreshInput, RecoverIdentityPlanParams,
    RegisterEnvelopeKeysFreshInput, RegisterEnvelopeKeysPlanParams, RescopeDevicePlanParams,
    RevokeDevicePlanParams, RotateAuthorityFreshInput, RotateAuthorityFreshInputConstructorParams,
    RotateAuthorityPlanParams, RotatePqKeyCommitmentFreshInput, RotatePqKeyCommitmentPlanParams,
    UpgradeCustodyInPlaceFreshInput, UpgradeCustodyInPlaceFreshInputConstructorParams,
    UpgradeCustodyInPlacePlanParams,
};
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
    PopStatementProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_public_key_product,
    build_envelope_secret_key_product, build_pop_statement_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorConstructorParamsOverrides, DidDocumentAnchorFormDescriptor,
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentFormDescriptor,
    InitialPqKeyCommitmentView, KEY_COMMITMENT_DOMAIN_TAG, PqKeyCommitment,
    PqKeyCommitmentConstructorParams, PqKeyCommitmentConstructorParamsOverrides,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
    SignatureSchemeId, build_did_document_anchor, build_handshake_key_commitment,
    build_pq_key_commitment,
};
use tiny_keccak::{CShake, Hasher};

use super::test_env::make_evm_port_params;

pub(super) fn build_signed_pq_rotation_pair() -> (PqKeyCommitment, PqKeyCommitment) {
    let seed = [0x4D_u8; 32_usize];
    let (pk, sk) = ml_dsa_87::KG::keygen_from_seed(&seed);
    let pk_bytes = pk.into_bytes();
    let decl = MlDsa87Declaration::from_settings(MlDsa87DeclarationFromSettingsParams {
        settings: MlDsa87Settings::new(MlDsa87SettingsParams {}),
    });
    let preimage = decl
        .frame_verifying_key_commitment_preimage(&pk_bytes)
        .unwrap_or_else(|_| unreachable!());
    let mut cshake = CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG);
    cshake.update(&preimage);
    let mut prev_commitment = [0_u8; BYTES64_IDENTIFIER_BYTES];
    cshake.finalize(&mut prev_commitment);
    let new_commitment = [0x99_u8; BYTES64_IDENTIFIER_BYTES];
    let explicit_rotation_nonce = 1_u64;

    let mut msg = Vec::with_capacity(
        BYTES64_IDENTIFIER_BYTES
            .saturating_mul(2_usize)
            .saturating_add(8_usize),
    );
    msg.extend_from_slice(&prev_commitment);
    msg.extend_from_slice(&new_commitment);
    msg.extend_from_slice(&explicit_rotation_nonce.to_le_bytes());
    let sig_bytes = sk
        .try_sign_with_seed(
            &[0x5E_u8; 32_usize],
            &msg,
            b"chaintorrent.pq-anchor-rotation.v1",
        )
        .unwrap_or_else(|_| unreachable!());

    let current_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: prev_commitment,
        }),
    })
    .unwrap_or_else(|_| unreachable!());
    let next_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        view: PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            previous_commitment: prev_commitment,
            new_commitment,
            explicit_rotation_nonce,
            authorizing_mldsa87_public_key: pk_bytes.to_vec(),
            mldsa87_self_signature: sig_bytes.to_vec(),
        }),
    })
    .unwrap_or_else(|_| unreachable!());
    (current_pq, next_pq)
}

pub(super) fn key_for(tag: u8) -> ExecutionStageIdempotencyKey {
    build_execution_stage_idempotency_key(ExecutionStageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([tag; STAGE_IDENTITY_DIGEST_BYTE_LENGTH]),
        ..ExecutionStageIdempotencyKeyConstructorParamsOverrides::default()
    })
}

pub(super) fn build_all_eleven_contract_cases(
    key_offset: u8,
) -> (
    Vec<IdentityStageContractCase>,
    Vec<IdentityStageContractCase>,
) {
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let successor = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x77_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let (current_pq, next_pq) = build_signed_pq_rotation_pair();

    let bind_plan = make_evm_port_params(IdentityStageOperationPlanParams::BindIdentity(
        BindIdentityPlanParams {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
            did_anchor_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        },
    ))
    .plan_params;
    let rotate_auth_plan = make_evm_port_params(IdentityStageOperationPlanParams::RotateAuthority(
        RotateAuthorityPlanParams {
            authority_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            successor_pq_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            submission_mode: IdentitySubmissionMode::PaymasterSponsored,
        },
    ))
    .plan_params;

    let fresh_cases = vec![
        IdentityStageContractCase {
            plan_params: bind_plan.clone(),
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(1_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::BindIdentity(BindIdentityFreshInput {
                        principal: principal.clone(),
                        signed_intent: build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ),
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
                )),
            },
        },
        IdentityStageContractCase {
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
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(2_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RegisterEnvelopeKeys(RegisterEnvelopeKeysFreshInput {
                        principal: principal.clone(),
                        signed_intent: build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ),
                        envelope_public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                                ),
                                view: None,
                            },
                        ),
                        pop_statement: build_pop_statement_product(
                            PopStatementProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                                ),
                                view: None,
                            },
                        ),
                        compatibility_statement: build_compatibility_statement_product(
                            CompatibilityStatementConstructorParamsOverrides::default(),
                        ),
                    }),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(
                IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                    RotatePqKeyCommitmentPlanParams {
                        submission_mode: IdentitySubmissionMode::RelayerSubmitted,
                    },
                ),
            )
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(3_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RotatePqKeyCommitment(
                        RotatePqKeyCommitmentFreshInput {
                            principal: principal.clone(),
                            signed_intent: build_signed_intent_product(
                                SignedIntentConstructorParamsOverrides::default(),
                            ),
                            current_pq_key_commitment: current_pq,
                            next_pq_key_commitment: next_pq.clone(),
                        },
                    ),
                )),
            },
        },
        IdentityStageContractCase {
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
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(4_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::CoordinateQ17gPairing(
                        CoordinateQ17gPairingFreshInput::try_new(
                            CoordinateQ17gPairingFreshInputConstructorParams {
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
                                        form_descriptor: Some(
                                            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
                                        ),
                                        view: None,
                                    },
                                ),
                                pairwise_wrap_coins: build_wrap_coins_product(
                                    WrapCoinsProductConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
                                        ),
                                        view: None,
                                    },
                                ),
                                presence_confirmation: build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SingleUseFormDescriptor::PublicUnscoped {
                                                material_kind:
                                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                                declared_byte_length: 32_usize,
                                            },
                                        ),
                                        material: None,
                                    },
                                ),
                            },
                        )
                        .unwrap_or_else(|_| unreachable!()),
                    ),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::AdmitDevice(
                AdmitDevicePlanParams {
                    target_device_role: IdentityDeviceRole::Reader,
                    target_device_scheme: SignatureSchemeId::MlDsa87,
                    granted_permissions: BTreeSet::from([
                        IdentityDevicePermission::GrantAndDelivery,
                    ]),
                    submission_mode: IdentitySubmissionMode::PaymasterSponsored,
                },
            ))
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(5_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::AdmitDevice(DeviceMutationFreshInput {
                        principal: principal.clone(),
                        signed_intent: build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ),
                        device_key_commitment: build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                    }),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::RescopeDevice(
                RescopeDevicePlanParams {
                    target_device_role: IdentityDeviceRole::Reader,
                    target_device_scheme: SignatureSchemeId::MlDsa87,
                    updated_permissions: BTreeSet::from([
                        IdentityDevicePermission::ReadAuthorizationAssertion,
                    ]),
                    submission_mode: IdentitySubmissionMode::SelfFunded,
                },
            ))
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(6_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RescopeDevice(DeviceMutationFreshInput {
                        principal: principal.clone(),
                        signed_intent: build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ),
                        device_key_commitment: build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                    }),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::RevokeDevice(
                RevokeDevicePlanParams {
                    target_device_role: IdentityDeviceRole::Reader,
                    target_device_scheme: SignatureSchemeId::MlDsa87,
                    submission_mode: IdentitySubmissionMode::PaymasterSponsored,
                },
            ))
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(7_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RevokeDevice(DeviceMutationFreshInput {
                        principal: principal.clone(),
                        signed_intent: build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        ),
                        device_key_commitment: build_handshake_key_commitment(
                            HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                    }),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    PurgeRevokedDevicePlanParams {
                        minimum_revocation_tier: SettlementTierIdentifier::Hard,
                        max_view_age_seconds: 300_u32,
                        purge_targets: BTreeSet::from([
                            IdentityLocalPurgeTarget::PersistedEnvelopes,
                            IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
                        ]),
                    },
                ),
            )
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(8_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                        PurgeRevokedDeviceFreshInput::try_new(
                            PurgeRevokedDeviceFreshInputConstructorParams {
                                principal: principal.clone(),
                                device_key_commitment: build_handshake_key_commitment(
                                    HandshakeKeyCommitmentConstructorParamsOverrides::default(),
                                ),
                                revocation_tier: SettlementTierIdentifier::Hard,
                                revocation_view_age_seconds: 30_u32,
                            },
                        )
                        .unwrap_or_else(|_| unreachable!()),
                    ),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(
                IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                    UpgradeCustodyInPlacePlanParams {
                        target_adapter_version: MIN_CUSTODY_ADAPTER_VERSION.saturating_add(1_u32),
                        recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                        protected_secret_kinds: BTreeSet::from([
                            SecretMaterialKind::IdentitySigningKey,
                        ]),
                    },
                ),
            )
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(9_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::UpgradeCustodyInPlace(
                        UpgradeCustodyInPlaceFreshInput::try_new(
                            UpgradeCustodyInPlaceFreshInputConstructorParams {
                                principal: principal.clone(),
                                previous_adapter_version: MIN_CUSTODY_ADAPTER_VERSION,
                                wrapping_key_id: [0x41_u8; BYTES64_IDENTIFIER_BYTES],
                                derivation_params_digest: [0x42_u8; BYTES64_IDENTIFIER_BYTES],
                                custody_secret: build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::IdentitySigningKey {
                                                declared_byte_length: 32_usize,
                                            },
                                        ),
                                        secret_bytes: None,
                                    },
                                ),
                            },
                        )
                        .unwrap_or_else(|_| unreachable!()),
                    ),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: make_evm_port_params(IdentityStageOperationPlanParams::RecoverIdentity(
                RecoverIdentityPlanParams {
                    recovery_mode: IdentityRecoveryMode::PreservePrincipalFromRootSeed,
                    recipient_envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                },
            ))
            .plan_params,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(10_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RecoverIdentity(RecoverIdentityFreshInput {
                        principal: principal.clone(),
                        pq_key_commitment: build_pq_key_commitment(
                            PqKeyCommitmentConstructorParamsOverrides::default(),
                        ),
                        recipient_envelope_public_key: build_envelope_public_key_product(
                            EnvelopePublicKeyProductConstructorParamsOverrides {
                                form_descriptor: Some(
                                    EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                                ),
                                view: None,
                            },
                        ),
                    }),
                )),
            },
        },
        IdentityStageContractCase {
            plan_params: rotate_auth_plan.clone(),
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(11_u8)),
                envelope: IdentityStageInvocationEnvelope::Fresh(Box::new(
                    IdentityStageFreshInput::RotateAuthority(
                        RotateAuthorityFreshInput::try_new(
                            RotateAuthorityFreshInputConstructorParams {
                                current_authority: principal,
                                successor_authority: successor,
                                signed_intent: build_signed_intent_product(
                                    SignedIntentConstructorParamsOverrides::default(),
                                ),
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
                            },
                        )
                        .unwrap_or_else(|_| unreachable!()),
                    ),
                )),
            },
        },
    ];

    let resume_cases = vec![
        IdentityStageContractCase {
            plan_params: bind_plan,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(1_u8)),
                envelope: IdentityStageInvocationEnvelope::ResumeByKey,
            },
        },
        IdentityStageContractCase {
            plan_params: rotate_auth_plan,
            payload: IdentityStagePayload {
                idempotency_key: key_for(key_offset.saturating_add(11_u8)),
                envelope: IdentityStageInvocationEnvelope::ResumeByKey,
            },
        },
    ];
    (fresh_cases, resume_cases)
}
