//! Unit tests for cross-cutting [`IdentityStagePlanParameters`] validation invariants and valid projections in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, SignedIntentFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::interface::{
    IdentityDeviceRole, IdentityRecoveryMode, IdentitySigningOrigin, IdentityStageDeclarationError,
    IdentityStageOperationKind, IdentityStageOperationPlanParams, IdentityStagePlanParameters,
};
use super::mock::{
    AdmitDevicePlanParamsOverrides, BindIdentityPlanParamsOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, PurgeRevokedDevicePlanParamsOverrides,
    RecoverIdentityPlanParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RotatePqKeyCommitmentPlanParamsOverrides, build_admit_device_plan_params,
    build_bind_identity_plan_params, build_identity_stage_plan_parameters_constructor_params,
    build_purge_revoked_device_plan_params, build_recover_identity_plan_params,
    build_register_envelope_keys_plan_params, build_rotate_pq_key_commitment_plan_params,
};

/// Covers: IW-01, IW-02, IW-03, IW-05, IW-07, LC-13, X33, BRANCH-PLAN-PARAMS-CAIP2-NAMESPACE-MISMATCH, BRANCH-PLAN-PARAMS-SIGNING-ORIGIN-INTENT-DISALLOWED, BRANCH-PLAN-PARAMS-EMPTY-CUSTODY-CAPABILITIES, BRANCH-PLAN-PARAMS-ROOT-ROLE-REQUIRED, BRANCH-PLAN-PARAMS-BIND-HANDSHAKE-FORM-DISALLOWED, BRANCH-PLAN-PARAMS-REGISTER-ENVELOPE-INVALID
/// Contract: IdentityStagePlanParameters::try_new refuses cross-namespace CAIP-2 IDs, EIP-1193 on ChainPq intents, empty custody capabilities, Reader on root-only operations and root recovery modes, disallowed bind handshake forms, and incompatible envelope/credential/chain-form triples.
/// Arrange: invalid plan-parameter cases for each cross-cutting and bind/register invariant.
/// Act: invoke IdentityStagePlanParameters::try_new on each case.
/// Assert: each case returns the exact expected IdentityStageDeclarationError variant.
#[test]
fn plan_parameters_refuse_chain_origin_role_bind_and_register_violations() {
    // Arrange
    let pq_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let evm_chain_id = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let evm_with_pq_caip2 = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            caip2_chain_id: Some(pq_chain_id.clone()),
            ..Default::default()
        },
    );
    let pq_with_evm_caip2 = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(evm_chain_id),
            ..Default::default()
        },
    );
    let eip1193_on_pq = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(pq_chain_id.clone()),
            signing_origin: Some(IdentitySigningOrigin::ExternalWalletEip1193),
            ..Default::default()
        },
    );
    let empty_caps = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            required_custody_capabilities: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let reader_on_bind = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            acting_device_role: Some(IdentityDeviceRole::Reader),
            ..Default::default()
        },
    );
    let reader_on_root_recovery = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            acting_device_role: Some(IdentityDeviceRole::Reader),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides {
                    recovery_mode: Some(IdentityRecoveryMode::PreservePrincipalFromRootSeed),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let any_scheme_bind = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::BindIdentity(
                build_bind_identity_plan_params(BindIdentityPlanParamsOverrides {
                    handshake_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let launch_bind_on_pq = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(pq_chain_id.clone()),
            operation_params: Some(IdentityStageOperationPlanParams::BindIdentity(
                build_bind_identity_plan_params(BindIdentityPlanParamsOverrides {
                    handshake_form: Some(
                        HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                    ),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let pairwise_on_register = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(RegisterEnvelopeKeysPlanParamsOverrides {
                    envelope_algebra: Some(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let mismatched_cred = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(RegisterEnvelopeKeysPlanParamsOverrides {
                    envelope_algebra: Some(EnvelopeAlgebraIdentifier::ModuleLweCat5),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let classical_on_pq = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(pq_chain_id),
            operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                build_register_envelope_keys_plan_params(RegisterEnvelopeKeysPlanParamsOverrides {
                    envelope_algebra: Some(EnvelopeAlgebraIdentifier::ElGamalBls12_381),
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );

    // Act
    let res_evm_with_pq = IdentityStagePlanParameters::try_new(evm_with_pq_caip2);
    let res_pq_with_evm = IdentityStagePlanParameters::try_new(pq_with_evm_caip2);
    let res_eip1193_on_pq = IdentityStagePlanParameters::try_new(eip1193_on_pq);
    let res_empty_caps = IdentityStagePlanParameters::try_new(empty_caps);
    let res_reader_on_bind = IdentityStagePlanParameters::try_new(reader_on_bind);
    let res_reader_on_root_recovery = IdentityStagePlanParameters::try_new(reader_on_root_recovery);
    let res_any_scheme_bind = IdentityStagePlanParameters::try_new(any_scheme_bind);
    let res_launch_bind_on_pq = IdentityStagePlanParameters::try_new(launch_bind_on_pq);
    let res_pairwise_on_register = IdentityStagePlanParameters::try_new(pairwise_on_register);
    let res_mismatched_cred = IdentityStagePlanParameters::try_new(mismatched_cred);
    let res_classical_on_pq = IdentityStagePlanParameters::try_new(classical_on_pq);

    // Assert
    assert_eq!(
        res_evm_with_pq,
        Err(
            IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                actual_namespace: Caip2ChainNamespace::ChainPq,
            }
        )
    );
    assert_eq!(
        res_pq_with_evm,
        Err(
            IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                actual_namespace: Caip2ChainNamespace::Eip155,
            }
        )
    );
    assert_eq!(
        res_eip1193_on_pq,
        Err(
            IdentityStageDeclarationError::SigningOriginDisallowsIntentForm {
                signing_origin: IdentitySigningOrigin::ExternalWalletEip1193,
                intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            }
        )
    );
    assert_eq!(
        res_empty_caps,
        Err(IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities)
    );
    assert_eq!(
        res_reader_on_bind,
        Err(IdentityStageDeclarationError::RootDeviceRoleRequired {
            operation: IdentityStageOperationKind::BindIdentity,
        })
    );
    assert_eq!(
        res_reader_on_root_recovery,
        Err(IdentityStageDeclarationError::RootDeviceRoleRequired {
            operation: IdentityStageOperationKind::RecoverIdentity,
        })
    );
    assert_eq!(
        res_any_scheme_bind,
        Err(
            IdentityStageDeclarationError::HandshakeFormDisallowedForBinding {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            }
        )
    );
    assert_eq!(
        res_launch_bind_on_pq,
        Err(
            IdentityStageDeclarationError::HandshakeFormDisallowedForBinding {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            }
        )
    );
    assert_eq!(
        res_pairwise_on_register,
        Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        res_mismatched_cred,
        Err(
            IdentityStageDeclarationError::IncompatibleCredentialFormForEnvelopeAlgebra {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                credential_form: CredentialForm::BonehBoyenBls12_381Asset,
            }
        )
    );
    assert_eq!(
        res_classical_on_pq,
        Err(
            IdentityStageDeclarationError::CapabilityChoiceDisallowedForChainForms {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                capability_choice: AlgebraicCapabilityChoice::Bls12_381,
            }
        )
    );
} // plan_parameters_refuse_chain_origin_role_bind_and_register_violations

/// Covers: IW-01, IW-05, IW-06, IW-07, EC-04, LC-13, X33, BRANCH-PLAN-PARAMS-VALID-AND-PROJECTIONS
/// Contract: Valid IdentityStagePlanParameters admit EVM Secp256k1 devices, Reader purge/chain-history recovery, and ChainPq rotations, projecting exact operation_kind, expected_principal_form, expected_signed_intent_form, and expected_replay_keying_mode.
/// Arrange: valid constructor parameters for Evm AdmitDevice (Secp256k1), ChainPq RotatePqKeyCommitment, and Reader PurgeRevokedDeviceLocalState / ChainHistoryEnvelopeRecovery.
/// Act: construct each via IdentityStagePlanParameters::try_new and query getters and projections.
/// Assert: exact principal, signed-intent, and replay-keying projections (RotationCounter on RotatePqKeyCommitment, IntentCounter on other intent operations, None on local operations).
#[test]
fn valid_plan_parameters_project_exact_principal_intent_and_replay_modes() {
    // Arrange
    let evm_admit_params = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::Evm),
            operation_params: Some(IdentityStageOperationPlanParams::AdmitDevice(
                build_admit_device_plan_params(AdmitDevicePlanParamsOverrides {
                    target_device_scheme: Some(SignatureSchemeId::Secp256k1),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );
    let pq_rotate_params = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            signing_origin: Some(IdentitySigningOrigin::ExternalWalletWalletConnect),
            admit_crash_repetition: Some(true),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(
                    RotatePqKeyCommitmentPlanParamsOverrides::default(),
                ),
            )),
            ..Default::default()
        },
    );
    let reader_purge_params = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            acting_device_role: Some(IdentityDeviceRole::Reader),
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(
                        PurgeRevokedDevicePlanParamsOverrides::default(),
                    ),
                ),
            ),
            ..Default::default()
        },
    );
    let reader_recover_params = build_identity_stage_plan_parameters_constructor_params(
        IdentityStagePlanParametersConstructorParamsOverrides {
            acting_device_role: Some(IdentityDeviceRole::Reader),
            operation_params: Some(IdentityStageOperationPlanParams::RecoverIdentity(
                build_recover_identity_plan_params(RecoverIdentityPlanParamsOverrides {
                    recovery_mode: Some(IdentityRecoveryMode::ChainHistoryEnvelopeRecovery),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        },
    );

    // Act
    let evm_admit = IdentityStagePlanParameters::try_new(evm_admit_params)
        .expect("valid EVM Secp256k1 device admission succeeds");
    let pq_rotate = IdentityStagePlanParameters::try_new(pq_rotate_params)
        .expect("valid ChainPq rotation succeeds");
    let reader_purge = IdentityStagePlanParameters::try_new(reader_purge_params)
        .expect("valid Reader purge succeeds");
    let reader_recover = IdentityStagePlanParameters::try_new(reader_recover_params)
        .expect("valid Reader chain-history recovery succeeds");

    // Assert
    assert_eq!(evm_admit.chain_forms(), SuiteChainFormsIdentifier::Evm);
    assert_eq!(
        evm_admit.caip2_chain_id().namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        evm_admit.signing_origin(),
        IdentitySigningOrigin::LocalCustodyKey
    );
    assert_eq!(evm_admit.acting_device_role(), IdentityDeviceRole::Root);
    assert!(!evm_admit.required_custody_capabilities().is_empty());
    assert!(!evm_admit.admit_crash_repetition());
    assert_eq!(
        evm_admit.operation_kind(),
        IdentityStageOperationKind::AdmitDevice
    );
    assert_eq!(
        evm_admit.expected_principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        evm_admit.expected_signed_intent_form(),
        Some(SignedIntentFormDescriptor::EvmEip712)
    );
    assert_eq!(
        evm_admit.expected_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::IntentCounter)
    );

    assert_eq!(pq_rotate.chain_forms(), SuiteChainFormsIdentifier::ChainPq);
    assert!(pq_rotate.admit_crash_repetition());
    assert_eq!(
        pq_rotate.operation_kind(),
        IdentityStageOperationKind::RotatePqKeyCommitment
    );
    assert_eq!(
        pq_rotate.expected_principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        pq_rotate.expected_signed_intent_form(),
        Some(SignedIntentFormDescriptor::PqNativeMlDsa87)
    );
    assert_eq!(
        pq_rotate.expected_replay_keying_mode(),
        Some(ReplayKeyingModeIdentifier::RotationCounter)
    );
    assert!(matches!(
        pq_rotate.operation_params(),
        IdentityStageOperationPlanParams::RotatePqKeyCommitment(_)
    ));

    assert_eq!(
        reader_purge.operation_kind(),
        IdentityStageOperationKind::PurgeRevokedDeviceLocalState
    );
    assert_eq!(reader_purge.expected_signed_intent_form(), None);
    assert_eq!(reader_purge.expected_replay_keying_mode(), None);

    assert_eq!(
        reader_recover.operation_kind(),
        IdentityStageOperationKind::RecoverIdentity
    );
    assert_eq!(reader_recover.expected_signed_intent_form(), None);
    assert_eq!(reader_recover.expected_replay_keying_mode(), None);
} // valid_plan_parameters_project_exact_principal_intent_and_replay_modes
