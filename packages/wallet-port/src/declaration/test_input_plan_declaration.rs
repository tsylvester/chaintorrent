//! Unit tests for `WalletInput`, `WalletOutput`, and `WalletStagePlanParams`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::MAX_PRODUCT_DIGEST_CONTEXT_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::{
    Caip10AccountIdConstructorParamsOverrides, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    WalletCallBoundsConstructorParamsOverrides, WalletCustodyIsolationPosture,
    WalletDeclarationError, WalletIdentifier, WalletInputFingerprintParamsOverrides,
    WalletInputOverrides, WalletOperationKind, WalletOutputOverrides, WalletOutputSlotInheritance,
    WalletPqAnchorRequirement, WalletRequiredDeclarationSet, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor, WalletStagePlanParams,
    WalletStagePlanParamsConstructorParamsOverrides, build_caip10_account_id,
    build_wallet_call_bounds, build_wallet_input, build_wallet_input_fingerprint_params,
    build_wallet_output, build_wallet_stage_plan_params,
    build_wallet_stage_plan_params_constructor_params,
};

/// Covers: IW-07, BS32, BRANCH-WALLET-INPUT-ISOLATION-REFUSED, BRANCH-WALLET-INPUT-ISOLATION-ADMITTED, BRANCH-WALLET-INPUT-FINGERPRINT-CONTEXT-OR-KEY-REFUSED, BRANCH-WALLET-INPUT-FINGERPRINT-SUCCESS, BRANCH-WALLET-INPUT-AND-OUTPUT-FORMS-PROJECTION
/// Contract: WalletInput enforces signing-only isolation without consuming self, computes deterministic composite input fingerprints refusing bad keys/contexts, and projects WalletInputForms/WalletOutputForms non-consumingly.
/// Arrange: valid WalletInput/WalletOutput, plus inputs carrying secret SingleUseWrapper, non-presence public ticket, CustodyProtected secret, and MemoryOnly crypto secret.
/// Act: invoke validate_signing_only_isolation, compute_input_fingerprint, input_forms, and output_forms.
/// Assert: forbidden secret/ticket inputs return exact isolation errors, oversized context and empty key fail, valid inputs fingerprint deterministically, and projected forms match slot descriptors.
#[test]
fn wallet_input_and_output_enforce_isolation_fingerprinting_and_form_projection() {
    // Arrange
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let valid_input = build_wallet_input(WalletInputOverrides::default());
    let inspect_input = build_wallet_input(WalletInputOverrides {
        operation: Some(WalletOperationKind::InspectActiveSession),
        ..WalletInputOverrides::default()
    });
    let secret_ticket_input = build_wallet_input(WalletInputOverrides {
        presence_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        ))),
        ..WalletInputOverrides::default()
    });
    let wrong_public_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let wrong_public_ticket_input = build_wallet_input(WalletInputOverrides {
        presence_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(wrong_public_ticket_form),
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
        ..WalletInputOverrides::default()
    });
    let custody_secret_input = build_wallet_input(WalletInputOverrides {
        session_auth_token: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::HolderSeed {
                    declared_byte_length: 32,
                }),
                secret_bytes: None,
            },
        ))),
        ..WalletInputOverrides::default()
    });
    let crypto_secret_input = build_wallet_input(WalletInputOverrides {
        session_auth_token: Some(Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: None,
            },
        ))),
        ..WalletInputOverrides::default()
    });
    let output = build_wallet_output(WalletOutputOverrides::default());
    let oversized_ctx = vec![0x42_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1];

    // Act
    let isolation_ok = valid_input.validate_signing_only_isolation();
    let fp_one = valid_input
        .compute_input_fingerprint(build_wallet_input_fingerprint_params(
            &secret,
            b"fp-key",
            b"ctx-1",
            WalletInputFingerprintParamsOverrides,
        ))
        .expect("valid fingerprint succeeds");
    let fp_two = valid_input
        .compute_input_fingerprint(build_wallet_input_fingerprint_params(
            &secret,
            b"fp-key",
            b"ctx-1",
            WalletInputFingerprintParamsOverrides,
        ))
        .expect("fingerprint is deterministic");
    let fp_inspect = inspect_input
        .compute_input_fingerprint(build_wallet_input_fingerprint_params(
            &secret,
            b"fp-key",
            b"ctx-1",
            WalletInputFingerprintParamsOverrides,
        ))
        .expect("inspect fingerprint succeeds");
    let ctx_err = valid_input.compute_input_fingerprint(build_wallet_input_fingerprint_params(
        &secret,
        b"fp-key",
        &oversized_ctx,
        WalletInputFingerprintParamsOverrides,
    ));
    let empty_key_err =
        valid_input.compute_input_fingerprint(build_wallet_input_fingerprint_params(
            &secret,
            &[],
            b"ctx-1",
            WalletInputFingerprintParamsOverrides,
        ));
    let input_forms = valid_input.input_forms();
    let output_forms = output.output_forms();

    // Assert
    assert_eq!(
        secret_ticket_input.validate_signing_only_isolation(),
        Err(WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet)
    );
    assert_eq!(
        wrong_public_ticket_input.validate_signing_only_isolation(),
        Err(WalletDeclarationError::InvalidPresenceTicketForm {
            actual_form: wrong_public_ticket_form,
        })
    );
    assert_eq!(
        custody_secret_input.validate_signing_only_isolation(),
        Err(
            WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                material_kind: SecretMaterialKind::HolderSeed,
            }
        )
    );
    assert_eq!(
        crypto_secret_input.validate_signing_only_isolation(),
        Err(
            WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                material_kind: SecretMaterialKind::PieceGroupKey,
            }
        )
    );
    assert_eq!(
        isolation_ok,
        Ok(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets)
    );
    assert_eq!(fp_one, fp_two);
    assert_ne!(fp_one, fp_inspect);
    assert_eq!(
        ctx_err,
        Err(WalletDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        empty_key_err,
        Err(WalletDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    assert_eq!(
        input_forms.operation,
        WalletOperationKind::SignExplicitNonceIntent
    );
    assert_eq!(
        input_forms.signing_request_form,
        Some(WalletSigningRequestFormDescriptor::BaseEip712)
    );
    assert_eq!(
        output_forms.operation,
        WalletOperationKind::SignExplicitNonceIntent
    );
    assert_eq!(
        output_forms.emitted_signed_intent_form,
        Some(SignedIntentFormDescriptor::EvmEip712)
    );
    assert_eq!(
        output_forms.inheritance,
        WalletOutputSlotInheritance::canonical()
    );
} // wallet_input_and_output_enforce_isolation_fingerprinting_and_form_projection

/// Covers: IW-07, BS32, BRANCH-PLAN-PARAMS-NAMESPACE-PROTOCOL-OR-ACCOUNT-MISMATCH, BRANCH-PLAN-PARAMS-OPERATION-OR-EMPTY-SET-REFUSED, BRANCH-PLAN-PARAMS-SCHEME-ANCHOR-OR-RESPONSE-FLOOR-REFUSED, BRANCH-PLAN-PARAMS-VALID-AND-OUTPUT-FORMS
/// Contract: WalletStagePlanParams::try_new enforces namespace/protocol/session/account parity, operation/request-form parity, non-empty bounded sets, BS32 ML-DSA-87 and PQ anchor floors, and 12 KiB Chain_PQ response floor, projecting expected_output_forms deterministically.
/// Arrange: invalid plan params targeting each refusal path plus valid Base and Chain_PQ stage plan params.
/// Act: invoke WalletStagePlanParams::try_new and expected_output_forms.
/// Assert: every invalid param fails with its exact typed error and valid plans project exact WalletOutputForms.
#[test]
fn stage_plan_params_enforces_bs32_floors_and_projects_output_forms() {
    // Arrange
    let wrong_protocol = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            expected_signing_protocol: Some(WalletSigningProtocol::ChainPqCtSignIntent),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let wrong_session = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            expected_session_form: Some(
                WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
            ),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let wrong_account = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            target_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides::default(),
            )),
            expected_signer_account: Some(build_caip10_account_id(
                Caip10AccountIdConstructorParamsOverrides {
                    chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::Eip155),
                            chain_id: Some(1),
                        },
                    )),
                    principal: None,
                },
            )),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let inspect_with_req = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            expected_signing_request_form: Some(Some(
                WalletSigningRequestFormDescriptor::BaseEip712,
            )),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let empty_contracts = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            allowed_target_contracts: Some(BTreeSet::new()),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let bad_rotation_scheme = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Secp256k1])),
            pq_anchor_requirement: Some(WalletPqAnchorRequirement::RotationGuardedMlDsa87),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let weak_anchor = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            allowed_actions: Some(BTreeSet::from([IntentActionKind::RotatePqKeyCommitment])),
            allowed_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::MlDsa87])),
            pq_anchor_requirement: Some(WalletPqAnchorRequirement::InitialOrRotatedMlDsa87),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let small_pq_ceiling = build_wallet_stage_plan_params_constructor_params(
        WalletStagePlanParamsConstructorParamsOverrides {
            target_chain_id: Some(pq_chain),
            call_bounds: Some(build_wallet_call_bounds(
                WalletCallBoundsConstructorParamsOverrides {
                    max_rpc_response_bytes: Some(2_048),
                    ..WalletCallBoundsConstructorParamsOverrides::default()
                },
            )),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        },
    );
    let valid_sign =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides::default());
    let valid_inspect =
        build_wallet_stage_plan_params(WalletStagePlanParamsConstructorParamsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..WalletStagePlanParamsConstructorParamsOverrides::default()
        });

    let expected_wrong_account_err = WalletDeclarationError::AccountChainIdMismatch {
        expected_chain_id: Box::new(wrong_account.target_chain_id.clone()),
        actual_chain_id: Box::new(wrong_account.expected_signer_account.chain_id().clone()),
    };
    let refusal_cases = [
        (
            "wrong_protocol",
            wrong_protocol,
            WalletDeclarationError::SessionProtocolMismatch {
                expected_protocol: WalletSigningProtocol::Eip712TypedDataV4,
                actual_protocol: WalletSigningProtocol::ChainPqCtSignIntent,
            },
        ),
        (
            "wrong_session",
            wrong_session,
            WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                wallet_identifier: WalletIdentifier::WalletConnect,
                namespace: Caip2ChainNamespace::Eip155,
            },
        ),
        ("wrong_account", wrong_account, expected_wrong_account_err),
        (
            "inspect_with_req",
            inspect_with_req,
            WalletDeclarationError::PlanOperationRequestFormInconsistent {
                operation: WalletOperationKind::InspectActiveSession,
                has_request_form: true,
            },
        ),
        (
            "empty_contracts",
            empty_contracts,
            WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AllowedContracts,
            },
        ),
        (
            "bad_rotation_scheme",
            bad_rotation_scheme,
            WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                protocol: WalletSigningProtocol::Eip712TypedDataV4,
                action_kind: IntentActionKind::RotatePqKeyCommitment,
                actual_scheme: SignatureSchemeId::Secp256k1,
            },
        ),
        (
            "weak_anchor",
            weak_anchor,
            WalletDeclarationError::PlanPqAnchorPolicyInsufficient {
                required_minimum: WalletPqAnchorRequirement::RotationGuardedMlDsa87,
                actual_policy: WalletPqAnchorRequirement::InitialOrRotatedMlDsa87,
            },
        ),
        (
            "small_pq_ceiling",
            small_pq_ceiling,
            WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor {
                min_chain_pq_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                actual_bytes: 2_048,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| (label, WalletStagePlanParams::try_new(params), expected))
        .collect();
    let sign_out = valid_sign.expected_output_forms();
    let inspect_out = valid_inspect.expected_output_forms();

    // Assert
    for (label, outcome, expected) in refusal_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(
        sign_out.emitted_signed_intent_form,
        Some(SignedIntentFormDescriptor::EvmEip712)
    );
    assert_eq!(inspect_out.emitted_signed_intent_form, None);
} // stage_plan_params_enforces_bs32_floors_and_projects_output_forms
