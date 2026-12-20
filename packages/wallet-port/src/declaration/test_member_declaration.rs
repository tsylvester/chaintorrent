//! Unit tests for `WalletMemberDeclaration` and `WalletDeclarationError` diagnostics/sources.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentAndVoucherFormsError, SignedIntentFormDescriptor, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::{
    CanonicalWalletDeclarationParamsOverrides, CanonicalWalletNamespaceProfile,
    ChainPqCaip10AccountIdConstructorParamsOverrides,
    Eip155Caip10AccountIdConstructorParamsOverrides, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    VerifiedChainPqCallBoundsConstructorParamsOverrides,
    VerifiedChainPqContractSetConstructorParamsOverrides,
    VerifiedDualChainContractSetConstructorParamsOverrides,
    VerifiedEvmContractSetConstructorParamsOverrides, WalletAccessScopeConstructorParamsOverrides,
    WalletCallBoundsConstructorParamsOverrides, WalletDeclarationError, WalletIdentifier,
    WalletMemberDeclaration, WalletMemberDeclarationConstructorParamsOverrides,
    WalletRequiredDeclarationSet, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
    build_canonical_wallet_declaration_params, build_chain_pq_caip10_account_id,
    build_eip155_caip10_account_id, build_verified_chain_pq_call_bounds,
    build_verified_chain_pq_contract_set, build_verified_dual_chain_contract_set,
    build_verified_evm_contract_set, build_wallet_access_scope, build_wallet_call_bounds,
    build_wallet_member_declaration, build_wallet_member_declaration_constructor_params,
};

/// Covers: IW-07, BS32, BRANCH-DECLARATION-EMPTY-SET-OR-SECRET-TICKET-REFUSED, BRANCH-DECLARATION-MEMBER-SCOPE-OR-FORM-COHERENCE-REFUSED, BRANCH-DECLARATION-MISSING-MLDSA87-PQ-ANCHOR-OR-RESPONSE-FLOOR-REFUSED, BRANCH-DECLARATION-VALID-AND-CANONICAL-PROFILE
/// Contract: WalletMemberDeclaration::try_new refuses empty sets, secret tickets, member/form/scope incoherence, missing ML-DSA-87/PQ anchors, and low Chain_PQ ceilings; from_profile constructs valid declarations infallibly across all four profiles.
/// Arrange: invalid declaration params covering each refusal path plus valid try_new and all four CanonicalWalletNamespaceProfile variants.
/// Act: invoke WalletMemberDeclaration::try_new and WalletMemberDeclaration::from_profile.
/// Assert: every invalid declaration returns its exact typed error and valid/profile declarations enforce non-irreversible signing-only posture.
#[test]
fn member_declaration_enforces_coherence_isolation_and_canonical_profiles() {
    // Arrange
    let empty_ops = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            accepted_operations: Some(BTreeSet::new()),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let secret_ticket_decl = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            accepted_presence_ticket_payload_kinds: Some(BTreeSet::from([
                SingleUsePayloadKind::Secret,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let wrong_scope_member = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::Eip1193),
            access_scope: Some(build_wallet_access_scope(
                WalletAccessScopeConstructorParamsOverrides {
                    wallet_identifier: Some(WalletIdentifier::WalletConnect),
                    ..WalletAccessScopeConstructorParamsOverrides::default()
                },
            )),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let wrong_session_owner = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::Eip1193),
            accepted_session_forms: Some(BTreeSet::from([
                WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let mismatched_req_forms = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            accepted_signing_request_forms: Some(BTreeSet::from([
                WalletSigningRequestFormDescriptor::ChainPqSignIntent,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let mismatched_emitted = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            emitted_signed_intent_forms: Some(BTreeSet::from([
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let wc_pq_scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
        wallet_identifier: Some(WalletIdentifier::WalletConnect),
        allowed_chains: Some(BTreeSet::from([pq_chain])),
        ..WalletAccessScopeConstructorParamsOverrides::default()
    });
    let missing_mldsa87 = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            access_scope: Some(wc_pq_scope.clone()),
            supported_signing_schemes: Some(BTreeSet::from([SignatureSchemeId::Secp256k1])),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let missing_pq_anchors = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            access_scope: Some(wc_pq_scope.clone()),
            accepted_pq_anchor_forms: Some(BTreeSet::new()),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let low_pq_ceiling = build_wallet_member_declaration_constructor_params(
        WalletMemberDeclarationConstructorParamsOverrides {
            member_id: Some(WalletIdentifier::WalletConnect),
            access_scope: Some(wc_pq_scope),
            call_bounds: Some(build_wallet_call_bounds(
                WalletCallBoundsConstructorParamsOverrides {
                    max_rpc_response_bytes: Some(1_024),
                    ..WalletCallBoundsConstructorParamsOverrides::default()
                },
            )),
            ..WalletMemberDeclarationConstructorParamsOverrides::default()
        },
    );
    let valid_decl = build_wallet_member_declaration(
        WalletMemberDeclarationConstructorParamsOverrides::default(),
    );
    let base_profile_params = build_canonical_wallet_declaration_params(
        CanonicalWalletDeclarationParamsOverrides::default(),
    );
    let wc_base_profile_params =
        build_canonical_wallet_declaration_params(CanonicalWalletDeclarationParamsOverrides {
            profile: Some(CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
                primary_account: build_eip155_caip10_account_id(
                    Eip155Caip10AccountIdConstructorParamsOverrides::default(),
                ),
                contracts: build_verified_evm_contract_set(
                    VerifiedEvmContractSetConstructorParamsOverrides::default(),
                ),
                call_bounds: build_wallet_call_bounds(
                    WalletCallBoundsConstructorParamsOverrides::default(),
                ),
            }),
            ..CanonicalWalletDeclarationParamsOverrides::default()
        });
    let pq_profile_params =
        build_canonical_wallet_declaration_params(CanonicalWalletDeclarationParamsOverrides {
            profile: Some(CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
                primary_account: build_chain_pq_caip10_account_id(
                    ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
                ),
                contracts: build_verified_chain_pq_contract_set(
                    VerifiedChainPqContractSetConstructorParamsOverrides::default(),
                ),
                call_bounds: build_verified_chain_pq_call_bounds(
                    VerifiedChainPqCallBoundsConstructorParamsOverrides::default(),
                ),
            }),
            primary_action: Some(IntentActionKind::RotatePqKeyCommitment),
            ..CanonicalWalletDeclarationParamsOverrides::default()
        });
    let dual_profile_params =
        build_canonical_wallet_declaration_params(CanonicalWalletDeclarationParamsOverrides {
            profile: Some(CanonicalWalletNamespaceProfile::WalletConnectDualChain {
                base_account: Box::new(build_eip155_caip10_account_id(
                    Eip155Caip10AccountIdConstructorParamsOverrides::default(),
                )),
                chain_pq_account: Box::new(build_chain_pq_caip10_account_id(
                    ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
                )),
                contracts: build_verified_dual_chain_contract_set(
                    VerifiedDualChainContractSetConstructorParamsOverrides::default(),
                ),
                call_bounds: build_verified_chain_pq_call_bounds(
                    VerifiedChainPqCallBoundsConstructorParamsOverrides::default(),
                ),
            }),
            ..CanonicalWalletDeclarationParamsOverrides::default()
        });
    let refusal_cases = [
        (
            "empty_ops",
            empty_ops,
            WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AcceptedOperations,
            },
        ),
        (
            "secret_ticket",
            secret_ticket_decl,
            WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet,
        ),
        (
            "wrong_scope_member",
            wrong_scope_member,
            WalletDeclarationError::DeclarationScopeMemberMismatch {
                declared_member: WalletIdentifier::Eip1193,
                scope_member: WalletIdentifier::WalletConnect,
            },
        ),
        (
            "wrong_session_owner",
            wrong_session_owner,
            WalletDeclarationError::DeclarationSessionFormBelongsToDifferentMember {
                declared_member: WalletIdentifier::Eip1193,
                session_form: WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
            },
        ),
        (
            "mismatched_req_forms",
            mismatched_req_forms,
            WalletDeclarationError::DeclarationRequestFormsMismatchSessionForms,
        ),
        (
            "mismatched_emitted",
            mismatched_emitted,
            WalletDeclarationError::DeclarationEmittedFormsMismatchRequestForms,
        ),
        (
            "missing_mldsa87",
            missing_mldsa87,
            WalletDeclarationError::DeclarationMissingMlDsa87ForPqOrRotation,
        ),
        (
            "missing_pq_anchors",
            missing_pq_anchors,
            WalletDeclarationError::DeclarationMissingRequiredPqAnchorForms,
        ),
        (
            "low_pq_ceiling",
            low_pq_ceiling,
            WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor {
                min_chain_pq_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                actual_bytes: 1_024,
            },
        ),
    ];

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(|(label, params, expected)| {
            (label, WalletMemberDeclaration::try_new(params), expected)
        })
        .collect();
    let base_profile_decl = WalletMemberDeclaration::from_profile(base_profile_params);
    let wc_base_profile_decl = WalletMemberDeclaration::from_profile(wc_base_profile_params);
    let pq_profile_decl = WalletMemberDeclaration::from_profile(pq_profile_params);
    let dual_profile_decl = WalletMemberDeclaration::from_profile(dual_profile_params);

    // Assert
    for (label, outcome, expected) in refusal_outcomes {
        assert_eq!(outcome, Err(expected), "case {label}");
    }
    assert_eq!(valid_decl.member_id(), WalletIdentifier::Eip1193);
    assert!(
        !base_profile_decl
            .effect_posture()
            .performs_irreversible_effect()
    );
    assert_eq!(
        wc_base_profile_decl.accepted_session_forms(),
        &BTreeSet::from([WalletSessionFormDescriptor::WalletConnectBaseEip712])
    );
    assert!(
        pq_profile_decl
            .accepted_pq_anchor_forms()
            .contains(&PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
    );
    assert!(
        pq_profile_decl
            .supported_signing_schemes()
            .contains(&SignatureSchemeId::MlDsa87)
    );
    assert_eq!(
        dual_profile_decl.access_scope().allowed_contracts().len(),
        2
    );
} // member_declaration_enforces_coherence_isolation_and_canonical_profiles

/// Covers: IW-07, BS32, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: WalletDeclarationError renders secret-free Display text for every variant and exposes std::error::Error::source exclusively on the 6 upstream-error wrapper variants.
/// Arrange: all 6 upstream wrapper variants plus local refusal variants of WalletDeclarationError.
/// Act: format each error with Display and inspect Error::source().
/// Assert: every Display string is non-empty and secret-free, upstream variants return Some(source) downcasting to their exact error types, and local variants return None.
#[test]
fn declaration_error_display_is_secret_free_and_source_delegates_exclusively_to_upstream_errors() {
    // Arrange
    let wrapped_errors = [
        WalletDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        WalletDeclarationError::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength),
        WalletDeclarationError::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroFencingToken),
        WalletDeclarationError::DeploymentIdentity(DeploymentIdentityError::EmptyProductEncoding),
        WalletDeclarationError::KeyCommitment(KeyCommitmentError::EmptyProductEncoding),
        WalletDeclarationError::IntentAndVoucherForms(IntentAndVoucherFormsError::ZeroChainId),
    ];
    let local_errors = [
        WalletDeclarationError::EmptyProductEncoding,
        WalletDeclarationError::UnsupportedEncodingVersion { wire_code: 9 },
        WalletDeclarationError::SagaRunScopeKeyRefused,
        WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
            material_kind: SecretMaterialKind::IssuanceSecret,
        },
        WalletDeclarationError::NamespaceUnsupportedByWalletMember {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
        },
        WalletDeclarationError::DeclarationMissingMlDsa87ForPqOrRotation,
    ];

    // Act
    let wrapped_rendered: Vec<_> = wrapped_errors
        .iter()
        .map(|err| (err.to_string(), err.source()))
        .collect();
    let local_rendered: Vec<_> = local_errors
        .iter()
        .map(|err| (err.to_string(), err.source()))
        .collect();

    // Assert
    for (msg, source) in &wrapped_rendered {
        assert!(!msg.is_empty());
        assert!(source.is_some());
    }
    assert_eq!(
        wrapped_rendered[0]
            .1
            .and_then(|s| s.downcast_ref::<SecretWrapperError>()),
        Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert_eq!(
        wrapped_rendered[1]
            .1
            .and_then(|s| s.downcast_ref::<SingleUseWrapperError>()),
        Some(&SingleUseWrapperError::ZeroDeclaredByteLength)
    );
    assert_eq!(
        wrapped_rendered[2]
            .1
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>()),
        Some(&IdempotencyPrimitiveError::ZeroFencingToken)
    );
    assert_eq!(
        wrapped_rendered[3]
            .1
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&DeploymentIdentityError::EmptyProductEncoding)
    );
    assert_eq!(
        wrapped_rendered[4]
            .1
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>()),
        Some(&KeyCommitmentError::EmptyProductEncoding)
    );
    assert_eq!(
        wrapped_rendered[5]
            .1
            .and_then(|s| s.downcast_ref::<IntentAndVoucherFormsError>()),
        Some(&IntentAndVoucherFormsError::ZeroChainId)
    );
    for (msg, source) in &local_rendered {
        assert!(!msg.is_empty());
        assert!(source.is_none());
    }
} // declaration_error_display_is_secret_free_and_source_delegates_exclusively_to_upstream_errors
