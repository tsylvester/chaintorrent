//! Unit tests for `BS32` member/protocol/scheme projections and `IW-07` signing-only secret-isolation and policy gates.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    CHAIN_PQ_SIGN_INTENT_WALLET_METHOD, Caip2ChainNamespace, IntentActionKind,
    SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use super::{
    BASE_EIP712_SIGNING_REQUEST_HEADER_BYTES, CHAIN_PQ_SIGNING_REQUEST_HEADER_BYTES,
    EVM_EIP712_SIGN_TYPED_DATA_V4_METHOD, MAX_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES,
    MAX_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES, WALLET_SESSION_BINDING_CHAIN_PQ_ENCODED_BYTES,
    WALLET_SESSION_BINDING_EVM_ENCODED_BYTES, WalletCustodyIsolationPosture,
    WalletDeclarationError, WalletEffectPosture, WalletIdentifier, WalletInputSlot,
    WalletOperationKind, WalletOutputSlotInheritance, WalletPqAnchorRequirement,
    WalletPresenceTicketPolicy, WalletSessionAuthPolicy, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};

/// Covers: IW-07, BS32, BRANCH-WALLET-MEMBER-NAMESPACE-EIP1193-BASE-ONLY, BRANCH-WALLET-MEMBER-NAMESPACE-WALLETCONNECT-DUAL, BRANCH-SIGNING-PROTOCOL-AND-FORM-PROJECTIONS, BRANCH-SESSION-FORM-RESOLVE-ADMITTED, BRANCH-SESSION-FORM-RESOLVE-EIP1193-CHAINPQ-REFUSED
/// Contract: Eip1193 is scoped strictly to Base eip155/EIP-712 while WalletConnect admits both Base and Chain_PQ, and all protocol/operation/form projections return exact declared metadata and byte widths.
/// Arrange: WalletIdentifier, WalletSigningProtocol, WalletOperationKind, WalletSessionFormDescriptor, and WalletSigningRequestFormDescriptor variants.
/// Act: evaluate member admission predicates, resolve(), and every projection method.
/// Assert: Eip1193 rejects ChainPq everywhere, WalletConnect admits both namespaces, and every projection returns exact RPC method, form descriptor, and byte-width values.
#[test]
fn wallet_member_namespace_scoping_and_form_projections_match_bs32() {
    // Arrange
    let eip1193 = WalletIdentifier::Eip1193;
    let wc = WalletIdentifier::WalletConnect;

    // Act
    let eip1193_base_ok =
        WalletSessionFormDescriptor::resolve(eip1193, Caip2ChainNamespace::Eip155);
    let eip1193_pq_err =
        WalletSessionFormDescriptor::resolve(eip1193, Caip2ChainNamespace::ChainPq);
    let wc_base_ok = WalletSessionFormDescriptor::resolve(wc, Caip2ChainNamespace::Eip155);
    let wc_pq_ok = WalletSessionFormDescriptor::resolve(wc, Caip2ChainNamespace::ChainPq);

    // Assert
    assert!(eip1193.admits_caip2_namespace(Caip2ChainNamespace::Eip155));
    assert!(!eip1193.admits_caip2_namespace(Caip2ChainNamespace::ChainPq));
    assert!(eip1193.admits_signing_protocol(WalletSigningProtocol::Eip712TypedDataV4));
    assert!(!eip1193.admits_signing_protocol(WalletSigningProtocol::ChainPqCtSignIntent));
    assert!(WalletSigningRequestFormDescriptor::BaseEip712.admits_wallet_identifier(eip1193));
    assert!(
        !WalletSigningRequestFormDescriptor::ChainPqSignIntent.admits_wallet_identifier(eip1193)
    );

    assert!(wc.admits_caip2_namespace(Caip2ChainNamespace::Eip155));
    assert!(wc.admits_caip2_namespace(Caip2ChainNamespace::ChainPq));
    assert!(wc.admits_signing_protocol(WalletSigningProtocol::Eip712TypedDataV4));
    assert!(wc.admits_signing_protocol(WalletSigningProtocol::ChainPqCtSignIntent));
    assert!(WalletSigningRequestFormDescriptor::BaseEip712.admits_wallet_identifier(wc));
    assert!(WalletSigningRequestFormDescriptor::ChainPqSignIntent.admits_wallet_identifier(wc));

    assert_eq!(
        eip1193_base_ok,
        Ok(WalletSessionFormDescriptor::Eip1193BaseEip712)
    );
    assert_eq!(
        eip1193_pq_err,
        Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        wc_base_ok,
        Ok(WalletSessionFormDescriptor::WalletConnectBaseEip712)
    );
    assert_eq!(
        wc_pq_ok,
        Ok(WalletSessionFormDescriptor::WalletConnectChainPqSignIntent)
    );

    assert_eq!(
        WalletSigningProtocol::for_caip2_namespace(Caip2ChainNamespace::Eip155),
        WalletSigningProtocol::Eip712TypedDataV4
    );
    assert_eq!(
        WalletSigningProtocol::for_caip2_namespace(Caip2ChainNamespace::ChainPq),
        WalletSigningProtocol::ChainPqCtSignIntent
    );
    assert_eq!(
        WalletSigningProtocol::Eip712TypedDataV4.caip2_namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        WalletSigningProtocol::ChainPqCtSignIntent.caip2_namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(
        WalletSigningProtocol::Eip712TypedDataV4.rpc_method_name(),
        EVM_EIP712_SIGN_TYPED_DATA_V4_METHOD
    );
    assert_eq!(
        WalletSigningProtocol::ChainPqCtSignIntent.rpc_method_name(),
        CHAIN_PQ_SIGN_INTENT_WALLET_METHOD
    );
    assert_eq!(
        WalletSigningProtocol::Eip712TypedDataV4.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        WalletSigningProtocol::ChainPqCtSignIntent.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        WalletSigningProtocol::Eip712TypedDataV4.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        WalletSigningProtocol::ChainPqCtSignIntent.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert!(!WalletOperationKind::InspectActiveSession.requires_signing_request());
    assert!(!WalletOperationKind::InspectActiveSession.emits_signed_intent());
    assert!(WalletOperationKind::SignExplicitNonceIntent.requires_signing_request());
    assert!(WalletOperationKind::SignExplicitNonceIntent.emits_signed_intent());

    assert_eq!(
        WalletSessionFormDescriptor::Eip1193BaseEip712.wallet_identifier(),
        WalletIdentifier::Eip1193
    );
    assert_eq!(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent.wallet_identifier(),
        WalletIdentifier::WalletConnect
    );
    assert_eq!(
        WalletSessionFormDescriptor::Eip1193BaseEip712.caip2_namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent.caip2_namespace(),
        Caip2ChainNamespace::ChainPq
    );
    assert_eq!(
        WalletSessionFormDescriptor::Eip1193BaseEip712.signing_protocol(),
        WalletSigningProtocol::Eip712TypedDataV4
    );
    assert_eq!(
        WalletSessionFormDescriptor::Eip1193BaseEip712.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent
            .compatible_signing_request_form(),
        WalletSigningRequestFormDescriptor::ChainPqSignIntent
    );
    assert_eq!(
        WalletSessionFormDescriptor::Eip1193BaseEip712.encoded_byte_length(),
        WALLET_SESSION_BINDING_EVM_ENCODED_BYTES
    );
    assert_eq!(
        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent.encoded_byte_length(),
        WALLET_SESSION_BINDING_CHAIN_PQ_ENCODED_BYTES
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::for_caip2_namespace(Caip2ChainNamespace::ChainPq),
        WalletSigningRequestFormDescriptor::ChainPqSignIntent
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::BaseEip712.caip2_namespace(),
        Caip2ChainNamespace::Eip155
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::ChainPqSignIntent.signing_protocol(),
        WalletSigningProtocol::ChainPqCtSignIntent
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::ChainPqSignIntent.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::ChainPqSignIntent.emitted_signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::BaseEip712.header_byte_length(),
        BASE_EIP712_SIGNING_REQUEST_HEADER_BYTES
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::BaseEip712.max_encoded_byte_length(),
        MAX_BASE_EIP712_SIGNING_REQUEST_ENCODED_BYTES
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::ChainPqSignIntent.header_byte_length(),
        CHAIN_PQ_SIGNING_REQUEST_HEADER_BYTES
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::ChainPqSignIntent.max_encoded_byte_length(),
        MAX_CHAIN_PQ_SIGNING_REQUEST_ENCODED_BYTES
    );
    assert_eq!(
        WalletSigningRequestFormDescriptor::BaseEip712.target_signed_intent_single_use_form(512),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 512,
        }
    );
} // wallet_member_namespace_scoping_and_form_projections_match_bs32

/// Covers: IW-07, BS32, BRANCH-SIGNER-SCHEME-PQ-AND-ROTATION-MLDSA87-GUARD, BRANCH-SIGNER-SCHEME-BASE-NON-ROTATION-ADMITTED
/// Contract: ChainPqCtSignIntent and RotatePqKeyCommitment admit MlDsa87 alone while non-rotation Base Eip712TypedDataV4 admits all 8 SignatureSchemeId variants.
/// Arrange: all 8 SignatureSchemeId variants paired with ChainPqCtSignIntent, Base RotatePqKeyCommitment, and Base Lock.
/// Act: evaluate admits_signer_scheme on WalletSigningProtocol and WalletSigningRequestFormDescriptor.
/// Assert: only MlDsa87 returns true on ChainPq and RotatePqKeyCommitment; all 8 schemes return true on Base Lock.
#[test]
fn signer_scheme_authority_guards_chainpq_and_rotation_while_admitting_base_actions() {
    // Arrange
    let schemes = SignatureSchemeId::ALL;

    // Act
    let results: Vec<_> = schemes
        .into_iter()
        .map(|scheme| {
            (
                scheme == SignatureSchemeId::MlDsa87,
                WalletSigningProtocol::ChainPqCtSignIntent
                    .admits_signer_scheme(scheme, IntentActionKind::Lock),
                WalletSigningRequestFormDescriptor::ChainPqSignIntent
                    .admits_signer_scheme(scheme, IntentActionKind::RotatePqKeyCommitment),
                WalletSigningProtocol::Eip712TypedDataV4
                    .admits_signer_scheme(scheme, IntentActionKind::RotatePqKeyCommitment),
                WalletSigningProtocol::Eip712TypedDataV4
                    .admits_signer_scheme(scheme, IntentActionKind::Lock),
                WalletSigningRequestFormDescriptor::BaseEip712
                    .admits_signer_scheme(scheme, IntentActionKind::Deliver),
            )
        })
        .collect();

    // Assert
    for (is_mldsa87, pq_lock, pq_rot, base_rot, base_lock, base_deliver) in results {
        assert_eq!(pq_lock, is_mldsa87);
        assert_eq!(pq_rot, is_mldsa87);
        assert_eq!(base_rot, is_mldsa87);
        assert!(base_lock);
        assert!(base_deliver);
    }
} // signer_scheme_authority_guards_chainpq_and_rotation_while_admitting_base_actions

/// Covers: IW-07, BRANCH-ISOLATION-REFUSE-CUSTODY-PROTECTED-SECRET, BRANCH-ISOLATION-REFUSE-NON-TRANSPORT-MEMORY-SECRET, BRANCH-ISOLATION-ADMIT-MEMORY-VERIFICATION-TOKEN
/// Contract: verify_secret_isolation refuses all 7 CustodyProtected secret kinds and all 8 non-VerificationSecret MemoryOnly kinds while admitting VerificationSecret alone.
/// Arrange: explicit 16-entry table pairing every SecretFormDescriptor variant (length 32) with its independent expected outcome under SigningOnlyZeroCustodySecrets.
/// Act: invoke verify_secret_isolation on every SecretFormDescriptor variant and query holds_envelope_or_issuance_secrets.
/// Assert: exact CustodySecretForbiddenInExternalWallet, CryptographicRuntimeSecretForbiddenInExternalWallet, or Ok outcomes match every material kind.
#[test]
fn custody_isolation_posture_refuses_all_custody_and_crypto_secrets_and_admits_verification_secret()
{
    // Arrange
    let posture = WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets;
    let verification_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let cases = [
        (
            SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::IdentitySigningKey,
                },
            ),
        ),
        (
            SecretFormDescriptor::PostQuantumAnchorKey {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::PostQuantumAnchorKey,
                },
            ),
        ),
        (
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::RecipientEnvelopeSecret,
                },
            ),
        ),
        (
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::IssuanceSecret,
                },
            ),
        ),
        (
            SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::HolderSeed,
                },
            ),
        ),
        (
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::PublisherDerivationSeed,
                },
            ),
        ),
        (
            SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CustodySecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::WrappingKey,
                },
            ),
        ),
        (
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::DecryptedCredential,
                },
            ),
        ),
        (
            SecretFormDescriptor::PieceGroupKey {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::PieceGroupKey,
                },
            ),
        ),
        (verification_form, Ok(verification_form)),
        (
            SecretFormDescriptor::CipherState {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::CipherState,
                },
            ),
        ),
        (
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::EphemeralPairingSecret,
                },
            ),
        ),
        (
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::TrapdoorSetupIntermediate,
                },
            ),
        ),
        (
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::ProtocolWitness,
                },
            ),
        ),
        (
            SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::DerivedKeyMaterial,
                },
            ),
        ),
        (
            SecretFormDescriptor::EntropyDraw {
                declared_byte_length: 32,
            },
            Err(
                WalletDeclarationError::CryptographicRuntimeSecretForbiddenInExternalWallet {
                    material_kind: SecretMaterialKind::EntropyDraw,
                },
            ),
        ),
    ];

    // Act
    let holds_secrets = posture.holds_envelope_or_issuance_secrets();
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(form, expected)| (form, posture.verify_secret_isolation(form), expected))
        .collect();

    // Assert
    assert!(!holds_secrets);
    assert_eq!(outcomes.len(), SecretMaterialKind::ALL.len());
    for (form, outcome, expected) in outcomes {
        assert_eq!(
            outcome,
            expected,
            "secret isolation mismatch for {}",
            form.material_kind().name()
        );
    }
} // custody_isolation_posture_refuses_all_custody_and_crypto_secrets_and_admits_verification_secret

/// Covers: IW-07, BS32, BRANCH-PQ-ANCHOR-POLICY-ADMITTED, BRANCH-PQ-ANCHOR-POLICY-REFUSED, BRANCH-PRESENCE-TICKET-POLICY-ADMITTED, BRANCH-PRESENCE-TICKET-POLICY-REFUSE-SECRET-OR-WRONG-KIND, BRANCH-SESSION-AUTH-POLICY-ADMITTED, BRANCH-SESSION-AUTH-POLICY-REFUSED, BRANCH-EFFECT-POSTURE-AND-INHERITANCE-CANONICAL
/// Contract: PQ anchor, presence-ticket, and session-auth policies admit exact allowed forms and refuse forbidden/missing forms; effect posture reports non-irreversible post-admission refusal and canonical inheritance binds session and signing-request slots.
/// Arrange: all policy variants, candidate descriptors, WalletEffectPosture, and WalletOutputSlotInheritance.
/// Act: evaluate admits_form, admits_single_use_form, admits_secret_form, effect posture flags, canonical(), and rules_for_operation().
/// Assert: every admitted/refused policy case, posture boolean, and operation inheritance rule set matches the contract.
#[test]
fn policy_gates_effect_posture_and_canonical_inheritance_rules_match_contract() {
    // Arrange
    let presence_ok = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let wrong_public = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let secret_ticket = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: 16,
        },
    };
    let verification_secret = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let custody_secret = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };

    // Act
    let canonical = WalletOutputSlotInheritance::canonical();
    let inspect_rules =
        WalletOutputSlotInheritance::rules_for_operation(WalletOperationKind::InspectActiveSession);
    let sign_rules = WalletOutputSlotInheritance::rules_for_operation(
        WalletOperationKind::SignExplicitNonceIntent,
    );

    // Assert
    assert!(WalletPqAnchorRequirement::NotRequired.admits_form(None));
    assert!(
        WalletPqAnchorRequirement::NotRequired
            .admits_form(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor))
    );
    assert!(
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
            .admits_form(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor))
    );
    assert!(
        WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
            .admits_form(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87))
    );
    assert!(
        WalletPqAnchorRequirement::RotationGuardedMlDsa87
            .admits_form(Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87))
    );
    assert!(!WalletPqAnchorRequirement::InitialOrRotatedMlDsa87.admits_form(None));
    assert!(!WalletPqAnchorRequirement::RotationGuardedMlDsa87.admits_form(None));
    assert!(
        !WalletPqAnchorRequirement::RotationGuardedMlDsa87
            .admits_form(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor))
    );

    assert!(WalletPresenceTicketPolicy::OptionalPublicPresenceNonce.admits_single_use_form(None));
    assert!(
        WalletPresenceTicketPolicy::OptionalPublicPresenceNonce
            .admits_single_use_form(Some(presence_ok))
    );
    assert!(
        WalletPresenceTicketPolicy::MandatoryConfirmation.admits_single_use_form(Some(presence_ok))
    );
    assert!(!WalletPresenceTicketPolicy::MandatoryConfirmation.admits_single_use_form(None));
    assert!(
        !WalletPresenceTicketPolicy::OptionalPublicPresenceNonce
            .admits_single_use_form(Some(wrong_public))
    );
    assert!(
        !WalletPresenceTicketPolicy::MandatoryConfirmation
            .admits_single_use_form(Some(secret_ticket))
    );

    assert!(WalletSessionAuthPolicy::NoTransportAuthSecret.admits_secret_form(None));
    assert!(WalletSessionAuthPolicy::MemoryOnlyVerificationToken.admits_secret_form(None));
    assert!(
        WalletSessionAuthPolicy::MemoryOnlyVerificationToken
            .admits_secret_form(Some(verification_secret))
    );
    assert!(
        !WalletSessionAuthPolicy::NoTransportAuthSecret
            .admits_secret_form(Some(verification_secret))
    );
    assert!(
        !WalletSessionAuthPolicy::MemoryOnlyVerificationToken
            .admits_secret_form(Some(custody_secret))
    );

    let posture = WalletEffectPosture::SigningOnlyNonIrreversible;
    assert!(!posture.performs_irreversible_effect());
    assert!(posture.can_raise_post_admission_refusal());
    assert!(!posture.refusal_can_follow_own_effect());
    assert_eq!(
        canonical.verified_session_member.source_input_slot,
        WalletInputSlot::SessionBinding
    );
    assert_eq!(
        canonical.signed_intent_emitted_form.source_input_slot,
        WalletInputSlot::SigningRequest
    );
    assert_eq!(inspect_rules.len(), 4);
    assert_eq!(sign_rules.len(), 8);
    assert!(inspect_rules.is_subset(&sign_rules));
} // policy_gates_effect_posture_and_canonical_inheritance_rules_match_contract
