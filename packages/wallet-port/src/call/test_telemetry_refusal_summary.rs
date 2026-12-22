//! Exhaustive secret-free canonical `RefusalDetailSummary` formatting tests for [`super::telemetry`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyScopeKind, ObservedServiceSettlement,
    ObservedServiceSettlementConstructorParams, ObservedSettlementFactKind,
    ObservedSettlementOutcome, ObservedSettlementOutcomeConstructorParams,
    SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    WalletCrossSlotRelation, WalletDeclarationError, WalletIdentifier, WalletInputSlot,
    WalletOperationKind, WalletOutputSlot, WalletOutputSlotInheritance, WalletPresenceTicketPolicy,
    WalletSessionAuthPolicy, WalletSigningProtocol,
};
use crate::error::{
    WalletAccessScopeRefusal, WalletCompositionContractRefusal, WalletRefusalDetail,
    WalletRefusedSlot, WalletSecretIsolationRefusal,
};

use super::telemetry::RefusalDetailSummary;
use super::test_fixtures::canonical_eip1193_declaration;

/// Covers: IW-07@v2, BS32@v2, BRANCH-PRE-DISPATCH-ACCEPTANCE-REFUSED, BRANCH-POST-PORT-OUTPUT-CONFORMANCE-REFUSED
/// Contract: RefusalDetailSummary renders None as "opaque_member_source" and every WalletRefusalDetail variant via canonical closed identifiers and form descriptors without echoing untrusted strings.
/// Arrange: None plus representative samples covering every WalletRefusalDetail variant including an UnknownAcceptanceRefusalKindName carrying sentinel text "SENSITIVE_TOKEN_XYZ".
/// Act: format every sample with RefusalDetailSummary::to_string().
/// Assert: None renders "opaque_member_source", every variant produces its expected canonical prefix, and zero outputs contain "SENSITIVE_TOKEN_XYZ".
#[test]
fn refusal_detail_summary_formats_all_variants_secret_free() {
    // Arrange
    let decl = canonical_eip1193_declaration(WalletSessionAuthPolicy::NoTransportAuthSecret);
    let chain = decl
        .access_scope()
        .allowed_chains()
        .iter()
        .next()
        .expect("chain")
        .clone();
    let account = decl
        .access_scope()
        .allowed_accounts()
        .iter()
        .next()
        .expect("account")
        .clone();
    let contract = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x19_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("contract");
    let ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let observation =
        ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
            fact_kind: ObservedSettlementFactKind::NoEffectObserved,
            observed_at_unix_millis: 1_700_000_000_000,
            observed_fact_bytes: b"no_effect".to_vec(),
        })
        .expect("observation");
    let outcome = ObservedSettlementOutcome::try_new(ObservedSettlementOutcomeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: FencingToken::initial(),
        settled_at_unix_millis: 1_700_000_000_500,
        observation,
    })
    .expect("outcome");
    let details: Vec<(Option<WalletRefusalDetail>, &'static str)> = vec![
        (None, "opaque_member_source"),
        (
            Some(WalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Operation {
                    received: WalletOperationKind::InspectActiveSession,
                },
            }),
            "receipt_form_refusal(operation=inspect_active_session)",
        ),
        (
            Some(WalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Input {
                    slot: WalletInputSlot::SessionBinding,
                },
            }),
            "receipt_form_refusal(input_slot=",
        ),
        (
            Some(WalletRefusalDetail::ReceiptFormRefusal {
                refused_slot: WalletRefusedSlot::Output {
                    slot: WalletOutputSlot::SignedIntent,
                },
            }),
            "receipt_form_refusal(output_slot=",
        ),
        (
            Some(WalletRefusalDetail::UnselectedIdentifier {
                identifier: WalletIdentifier::WalletConnect,
            }),
            "unselected_identifier(identifier=walletconnect)",
        ),
        (
            Some(WalletRefusalDetail::LiveLeaseConflict),
            "live_lease_conflict",
        ),
        (
            Some(WalletRefusalDetail::KeyPayloadMismatch),
            "key_payload_mismatch",
        ),
        (
            Some(WalletRefusalDetail::AlreadyClaimedSingleUseOutput),
            "already_claimed_single_use_output",
        ),
        (
            Some(WalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                    material_kind: SecretMaterialKind::HolderSeed,
                    custody_class: SecretCustodyClass::CustodyProtected,
                },
            }),
            "secret_isolation(forbidden_secret_material:material_kind=holder_seed,custody_class=custody_protected)",
        ),
        (
            Some(WalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::InvalidPresenceTicket {
                    policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
                    actual_form: Some(ticket_form),
                },
            }),
            "secret_isolation(invalid_presence_ticket:",
        ),
        (
            Some(WalletRefusalDetail::SecretIsolation {
                violation: WalletSecretIsolationRefusal::UnexpectedTransportAuthToken {
                    actual_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 16,
                    },
                },
            }),
            "secret_isolation(unexpected_transport_auth_token:",
        ),
        (
            Some(WalletRefusalDetail::DeclarationValidation {
                error: Box::new(WalletDeclarationError::UnsupportedEncodingVersion {
                    wire_code: 0,
                }),
            }),
            "declaration_validation(unsupported_encoding_version)",
        ),
        (
            Some(WalletRefusalDetail::NamespaceOrProtocol {
                wallet_identifier: WalletIdentifier::Eip1193,
                namespace: Caip2ChainNamespace::ChainPq,
                protocol: WalletSigningProtocol::ChainPqCtSignIntent,
            }),
            "namespace_or_protocol(member=eip1193,namespace=chainpq,protocol=",
        ),
        (
            Some(WalletRefusalDetail::ChainOrAccountMismatch {
                expected_chain_id: Box::new(chain.clone()),
                actual_chain_id: Box::new(chain.clone()),
                expected_account: Box::new(account.clone()),
                actual_account: Box::new(account.clone()),
            }),
            "chain_or_account_mismatch(expected_chain=",
        ),
        (
            Some(WalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Chain {
                    chain_id: Box::new(chain.clone()),
                },
            }),
            "access_scope(chain=",
        ),
        (
            Some(WalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Account {
                    account: Box::new(account.clone()),
                },
            }),
            "access_scope(account_chain=",
        ),
        (
            Some(WalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::TargetContract {
                    target_contract: Box::new(contract),
                    expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                },
            }),
            "access_scope(target_contract_form=",
        ),
        (
            Some(WalletRefusalDetail::AccessScope {
                violation: WalletAccessScopeRefusal::Action {
                    action_kind: IntentActionKind::Grant,
                },
            }),
            "access_scope(action=grant)",
        ),
        (
            Some(WalletRefusalDetail::SignerAuthority {
                action_kind: IntentActionKind::Lock,
                actual_scheme: SignatureSchemeId::Ed25519,
                pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
                signer_commitment_form: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            }),
            "signer_authority(action=lock,actual_scheme=",
        ),
        (
            Some(WalletRefusalDetail::UserPromptRejected {
                operation: WalletOperationKind::SignExplicitNonceIntent,
                target_chain_id: Box::new(chain),
                signer_account: Box::new(account),
                intent_nonce: None,
            }),
            "user_prompt_rejected(operation=sign_explicit_nonce_intent,",
        ),
        (
            Some(WalletRefusalDetail::EmittedSignedIntentForm {
                expected_form: SignedIntentFormDescriptor::EvmEip712,
                actual_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            }),
            "emitted_signed_intent_form(expected_form=signed_intent_evm_eip712,actual_form=signed_intent_pq_native_ml_dsa_87)",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                    actual_scope: IdempotencyScopeKind::SagaCompensation,
                },
            }),
            "composition_contract(unsupported_execution_scope:actual_scope=saga_compensation)",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
                    plan_bounds: Box::new(decl.call_bounds()),
                    member_bounds: Box::new(decl.call_bounds()),
                },
            }),
            "composition_contract(call_bounds_exceed_member_ceiling)",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    missing_relation:
                        WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount,
                },
            }),
            "composition_contract(missing_required_cross_slot_relation:",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::MissingOutputInheritanceRule {
                    operation: WalletOperationKind::SignExplicitNonceIntent,
                    missing_rule: WalletOutputSlotInheritance::canonical().verified_session_member,
                },
            }),
            "composition_contract(missing_output_inheritance_rule:",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
                    unrecognized_name: "SENSITIVE_TOKEN_XYZ".to_owned(),
                },
            }),
            "composition_contract(unknown_acceptance_refusal_kind_name)",
        ),
        (
            Some(WalletRefusalDetail::CompositionContract {
                violation: WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode {
                    wire_code: 99,
                },
            }),
            "composition_contract(unknown_acceptance_refusal_kind_wire_code:wire_code=99)",
        ),
        (
            Some(WalletRefusalDetail::ReplayedFailure {
                outcome: Box::new(outcome),
            }),
            "replayed_failure(record_version=",
        ),
    ];

    // Act
    let rendered: Vec<(String, &'static str)> = details
        .iter()
        .map(|(detail, prefix)| (RefusalDetailSummary(detail.as_ref()).to_string(), *prefix))
        .collect();

    // Assert
    for (text, expected_prefix) in &rendered {
        assert!(
            text.starts_with(expected_prefix),
            "expected {text:?} to start with {expected_prefix:?}"
        );
        assert!(!text.contains("SENSITIVE_TOKEN_XYZ"));
    }
} // refusal_detail_summary_formats_all_variants_secret_free
