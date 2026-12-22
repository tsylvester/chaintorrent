//! Unit tests for closed-set ordering, identifier spelling admission, disposition narrowings, operation capability projection, and refusal-detail narrowing in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, build_evm_bytes20_principal_view,
    build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    IntentNonceConstructorParamsOverrides, SignedIntentFormDescriptor, build_caip2_chain_id,
    build_intent_nonce,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    Caip10AccountIdConstructorParamsOverrides, WalletCallBoundsConstructorParamsOverrides,
    WalletCrossSlotRelation, WalletDeclarationError, WalletIdentifier, WalletInheritedProperty,
    WalletInputSlot, WalletOperationKind, WalletOutputInheritanceRuleOverrides, WalletOutputSlot,
    WalletPresenceTicketPolicy, WalletSigningProtocol, build_caip10_account_id,
    build_wallet_call_bounds, build_wallet_output_inheritance_rule,
};

use super::{
    LiveWalletRefusalDetail, PostCustodyWalletDisposition, RecoverableWalletDisposition,
    ReplayedWalletDisposition, WalletAccessScopeRefusal, WalletCompositionContractRefusal,
    WalletDisposition, WalletDispositionNarrowing, WalletErrorDomain, WalletFailedCapability,
    WalletRecoveryAction, WalletRefusalDetail, WalletRefusalDetailNarrowing, WalletRefusedSlot,
    WalletSecretIsolationRefusal,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AlternateWalletMemberError {
    pub(super) reason_code: u32,
}

impl Display for AlternateWalletMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate wallet member error {}", self.reason_code)
    }
}

impl std::error::Error for AlternateWalletMemberError {}

fn assert_strictly_ascending_and_btreeset_aligned<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "ALL not strictly ascending: {pair:?}");
    }
    let set: BTreeSet<T> = all.iter().copied().rev().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
}

/// Covers: IW-07@v2, XA-04@v2, BS32, BRANCH-CLOSED-SET-ORDER@v2
/// Contract: every closed identifier ALL slice is strictly ascending in Ord matching BTreeSet order, and ordered refusal sums rank deterministically by variant then field.
/// Arrange: ALL slices of all 7 closed-set enums plus distinct variants and single-field variations of WalletDispositionNarrowing, WalletRefusedSlot, WalletSecretIsolationRefusal, WalletAccessScopeRefusal, and WalletCompositionContractRefusal.
/// Act: compare adjacent pairs, collect into BTreeSet, and sort parameterized sum values.
/// Assert: every ALL slice matches BTreeSet iteration order and parameterized sums order strictly by variant then field.
#[test]
fn closed_set_identifiers_and_ordered_refusal_sums_maintain_strict_canonical_order() {
    // Arrange
    let chain_low = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(1),
    });
    let chain_high = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let acct = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(chain_low.clone()),
        principal: None,
    });
    let principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x11_u8; 20]),
            }),
        )),
    });
    let bounds_low = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(10_000),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let bounds_high = build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides {
        signing_deadline_millis: Some(30_000),
        ..WalletCallBoundsConstructorParamsOverrides::default()
    });
    let rule_low =
        build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides::default());
    let rule_high = build_wallet_output_inheritance_rule(WalletOutputInheritanceRuleOverrides {
        output_slot: Some(WalletOutputSlot::SignedIntent),
        inherited_property: Some(WalletInheritedProperty::EmittedSignedIntentForm),
        source_input_slot: Some(WalletInputSlot::SigningRequest),
    });

    // Act
    assert_strictly_ascending_and_btreeset_aligned(&WalletErrorDomain::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&WalletDisposition::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&RecoverableWalletDisposition::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&PostCustodyWalletDisposition::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&ReplayedWalletDisposition::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&WalletFailedCapability::ALL);
    assert_strictly_ascending_and_btreeset_aligned(&WalletRecoveryAction::ALL);

    let narrowings = [
        WalletDispositionNarrowing::Recoverable(RecoverableWalletDisposition::ValueRefusal),
        WalletDispositionNarrowing::Recoverable(RecoverableWalletDisposition::PreEffectFailure),
        WalletDispositionNarrowing::PostCustody(PostCustodyWalletDisposition::SettledPostEffect),
        WalletDispositionNarrowing::PostCustody(PostCustodyWalletDisposition::AmbiguousInFlight),
    ];
    let slots = [
        WalletRefusedSlot::Operation {
            received: WalletOperationKind::InspectActiveSession,
        },
        WalletRefusedSlot::Operation {
            received: WalletOperationKind::SignExplicitNonceIntent,
        },
        WalletRefusedSlot::Input {
            slot: WalletInputSlot::SessionBinding,
        },
        WalletRefusedSlot::Output {
            slot: WalletOutputSlot::SignedIntent,
        },
    ];
    let isolations = [
        WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
            material_kind: SecretMaterialKind::IdentitySigningKey,
            custody_class: SecretCustodyClass::CustodyProtected,
        },
        WalletSecretIsolationRefusal::InvalidPresenceTicket {
            policy: WalletPresenceTicketPolicy::OptionalPublicPresenceNonce,
            actual_form: None,
        },
        WalletSecretIsolationRefusal::InvalidPresenceTicket {
            policy: WalletPresenceTicketPolicy::MandatoryConfirmation,
            actual_form: None,
        },
        WalletSecretIsolationRefusal::UnexpectedTransportAuthToken {
            actual_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
        },
    ];
    let scopes = [
        WalletAccessScopeRefusal::Chain {
            chain_id: Box::new(chain_low),
        },
        WalletAccessScopeRefusal::Chain {
            chain_id: Box::new(chain_high),
        },
        WalletAccessScopeRefusal::Account {
            account: Box::new(acct),
        },
        WalletAccessScopeRefusal::TargetContract {
            target_contract: Box::new(principal),
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        },
        WalletAccessScopeRefusal::Action {
            action_kind: IntentActionKind::BindHandshakeKey,
        },
    ];
    let contracts = [
        WalletCompositionContractRefusal::UnsupportedExecutionScope {
            actual_scope: IdempotencyScopeKind::SagaRun,
        },
        WalletCompositionContractRefusal::UnsupportedExecutionScope {
            actual_scope: IdempotencyScopeKind::SagaFinalizer,
        },
        WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
            plan_bounds: Box::new(bounds_low),
            member_bounds: Box::new(bounds_low),
        },
        WalletCompositionContractRefusal::CallBoundsExceedMemberCeiling {
            plan_bounds: Box::new(bounds_high),
            member_bounds: Box::new(bounds_low),
        },
        WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
            operation: WalletOperationKind::InspectActiveSession,
            missing_relation: WalletCrossSlotRelation::SessionAndRequestAgreeOnChainAndAccount,
        },
        WalletCompositionContractRefusal::MissingRequiredCrossSlotRelation {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            missing_relation: WalletCrossSlotRelation::SignedIntentPreservesUnsignedFieldsUnchanged,
        },
        WalletCompositionContractRefusal::MissingOutputInheritanceRule {
            operation: WalletOperationKind::InspectActiveSession,
            missing_rule: rule_low,
        },
        WalletCompositionContractRefusal::MissingOutputInheritanceRule {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            missing_rule: rule_high,
        },
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
            unrecognized_name: String::from("alpha"),
        },
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindName {
            unrecognized_name: String::from("beta"),
        },
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode { wire_code: 0 },
        WalletCompositionContractRefusal::UnknownAcceptanceRefusalKindWireCode { wire_code: 255 },
    ];

    // Assert
    assert_strictly_ascending_and_btreeset_aligned(&narrowings);
    assert_strictly_ascending_and_btreeset_aligned(&slots);
    assert_strictly_ascending_and_btreeset_aligned(&isolations);
    for pair in scopes.windows(2) {
        assert!(pair[0] < pair[1], "scope order mismatch: {pair:?}");
    }
    let scope_set: BTreeSet<WalletAccessScopeRefusal> = scopes.iter().cloned().rev().collect();
    assert_eq!(scope_set.into_iter().collect::<Vec<_>>(), scopes);
    for pair in contracts.windows(2) {
        assert!(pair[0] < pair[1], "contract order mismatch: {pair:?}");
    }
    let contract_set: BTreeSet<WalletCompositionContractRefusal> =
        contracts.iter().cloned().rev().collect();
    assert_eq!(contract_set.into_iter().collect::<Vec<_>>(), contracts);
} // closed_set_identifiers_and_ordered_refusal_sums_maintain_strict_canonical_order

/// Covers: IW-07@v2, XA-04@v2, BRANCH-DISPOSITION-RECOVERY-AND-NARROWING, BRANCH-CAPABILITY-FOR-OPERATION
/// Contract: WalletDisposition recovery predicates and narrowings partition Recoverable vs PostCustody losslessly, and WalletFailedCapability::for_operation maps both wallet operations deterministically.
/// Arrange: all WalletDisposition, narrowed disposition, and WalletOperationKind variants.
/// Act: evaluate permits_single_use_recovery, into_narrowing, into_disposition, and for_operation.
/// Assert: every predicate, narrowing arm, widened disposition, and capability projection matches the contract.
#[test]
fn disposition_narrowing_widening_and_operation_capability_mapping_are_exact() {
    // Arrange
    let cases = [
        (
            WalletDisposition::ValueRefusal,
            true,
            WalletDispositionNarrowing::Recoverable(RecoverableWalletDisposition::ValueRefusal),
        ),
        (
            WalletDisposition::PreEffectFailure,
            true,
            WalletDispositionNarrowing::Recoverable(RecoverableWalletDisposition::PreEffectFailure),
        ),
        (
            WalletDisposition::SettledPostEffectFailure,
            false,
            WalletDispositionNarrowing::PostCustody(
                PostCustodyWalletDisposition::SettledPostEffect,
            ),
        ),
        (
            WalletDisposition::AmbiguousInFlightFailure,
            false,
            WalletDispositionNarrowing::PostCustody(
                PostCustodyWalletDisposition::AmbiguousInFlight,
            ),
        ),
    ];

    // Act
    let evaluated: Vec<_> = cases
        .iter()
        .map(|&(disposition, expected_permits, expected_narrowing)| {
            let permits = disposition.permits_single_use_recovery();
            let narrowed = disposition.into_narrowing();
            let widened = narrowed.into_disposition();
            (
                disposition,
                expected_permits,
                expected_narrowing,
                permits,
                narrowed,
                widened,
            )
        })
        .collect();
    let rep_val = ReplayedWalletDisposition::ValueRefusal.into_disposition();
    let rep_settled = ReplayedWalletDisposition::SettledPostEffect.into_disposition();
    let cap_inspect =
        WalletFailedCapability::for_operation(WalletOperationKind::InspectActiveSession);
    let cap_sign =
        WalletFailedCapability::for_operation(WalletOperationKind::SignExplicitNonceIntent);

    // Assert
    for (disposition, expected_permits, expected_narrowing, permits, narrowed, widened) in evaluated
    {
        assert_eq!(permits, expected_permits);
        assert_eq!(narrowed, expected_narrowing);
        assert_eq!(widened, disposition);
    }
    assert_eq!(rep_val, WalletDisposition::ValueRefusal);
    assert_eq!(rep_settled, WalletDisposition::SettledPostEffectFailure);
    assert_eq!(cap_inspect, WalletFailedCapability::ActiveSessionInspection);
    assert_eq!(cap_sign, WalletFailedCapability::ExplicitNonceIntentSigning);
} // disposition_narrowing_widening_and_operation_capability_mapping_are_exact

/// Covers: IW-07@v2, BS32, BRANCH-REFUSAL-DETAIL-WIDEN-AND-NARROW@v2
/// Contract: all 14 LiveWalletRefusalDetail variants widen 1-to-1 into WalletRefusalDetail and narrow back to Live, while ReplayedFailure narrows to Replayed.
/// Arrange: all 14 distinct LiveWalletRefusalDetail variants plus a WalletRefusalDetail::ReplayedFailure carrying a built ObservedSettlementOutcome.
/// Act: widen every live variant via into_refusal_detail and narrow every WalletRefusalDetail via into_narrowing.
/// Assert: every live variant round-trips losslessly into WalletRefusalDetailNarrowing::Live and ReplayedFailure narrows into WalletRefusalDetailNarrowing::Replayed.
#[test]
fn refusal_detail_widening_and_narrowing_partition_all_live_and_replayed_arms() {
    // Arrange
    let base_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::Eip155),
        chain_id: Some(8_453),
    });
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let base_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(base_chain.clone()),
        principal: None,
    });
    let pq_account = build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
        chain_id: Some(pq_chain.clone()),
        principal: None,
    });
    let target_contract = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x33_u8; 20]),
            }),
        )),
    });
    let nonce = build_intent_nonce(IntentNonceConstructorParamsOverrides {
        counter: Some(7),
        ..IntentNonceConstructorParamsOverrides::default()
    });
    let live_variants = [
        LiveWalletRefusalDetail::ReceiptFormRefusal {
            refused_slot: WalletRefusedSlot::Input {
                slot: WalletInputSlot::SigningRequest,
            },
        },
        LiveWalletRefusalDetail::UnselectedIdentifier {
            identifier: WalletIdentifier::WalletConnect,
        },
        LiveWalletRefusalDetail::LiveLeaseConflict,
        LiveWalletRefusalDetail::KeyPayloadMismatch,
        LiveWalletRefusalDetail::AlreadyClaimedSingleUseOutput,
        LiveWalletRefusalDetail::SecretIsolation {
            violation: WalletSecretIsolationRefusal::ForbiddenSecretMaterial {
                material_kind: SecretMaterialKind::HolderSeed,
                custody_class: SecretCustodyClass::CustodyProtected,
            },
        },
        LiveWalletRefusalDetail::DeclarationValidation {
            error: Box::new(WalletDeclarationError::EmptyProductEncoding),
        },
        LiveWalletRefusalDetail::NamespaceOrProtocol {
            wallet_identifier: WalletIdentifier::Eip1193,
            namespace: Caip2ChainNamespace::ChainPq,
            protocol: WalletSigningProtocol::ChainPqCtSignIntent,
        },
        LiveWalletRefusalDetail::ChainOrAccountMismatch {
            expected_chain_id: Box::new(base_chain.clone()),
            actual_chain_id: Box::new(pq_chain),
            expected_account: Box::new(base_account.clone()),
            actual_account: Box::new(pq_account),
        },
        LiveWalletRefusalDetail::AccessScope {
            violation: WalletAccessScopeRefusal::TargetContract {
                target_contract: Box::new(target_contract),
                expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
        },
        LiveWalletRefusalDetail::SignerAuthority {
            action_kind: IntentActionKind::RotatePqKeyCommitment,
            actual_scheme: SignatureSchemeId::Ed25519,
            pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
            signer_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
        },
        LiveWalletRefusalDetail::UserPromptRejected {
            operation: WalletOperationKind::SignExplicitNonceIntent,
            target_chain_id: Box::new(base_chain),
            signer_account: Box::new(base_account),
            intent_nonce: Some(nonce),
        },
        LiveWalletRefusalDetail::EmittedSignedIntentForm {
            expected_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            actual_form: Some(SignedIntentFormDescriptor::EvmEip712),
        },
        LiveWalletRefusalDetail::CompositionContract {
            violation: WalletCompositionContractRefusal::UnsupportedExecutionScope {
                actual_scope: IdempotencyScopeKind::SagaRun,
            },
        },
    ];
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = WalletRefusalDetail::ReplayedFailure {
        outcome: Box::new(outcome.clone()),
    };

    // Act
    let round_tripped: Vec<_> = live_variants
        .into_iter()
        .map(|live| {
            let narrowed = live.clone().into_refusal_detail().into_narrowing();
            (live, narrowed)
        })
        .collect();
    let narrowed_replayed = replayed.into_narrowing();

    // Assert
    assert_eq!(round_tripped.len(), 14);
    for (live, narrowed) in round_tripped {
        assert_eq!(narrowed, WalletRefusalDetailNarrowing::Live(live));
    }
    assert_eq!(
        narrowed_replayed,
        WalletRefusalDetailNarrowing::Replayed(Box::new(outcome))
    );
} // refusal_detail_widening_and_narrowing_partition_all_live_and_replayed_arms
