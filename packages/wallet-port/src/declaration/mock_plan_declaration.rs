//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for `WalletStagePlanParams`, `CanonicalWalletDeclarationParams`, and `WalletMemberDeclaration`.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    WalletCrashRepetition, WalletCrossSlotRelation, WalletCustodyIsolationPosture,
    WalletEffectPosture, WalletIdentifier, WalletInnerFamilyKind, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{Caip10AccountId, WalletAccessScope, WalletCallBounds};
use super::interface_products::{
    CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile, WalletMemberDeclaration,
    WalletMemberDeclarationConstructorParams, WalletOutputInheritanceRule,
    WalletOutputSlotInheritance, WalletStagePlanParams, WalletStagePlanParamsConstructorParams,
};
use super::mock::{
    Caip10AccountIdConstructorParamsOverrides, Eip155Caip10AccountIdConstructorParamsOverrides,
    VerifiedEvmContractSetConstructorParamsOverrides, WalletAccessScopeConstructorParamsOverrides,
    WalletCallBoundsConstructorParamsOverrides, build_caip10_account_id,
    build_eip155_caip10_account_id, build_verified_evm_contract_set, build_wallet_access_scope,
    build_wallet_call_bounds,
};

pub use super::mock_io::{
    WalletInputFormsOverrides, WalletInputOverrides, WalletOutputFormsOverrides,
    WalletOutputInheritanceRuleOverrides, WalletOutputOverrides,
    WalletOutputSlotInheritanceOverrides, build_wallet_input, build_wallet_input_forms,
    build_wallet_output, build_wallet_output_forms, build_wallet_output_inheritance_rule,
    build_wallet_output_slot_inheritance,
};

/// Optional field overrides for [`build_wallet_stage_plan_params_constructor_params`] and [`build_wallet_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement planned operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement target `CAIP-2` chain ID.
    pub target_chain_id: Option<Caip2ChainId>,
    /// Optional replacement expected signing protocol.
    pub expected_signing_protocol: Option<WalletSigningProtocol>,
    /// Optional replacement expected session form descriptor.
    pub expected_session_form: Option<WalletSessionFormDescriptor>,
    /// Optional replacement expected signing-request form option.
    pub expected_signing_request_form: Option<Option<WalletSigningRequestFormDescriptor>>,
    /// Optional replacement expected `CAIP-10` signer account.
    pub expected_signer_account: Option<Caip10AccountId>,
    /// Optional replacement allowed target contracts set.
    pub allowed_target_contracts: Option<BTreeSet<PrincipalId>>,
    /// Optional replacement allowed actions set.
    pub allowed_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement allowed signing schemes set.
    pub allowed_signing_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement post-quantum anchor policy.
    pub pq_anchor_requirement: Option<WalletPqAnchorRequirement>,
    /// Optional replacement presence-ticket policy.
    pub presence_ticket_policy: Option<WalletPresenceTicketPolicy>,
    /// Optional replacement session-auth policy.
    pub session_auth_policy: Option<WalletSessionAuthPolicy>,
    /// Optional replacement call bounds.
    pub call_bounds: Option<WalletCallBounds>,
}

/// Builds valid [`WalletStagePlanParamsConstructorParams`] aligned across namespace, protocol, session form, and `BS32` constraints.
pub fn build_wallet_stage_plan_params_constructor_params(
    overrides: WalletStagePlanParamsConstructorParamsOverrides,
) -> WalletStagePlanParamsConstructorParams {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let expected_signer_account = overrides.expected_signer_account.unwrap_or_else(|| {
        build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
            chain_id: overrides.target_chain_id.clone(),
            principal: None,
        })
    });
    let target_chain_id = overrides
        .target_chain_id
        .unwrap_or_else(|| expected_signer_account.chain_id().clone());
    let namespace = target_chain_id.namespace();
    let expected_signing_protocol = overrides
        .expected_signing_protocol
        .unwrap_or_else(|| WalletSigningProtocol::for_caip2_namespace(namespace));
    let expected_session_form = overrides.expected_session_form.unwrap_or(match namespace {
        Caip2ChainNamespace::Eip155 => WalletSessionFormDescriptor::Eip1193BaseEip712,
        Caip2ChainNamespace::ChainPq => WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
    });
    let default_request_form = if operation.requires_signing_request() {
        Some(expected_session_form.compatible_signing_request_form())
    } else {
        None
    };
    let allowed_target_contracts = overrides.allowed_target_contracts.unwrap_or_else(|| {
        let scope = build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
            wallet_identifier: Some(expected_session_form.wallet_identifier()),
            allowed_chains: Some(BTreeSet::from([target_chain_id.clone()])),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        });
        scope.allowed_contracts().clone()
    });
    let allowed_actions = overrides
        .allowed_actions
        .unwrap_or_else(|| BTreeSet::from([IntentActionKind::Lock]));
    let requires_mldsa87 = namespace == Caip2ChainNamespace::ChainPq
        || allowed_actions.contains(&IntentActionKind::RotatePqKeyCommitment);
    let allowed_signing_schemes = overrides.allowed_signing_schemes.unwrap_or_else(|| {
        if requires_mldsa87 {
            BTreeSet::from([SignatureSchemeId::MlDsa87])
        } else {
            BTreeSet::from([SignatureSchemeId::Secp256k1])
        }
    });
    let pq_anchor_requirement = overrides.pq_anchor_requirement.unwrap_or_else(|| {
        if allowed_actions.contains(&IntentActionKind::RotatePqKeyCommitment) {
            WalletPqAnchorRequirement::RotationGuardedMlDsa87
        } else if namespace == Caip2ChainNamespace::ChainPq {
            WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
        } else {
            WalletPqAnchorRequirement::NotRequired
        }
    });
    WalletStagePlanParamsConstructorParams {
        operation,
        target_chain_id,
        expected_signing_protocol,
        expected_session_form,
        expected_signing_request_form: overrides
            .expected_signing_request_form
            .unwrap_or(default_request_form),
        expected_signer_account,
        allowed_target_contracts,
        allowed_actions,
        allowed_signing_schemes,
        pq_anchor_requirement,
        presence_ticket_policy: overrides
            .presence_ticket_policy
            .unwrap_or(WalletPresenceTicketPolicy::OptionalPublicPresenceNonce),
        session_auth_policy: overrides
            .session_auth_policy
            .unwrap_or(WalletSessionAuthPolicy::MemoryOnlyVerificationToken),
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a valid real [`WalletStagePlanParams`] via [`WalletStagePlanParams::try_new`].
pub fn build_wallet_stage_plan_params(
    overrides: WalletStagePlanParamsConstructorParamsOverrides,
) -> WalletStagePlanParams {
    WalletStagePlanParams::try_new(build_wallet_stage_plan_params_constructor_params(overrides))
        .expect("built WalletStagePlanParamsConstructorParams satisfy plan invariants")
}

/// Optional field overrides for [`build_canonical_wallet_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CanonicalWalletDeclarationParamsOverrides {
    /// Optional replacement canonical namespace profile.
    pub profile: Option<CanonicalWalletNamespaceProfile>,
    /// Optional replacement mandatory primary action.
    pub primary_action: Option<IntentActionKind>,
    /// Optional replacement additional allowed actions.
    pub additional_actions: Option<BTreeSet<IntentActionKind>>,
    /// Optional replacement transport session auth policy.
    pub session_auth_policy: Option<WalletSessionAuthPolicy>,
    /// Optional replacement declared inner family set.
    pub declared_inner_families: Option<BTreeSet<WalletInnerFamilyKind>>,
}

/// Builds valid [`CanonicalWalletDeclarationParams`] defaulting to `Eip1193BaseOnly`.
pub fn build_canonical_wallet_declaration_params(
    overrides: CanonicalWalletDeclarationParamsOverrides,
) -> CanonicalWalletDeclarationParams {
    CanonicalWalletDeclarationParams {
        profile: overrides.profile.unwrap_or_else(|| {
            CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
                primary_account: build_eip155_caip10_account_id(
                    Eip155Caip10AccountIdConstructorParamsOverrides::default(),
                ),
                contracts: build_verified_evm_contract_set(
                    VerifiedEvmContractSetConstructorParamsOverrides::default(),
                ),
                call_bounds: build_wallet_call_bounds(
                    WalletCallBoundsConstructorParamsOverrides::default(),
                ),
            }
        }),
        primary_action: overrides.primary_action.unwrap_or(IntentActionKind::Lock),
        additional_actions: overrides.additional_actions.unwrap_or_default(),
        session_auth_policy: overrides
            .session_auth_policy
            .unwrap_or(WalletSessionAuthPolicy::NoTransportAuthSecret),
        declared_inner_families: overrides
            .declared_inner_families
            .unwrap_or_else(|| BTreeSet::from([WalletInnerFamilyKind::Signature])),
    }
}

/// Optional field overrides for [`build_wallet_member_declaration_constructor_params`] and [`build_wallet_member_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletMemberDeclarationConstructorParamsOverrides {
    /// Optional replacement external wallet member identifier.
    pub member_id: Option<WalletIdentifier>,
    /// Optional replacement holder access scope.
    pub access_scope: Option<WalletAccessScope>,
    /// Optional replacement process-boundary call bounds.
    pub call_bounds: Option<WalletCallBounds>,
    /// Optional replacement custody isolation posture.
    pub isolation_posture: Option<WalletCustodyIsolationPosture>,
    /// Optional replacement accepted wallet operations.
    pub accepted_operations: Option<BTreeSet<WalletOperationKind>>,
    /// Optional replacement accepted session forms.
    pub accepted_session_forms: Option<BTreeSet<WalletSessionFormDescriptor>>,
    /// Optional replacement accepted signing-request forms.
    pub accepted_signing_request_forms: Option<BTreeSet<WalletSigningRequestFormDescriptor>>,
    /// Optional replacement accepted signer commitment forms.
    pub accepted_signer_commitment_forms: Option<BTreeSet<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted PQ anchor forms.
    pub accepted_pq_anchor_forms: Option<BTreeSet<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement accepted presence-ticket payload kinds.
    pub accepted_presence_ticket_payload_kinds: Option<BTreeSet<SingleUsePayloadKind>>,
    /// Optional replacement transport session auth policy.
    pub session_auth_policy: Option<WalletSessionAuthPolicy>,
    /// Optional replacement supported signing schemes.
    pub supported_signing_schemes: Option<BTreeSet<SignatureSchemeId>>,
    /// Optional replacement emitted signed-intent forms.
    pub emitted_signed_intent_forms: Option<BTreeSet<SignedIntentFormDescriptor>>,
    /// Optional replacement output inheritance rules.
    pub output_inheritance_rules: Option<BTreeSet<WalletOutputInheritanceRule>>,
    /// Optional replacement required cross-slot relations.
    pub required_cross_slot_relations: Option<BTreeSet<WalletCrossSlotRelation>>,
    /// Optional replacement declared inner families.
    pub declared_inner_families: Option<BTreeSet<WalletInnerFamilyKind>>,
    /// Optional replacement effect posture.
    pub effect_posture: Option<WalletEffectPosture>,
    /// Optional replacement crash-repetition posture.
    pub crash_repetition: Option<WalletCrashRepetition>,
}

/// Builds valid [`WalletMemberDeclarationConstructorParams`] aligned with `member_id` and `access_scope`.
pub fn build_wallet_member_declaration_constructor_params(
    overrides: WalletMemberDeclarationConstructorParamsOverrides,
) -> WalletMemberDeclarationConstructorParams {
    let member_id = overrides.member_id.unwrap_or(WalletIdentifier::Eip1193);
    let access_scope = overrides.access_scope.unwrap_or_else(|| {
        build_wallet_access_scope(WalletAccessScopeConstructorParamsOverrides {
            wallet_identifier: Some(member_id),
            ..WalletAccessScopeConstructorParamsOverrides::default()
        })
    });
    let accepted_session_forms = overrides.accepted_session_forms.unwrap_or_else(|| {
        access_scope
            .allowed_chains()
            .iter()
            .filter_map(|chain| {
                WalletSessionFormDescriptor::resolve(member_id, chain.namespace()).ok()
            })
            .collect()
    });
    let accepted_signing_request_forms =
        overrides.accepted_signing_request_forms.unwrap_or_else(|| {
            accepted_session_forms
                .iter()
                .map(|form| form.compatible_signing_request_form())
                .collect()
        });
    let emitted_signed_intent_forms = overrides.emitted_signed_intent_forms.unwrap_or_else(|| {
        accepted_signing_request_forms
            .iter()
            .map(|form| form.emitted_signed_intent_form())
            .collect()
    });
    let has_pq_or_rotation = accepted_signing_request_forms
        .contains(&WalletSigningRequestFormDescriptor::ChainPqSignIntent)
        || access_scope
            .allowed_actions()
            .contains(&IntentActionKind::RotatePqKeyCommitment);
    let accepted_pq_anchor_forms = overrides.accepted_pq_anchor_forms.unwrap_or_else(|| {
        if has_pq_or_rotation {
            BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])
        } else {
            BTreeSet::new()
        }
    });
    let supported_signing_schemes = overrides.supported_signing_schemes.unwrap_or_else(|| {
        if has_pq_or_rotation {
            BTreeSet::from([SignatureSchemeId::Secp256k1, SignatureSchemeId::MlDsa87])
        } else {
            BTreeSet::from([SignatureSchemeId::Secp256k1])
        }
    });
    WalletMemberDeclarationConstructorParams {
        member_id,
        access_scope,
        call_bounds: overrides.call_bounds.unwrap_or_else(|| {
            build_wallet_call_bounds(WalletCallBoundsConstructorParamsOverrides::default())
        }),
        isolation_posture: overrides
            .isolation_posture
            .unwrap_or(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| WalletOperationKind::ALL.into_iter().collect()),
        accepted_session_forms,
        accepted_signing_request_forms,
        accepted_signer_commitment_forms: overrides
            .accepted_signer_commitment_forms
            .unwrap_or_else(|| {
                BTreeSet::from([HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner])
            }),
        accepted_pq_anchor_forms,
        accepted_presence_ticket_payload_kinds: overrides
            .accepted_presence_ticket_payload_kinds
            .unwrap_or_else(|| BTreeSet::from([SingleUsePayloadKind::Public])),
        session_auth_policy: overrides
            .session_auth_policy
            .unwrap_or(WalletSessionAuthPolicy::MemoryOnlyVerificationToken),
        supported_signing_schemes,
        emitted_signed_intent_forms,
        output_inheritance_rules: overrides.output_inheritance_rules.unwrap_or_else(|| {
            WalletOutputSlotInheritance::rules_for_operation(
                WalletOperationKind::SignExplicitNonceIntent,
            )
        }),
        required_cross_slot_relations: overrides
            .required_cross_slot_relations
            .unwrap_or_else(|| WalletCrossSlotRelation::ALL.into_iter().collect()),
        declared_inner_families: overrides
            .declared_inner_families
            .unwrap_or_else(|| BTreeSet::from([WalletInnerFamilyKind::Signature])),
        effect_posture: overrides
            .effect_posture
            .unwrap_or(WalletEffectPosture::SigningOnlyNonIrreversible),
        crash_repetition: overrides
            .crash_repetition
            .unwrap_or(WalletCrashRepetition::SideEffectFreePromptRepeatable),
    }
}

/// Builds a valid real [`WalletMemberDeclaration`] via [`WalletMemberDeclaration::try_new`].
pub fn build_wallet_member_declaration(
    overrides: WalletMemberDeclarationConstructorParamsOverrides,
) -> WalletMemberDeclaration {
    WalletMemberDeclaration::try_new(build_wallet_member_declaration_constructor_params(
        overrides,
    ))
    .expect("built WalletMemberDeclarationConstructorParams satisfy declaration invariants")
}
