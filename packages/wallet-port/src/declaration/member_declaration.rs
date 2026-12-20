//! Implementation for [`WalletMemberDeclaration`] (`try_new`, `from_profile`, and getters).

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES, WalletCrashRepetition, WalletCrossSlotRelation,
    WalletCustodyIsolationPosture, WalletEffectPosture, WalletIdentifier, WalletInnerFamilyKind,
    WalletOperationKind, WalletRequiredDeclarationSet, WalletSessionAuthPolicy,
    WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    ValidatedWalletAccessScopeParams, ValidatedWalletChainScope, VerifiedEip155AccountSet,
    VerifiedWalletConnectScope, WalletAccessScope, WalletCallBounds,
};
use super::interface_error::WalletDeclarationError;
use super::interface_products::{
    CanonicalWalletDeclarationParams, CanonicalWalletNamespaceProfile, WalletMemberDeclaration,
    WalletMemberDeclarationConstructorParams, WalletMemberDeclarationReturn,
    WalletOutputInheritanceRule, WalletOutputSlotInheritance,
};

impl WalletMemberDeclaration {
    /// Validates declaration completeness, signing-only isolation, member/form/scope coherence, and `BS32` post-quantum floors.
    pub fn try_new(
        params: WalletMemberDeclarationConstructorParams,
    ) -> WalletMemberDeclarationReturn {
        if params.accepted_operations.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AcceptedOperations,
            });
        }
        if params.accepted_session_forms.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AcceptedSessionForms,
            });
        }
        if params.accepted_signing_request_forms.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AcceptedSigningRequestForms,
            });
        }
        if params.accepted_signer_commitment_forms.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AcceptedSignerCommitmentForms,
            });
        }
        if params.supported_signing_schemes.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::SupportedSigningSchemes,
            });
        }
        if params.emitted_signed_intent_forms.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::EmittedSignedIntentForms,
            });
        }
        if params.output_inheritance_rules.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::OutputInheritanceRules,
            });
        }
        if params.required_cross_slot_relations.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::RequiredCrossSlotRelations,
            });
        }
        if params
            .accepted_presence_ticket_payload_kinds
            .contains(&SingleUsePayloadKind::Secret)
        {
            return Err(WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet);
        }
        if params.access_scope.wallet_identifier() != params.member_id {
            return Err(WalletDeclarationError::DeclarationScopeMemberMismatch {
                declared_member: params.member_id,
                scope_member: params.access_scope.wallet_identifier(),
            });
        }
        let mut covered_namespaces = BTreeSet::new();
        let mut expected_req_forms = BTreeSet::new();
        for &session_form in &params.accepted_session_forms {
            if session_form.wallet_identifier() != params.member_id {
                return Err(
                    WalletDeclarationError::DeclarationSessionFormBelongsToDifferentMember {
                        declared_member: params.member_id,
                        session_form,
                    },
                );
            }
            covered_namespaces.insert(session_form.caip2_namespace());
            expected_req_forms.insert(session_form.compatible_signing_request_form());
        }
        if params.accepted_signing_request_forms != expected_req_forms {
            return Err(WalletDeclarationError::DeclarationRequestFormsMismatchSessionForms);
        }
        let expected_emitted_forms: BTreeSet<SignedIntentFormDescriptor> = params
            .accepted_signing_request_forms
            .iter()
            .map(|f| f.emitted_signed_intent_form())
            .collect();
        if params.emitted_signed_intent_forms != expected_emitted_forms {
            return Err(WalletDeclarationError::DeclarationEmittedFormsMismatchRequestForms);
        }
        for chain in params.access_scope.allowed_chains() {
            if !covered_namespaces.contains(&chain.namespace()) {
                return Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                    wallet_identifier: params.member_id,
                    namespace: chain.namespace(),
                });
            }
        }
        let declares_chain_pq = params
            .accepted_signing_request_forms
            .contains(&WalletSigningRequestFormDescriptor::ChainPqSignIntent);
        let allows_rotation = params
            .access_scope
            .allowed_actions()
            .contains(&IntentActionKind::RotatePqKeyCommitment);
        if (declares_chain_pq || allows_rotation)
            && !params
                .supported_signing_schemes
                .contains(&SignatureSchemeId::MlDsa87)
        {
            return Err(WalletDeclarationError::DeclarationMissingMlDsa87ForPqOrRotation);
        }
        if declares_chain_pq && params.accepted_pq_anchor_forms.is_empty() {
            return Err(WalletDeclarationError::DeclarationMissingRequiredPqAnchorForms);
        }
        if allows_rotation
            && !params
                .accepted_pq_anchor_forms
                .contains(&PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87)
        {
            return Err(WalletDeclarationError::DeclarationMissingRequiredPqAnchorForms);
        }
        if declares_chain_pq
            && !params
                .call_bounds
                .admits_namespace_response_floor(Caip2ChainNamespace::ChainPq)
        {
            return Err(
                WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor {
                    min_chain_pq_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                    actual_bytes: params.call_bounds.max_rpc_response_bytes(),
                },
            );
        }
        Ok(Self {
            member_id: params.member_id,
            access_scope: params.access_scope,
            call_bounds: params.call_bounds,
            isolation_posture: params.isolation_posture,
            accepted_operations: params.accepted_operations,
            accepted_session_forms: params.accepted_session_forms,
            accepted_signing_request_forms: params.accepted_signing_request_forms,
            accepted_signer_commitment_forms: params.accepted_signer_commitment_forms,
            accepted_pq_anchor_forms: params.accepted_pq_anchor_forms,
            accepted_presence_ticket_payload_kinds: params.accepted_presence_ticket_payload_kinds,
            session_auth_policy: params.session_auth_policy,
            supported_signing_schemes: params.supported_signing_schemes,
            emitted_signed_intent_forms: params.emitted_signed_intent_forms,
            output_inheritance_rules: params.output_inheritance_rules,
            required_cross_slot_relations: params.required_cross_slot_relations,
            declared_inner_families: params.declared_inner_families,
            effect_posture: params.effect_posture,
            crash_repetition: params.crash_repetition,
        })
    }

    /// Infallibly constructs a canonical [`WalletMemberDeclaration`] from a validated [`CanonicalWalletNamespaceProfile`] with zero runtime checks.
    #[must_use]
    pub fn from_profile(params: CanonicalWalletDeclarationParams) -> Self {
        let mut actions = params.additional_actions;
        actions.insert(params.primary_action);
        let allows_rotation = actions.contains(&IntentActionKind::RotatePqKeyCommitment);
        let (member_id, access_scope, call_bounds, session_forms, declares_pq) = match params
            .profile
        {
            CanonicalWalletNamespaceProfile::Eip1193BaseOnly {
                primary_account,
                contracts,
                call_bounds,
            } => {
                let accounts = VerifiedEip155AccountSet {
                    accounts: BTreeSet::from([primary_account.clone()]),
                    allowed_chains: BTreeSet::from([primary_account
                        .chain_id()
                        .clone()
                        .into_caip2_chain_id()]),
                    allowed_accounts: BTreeSet::from([primary_account.into_caip10_account_id()]),
                };
                let scope = WalletAccessScope::from_validated(ValidatedWalletAccessScopeParams {
                    chain_scope: ValidatedWalletChainScope::Eip1193Base {
                        accounts,
                        contracts,
                    },
                    primary_action: params.primary_action,
                    additional_actions: actions.clone(),
                });
                (
                    WalletIdentifier::Eip1193,
                    scope,
                    call_bounds,
                    BTreeSet::from([WalletSessionFormDescriptor::Eip1193BaseEip712]),
                    false,
                )
            }
            CanonicalWalletNamespaceProfile::WalletConnectBaseOnly {
                primary_account,
                contracts,
                call_bounds,
            } => {
                let chain = primary_account.chain_id().clone().into_caip2_chain_id();
                let acct = primary_account.into_caip10_account_id();
                let scope = WalletAccessScope::from_validated(ValidatedWalletAccessScopeParams {
                    chain_scope: ValidatedWalletChainScope::WalletConnectScoped(
                        VerifiedWalletConnectScope {
                            allowed_chains: BTreeSet::from([chain]),
                            allowed_accounts: BTreeSet::from([acct]),
                            allowed_contracts: contracts.contracts,
                        },
                    ),
                    primary_action: params.primary_action,
                    additional_actions: actions.clone(),
                });
                (
                    WalletIdentifier::WalletConnect,
                    scope,
                    call_bounds,
                    BTreeSet::from([WalletSessionFormDescriptor::WalletConnectBaseEip712]),
                    false,
                )
            }
            CanonicalWalletNamespaceProfile::WalletConnectChainPqOnly {
                primary_account,
                contracts,
                call_bounds,
            } => {
                let chain = primary_account.chain_id().clone().into_caip2_chain_id();
                let acct = primary_account.into_caip10_account_id();
                let scope = WalletAccessScope::from_validated(ValidatedWalletAccessScopeParams {
                    chain_scope: ValidatedWalletChainScope::WalletConnectScoped(
                        VerifiedWalletConnectScope {
                            allowed_chains: BTreeSet::from([chain]),
                            allowed_accounts: BTreeSet::from([acct]),
                            allowed_contracts: contracts.contracts,
                        },
                    ),
                    primary_action: params.primary_action,
                    additional_actions: actions.clone(),
                });
                (
                    WalletIdentifier::WalletConnect,
                    scope,
                    call_bounds.call_bounds(),
                    BTreeSet::from([WalletSessionFormDescriptor::WalletConnectChainPqSignIntent]),
                    true,
                )
            }
            CanonicalWalletNamespaceProfile::WalletConnectDualChain {
                base_account,
                chain_pq_account,
                contracts,
                call_bounds,
            } => {
                let chains = BTreeSet::from([
                    base_account.chain_id().clone().into_caip2_chain_id(),
                    chain_pq_account.chain_id().clone().into_caip2_chain_id(),
                ]);
                let accounts = BTreeSet::from([
                    base_account.into_caip10_account_id(),
                    chain_pq_account.into_caip10_account_id(),
                ]);
                let scope = WalletAccessScope::from_validated(ValidatedWalletAccessScopeParams {
                    chain_scope: ValidatedWalletChainScope::WalletConnectScoped(
                        VerifiedWalletConnectScope {
                            allowed_chains: chains,
                            allowed_accounts: accounts,
                            allowed_contracts: contracts.contracts,
                        },
                    ),
                    primary_action: params.primary_action,
                    additional_actions: actions.clone(),
                });
                (
                    WalletIdentifier::WalletConnect,
                    scope,
                    call_bounds.call_bounds(),
                    BTreeSet::from([
                        WalletSessionFormDescriptor::WalletConnectBaseEip712,
                        WalletSessionFormDescriptor::WalletConnectChainPqSignIntent,
                    ]),
                    true,
                )
            }
        };
        let accepted_signing_request_forms: BTreeSet<WalletSigningRequestFormDescriptor> =
            session_forms
                .iter()
                .map(|f| f.compatible_signing_request_form())
                .collect();
        let emitted_signed_intent_forms: BTreeSet<SignedIntentFormDescriptor> =
            accepted_signing_request_forms
                .iter()
                .map(|f| f.emitted_signed_intent_form())
                .collect();
        let accepted_pq_anchor_forms = if declares_pq || allows_rotation {
            BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            ])
        } else {
            BTreeSet::new()
        };
        let supported_signing_schemes = if declares_pq || allows_rotation {
            BTreeSet::from([SignatureSchemeId::Secp256k1, SignatureSchemeId::MlDsa87])
        } else {
            BTreeSet::from([SignatureSchemeId::Secp256k1])
        };
        Self {
            member_id,
            access_scope,
            call_bounds,
            isolation_posture: WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets,
            accepted_operations: WalletOperationKind::ALL.into_iter().collect(),
            accepted_session_forms: session_forms,
            accepted_signing_request_forms,
            accepted_signer_commitment_forms: BTreeSet::from([
                HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            ]),
            accepted_pq_anchor_forms,
            accepted_presence_ticket_payload_kinds: BTreeSet::from([SingleUsePayloadKind::Public]),
            session_auth_policy: params.session_auth_policy,
            supported_signing_schemes,
            emitted_signed_intent_forms,
            output_inheritance_rules: WalletOutputSlotInheritance::rules_for_operation(
                WalletOperationKind::SignExplicitNonceIntent,
            ),
            required_cross_slot_relations: WalletCrossSlotRelation::ALL.into_iter().collect(),
            declared_inner_families: params.declared_inner_families,
            effect_posture: WalletEffectPosture::SigningOnlyNonIrreversible,
            crash_repetition: WalletCrashRepetition::SideEffectFreePromptRepeatable,
        }
    }

    /// Returns the declared external wallet member identifier.
    #[must_use]
    pub const fn member_id(&self) -> WalletIdentifier {
        self.member_id
    }

    /// Borrows the declared holder-scoped least-authority access scope.
    #[must_use]
    pub const fn access_scope(&self) -> &WalletAccessScope {
        &self.access_scope
    }

    /// Returns the declared process-boundary call bounds.
    #[must_use]
    pub const fn call_bounds(&self) -> WalletCallBounds {
        self.call_bounds
    }

    /// Returns the declared custody-isolation posture.
    #[must_use]
    pub const fn isolation_posture(&self) -> WalletCustodyIsolationPosture {
        self.isolation_posture
    }

    /// Borrows the accepted wallet operations set.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<WalletOperationKind> {
        &self.accepted_operations
    }

    /// Borrows the accepted session forms set.
    #[must_use]
    pub const fn accepted_session_forms(&self) -> &BTreeSet<WalletSessionFormDescriptor> {
        &self.accepted_session_forms
    }

    /// Borrows the accepted signing-request forms set.
    #[must_use]
    pub const fn accepted_signing_request_forms(
        &self,
    ) -> &BTreeSet<WalletSigningRequestFormDescriptor> {
        &self.accepted_signing_request_forms
    }

    /// Borrows the accepted handshake key-commitment forms set.
    #[must_use]
    pub const fn accepted_signer_commitment_forms(
        &self,
    ) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.accepted_signer_commitment_forms
    }

    /// Borrows the accepted post-quantum anchor forms set.
    #[must_use]
    pub const fn accepted_pq_anchor_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.accepted_pq_anchor_forms
    }

    /// Borrows the accepted single-use presence-ticket payload kinds set.
    #[must_use]
    pub const fn accepted_presence_ticket_payload_kinds(&self) -> &BTreeSet<SingleUsePayloadKind> {
        &self.accepted_presence_ticket_payload_kinds
    }

    /// Returns the transport session authentication secret policy.
    #[must_use]
    pub const fn session_auth_policy(&self) -> WalletSessionAuthPolicy {
        self.session_auth_policy
    }

    /// Borrows the supported signature schemes set.
    #[must_use]
    pub const fn supported_signing_schemes(&self) -> &BTreeSet<SignatureSchemeId> {
        &self.supported_signing_schemes
    }

    /// Borrows the emitted signed-intent forms set.
    #[must_use]
    pub const fn emitted_signed_intent_forms(&self) -> &BTreeSet<SignedIntentFormDescriptor> {
        &self.emitted_signed_intent_forms
    }

    /// Borrows the output inheritance rules set.
    #[must_use]
    pub const fn output_inheritance_rules(&self) -> &BTreeSet<WalletOutputInheritanceRule> {
        &self.output_inheritance_rules
    }

    /// Borrows the required cross-slot relations set.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<WalletCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Borrows the declared acyclic inner family dependencies set.
    #[must_use]
    pub const fn declared_inner_families(&self) -> &BTreeSet<WalletInnerFamilyKind> {
        &self.declared_inner_families
    }

    /// Returns the declared non-irreversible effect posture.
    #[must_use]
    pub const fn effect_posture(&self) -> WalletEffectPosture {
        self.effect_posture
    }

    /// Returns the declared crash-repetition posture.
    #[must_use]
    pub const fn crash_repetition(&self) -> WalletCrashRepetition {
        self.crash_repetition
    }
}
