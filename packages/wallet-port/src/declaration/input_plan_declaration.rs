//! Implementations for `WalletInput`, `WalletOutput`, and `WalletStagePlanParams`.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CompositeInputFingerprintParams, InputFingerprint,
};
use boundary_wrappers::secret_wrapper::{KeyedDigest, KeyedDigestParams};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUsePayloadKind, SingleUseScope,
};
use protocol_products::deployment_identity::{
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PrincipalId, PrincipalIdReceiptParams,
    ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, IntentActionKind,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    MAX_WALLET_ALLOWED_CONTRACTS, MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
    WALLET_INPUT_FINGERPRINT_CUSTOMIZATION, WALLET_INPUT_SLOT_HEADER_BYTES,
    WALLET_SESSION_AUTH_DIGEST_CUSTOMIZATION, WALLET_TICKET_DIGEST_CUSTOMIZATION,
    WalletCustodyIsolationPosture, WalletDeclarationDomain, WalletOperationKind,
    WalletPqAnchorRequirement, WalletPresenceTicketPolicy, WalletRequiredDeclarationSet,
    WalletSessionAuthPolicy, WalletSessionFormDescriptor, WalletSigningProtocol,
    WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{Caip10AccountId, WalletCallBounds};
use super::interface_error::WalletDeclarationError;
use super::interface_products::{
    WalletInput, WalletInputFingerprintParams, WalletInputFingerprintReturn, WalletInputForms,
    WalletIsolationValidationReturn, WalletOutput, WalletOutputForms, WalletOutputSlotInheritance,
    WalletStagePlanParams, WalletStagePlanParamsConstructorParams, WalletStagePlanParamsReturn,
};

impl WalletInput {
    /// Non-consumingly projects the closed per-slot form bundle [`WalletInputForms`].
    #[must_use]
    pub fn input_forms(&self) -> WalletInputForms {
        WalletInputForms {
            operation: self.operation,
            session_form: self.session_binding.form_descriptor(),
            signing_request_form: self
                .signing_request
                .as_ref()
                .map(super::interface_products::WalletSigningRequest::form_descriptor),
            signer_commitment_form: self
                .signer_key_commitment
                .as_ref()
                .map(protocol_products::key_commitment::HandshakeKeyCommitment::form_descriptor),
            pq_rotation_anchor_form: self
                .pq_rotation_anchor
                .as_ref()
                .map(protocol_products::key_commitment::PqKeyCommitment::form_descriptor),
            presence_ticket_form: self
                .presence_ticket
                .as_ref()
                .map(boundary_wrappers::single_use_wrapper::SingleUseWrapper::form_descriptor),
            session_auth_secret_form: self
                .session_auth_token
                .as_ref()
                .map(boundary_wrappers::secret_wrapper::SecretWrapper::form_descriptor),
        }
    }

    /// Validates `IW-07` signing-only secret isolation across optional `presence_ticket` and `session_auth_token` without consuming `self`.
    pub fn validate_signing_only_isolation(&self) -> WalletIsolationValidationReturn {
        if let Some(ticket) = &self.presence_ticket {
            let desc = ticket.form_descriptor();
            match desc.payload_kind() {
                SingleUsePayloadKind::Secret => {
                    return Err(
                        WalletDeclarationError::SecretSingleUseTicketForbiddenInExternalWallet,
                    );
                }
                SingleUsePayloadKind::Public => {
                    if desc.scope() != SingleUseScope::Unscoped
                        || desc.public_material_kind()
                            != Some(PublicSingleUseMaterialKind::PresenceConfirmationNonce)
                    {
                        return Err(WalletDeclarationError::InvalidPresenceTicketForm {
                            actual_form: desc,
                        });
                    }
                }
            }
        }
        if let Some(auth_token) = &self.session_auth_token {
            WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets
                .verify_secret_isolation(auth_token.form_descriptor())?;
        }
        Ok(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets)
    }

    /// Computes a deterministic secret-safe [`InputFingerprint`] across all occupied slots without consuming `self`.
    pub fn compute_input_fingerprint(
        &self,
        params: WalletInputFingerprintParams<'_>,
    ) -> WalletInputFingerprintReturn {
        if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(WalletDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            });
        }
        self.validate_signing_only_isolation()?;

        let header = [
            self.operation.wire_code(),
            self.session_binding.form_descriptor().wire_code(),
            self.signing_request
                .as_ref()
                .map_or(0_u8, |r| r.form_descriptor().wire_code()),
            self.signer_key_commitment
                .as_ref()
                .map_or(0_u8, |c| c.form_descriptor().wire_code()),
            self.pq_rotation_anchor
                .as_ref()
                .map_or(0_u8, |a| a.form_descriptor().wire_code()),
            u8::from(self.presence_ticket.is_some()),
            u8::from(self.session_auth_token.is_some()),
        ];
        let public_cap = WALLET_INPUT_SLOT_HEADER_BYTES
            .checked_add(params.context.len())
            .ok_or(WalletDeclarationError::EncodingLengthOverflow)?;
        let mut public_input = Vec::with_capacity(public_cap);
        public_input.extend_from_slice(&header);
        public_input.extend_from_slice(params.context);

        let digest_params = ProductKeyedDigestParams {
            secret: params.secret,
            digest_key: params.digest_key,
            context: params.context,
        };
        let mut digests: Vec<KeyedDigest> = Vec::with_capacity(6);
        digests.push(self.session_binding.keyed_digest(digest_params)?);
        if let Some(req) = &self.signing_request {
            digests.push(req.keyed_digest(digest_params)?);
        }
        if let Some(commitment) = &self.signer_key_commitment {
            digests.push(
                commitment
                    .keyed_digest(digest_params)
                    .map_err(WalletDeclarationError::KeyCommitment)?,
            );
        }
        if let Some(pq_anchor) = &self.pq_rotation_anchor {
            digests.push(
                pq_anchor
                    .keyed_digest(digest_params)
                    .map_err(WalletDeclarationError::KeyCommitment)?,
            );
        }
        if let Some(ticket) = &self.presence_ticket {
            digests.push(
                ticket
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: WALLET_TICKET_DIGEST_CUSTOMIZATION,
                        context: params.context,
                    })
                    .map_err(WalletDeclarationError::SingleUseWrapper)?,
            );
        }
        if let Some(auth_token) = &self.session_auth_token {
            digests.push(
                auth_token
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: WALLET_SESSION_AUTH_DIGEST_CUSTOMIZATION,
                        context: params.context,
                    })
                    .map_err(WalletDeclarationError::SecretWrapper)?,
            );
        }
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: params.digest_key,
            customization: WALLET_INPUT_FINGERPRINT_CUSTOMIZATION,
            public_input_bytes: &public_input,
            secret_digests: &digests,
        })
        .map_err(WalletDeclarationError::IdempotencyPrimitive)
    }
}

impl WalletOutput {
    /// Non-consumingly projects the closed per-slot output form bundle [`WalletOutputForms`].
    #[must_use]
    pub fn output_forms(&self) -> WalletOutputForms {
        WalletOutputForms {
            operation: self.operation,
            verified_session_form: self.verified_session.form_descriptor(),
            emitted_signed_intent_form: self.signed_intent.as_ref().map(
                protocol_products::intent_and_voucher_forms::SignedIntentProduct::form_descriptor,
            ),
            inheritance: WalletOutputSlotInheritance::canonical(),
        }
    }
}

impl WalletStagePlanParams {
    /// Validates namespace, protocol, operation, contract, scheme, anchor, and `Chain_PQ` response-floor invariants (`IW-07`, `BS32`).
    pub fn try_new(params: WalletStagePlanParamsConstructorParams) -> WalletStagePlanParamsReturn {
        let namespace = params.target_chain_id.namespace();
        let required_protocol = WalletSigningProtocol::for_caip2_namespace(namespace);
        if params.expected_signing_protocol != required_protocol {
            return Err(WalletDeclarationError::SessionProtocolMismatch {
                expected_protocol: required_protocol,
                actual_protocol: params.expected_signing_protocol,
            });
        }
        if params.expected_session_form.caip2_namespace() != namespace {
            return Err(WalletDeclarationError::NamespaceUnsupportedByWalletMember {
                wallet_identifier: params.expected_session_form.wallet_identifier(),
                namespace,
            });
        }
        if params.expected_signer_account.chain_id() != &params.target_chain_id {
            return Err(WalletDeclarationError::AccountChainIdMismatch {
                expected_chain_id: Box::new(params.target_chain_id),
                actual_chain_id: Box::new(params.expected_signer_account.chain_id().clone()),
            });
        }
        match params.operation {
            WalletOperationKind::InspectActiveSession => {
                if params.expected_signing_request_form.is_some() {
                    return Err(
                        WalletDeclarationError::PlanOperationRequestFormInconsistent {
                            operation: params.operation,
                            has_request_form: true,
                        },
                    );
                }
            }
            WalletOperationKind::SignExplicitNonceIntent => {
                let expected_req = params
                    .expected_session_form
                    .compatible_signing_request_form();
                match params.expected_signing_request_form {
                    None => {
                        return Err(
                            WalletDeclarationError::PlanOperationRequestFormInconsistent {
                                operation: params.operation,
                                has_request_form: false,
                            },
                        );
                    }
                    Some(actual_req) if actual_req != expected_req => {
                        return Err(WalletDeclarationError::SigningRequestFormMismatch {
                            expected_form: expected_req,
                            actual_form: actual_req,
                        });
                    }
                    Some(_) => {}
                }
            }
        }
        if params.allowed_target_contracts.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AllowedContracts,
            });
        }
        if params.allowed_target_contracts.len() > MAX_WALLET_ALLOWED_CONTRACTS {
            return Err(WalletDeclarationError::ScopeCollectionExceedsMaximum {
                domain: WalletDeclarationDomain::RequiredDeclarationSet,
                max_items: MAX_WALLET_ALLOWED_CONTRACTS,
                actual_items: params.allowed_target_contracts.len(),
            });
        }
        let expected_principal_form = params.expected_signing_protocol.principal_form();
        for contract in &params.allowed_target_contracts {
            let actual_form = contract.form_descriptor();
            if actual_form != expected_principal_form {
                return Err(
                    WalletDeclarationError::ScopeContractPrincipalFormUnsupported {
                        contract_form: actual_form,
                    },
                );
            }
            contract
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: expected_principal_form,
                })
                .map_err(WalletDeclarationError::DeploymentIdentity)?;
        }
        if params.allowed_actions.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::AllowedActions,
            });
        }
        if params.allowed_signing_schemes.is_empty() {
            return Err(WalletDeclarationError::EmptyRequiredDeclarationSet {
                required_set: WalletRequiredDeclarationSet::SupportedSigningSchemes,
            });
        }
        for &action_kind in &params.allowed_actions {
            for &scheme in &params.allowed_signing_schemes {
                if !params
                    .expected_signing_protocol
                    .admits_signer_scheme(scheme, action_kind)
                {
                    return Err(
                        WalletDeclarationError::DisallowedSignerSchemeForProtocolOrAction {
                            protocol: params.expected_signing_protocol,
                            action_kind,
                            actual_scheme: scheme,
                        },
                    );
                }
            }
        }
        let min_anchor = if params
            .allowed_actions
            .contains(&IntentActionKind::RotatePqKeyCommitment)
        {
            WalletPqAnchorRequirement::RotationGuardedMlDsa87
        } else if namespace == Caip2ChainNamespace::ChainPq {
            WalletPqAnchorRequirement::InitialOrRotatedMlDsa87
        } else {
            WalletPqAnchorRequirement::NotRequired
        };
        if params.pq_anchor_requirement < min_anchor {
            return Err(WalletDeclarationError::PlanPqAnchorPolicyInsufficient {
                required_minimum: min_anchor,
                actual_policy: params.pq_anchor_requirement,
            });
        }
        if !params
            .call_bounds
            .admits_namespace_response_floor(namespace)
        {
            return Err(
                WalletDeclarationError::ChainPqRpcResponseCeilingBelowFloor {
                    min_chain_pq_bytes: MIN_CHAIN_PQ_RPC_RESPONSE_CEILING_BYTES,
                    actual_bytes: params.call_bounds.max_rpc_response_bytes(),
                },
            );
        }
        Ok(Self {
            operation: params.operation,
            target_chain_id: params.target_chain_id,
            expected_signing_protocol: params.expected_signing_protocol,
            expected_session_form: params.expected_session_form,
            expected_signing_request_form: params.expected_signing_request_form,
            expected_signer_account: params.expected_signer_account,
            allowed_target_contracts: params.allowed_target_contracts,
            allowed_actions: params.allowed_actions,
            allowed_signing_schemes: params.allowed_signing_schemes,
            pq_anchor_requirement: params.pq_anchor_requirement,
            presence_ticket_policy: params.presence_ticket_policy,
            session_auth_policy: params.session_auth_policy,
            call_bounds: params.call_bounds,
        })
    }

    /// Projects the deterministic expected output form bundle for `self`.
    #[must_use]
    pub const fn expected_output_forms(&self) -> WalletOutputForms {
        let emitted_signed_intent_form = match (self.operation, self.expected_signing_request_form)
        {
            (
                WalletOperationKind::InspectActiveSession,
                None
                | Some(
                    WalletSigningRequestFormDescriptor::BaseEip712
                    | WalletSigningRequestFormDescriptor::ChainPqSignIntent,
                ),
            ) => None,
            (WalletOperationKind::SignExplicitNonceIntent, Some(req_form)) => {
                Some(req_form.emitted_signed_intent_form())
            }
            (WalletOperationKind::SignExplicitNonceIntent, None) => Some(
                self.expected_session_form
                    .compatible_signing_request_form()
                    .emitted_signed_intent_form(),
            ),
        };
        WalletOutputForms {
            operation: self.operation,
            verified_session_form: self.expected_session_form,
            emitted_signed_intent_form,
            inheritance: WalletOutputSlotInheritance::canonical(),
        }
    }

    /// Returns the planned wallet operation.
    #[must_use]
    pub const fn operation(&self) -> WalletOperationKind {
        self.operation
    }

    /// Borrows the target `CAIP-2` chain identifier.
    #[must_use]
    pub const fn target_chain_id(&self) -> &Caip2ChainId {
        &self.target_chain_id
    }

    /// Returns the expected signing protocol.
    #[must_use]
    pub const fn expected_signing_protocol(&self) -> WalletSigningProtocol {
        self.expected_signing_protocol
    }

    /// Returns the expected session form descriptor.
    #[must_use]
    pub const fn expected_session_form(&self) -> WalletSessionFormDescriptor {
        self.expected_session_form
    }

    /// Returns the optional expected signing-request form descriptor.
    #[must_use]
    pub const fn expected_signing_request_form(
        &self,
    ) -> Option<WalletSigningRequestFormDescriptor> {
        self.expected_signing_request_form
    }

    /// Borrows the expected `CAIP-10` signer account.
    #[must_use]
    pub const fn expected_signer_account(&self) -> &Caip10AccountId {
        &self.expected_signer_account
    }

    /// Borrows the allowed target contracts set.
    #[must_use]
    pub const fn allowed_target_contracts(&self) -> &BTreeSet<PrincipalId> {
        &self.allowed_target_contracts
    }

    /// Borrows the allowed intent actions set.
    #[must_use]
    pub const fn allowed_actions(&self) -> &BTreeSet<IntentActionKind> {
        &self.allowed_actions
    }

    /// Borrows the allowed signer schemes set.
    #[must_use]
    pub const fn allowed_signing_schemes(&self) -> &BTreeSet<SignatureSchemeId> {
        &self.allowed_signing_schemes
    }

    /// Returns the post-quantum anchor policy.
    #[must_use]
    pub const fn pq_anchor_requirement(&self) -> WalletPqAnchorRequirement {
        self.pq_anchor_requirement
    }

    /// Returns the presence-ticket policy.
    #[must_use]
    pub const fn presence_ticket_policy(&self) -> WalletPresenceTicketPolicy {
        self.presence_ticket_policy
    }

    /// Returns the transport session authentication secret policy.
    #[must_use]
    pub const fn session_auth_policy(&self) -> WalletSessionAuthPolicy {
        self.session_auth_policy
    }

    /// Returns the validated process-boundary call bounds.
    #[must_use]
    pub const fn call_bounds(&self) -> WalletCallBounds {
        self.call_bounds
    }
}
