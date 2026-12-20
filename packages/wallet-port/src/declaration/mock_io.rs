//! Reusable `test-support` builders for `WalletInputForms`, `WalletOutputInheritanceRule`, `WalletOutputSlotInheritance`, `WalletOutputForms`, `WalletInput`, and `WalletOutput`.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitReceipt,
    SingleUseCommitReceiptOverrides, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_commit_receipt,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProduct, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
    build_handshake_key_commitment, build_handshake_key_commitment_view, build_pq_key_commitment,
};

use super::interface::{
    WalletInheritedProperty, WalletInputSlot, WalletOperationKind, WalletOutputSlot,
    WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};
use super::interface_products::{
    WalletInput, WalletInputForms, WalletOutput, WalletOutputForms, WalletOutputInheritanceRule,
    WalletOutputSlotInheritance, WalletSessionBinding, WalletSigningRequest,
};
use super::mock_products::{
    DEFAULT_SIGNER_COMMITMENT_BYTE, WalletSessionBindingConstructorParamsOverrides,
    WalletSigningRequestConstructorParamsOverrides, build_wallet_session_binding,
    build_wallet_signing_request,
};

/// Optional field overrides for [`build_wallet_input_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletInputFormsOverrides {
    /// Optional replacement wallet operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement session form descriptor.
    pub session_form: Option<WalletSessionFormDescriptor>,
    /// Optional replacement signing-request form option.
    pub signing_request_form: Option<Option<WalletSigningRequestFormDescriptor>>,
    /// Optional replacement signer key-commitment form option.
    pub signer_commitment_form: Option<Option<HandshakeKeyCommitmentFormDescriptor>>,
    /// Optional replacement PQ anchor form option.
    pub pq_rotation_anchor_form: Option<Option<PqKeyCommitmentFormDescriptor>>,
    /// Optional replacement presence-ticket form option.
    pub presence_ticket_form: Option<Option<SingleUseFormDescriptor>>,
    /// Optional replacement session-auth secret form option.
    pub session_auth_secret_form: Option<Option<SecretFormDescriptor>>,
}

/// Builds a valid [`WalletInputForms`].
pub fn build_wallet_input_forms(overrides: WalletInputFormsOverrides) -> WalletInputForms {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let session_form = overrides
        .session_form
        .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712);
    let default_request_form = if operation.requires_signing_request() {
        Some(session_form.compatible_signing_request_form())
    } else {
        None
    };
    WalletInputForms {
        operation,
        session_form,
        signing_request_form: overrides
            .signing_request_form
            .unwrap_or(default_request_form),
        signer_commitment_form: overrides
            .signer_commitment_form
            .unwrap_or(Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner)),
        pq_rotation_anchor_form: overrides.pq_rotation_anchor_form.unwrap_or(None),
        presence_ticket_form: overrides.presence_ticket_form.unwrap_or(None),
        session_auth_secret_form: overrides.session_auth_secret_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_wallet_output_inheritance_rule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletOutputInheritanceRuleOverrides {
    /// Optional replacement output slot.
    pub output_slot: Option<WalletOutputSlot>,
    /// Optional replacement inherited property.
    pub inherited_property: Option<WalletInheritedProperty>,
    /// Optional replacement source input slot.
    pub source_input_slot: Option<WalletInputSlot>,
}

/// Builds a valid [`WalletOutputInheritanceRule`].
pub fn build_wallet_output_inheritance_rule(
    overrides: WalletOutputInheritanceRuleOverrides,
) -> WalletOutputInheritanceRule {
    WalletOutputInheritanceRule {
        output_slot: overrides
            .output_slot
            .unwrap_or(WalletOutputSlot::VerifiedSessionBinding),
        inherited_property: overrides
            .inherited_property
            .unwrap_or(WalletInheritedProperty::WalletMember),
        source_input_slot: overrides
            .source_input_slot
            .unwrap_or(WalletInputSlot::SessionBinding),
    }
}

/// Optional field overrides for [`build_wallet_output_slot_inheritance`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletOutputSlotInheritanceOverrides {
    /// Optional replacement verified-session member inheritance rule.
    pub verified_session_member: Option<WalletOutputInheritanceRule>,
    /// Optional replacement verified-session namespace inheritance rule.
    pub verified_session_namespace: Option<WalletOutputInheritanceRule>,
    /// Optional replacement verified-session principal-form inheritance rule.
    pub verified_session_principal_form: Option<WalletOutputInheritanceRule>,
    /// Optional replacement verified-session signing-protocol inheritance rule.
    pub verified_session_signing_protocol: Option<WalletOutputInheritanceRule>,
    /// Optional replacement signed-intent namespace inheritance rule.
    pub signed_intent_namespace: Option<WalletOutputInheritanceRule>,
    /// Optional replacement signed-intent principal-form inheritance rule.
    pub signed_intent_principal_form: Option<WalletOutputInheritanceRule>,
    /// Optional replacement signed-intent signing-protocol inheritance rule.
    pub signed_intent_signing_protocol: Option<WalletOutputInheritanceRule>,
    /// Optional replacement signed-intent emitted-form inheritance rule.
    pub signed_intent_emitted_form: Option<WalletOutputInheritanceRule>,
}

/// Builds a valid [`WalletOutputSlotInheritance`] defaulting to [`WalletOutputSlotInheritance::canonical`].
pub fn build_wallet_output_slot_inheritance(
    overrides: WalletOutputSlotInheritanceOverrides,
) -> WalletOutputSlotInheritance {
    let base = WalletOutputSlotInheritance::canonical();
    WalletOutputSlotInheritance {
        verified_session_member: overrides
            .verified_session_member
            .unwrap_or(base.verified_session_member),
        verified_session_namespace: overrides
            .verified_session_namespace
            .unwrap_or(base.verified_session_namespace),
        verified_session_principal_form: overrides
            .verified_session_principal_form
            .unwrap_or(base.verified_session_principal_form),
        verified_session_signing_protocol: overrides
            .verified_session_signing_protocol
            .unwrap_or(base.verified_session_signing_protocol),
        signed_intent_namespace: overrides
            .signed_intent_namespace
            .unwrap_or(base.signed_intent_namespace),
        signed_intent_principal_form: overrides
            .signed_intent_principal_form
            .unwrap_or(base.signed_intent_principal_form),
        signed_intent_signing_protocol: overrides
            .signed_intent_signing_protocol
            .unwrap_or(base.signed_intent_signing_protocol),
        signed_intent_emitted_form: overrides
            .signed_intent_emitted_form
            .unwrap_or(base.signed_intent_emitted_form),
    }
}

/// Optional field overrides for [`build_wallet_output_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletOutputFormsOverrides {
    /// Optional replacement wallet operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement verified session form descriptor.
    pub verified_session_form: Option<WalletSessionFormDescriptor>,
    /// Optional replacement emitted signed-intent form option.
    pub emitted_signed_intent_form: Option<Option<SignedIntentFormDescriptor>>,
    /// Optional replacement inheritance bundle.
    pub inheritance: Option<WalletOutputSlotInheritance>,
}

/// Builds a valid [`WalletOutputForms`].
pub fn build_wallet_output_forms(overrides: WalletOutputFormsOverrides) -> WalletOutputForms {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let verified_session_form = overrides
        .verified_session_form
        .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712);
    let default_emitted = if operation.emits_signed_intent() {
        Some(
            verified_session_form
                .compatible_signing_request_form()
                .emitted_signed_intent_form(),
        )
    } else {
        None
    };
    WalletOutputForms {
        operation,
        verified_session_form,
        emitted_signed_intent_form: overrides
            .emitted_signed_intent_form
            .unwrap_or(default_emitted),
        inheritance: overrides
            .inheritance
            .unwrap_or_else(WalletOutputSlotInheritance::canonical),
    }
}

/// Optional field overrides for [`build_wallet_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletInputOverrides {
    /// Optional replacement wallet operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement session binding.
    pub session_binding: Option<WalletSessionBinding>,
    /// Optional replacement signing request option.
    pub signing_request: Option<Option<WalletSigningRequest>>,
    /// Optional replacement signer key commitment option.
    pub signer_key_commitment: Option<Option<HandshakeKeyCommitment>>,
    /// Optional replacement PQ anchor commitment option.
    pub pq_rotation_anchor: Option<Option<PqKeyCommitment>>,
    /// Optional replacement public presence-confirmation ticket option.
    pub presence_ticket: Option<Option<SingleUseWrapper>>,
    /// Optional replacement memory-only verification token option.
    pub session_auth_token: Option<Option<SecretWrapper>>,
}

/// Builds a valid move-only [`WalletInput`] honoring `IW-07` signing-only isolation.
pub fn build_wallet_input(overrides: WalletInputOverrides) -> WalletInput {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let session_binding = overrides.session_binding.unwrap_or_else(|| {
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default())
    });
    let session_form = session_binding.form_descriptor();
    let default_request = if operation.requires_signing_request() {
        Some(build_wallet_signing_request(
            WalletSigningRequestConstructorParamsOverrides {
                form_descriptor: Some(session_form.compatible_signing_request_form()),
                view: None,
            },
        ))
    } else {
        None
    };
    let default_commitment = Some(build_handshake_key_commitment(
        HandshakeKeyCommitmentConstructorParamsOverrides {
            form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner),
            view: Some(build_handshake_key_commitment_view(
                HandshakeKeyCommitmentViewOverrides {
                    scheme_id: Some(match session_form.caip2_namespace() {
                        Caip2ChainNamespace::Eip155 => SignatureSchemeId::Secp256k1,
                        Caip2ChainNamespace::ChainPq => SignatureSchemeId::MlDsa87,
                    }),
                    commitment: Some([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
                },
            )),
        },
    ));
    let default_pq_anchor = match session_form.caip2_namespace() {
        Caip2ChainNamespace::Eip155 => None,
        Caip2ChainNamespace::ChainPq => Some(build_pq_key_commitment(
            PqKeyCommitmentConstructorParamsOverrides::default(),
        )),
    };
    let default_ticket = Some(build_public_single_use_wrapper(
        SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            }),
            material: Some(SingleUseMaterial::Public(vec![0x7A_u8; 16])),
        },
    ));
    let default_auth_token = Some(build_secret_wrapper(
        SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            }),
            secret_bytes: Some(vec![0x3C_u8; 32]),
        },
    ));
    WalletInput {
        operation,
        session_binding,
        signing_request: overrides.signing_request.unwrap_or(default_request),
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or(default_commitment),
        pq_rotation_anchor: overrides.pq_rotation_anchor.unwrap_or(default_pq_anchor),
        presence_ticket: overrides.presence_ticket.unwrap_or(default_ticket),
        session_auth_token: overrides.session_auth_token.unwrap_or(default_auth_token),
    }
}

/// Optional field overrides for [`build_wallet_output`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WalletOutputOverrides {
    /// Optional replacement wallet operation.
    pub operation: Option<WalletOperationKind>,
    /// Optional replacement verified session binding.
    pub verified_session: Option<WalletSessionBinding>,
    /// Optional replacement emitted `SignedIntentProduct` option.
    pub signed_intent: Option<Option<SignedIntentProduct>>,
    /// Optional replacement presence-ticket commit receipt option.
    pub presence_commit_receipt: Option<Option<SingleUseCommitReceipt>>,
}

/// Builds a valid move-only [`WalletOutput`].
pub fn build_wallet_output(overrides: WalletOutputOverrides) -> WalletOutput {
    let operation = overrides
        .operation
        .unwrap_or(WalletOperationKind::SignExplicitNonceIntent);
    let verified_session = overrides.verified_session.unwrap_or_else(|| {
        build_wallet_session_binding(WalletSessionBindingConstructorParamsOverrides::default())
    });
    let emitted_form = verified_session
        .form_descriptor()
        .compatible_signing_request_form()
        .emitted_signed_intent_form();
    let default_signed_intent = if operation.emits_signed_intent() {
        Some(build_signed_intent_product(
            SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(emitted_form),
                view: None,
            },
        ))
    } else {
        None
    };
    let default_receipt = Some(build_single_use_commit_receipt(
        SingleUseCommitReceiptOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            }),
            commit_mode: Some(SingleUseCommitMode::OutputEmission),
        },
    ));
    WalletOutput {
        operation,
        verified_session,
        signed_intent: overrides.signed_intent.unwrap_or(default_signed_intent),
        presence_commit_receipt: overrides.presence_commit_receipt.unwrap_or(default_receipt),
    }
}
