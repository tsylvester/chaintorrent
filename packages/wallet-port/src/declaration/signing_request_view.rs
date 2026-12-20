//! `WalletSigningRequestView` accessors and `assemble_signed_intent` preserving unsigned intent fields unchanged (`IW-07`, `BS32`).

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdTryNewReturn, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, EvmSignedIntentView, IntentActionKind, IntentNonce, PqSignedIntentView,
    SignedIntentConstructorParams, SignedIntentFormDescriptor, SignedIntentProduct,
    SignedIntentView,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::WalletSigningRequestFormDescriptor;
use super::interface_account_scope::Caip10AccountId;
use super::interface_error::WalletDeclarationError;
use super::interface_products::{
    AssembleSignedIntentParams, AssembleSignedIntentReturn, WalletSigningRequestView,
};

impl WalletSigningRequestView {
    /// Returns the closed [`WalletSigningRequestFormDescriptor`] matching `self`'s variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> WalletSigningRequestFormDescriptor {
        match self {
            Self::BaseEip712(_) => WalletSigningRequestFormDescriptor::BaseEip712,
            Self::ChainPqSignIntent(_) => WalletSigningRequestFormDescriptor::ChainPqSignIntent,
        }
    }

    /// Returns the widened `CAIP-2` chain identifier bound to `self`.
    #[must_use]
    pub fn caip2_chain_id(&self) -> Caip2ChainId {
        match self {
            Self::BaseEip712(v) => v.chain_id.as_caip2_chain_id().clone(),
            Self::ChainPqSignIntent(v) => v.chain_id.as_caip2_chain_id().clone(),
        }
    }

    /// Borrows the expected `CAIP-10` signer account bound to `self`.
    #[must_use]
    pub const fn expected_signer_account(&self) -> &Caip10AccountId {
        match self {
            Self::BaseEip712(v) => v.expected_signer_account.as_caip10_account_id(),
            Self::ChainPqSignIntent(v) => v.expected_signer_account.as_caip10_account_id(),
        }
    }

    /// Projects the validated target contract [`PrincipalId`] of `self`.
    pub fn target_contract_principal(&self) -> PrincipalIdTryNewReturn {
        match self {
            Self::BaseEip712(v) => PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: v.target_contract,
                }),
            }),
            Self::ChainPqSignIntent(v) => PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: v.target_contract,
                }),
            }),
        }
    }

    /// Projects the validated acting identity [`PrincipalId`] of `self`.
    pub fn acting_identity_principal(&self) -> PrincipalIdTryNewReturn {
        match self {
            Self::BaseEip712(v) => PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: v.acting_identity,
                }),
            }),
            Self::ChainPqSignIntent(v) => PrincipalId::try_new(PrincipalIdConstructorParams {
                form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                    bytes: v.acting_identity,
                }),
            }),
        }
    }

    /// Returns the closed intent action kind of `self`.
    #[must_use]
    pub const fn action_kind(&self) -> IntentActionKind {
        match self {
            Self::BaseEip712(v) => v.action_kind,
            Self::ChainPqSignIntent(v) => v.action_kind,
        }
    }

    /// Returns the explicit monotonic `IntentNonce` of `self`.
    #[must_use]
    pub const fn intent_nonce(&self) -> IntentNonce {
        match self {
            Self::BaseEip712(v) => v.intent_nonce,
            Self::ChainPqSignIntent(v) => v.intent_nonce,
        }
    }

    /// Returns the expiration Unix timestamp in seconds of `self`.
    #[must_use]
    pub const fn expires_at_unix_seconds(&self) -> u64 {
        match self {
            Self::BaseEip712(v) => v.expires_at_unix_seconds,
            Self::ChainPqSignIntent(v) => v.expires_at_unix_seconds,
        }
    }

    /// Returns the expected signer [`SignatureSchemeId`] of `self`.
    #[must_use]
    pub const fn expected_signer_scheme(&self) -> SignatureSchemeId {
        match self {
            Self::BaseEip712(v) => v.expected_signer_scheme,
            Self::ChainPqSignIntent(v) => v.expected_signer_scheme,
        }
    }

    /// Returns the expected `64`-byte signer public-key commitment of `self`.
    #[must_use]
    pub const fn expected_signer_key_commitment(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        match self {
            Self::BaseEip712(v) => &v.expected_signer_key_commitment,
            Self::ChainPqSignIntent(v) => &v.expected_signer_key_commitment,
        }
    }

    /// Assembles a move-only [`SignedIntentProduct`] preserving every unsigned field of `self` byte-for-byte unchanged (`IW-07`, `BS32`).
    pub fn assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
    ) -> AssembleSignedIntentReturn {
        let constructor = match self {
            Self::BaseEip712(v) => SignedIntentConstructorParams {
                form_descriptor: SignedIntentFormDescriptor::EvmEip712,
                view: SignedIntentView::EvmEip712(EvmSignedIntentView {
                    chain_id: v.chain_id.chain_id(),
                    target_contract: v.target_contract,
                    acting_identity: v.acting_identity,
                    action_kind: v.action_kind,
                    intent_nonce: v.intent_nonce,
                    expires_at_unix_seconds: v.expires_at_unix_seconds,
                    eip712_domain_separator: v.eip712_domain_separator,
                    eip712_struct_hash: v.eip712_struct_hash,
                    call_payload: v.call_payload.clone(),
                    signer_scheme: v.expected_signer_scheme,
                    signer_key_commitment: v.expected_signer_key_commitment,
                    signature_bytes: params.signature_bytes,
                }),
            },
            Self::ChainPqSignIntent(v) => SignedIntentConstructorParams {
                form_descriptor: SignedIntentFormDescriptor::PqNativeMlDsa87,
                view: SignedIntentView::PqNativeMlDsa87(PqSignedIntentView {
                    chain_id: v.chain_id.chain_id(),
                    target_contract: v.target_contract,
                    acting_identity: v.acting_identity,
                    action_kind: v.action_kind,
                    intent_nonce: v.intent_nonce,
                    expires_at_unix_seconds: v.expires_at_unix_seconds,
                    unsigned_intent_digest: v.unsigned_intent_digest,
                    call_payload: v.call_payload.clone(),
                    signer_scheme: v.expected_signer_scheme,
                    signer_key_commitment: v.expected_signer_key_commitment,
                    signature_bytes: params.signature_bytes,
                }),
            },
        };
        SignedIntentProduct::try_new(constructor)
            .map_err(WalletDeclarationError::IntentAndVoucherForms)
    }
}
