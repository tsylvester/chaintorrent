//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for `WalletSessionBinding` and `WalletSigningRequest` views, constructor params, receipt params, untrusted decode params, and signed-intent assembly params.

#![allow(clippy::expect_used)]

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ChainPqCaip2ChainId, EIP712_HASH_BYTES, Eip155Caip2ChainId,
    IntentActionKind, IntentNonce, IntentNonceConstructorParamsOverrides,
    MAX_SECP256K1_SIGNATURE_BYTES, build_intent_nonce,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    WalletCustodyIsolationPosture, WalletIdentifier, WalletSessionFormDescriptor,
    WalletSigningProtocol, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::{
    Caip10AccountId, ChainPqCaip10AccountId, Eip155Caip10AccountId,
};
use super::interface_products::{
    AssembleSignedIntentParams, BaseEip712SigningRequestView, ChainPqSigningRequestView,
    UntrustedWalletSessionDecodeParams, UntrustedWalletSigningRequestDecodeParams,
    WalletSessionBinding, WalletSessionBindingConstructorParams, WalletSessionBindingReceiptParams,
    WalletSessionBindingView, WalletSigningRequest, WalletSigningRequestConstructorParams,
    WalletSigningRequestReceiptParams, WalletSigningRequestView,
};
use super::mock::{
    Caip10AccountIdConstructorParamsOverrides, ChainPqCaip10AccountIdConstructorParamsOverrides,
    DEFAULT_CHAIN_PQ_CONTRACT_BYTE, DEFAULT_EVM_CONTRACT_BYTE,
    Eip155Caip10AccountIdConstructorParamsOverrides, build_caip10_account_id,
    build_chain_pq_caip10_account_id, build_eip155_caip10_account_id,
};

const DEFAULT_EXPIRES_AT_UNIX_SECONDS: u64 = 1_900_000_600;
pub(super) const DEFAULT_SIGNER_COMMITMENT_BYTE: u8 = 0x55;
const DEFAULT_EIP712_DOMAIN_BYTE: u8 = 0x33;
const DEFAULT_EIP712_STRUCT_BYTE: u8 = 0x44;
const DEFAULT_PQ_UNSIGNED_DIGEST_BYTE: u8 = 0x67;

/// Optional field overrides for [`build_wallet_session_binding_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingViewOverrides {
    /// Optional replacement external wallet member.
    pub wallet_identifier: Option<WalletIdentifier>,
    /// Optional replacement active `CAIP-2` chain ID.
    pub active_chain_id: Option<Caip2ChainId>,
    /// Optional replacement active `CAIP-10` signer account.
    pub active_account: Option<Caip10AccountId>,
    /// Optional replacement signing protocol.
    pub signing_protocol: Option<WalletSigningProtocol>,
    /// Optional replacement signer signature scheme.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement custody isolation posture.
    pub isolation_posture: Option<WalletCustodyIsolationPosture>,
}

/// Builds a valid [`WalletSessionBindingView`] aligned across member, chain, account, protocol, and scheme.
pub fn build_wallet_session_binding_view(
    overrides: WalletSessionBindingViewOverrides,
) -> WalletSessionBindingView {
    let active_account = overrides.active_account.unwrap_or_else(|| {
        build_caip10_account_id(Caip10AccountIdConstructorParamsOverrides {
            chain_id: overrides.active_chain_id.clone(),
            principal: None,
        })
    });
    let active_chain_id = overrides
        .active_chain_id
        .unwrap_or_else(|| active_account.chain_id().clone());
    let wallet_identifier =
        overrides
            .wallet_identifier
            .unwrap_or(match active_chain_id.namespace() {
                Caip2ChainNamespace::Eip155 => WalletIdentifier::Eip1193,
                Caip2ChainNamespace::ChainPq => WalletIdentifier::WalletConnect,
            });
    let signing_protocol = overrides
        .signing_protocol
        .unwrap_or_else(|| WalletSigningProtocol::for_caip2_namespace(active_chain_id.namespace()));
    let signer_scheme = overrides
        .signer_scheme
        .unwrap_or(match active_chain_id.namespace() {
            Caip2ChainNamespace::Eip155 => SignatureSchemeId::Secp256k1,
            Caip2ChainNamespace::ChainPq => SignatureSchemeId::MlDsa87,
        });
    WalletSessionBindingView {
        wallet_identifier,
        active_chain_id,
        active_account,
        signing_protocol,
        signer_scheme,
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        isolation_posture: overrides
            .isolation_posture
            .unwrap_or(WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets),
    }
}

/// Optional field overrides for [`build_wallet_session_binding_constructor_params`] and [`build_wallet_session_binding`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingConstructorParamsOverrides {
    /// Optional replacement closed session form descriptor.
    pub form_descriptor: Option<WalletSessionFormDescriptor>,
    /// Optional replacement session binding view.
    pub view: Option<WalletSessionBindingView>,
}

/// Builds valid [`WalletSessionBindingConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_wallet_session_binding_constructor_params(
    overrides: WalletSessionBindingConstructorParamsOverrides,
) -> WalletSessionBindingConstructorParams {
    match (overrides.form_descriptor, overrides.view) {
        (Some(form_descriptor), Some(view)) => WalletSessionBindingConstructorParams {
            form_descriptor,
            view,
        },
        (Some(form_descriptor), None) => {
            let active_account = match form_descriptor.caip2_namespace() {
                Caip2ChainNamespace::Eip155 => build_eip155_caip10_account_id(
                    Eip155Caip10AccountIdConstructorParamsOverrides::default(),
                )
                .into_caip10_account_id(),
                Caip2ChainNamespace::ChainPq => build_chain_pq_caip10_account_id(
                    ChainPqCaip10AccountIdConstructorParamsOverrides::default(),
                )
                .into_caip10_account_id(),
            };
            let view = build_wallet_session_binding_view(WalletSessionBindingViewOverrides {
                wallet_identifier: Some(form_descriptor.wallet_identifier()),
                active_chain_id: Some(active_account.chain_id().clone()),
                active_account: Some(active_account),
                signing_protocol: Some(form_descriptor.signing_protocol()),
                ..WalletSessionBindingViewOverrides::default()
            });
            WalletSessionBindingConstructorParams {
                form_descriptor,
                view,
            }
        }
        (None, Some(view)) => {
            let form_descriptor = WalletSessionFormDescriptor::resolve(
                view.wallet_identifier,
                view.active_chain_id.namespace(),
            )
            .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712);
            WalletSessionBindingConstructorParams {
                form_descriptor,
                view,
            }
        }
        (None, None) => WalletSessionBindingConstructorParams {
            form_descriptor: WalletSessionFormDescriptor::Eip1193BaseEip712,
            view: build_wallet_session_binding_view(WalletSessionBindingViewOverrides::default()),
        },
    }
}

/// Builds a valid real [`WalletSessionBinding`] via [`WalletSessionBinding::try_new`].
pub fn build_wallet_session_binding(
    overrides: WalletSessionBindingConstructorParamsOverrides,
) -> WalletSessionBinding {
    WalletSessionBinding::try_new(build_wallet_session_binding_constructor_params(overrides))
        .expect(
            "built WalletSessionBindingConstructorParams satisfy WalletSessionBinding invariants",
        )
}

/// Optional field overrides for [`build_wallet_session_binding_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSessionBindingReceiptParamsOverrides {
    /// Optional replacement accepted session form descriptor.
    pub accepted_form: Option<WalletSessionFormDescriptor>,
}

/// Builds [`WalletSessionBindingReceiptParams`].
pub fn build_wallet_session_binding_receipt_params(
    overrides: WalletSessionBindingReceiptParamsOverrides,
) -> WalletSessionBindingReceiptParams {
    WalletSessionBindingReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712),
    }
}

/// Optional field overrides for [`build_untrusted_wallet_session_decode_params`] (handed `raw_bytes` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UntrustedWalletSessionDecodeParamsOverrides {
    /// Optional replacement expected session form descriptor.
    pub expected_form: Option<WalletSessionFormDescriptor>,
}

/// Builds [`UntrustedWalletSessionDecodeParams`] borrowing handed `raw_bytes`.
pub fn build_untrusted_wallet_session_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: UntrustedWalletSessionDecodeParamsOverrides,
) -> UntrustedWalletSessionDecodeParams<'a> {
    UntrustedWalletSessionDecodeParams {
        expected_form: overrides
            .expected_form
            .unwrap_or(WalletSessionFormDescriptor::Eip1193BaseEip712),
        raw_bytes,
    }
}

/// Optional field overrides for [`build_base_eip712_signing_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BaseEip712SigningRequestViewOverrides {
    /// Optional replacement `Base` `eip155:<chain_id>`.
    pub chain_id: Option<Eip155Caip2ChainId>,
    /// Optional replacement `20`-byte target contract.
    pub target_contract: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `20`-byte acting identity.
    pub acting_identity: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement expected `Base` `CAIP-10` signer account.
    pub expected_signer_account: Option<Eip155Caip10AccountId>,
    /// Optional replacement intent action kind.
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement explicit `IntentNonce`.
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement expiration timestamp.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `32`-byte `EIP-712` domain separator.
    pub eip712_domain_separator: Option<[u8; EIP712_HASH_BYTES]>,
    /// Optional replacement `32`-byte `EIP-712` struct hash.
    pub eip712_struct_hash: Option<[u8; EIP712_HASH_BYTES]>,
    /// Optional replacement call payload bytes.
    pub call_payload: Option<Vec<u8>>,
    /// Optional replacement expected signer scheme.
    pub expected_signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub expected_signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`BaseEip712SigningRequestView`].
pub fn build_base_eip712_signing_request_view(
    overrides: BaseEip712SigningRequestViewOverrides,
) -> BaseEip712SigningRequestView {
    let expected_signer_account = overrides.expected_signer_account.unwrap_or_else(|| {
        build_eip155_caip10_account_id(Eip155Caip10AccountIdConstructorParamsOverrides {
            chain_id: overrides.chain_id.clone(),
            address_bytes: None,
        })
    });
    let chain_id = overrides
        .chain_id
        .unwrap_or_else(|| expected_signer_account.chain_id().clone());
    let action_kind = overrides.action_kind.unwrap_or(IntentActionKind::Lock);
    let default_scheme = if action_kind == IntentActionKind::RotatePqKeyCommitment {
        SignatureSchemeId::MlDsa87
    } else {
        SignatureSchemeId::Secp256k1
    };
    BaseEip712SigningRequestView {
        chain_id,
        target_contract: overrides
            .target_contract
            .unwrap_or([DEFAULT_EVM_CONTRACT_BYTE; EVM_PRINCIPAL_ID_BYTES]),
        acting_identity: overrides
            .acting_identity
            .unwrap_or([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
        expected_signer_account,
        action_kind,
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        eip712_domain_separator: overrides
            .eip712_domain_separator
            .unwrap_or([DEFAULT_EIP712_DOMAIN_BYTE; EIP712_HASH_BYTES]),
        eip712_struct_hash: overrides
            .eip712_struct_hash
            .unwrap_or([DEFAULT_EIP712_STRUCT_BYTE; EIP712_HASH_BYTES]),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xAA, 0xBB, 0xCC, 0xDD]),
        expected_signer_scheme: overrides.expected_signer_scheme.unwrap_or(default_scheme),
        expected_signer_key_commitment: overrides
            .expected_signer_key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_chain_pq_signing_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqSigningRequestViewOverrides {
    /// Optional replacement `Chain_PQ` `chainpq:<chain_id>`.
    pub chain_id: Option<ChainPqCaip2ChainId>,
    /// Optional replacement `64`-byte target contract.
    pub target_contract: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte acting identity.
    pub acting_identity: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement expected `Chain_PQ` `CAIP-10` signer account.
    pub expected_signer_account: Option<ChainPqCaip10AccountId>,
    /// Optional replacement intent action kind.
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement explicit `IntentNonce`.
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement expiration timestamp.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `64`-byte unsigned intent digest.
    pub unsigned_intent_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement call payload bytes.
    pub call_payload: Option<Vec<u8>>,
    /// Optional replacement expected signer scheme.
    pub expected_signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte signer key commitment.
    pub expected_signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`ChainPqSigningRequestView`].
pub fn build_chain_pq_signing_request_view(
    overrides: ChainPqSigningRequestViewOverrides,
) -> ChainPqSigningRequestView {
    let expected_signer_account = overrides.expected_signer_account.unwrap_or_else(|| {
        build_chain_pq_caip10_account_id(ChainPqCaip10AccountIdConstructorParamsOverrides {
            chain_id: overrides.chain_id.clone(),
            address_bytes: None,
        })
    });
    let chain_id = overrides
        .chain_id
        .unwrap_or_else(|| expected_signer_account.chain_id().clone());
    ChainPqSigningRequestView {
        chain_id,
        target_contract: overrides
            .target_contract
            .unwrap_or([DEFAULT_CHAIN_PQ_CONTRACT_BYTE; BYTES64_IDENTIFIER_BYTES]),
        acting_identity: overrides
            .acting_identity
            .unwrap_or([0x23_u8; BYTES64_IDENTIFIER_BYTES]),
        expected_signer_account,
        action_kind: overrides
            .action_kind
            .unwrap_or(IntentActionKind::RotatePqKeyCommitment),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        unsigned_intent_digest: overrides
            .unsigned_intent_digest
            .unwrap_or([DEFAULT_PQ_UNSIGNED_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xDE, 0xAD, 0xBE, 0xEF]),
        expected_signer_scheme: overrides
            .expected_signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        expected_signer_key_commitment: overrides
            .expected_signer_key_commitment
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    }
}

/// Optional field overrides for [`build_assemble_signed_intent_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AssembleSignedIntentParamsOverrides {
    /// Optional replacement signature byte vector.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds valid [`AssembleSignedIntentParams`] defaulting to `MAX_SECP256K1_SIGNATURE_BYTES`.
pub fn build_assemble_signed_intent_params(
    overrides: AssembleSignedIntentParamsOverrides,
) -> AssembleSignedIntentParams {
    AssembleSignedIntentParams {
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![0x66_u8; MAX_SECP256K1_SIGNATURE_BYTES]),
    }
}

/// Optional field overrides for [`build_wallet_signing_request_constructor_params`] and [`build_wallet_signing_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSigningRequestConstructorParamsOverrides {
    /// Optional replacement closed signing-request form descriptor.
    pub form_descriptor: Option<WalletSigningRequestFormDescriptor>,
    /// Optional replacement unsigned signing-request view.
    pub view: Option<WalletSigningRequestView>,
}

/// Builds valid [`WalletSigningRequestConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_wallet_signing_request_constructor_params(
    overrides: WalletSigningRequestConstructorParamsOverrides,
) -> WalletSigningRequestConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .or_else(|| {
            overrides
                .view
                .as_ref()
                .map(WalletSigningRequestView::form_descriptor)
        })
        .unwrap_or(WalletSigningRequestFormDescriptor::BaseEip712);
    let view =
        overrides.view.unwrap_or_else(|| match form_descriptor {
            WalletSigningRequestFormDescriptor::BaseEip712 => {
                WalletSigningRequestView::BaseEip712(build_base_eip712_signing_request_view(
                    BaseEip712SigningRequestViewOverrides::default(),
                ))
            }
            WalletSigningRequestFormDescriptor::ChainPqSignIntent => {
                WalletSigningRequestView::ChainPqSignIntent(build_chain_pq_signing_request_view(
                    ChainPqSigningRequestViewOverrides::default(),
                ))
            }
        });
    WalletSigningRequestConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real [`WalletSigningRequest`] via [`WalletSigningRequest::try_new`].
pub fn build_wallet_signing_request(
    overrides: WalletSigningRequestConstructorParamsOverrides,
) -> WalletSigningRequest {
    WalletSigningRequest::try_new(build_wallet_signing_request_constructor_params(overrides))
        .expect(
            "built WalletSigningRequestConstructorParams satisfy WalletSigningRequest invariants",
        )
}

/// Optional field overrides for [`build_wallet_signing_request_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WalletSigningRequestReceiptParamsOverrides {
    /// Optional replacement accepted signing-request form descriptor.
    pub accepted_form: Option<WalletSigningRequestFormDescriptor>,
}

/// Builds [`WalletSigningRequestReceiptParams`].
pub fn build_wallet_signing_request_receipt_params(
    overrides: WalletSigningRequestReceiptParamsOverrides,
) -> WalletSigningRequestReceiptParams {
    WalletSigningRequestReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(WalletSigningRequestFormDescriptor::BaseEip712),
    }
}

/// Optional field overrides for [`build_untrusted_wallet_signing_request_decode_params`] (handed `raw_bytes` taken as leading parameter).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UntrustedWalletSigningRequestDecodeParamsOverrides {
    /// Optional replacement expected signing-request form descriptor.
    pub expected_form: Option<WalletSigningRequestFormDescriptor>,
}

/// Builds [`UntrustedWalletSigningRequestDecodeParams`] borrowing handed `raw_bytes`.
pub fn build_untrusted_wallet_signing_request_decode_params<'a>(
    raw_bytes: &'a [u8],
    overrides: UntrustedWalletSigningRequestDecodeParamsOverrides,
) -> UntrustedWalletSigningRequestDecodeParams<'a> {
    UntrustedWalletSigningRequestDecodeParams {
        expected_form: overrides
            .expected_form
            .unwrap_or(WalletSigningRequestFormDescriptor::BaseEip712),
        raw_bytes,
    }
}
