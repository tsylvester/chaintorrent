//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for `CAIP-2` and narrowed `CAIP-2` chain IDs, explicit nonces, signed-intent views/products/receipts/commit-errors, and keyed-digest parameters.

#![allow(clippy::expect_used)]

use std::num::NonZeroU64;

use boundary_wrappers::single_use_wrapper::{
    SingleUseScope, SingleUseWrapper, SingleUseWrapperError,
};
use canonical_codec::field_frame::{
    ByteLengthBounds, ByteLengthBoundsOverrides, build_byte_length_bounds,
};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES};
use crate::key_commitment::{
    ML_DSA_87_SIGNATURE_BYTES, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use super::identifiers::signature_byte_bounds_for_scheme;
use super::interface::{
    ED25519_SIGNATURE_BYTES, EIP712_HASH_BYTES, IntentActionKind, IntentNonce,
    IntentNonceConstructorParams, MAX_SECP256K1_SIGNATURE_BYTES, SignedIntentFormDescriptor,
    VoucherNonce, VoucherNonceConstructorParams,
};
use super::interface_caip2::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ChainPqCaip2ChainId,
    ChainPqCaip2ChainIdConstructorParams, Eip155Caip2ChainId, Eip155Caip2ChainIdConstructorParams,
    ValidatedCaip2ChainIdParams, ValidatedChainPqCaip2ChainIdParams,
    ValidatedEip155Caip2ChainIdParams,
};
use super::interface_error::IntentAndVoucherFormsError;
use super::interface_products::{
    EvmSignedIntentView, IntentVoucherKeyedDigestParams, PqSignedIntentView,
    SignedIntentCommitError, SignedIntentConstructorParams, SignedIntentProduct,
    SignedIntentReceiptParams, SignedIntentView,
};

pub(super) const DEFAULT_CHAIN_ID: u64 = 8_453;
pub(super) const DEFAULT_CHAIN_PQ_CHAIN_ID: u64 = 512_001;
pub(super) const DEFAULT_EXPIRES_AT_UNIX_SECONDS: u64 = 1_900_000_600;

/// Optional field overrides for [`build_caip2_chain_id_constructor_params`] and [`build_caip2_chain_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Caip2ChainIdConstructorParamsOverrides {
    /// Optional replacement [`Caip2ChainNamespace`].
    pub namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement non-zero numeric `chain_id`.
    pub chain_id: Option<u64>,
}

/// Builds a valid [`Caip2ChainIdConstructorParams`] defaulting to `(Eip155, 8_453)`.
pub fn build_caip2_chain_id_constructor_params(
    overrides: Caip2ChainIdConstructorParamsOverrides,
) -> Caip2ChainIdConstructorParams {
    Caip2ChainIdConstructorParams {
        namespace: overrides.namespace.unwrap_or(Caip2ChainNamespace::Eip155),
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
    }
}

/// Builds a valid real [`Caip2ChainId`] instance via [`Caip2ChainId::try_new`].
pub fn build_caip2_chain_id(overrides: Caip2ChainIdConstructorParamsOverrides) -> Caip2ChainId {
    Caip2ChainId::try_new(build_caip2_chain_id_constructor_params(overrides))
        .expect("built Caip2ChainIdConstructorParams carry non-zero chain_id")
}

/// Optional field overrides for [`build_validated_caip2_chain_id_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedCaip2ChainIdParamsOverrides {
    /// Optional replacement [`Caip2ChainNamespace`].
    pub namespace: Option<Caip2ChainNamespace>,
    /// Optional replacement validated [`NonZeroU64`] `chain_id`.
    pub chain_id: Option<NonZeroU64>,
}

/// Builds a valid [`ValidatedCaip2ChainIdParams`] defaulting to `(Eip155, 8_453)`.
pub fn build_validated_caip2_chain_id_params(
    overrides: ValidatedCaip2ChainIdParamsOverrides,
) -> ValidatedCaip2ChainIdParams {
    ValidatedCaip2ChainIdParams {
        namespace: overrides.namespace.unwrap_or(Caip2ChainNamespace::Eip155),
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_CHAIN_ID).expect("DEFAULT_CHAIN_ID constant is non-zero")
        }),
    }
}

/// Optional field overrides for [`build_eip155_caip2_chain_id_constructor_params`] and [`build_eip155_caip2_chain_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Eip155Caip2ChainIdConstructorParamsOverrides {
    /// Optional replacement non-zero numeric `Base` EVM `chain_id`.
    pub chain_id: Option<u64>,
}

/// Builds a valid [`Eip155Caip2ChainIdConstructorParams`] defaulting to `8_453`.
pub fn build_eip155_caip2_chain_id_constructor_params(
    overrides: Eip155Caip2ChainIdConstructorParamsOverrides,
) -> Eip155Caip2ChainIdConstructorParams {
    Eip155Caip2ChainIdConstructorParams {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
    }
}

/// Builds a valid real [`Eip155Caip2ChainId`] instance via [`Eip155Caip2ChainId::try_new`].
pub fn build_eip155_caip2_chain_id(
    overrides: Eip155Caip2ChainIdConstructorParamsOverrides,
) -> Eip155Caip2ChainId {
    Eip155Caip2ChainId::try_new(build_eip155_caip2_chain_id_constructor_params(overrides))
        .expect("built Eip155Caip2ChainIdConstructorParams carry non-zero chain_id")
}

/// Optional field overrides for [`build_validated_eip155_caip2_chain_id_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedEip155Caip2ChainIdParamsOverrides {
    /// Optional replacement validated [`NonZeroU64`] `Base` EVM `chain_id`.
    pub chain_id: Option<NonZeroU64>,
}

/// Builds a valid [`ValidatedEip155Caip2ChainIdParams`] defaulting to `8_453`.
pub fn build_validated_eip155_caip2_chain_id_params(
    overrides: ValidatedEip155Caip2ChainIdParamsOverrides,
) -> ValidatedEip155Caip2ChainIdParams {
    ValidatedEip155Caip2ChainIdParams {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_CHAIN_ID).expect("DEFAULT_CHAIN_ID constant is non-zero")
        }),
    }
}

/// Optional field overrides for [`build_chain_pq_caip2_chain_id_constructor_params`] and [`build_chain_pq_caip2_chain_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ChainPqCaip2ChainIdConstructorParamsOverrides {
    /// Optional replacement non-zero numeric `Chain_PQ` `chain_id`.
    pub chain_id: Option<u64>,
}

/// Builds a valid [`ChainPqCaip2ChainIdConstructorParams`] defaulting to `512_001`.
pub fn build_chain_pq_caip2_chain_id_constructor_params(
    overrides: ChainPqCaip2ChainIdConstructorParamsOverrides,
) -> ChainPqCaip2ChainIdConstructorParams {
    ChainPqCaip2ChainIdConstructorParams {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_PQ_CHAIN_ID),
    }
}

/// Builds a valid real [`ChainPqCaip2ChainId`] instance via [`ChainPqCaip2ChainId::try_new`].
pub fn build_chain_pq_caip2_chain_id(
    overrides: ChainPqCaip2ChainIdConstructorParamsOverrides,
) -> ChainPqCaip2ChainId {
    ChainPqCaip2ChainId::try_new(build_chain_pq_caip2_chain_id_constructor_params(overrides))
        .expect("built ChainPqCaip2ChainIdConstructorParams carry non-zero chain_id")
}

/// Optional field overrides for [`build_validated_chain_pq_caip2_chain_id_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ValidatedChainPqCaip2ChainIdParamsOverrides {
    /// Optional replacement validated [`NonZeroU64`] `Chain_PQ` `chain_id`.
    pub chain_id: Option<NonZeroU64>,
}

/// Builds a valid [`ValidatedChainPqCaip2ChainIdParams`] defaulting to `512_001`.
pub fn build_validated_chain_pq_caip2_chain_id_params(
    overrides: ValidatedChainPqCaip2ChainIdParamsOverrides,
) -> ValidatedChainPqCaip2ChainIdParams {
    ValidatedChainPqCaip2ChainIdParams {
        chain_id: overrides.chain_id.unwrap_or_else(|| {
            NonZeroU64::new(DEFAULT_CHAIN_PQ_CHAIN_ID)
                .expect("DEFAULT_CHAIN_PQ_CHAIN_ID constant is non-zero")
        }),
    }
}

/// Optional field overrides for [`build_intent_nonce_constructor_params`] and [`build_intent_nonce`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentNonceConstructorParamsOverrides {
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement monotonic counter value.
    pub counter: Option<u64>,
}

/// Builds a valid [`IntentNonceConstructorParams`] defaulting to `(IntentCounter, 0)`.
pub fn build_intent_nonce_constructor_params(
    overrides: IntentNonceConstructorParamsOverrides,
) -> IntentNonceConstructorParams {
    IntentNonceConstructorParams {
        replay_mode: overrides
            .replay_mode
            .unwrap_or(ReplayKeyingModeIdentifier::IntentCounter),
        counter: overrides.counter.unwrap_or(0),
    }
}

/// Builds a valid real [`IntentNonce`] instance via [`IntentNonce::try_new`].
pub fn build_intent_nonce(overrides: IntentNonceConstructorParamsOverrides) -> IntentNonce {
    IntentNonce::try_new(build_intent_nonce_constructor_params(overrides)).expect(
        "built IntentNonceConstructorParams carry ReplayKeyingModeIdentifier::IntentCounter",
    )
}

/// Optional field overrides for [`build_voucher_nonce_constructor_params`] and [`build_voucher_nonce`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VoucherNonceConstructorParamsOverrides {
    /// Optional replacement [`ReplayKeyingModeIdentifier`].
    pub replay_mode: Option<ReplayKeyingModeIdentifier>,
    /// Optional replacement non-zero voucher identifier.
    pub nonce: Option<u64>,
}

/// Builds a valid [`VoucherNonceConstructorParams`] defaulting to `(VoucherIdentifier, 1)`.
pub fn build_voucher_nonce_constructor_params(
    overrides: VoucherNonceConstructorParamsOverrides,
) -> VoucherNonceConstructorParams {
    VoucherNonceConstructorParams {
        replay_mode: overrides
            .replay_mode
            .unwrap_or(ReplayKeyingModeIdentifier::VoucherIdentifier),
        nonce: overrides.nonce.unwrap_or(1),
    }
}

/// Builds a valid real [`VoucherNonce`] instance via [`VoucherNonce::try_new`].
pub fn build_voucher_nonce(overrides: VoucherNonceConstructorParamsOverrides) -> VoucherNonce {
    VoucherNonce::try_new(build_voucher_nonce_constructor_params(overrides))
        .expect("built VoucherNonceConstructorParams carry VoucherIdentifier and non-zero nonce")
}

/// Optional field overrides for [`build_evm_signed_intent_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvmSignedIntentViewOverrides {
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement `20`-byte `target_contract`.
    pub target_contract: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement `20`-byte `acting_identity`.
    pub acting_identity: Option<[u8; EVM_PRINCIPAL_ID_BYTES]>,
    /// Optional replacement [`IntentActionKind`].
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement [`IntentNonce`].
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `32`-byte `eip712_domain_separator`.
    pub eip712_domain_separator: Option<[u8; EIP712_HASH_BYTES]>,
    /// Optional replacement `32`-byte `eip712_struct_hash`.
    pub eip712_struct_hash: Option<[u8; EIP712_HASH_BYTES]>,
    /// Optional replacement `call_payload`.
    pub call_payload: Option<Vec<u8>>,
    /// Optional replacement `signer_scheme`.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `signer_key_commitment`.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `signature_bytes`.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`EvmSignedIntentView`] with scheme-aligned non-zero signature defaults.
pub fn build_evm_signed_intent_view(
    overrides: EvmSignedIntentViewOverrides,
) -> EvmSignedIntentView {
    let signer_scheme = overrides
        .signer_scheme
        .unwrap_or(SignatureSchemeId::Secp256k1);
    let default_sig_len = if signer_scheme == SignatureSchemeId::Secp256k1 {
        MAX_SECP256K1_SIGNATURE_BYTES
    } else {
        signature_byte_bounds_for_scheme(signer_scheme).min_bytes
    };
    EvmSignedIntentView {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
        target_contract: overrides
            .target_contract
            .unwrap_or([0x11_u8; EVM_PRINCIPAL_ID_BYTES]),
        acting_identity: overrides
            .acting_identity
            .unwrap_or([0x22_u8; EVM_PRINCIPAL_ID_BYTES]),
        action_kind: overrides.action_kind.unwrap_or(IntentActionKind::Lock),
        intent_nonce: overrides.intent_nonce.unwrap_or_else(|| {
            build_intent_nonce(IntentNonceConstructorParamsOverrides::default())
        }),
        expires_at_unix_seconds: overrides
            .expires_at_unix_seconds
            .unwrap_or(DEFAULT_EXPIRES_AT_UNIX_SECONDS),
        eip712_domain_separator: overrides
            .eip712_domain_separator
            .unwrap_or([0x33_u8; EIP712_HASH_BYTES]),
        eip712_struct_hash: overrides
            .eip712_struct_hash
            .unwrap_or([0x44_u8; EIP712_HASH_BYTES]),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xAA, 0xBB, 0xCC, 0xDD]),
        signer_scheme,
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([0x55_u8; BYTES64_IDENTIFIER_BYTES]),
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![0x66_u8; default_sig_len]),
    }
}

/// Optional field overrides for [`build_pq_signed_intent_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PqSignedIntentViewOverrides {
    /// Optional replacement `chain_id`.
    pub chain_id: Option<u64>,
    /// Optional replacement `64`-byte `target_contract`.
    pub target_contract: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `64`-byte `acting_identity`.
    pub acting_identity: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement [`IntentActionKind`].
    pub action_kind: Option<IntentActionKind>,
    /// Optional replacement [`IntentNonce`].
    pub intent_nonce: Option<IntentNonce>,
    /// Optional replacement `expires_at_unix_seconds`.
    pub expires_at_unix_seconds: Option<u64>,
    /// Optional replacement `64`-byte `unsigned_intent_digest`.
    pub unsigned_intent_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `call_payload`.
    pub call_payload: Option<Vec<u8>>,
    /// Optional replacement `signer_scheme`.
    pub signer_scheme: Option<SignatureSchemeId>,
    /// Optional replacement `64`-byte `signer_key_commitment`.
    pub signer_key_commitment: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `signature_bytes`.
    pub signature_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`PqSignedIntentView`] defaulting to pure `ML-DSA-87` account authority.
pub fn build_pq_signed_intent_view(overrides: PqSignedIntentViewOverrides) -> PqSignedIntentView {
    PqSignedIntentView {
        chain_id: overrides.chain_id.unwrap_or(DEFAULT_CHAIN_ID),
        target_contract: overrides
            .target_contract
            .unwrap_or([0x12_u8; BYTES64_IDENTIFIER_BYTES]),
        acting_identity: overrides
            .acting_identity
            .unwrap_or([0x23_u8; BYTES64_IDENTIFIER_BYTES]),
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
            .unwrap_or([0x34_u8; BYTES64_IDENTIFIER_BYTES]),
        call_payload: overrides
            .call_payload
            .unwrap_or_else(|| vec![0xDE, 0xAD, 0xBE, 0xEF]),
        signer_scheme: overrides
            .signer_scheme
            .unwrap_or(SignatureSchemeId::MlDsa87),
        signer_key_commitment: overrides
            .signer_key_commitment
            .unwrap_or([0x45_u8; BYTES64_IDENTIFIER_BYTES]),
        signature_bytes: overrides
            .signature_bytes
            .unwrap_or_else(|| vec![0x56_u8; ML_DSA_87_SIGNATURE_BYTES]),
    }
}

/// Optional field overrides for [`build_signed_intent_constructor_params`] and [`build_signed_intent_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignedIntentConstructorParamsOverrides {
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub form_descriptor: Option<SignedIntentFormDescriptor>,
    /// Optional replacement [`SignedIntentView`].
    pub view: Option<SignedIntentView>,
}

/// Builds a valid [`SignedIntentConstructorParams`] aligning the default view with `form_descriptor`.
pub fn build_signed_intent_constructor_params(
    overrides: SignedIntentConstructorParamsOverrides,
) -> SignedIntentConstructorParams {
    let form_descriptor = overrides
        .form_descriptor
        .or_else(|| {
            overrides
                .view
                .as_ref()
                .map(SignedIntentView::form_descriptor)
        })
        .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
    let view = overrides.view.unwrap_or_else(|| match form_descriptor {
        SignedIntentFormDescriptor::EvmEip712 => SignedIntentView::EvmEip712(
            build_evm_signed_intent_view(EvmSignedIntentViewOverrides::default()),
        ),
        SignedIntentFormDescriptor::PqNativeMlDsa87 => SignedIntentView::PqNativeMlDsa87(
            build_pq_signed_intent_view(PqSignedIntentViewOverrides::default()),
        ),
    });
    SignedIntentConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a valid real move-only [`SignedIntentProduct`] via [`SignedIntentProduct::try_new`].
pub fn build_signed_intent_product(
    overrides: SignedIntentConstructorParamsOverrides,
) -> SignedIntentProduct {
    SignedIntentProduct::try_new(build_signed_intent_constructor_params(overrides))
        .expect("built SignedIntentConstructorParams satisfy SignedIntentProduct::try_new")
}

/// Optional field overrides for [`build_signed_intent_product_from_custody`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignedIntentProductOverrides {
    /// Optional replacement [`SignedIntentFormDescriptor`].
    pub form_descriptor: Option<SignedIntentFormDescriptor>,
    /// Optional replacement move-only [`SingleUseWrapper`] custody.
    pub custody: Option<SingleUseWrapper>,
}

/// Builds a [`SignedIntentProduct`] directly from `form_descriptor` and `custody` overrides (defaulting to a valid built `EvmEip712` product when `custody` is omitted).
pub fn build_signed_intent_product_from_custody(
    overrides: SignedIntentProductOverrides,
) -> SignedIntentProduct {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(SignedIntentFormDescriptor::EvmEip712);
    match overrides.custody {
        Some(custody) => SignedIntentProduct {
            form_descriptor,
            custody,
        },
        None => build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(form_descriptor),
            view: None,
        }),
    }
}

/// Optional field overrides for [`build_signed_intent_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignedIntentReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<SignedIntentFormDescriptor>,
}

/// Builds [`SignedIntentReceiptParams`] defaulting to [`SignedIntentFormDescriptor::EvmEip712`].
pub fn build_signed_intent_receipt_params(
    overrides: SignedIntentReceiptParamsOverrides,
) -> SignedIntentReceiptParams {
    SignedIntentReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SignedIntentFormDescriptor::EvmEip712),
    }
}

/// Optional field overrides for [`build_signed_intent_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SignedIntentCommitErrorOverrides {
    /// Optional replacement [`IntentAndVoucherFormsError`] reason.
    pub reason: Option<IntentAndVoucherFormsError>,
    /// Optional replacement unconsumed move-only [`SignedIntentProduct`].
    pub unconsumed: Option<SignedIntentProduct>,
}

/// Builds a valid move-only [`SignedIntentCommitError`] pairing an unscoped grant-emission refusal with an unconsumed [`SignedIntentProduct`].
pub fn build_signed_intent_commit_error(
    overrides: SignedIntentCommitErrorOverrides,
) -> SignedIntentCommitError {
    SignedIntentCommitError {
        reason: overrides
            .reason
            .unwrap_or(IntentAndVoucherFormsError::SingleUseWrapper(
                SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                    scope: SingleUseScope::Unscoped,
                },
            )),
        unconsumed: Box::new(overrides.unconsumed.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        })),
    }
}

/// Fieldless overrides struct for handed-borrow [`build_intent_voucher_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntentVoucherKeyedDigestParamsOverrides;

/// Builds [`IntentVoucherKeyedDigestParams`] taking handed borrows `digest_key` and `context` ahead of `overrides`.
pub fn build_intent_voucher_keyed_digest_params<'a>(
    digest_key: &'a [u8],
    context: &'a [u8],
    _overrides: IntentVoucherKeyedDigestParamsOverrides,
) -> IntentVoucherKeyedDigestParams<'a> {
    IntentVoucherKeyedDigestParams {
        digest_key,
        context,
    }
}

/// Production-typed standalone function mock for [`super::signature_byte_bounds_for_scheme`].
#[must_use]
pub fn mock_signature_byte_bounds_for_scheme(_scheme_id: SignatureSchemeId) -> ByteLengthBounds {
    build_byte_length_bounds(ByteLengthBoundsOverrides {
        min_bytes: Some(ED25519_SIGNATURE_BYTES),
        max_bytes: Some(ED25519_SIGNATURE_BYTES),
    })
}
