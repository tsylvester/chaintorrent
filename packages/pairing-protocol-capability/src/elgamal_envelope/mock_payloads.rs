//! Reusable `test-support` `Overrides` and `build_*` builders for [`super::IElGamalEnvelopeCapability`] method `Payload` structs.

#![allow(clippy::expect_used, clippy::too_many_arguments)]

use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
    WrapCoinsProduct,
};

use super::interface::{
    BYTES64_DIGEST_LENGTH, ElGamalCredentialSource, ElGamalPopContext, SecretScalarMaterialInput,
};
use super::interface_capability::{
    DecodeCredentialMaterialPayload, DecodeEnvelopeProductPayload, DecodePopProofProductPayload,
    DecodePublicKeyProductPayload, DecodeSecretKeyProductPayload, DecodeWrapCoinsProductPayload,
    DeriveRecipientKeypairPayload, ProveSchnorrPopPayload, SuiteDeclarationPayload,
    UnwrapClassicalEnvelopePayload, UnwrapEnvelopeMaterialPayload, VerifyPopProductsPayload,
    VerifySchnorrPopPayload, WrapClassicalCredentialPayload, WrapCredentialMaterialPayload,
};
use super::interface_material::{
    ElGamalCiphertextMaterial, ElGamalCredentialMaterial, ElGamalPublicKeyMaterial,
    ElGamalSecretKeyMaterial, SchnorrPopProofMaterial,
};
use super::mock::DEFAULT_PUBLIC_KEY_DIGEST_BYTE;

const DEFAULT_TRANSCRIPT_DIGEST_BYTE: u8 = 0x55;

/// Optional field overrides for [`build_suite_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SuiteDeclarationPayloadOverrides;

/// Builds [`SuiteDeclarationPayload`].
#[must_use]
pub const fn build_suite_declaration_payload(
    _overrides: SuiteDeclarationPayloadOverrides,
) -> SuiteDeclarationPayload {
    SuiteDeclarationPayload
}

/// Optional field overrides for [`build_derive_recipient_keypair_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveRecipientKeypairPayloadOverrides;

/// Builds [`DeriveRecipientKeypairPayload`] over handed secret-scalar seed inputs.
#[must_use]
pub const fn build_derive_recipient_keypair_payload<'a>(
    scalar_x_seed: SecretScalarMaterialInput<'a>,
    scalar_y_seed: SecretScalarMaterialInput<'a>,
    _overrides: DeriveRecipientKeypairPayloadOverrides,
) -> DeriveRecipientKeypairPayload<'a> {
    DeriveRecipientKeypairPayload {
        scalar_x_seed,
        scalar_y_seed,
    }
}

/// Optional field overrides for [`build_decode_public_key_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePublicKeyProductPayloadOverrides;

/// Builds [`DecodePublicKeyProductPayload`] over a handed [`EnvelopePublicKeyProduct`] borrow.
#[must_use]
pub const fn build_decode_public_key_product_payload<'a>(
    public_key_product: &'a EnvelopePublicKeyProduct,
    _overrides: DecodePublicKeyProductPayloadOverrides,
) -> DecodePublicKeyProductPayload<'a> {
    DecodePublicKeyProductPayload { public_key_product }
}

/// Optional field overrides for [`build_decode_secret_key_product_payload`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeSecretKeyProductPayloadOverrides<'a, G1, G2> {
    /// Optional replacement `expected_public_key` (`None` by default).
    pub expected_public_key: Option<Option<&'a ElGamalPublicKeyMaterial<G1, G2>>>,
}

impl<G1, G2> Default for DecodeSecretKeyProductPayloadOverrides<'_, G1, G2> {
    fn default() -> Self {
        Self {
            expected_public_key: None,
        }
    }
}

/// Builds [`DecodeSecretKeyProductPayload`] over a handed [`EnvelopeSecretKeyProduct`] borrow.
#[must_use]
pub fn build_decode_secret_key_product_payload<'a, G1, G2>(
    secret_key_product: &'a EnvelopeSecretKeyProduct,
    overrides: DecodeSecretKeyProductPayloadOverrides<'a, G1, G2>,
) -> DecodeSecretKeyProductPayload<'a, G1, G2> {
    DecodeSecretKeyProductPayload {
        secret_key_product,
        expected_public_key: overrides.expected_public_key.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_decode_pop_proof_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePopProofProductPayloadOverrides;

/// Builds [`DecodePopProofProductPayload`] over a handed [`PopStatementProduct`] borrow.
#[must_use]
pub const fn build_decode_pop_proof_product_payload<'a>(
    pop_statement_product: &'a PopStatementProduct,
    _overrides: DecodePopProofProductPayloadOverrides,
) -> DecodePopProofProductPayload<'a> {
    DecodePopProofProductPayload {
        pop_statement_product,
    }
}

/// Optional field overrides for [`build_prove_schnorr_pop_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveSchnorrPopPayloadOverrides;

/// Builds [`ProveSchnorrPopPayload`] over handed keypair, context, and nonce-seed borrows.
#[must_use]
pub const fn build_prove_schnorr_pop_payload<'a, S: zeroize::Zeroize, G1, G2>(
    public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    secret_key: &'a ElGamalSecretKeyMaterial<S>,
    pop_context: &'a ElGamalPopContext,
    nonce_k1_seed: SecretScalarMaterialInput<'a>,
    nonce_k2_seed: SecretScalarMaterialInput<'a>,
    _overrides: ProveSchnorrPopPayloadOverrides,
) -> ProveSchnorrPopPayload<'a, S, G1, G2> {
    ProveSchnorrPopPayload {
        public_key,
        secret_key,
        pop_context,
        nonce_k1_seed,
        nonce_k2_seed,
    }
}

/// Optional field overrides for [`build_verify_schnorr_pop_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifySchnorrPopPayloadOverrides;

/// Builds [`VerifySchnorrPopPayload`] over handed public-key, context, and proof-material borrows.
#[must_use]
pub const fn build_verify_schnorr_pop_payload<'a, G1, G2, S>(
    public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    pop_context: &'a ElGamalPopContext,
    pop_proof: &'a SchnorrPopProofMaterial<G1, G2, S>,
    _overrides: VerifySchnorrPopPayloadOverrides,
) -> VerifySchnorrPopPayload<'a, G1, G2, S> {
    VerifySchnorrPopPayload {
        public_key,
        pop_context,
        pop_proof,
    }
}

/// Optional field overrides for [`build_verify_pop_products_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyPopProductsPayloadOverrides;

/// Builds [`VerifyPopProductsPayload`] over handed public-key product, PoP statement product, and context borrows.
#[must_use]
pub const fn build_verify_pop_products_payload<'a>(
    public_key_product: &'a EnvelopePublicKeyProduct,
    pop_statement_product: &'a PopStatementProduct,
    pop_context: &'a ElGamalPopContext,
    _overrides: VerifyPopProductsPayloadOverrides,
) -> VerifyPopProductsPayload<'a> {
    VerifyPopProductsPayload {
        public_key_product,
        pop_statement_product,
        pop_context,
    }
}

/// Optional field overrides for [`build_decode_credential_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCredentialMaterialPayloadOverrides;

/// Builds [`DecodeCredentialMaterialPayload`] over a handed [`ElGamalCredentialSource`].
#[must_use]
pub const fn build_decode_credential_material_payload<'a>(
    credential_source: ElGamalCredentialSource<'a>,
    _overrides: DecodeCredentialMaterialPayloadOverrides,
) -> DecodeCredentialMaterialPayload<'a> {
    DecodeCredentialMaterialPayload { credential_source }
}

/// Optional field overrides for [`build_decode_wrap_coins_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeWrapCoinsProductPayloadOverrides;

/// Builds [`DecodeWrapCoinsProductPayload`] over a handed [`WrapCoinsProduct`] borrow.
#[must_use]
pub const fn build_decode_wrap_coins_product_payload<'a>(
    wrap_coins_product: &'a WrapCoinsProduct,
    _overrides: DecodeWrapCoinsProductPayloadOverrides,
) -> DecodeWrapCoinsProductPayload<'a> {
    DecodeWrapCoinsProductPayload { wrap_coins_product }
}

/// Optional field overrides for [`build_decode_envelope_product_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeProductPayloadOverrides;

/// Builds [`DecodeEnvelopeProductPayload`] over a handed [`EnvelopeProduct`] borrow.
#[must_use]
pub const fn build_decode_envelope_product_payload<'a>(
    envelope_product: &'a EnvelopeProduct,
    _overrides: DecodeEnvelopeProductPayloadOverrides,
) -> DecodeEnvelopeProductPayload<'a> {
    DecodeEnvelopeProductPayload { envelope_product }
}

/// Optional field overrides for [`build_wrap_credential_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapCredentialMaterialPayloadOverrides;

/// Builds [`WrapCredentialMaterialPayload`] over handed public-key, credential, and coin-seed borrows.
#[must_use]
pub const fn build_wrap_credential_material_payload<'a, G1, G2>(
    recipient_public_key: &'a ElGamalPublicKeyMaterial<G1, G2>,
    credential: &'a ElGamalCredentialMaterial<G1, G2>,
    coin_rho_seed: SecretScalarMaterialInput<'a>,
    coin_sigma_seed: SecretScalarMaterialInput<'a>,
    _overrides: WrapCredentialMaterialPayloadOverrides,
) -> WrapCredentialMaterialPayload<'a, G1, G2> {
    WrapCredentialMaterialPayload {
        recipient_public_key,
        credential,
        coin_rho_seed,
        coin_sigma_seed,
    }
}

/// Optional field overrides for [`build_wrap_classical_credential_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapClassicalCredentialPayloadOverrides {
    /// Optional replacement `64`-byte `recipient_public_key_digest`.
    pub recipient_public_key_digest: Option<[u8; BYTES64_DIGEST_LENGTH]>,
    /// Optional replacement `64`-byte `transcript_digest`.
    pub transcript_digest: Option<[u8; BYTES64_DIGEST_LENGTH]>,
}

/// Builds [`WrapClassicalCredentialPayload`] over handed boundary-product and coin-seed borrows.
#[must_use]
pub fn build_wrap_classical_credential_payload<'a>(
    recipient_public_key_product: &'a EnvelopePublicKeyProduct,
    credential_source: ElGamalCredentialSource<'a>,
    coin_rho_seed: SecretScalarMaterialInput<'a>,
    coin_sigma_seed: SecretScalarMaterialInput<'a>,
    overrides: WrapClassicalCredentialPayloadOverrides,
) -> WrapClassicalCredentialPayload<'a> {
    WrapClassicalCredentialPayload {
        recipient_public_key_product,
        credential_source,
        recipient_public_key_digest: overrides
            .recipient_public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_DIGEST_LENGTH]),
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_DIGEST_LENGTH]),
        coin_rho_seed,
        coin_sigma_seed,
    }
}

/// Optional field overrides for [`build_unwrap_envelope_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapEnvelopeMaterialPayloadOverrides;

/// Builds [`UnwrapEnvelopeMaterialPayload`] over handed recipient secret-key and ciphertext borrows.
#[must_use]
pub const fn build_unwrap_envelope_material_payload<'a, S: zeroize::Zeroize, G1, G2>(
    recipient_secret_key: &'a ElGamalSecretKeyMaterial<S>,
    ciphertext: &'a ElGamalCiphertextMaterial<G1, G2>,
    _overrides: UnwrapEnvelopeMaterialPayloadOverrides,
) -> UnwrapEnvelopeMaterialPayload<'a, S, G1, G2> {
    UnwrapEnvelopeMaterialPayload {
        recipient_secret_key,
        ciphertext,
    }
}

/// Optional field overrides for [`build_unwrap_classical_envelope_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapClassicalEnvelopePayloadOverrides;

/// Builds [`UnwrapClassicalEnvelopePayload`] over handed secret-key and envelope boundary-product borrows.
#[must_use]
pub const fn build_unwrap_classical_envelope_payload<'a>(
    recipient_secret_key_product: &'a EnvelopeSecretKeyProduct,
    envelope_product: &'a EnvelopeProduct,
    _overrides: UnwrapClassicalEnvelopePayloadOverrides,
) -> UnwrapClassicalEnvelopePayload<'a> {
    UnwrapClassicalEnvelopePayload {
        recipient_secret_key_product,
        envelope_product,
    }
}
