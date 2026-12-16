//! Reusable `test-support` `Overrides` and `build_*` builders for [`ElGamalPopContext`], [`ElGamalEnvelopeSuiteDeclaration`], [`ElGamalEnvelopeCapability`], and method `Params` structs.

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::{
    AlgorithmIdParams, AlgorithmIdPayload, HashToScalarAlgorithmId, IHashToScalarCapability,
    ScalarFieldModulusId,
};
use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, IPairingCapability, PairingCurveIdentifier,
    PairingVerifierFormIdentifier, TargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    BYTES64_DIGEST_LENGTH, EVM_PRINCIPAL_BYTE_LENGTH, ElGamalEnvelopeSuiteDeclaration,
    ElGamalPopContext, ElGamalPopContextConstructorParams, ElGamalPopPrincipalBytes,
};
use super::interface_capability::{
    DecodeCredentialMaterialParams, DecodeEnvelopeProductParams, DecodePopProofProductParams,
    DecodePublicKeyProductParams, DecodeSecretKeyProductParams, DecodeWrapCoinsProductParams,
    DeriveRecipientKeypairParams, ProveSchnorrPopParams, SuiteDeclarationParams,
    UnwrapClassicalEnvelopeParams, UnwrapEnvelopeMaterialParams, VerifyPopProductsParams,
    VerifySchnorrPopParams, WrapClassicalCredentialParams, WrapCredentialMaterialParams,
};
use super::interface_material::{
    ElGamalEnvelopeCapability, ElGamalEnvelopeCapabilityConstructorParams,
};

pub(super) const DEFAULT_SUITE_ID_BYTE: u8 = 0x11;
pub(super) const DEFAULT_EVM_PRINCIPAL_BYTE: u8 = 0x22;
pub(super) const DEFAULT_SIGNER_SCHEME_ID: u16 = 1_u16;
pub(super) const DEFAULT_SIGNER_COMMITMENT_BYTE: u8 = 0x33;
pub(super) const DEFAULT_PUBLIC_KEY_DIGEST_BYTE: u8 = 0x44;

pub(super) const fn default_algebra_for_curve(
    curve: PairingCurveIdentifier,
) -> EnvelopeAlgebraIdentifier {
    match curve {
        PairingCurveIdentifier::Bn254 => EnvelopeAlgebraIdentifier::ElGamalBn254,
        PairingCurveIdentifier::Bls12_381 => EnvelopeAlgebraIdentifier::ElGamalBls12_381,
    }
}

pub(super) const fn default_credential_form_for_curve(
    curve: PairingCurveIdentifier,
) -> CredentialForm {
    match curve {
        PairingCurveIdentifier::Bn254 => CredentialForm::BonehBoyenBn254Asset,
        PairingCurveIdentifier::Bls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
    }
}

/// Optional field overrides for [`build_elgamal_pop_context_constructor_params`] and [`build_elgamal_pop_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalPopContextConstructorParamsOverrides {
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `64`-byte suite identifier digest.
    pub suite_id_bytes: Option<[u8; BYTES64_DIGEST_LENGTH]>,
    /// Optional replacement [`ElGamalPopPrincipalBytes`].
    pub recipient_principal: Option<ElGamalPopPrincipalBytes>,
    /// Optional replacement `u16` signer scheme wire code.
    pub signer_scheme_id: Option<u16>,
    /// Optional replacement `64`-byte signer key commitment digest.
    pub signer_key_commitment_bytes: Option<[u8; BYTES64_DIGEST_LENGTH]>,
    /// Optional replacement `64`-byte recipient public-key digest.
    pub public_key_digest: Option<[u8; BYTES64_DIGEST_LENGTH]>,
}

/// Builds valid [`ElGamalPopContextConstructorParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_elgamal_pop_context_constructor_params(
    overrides: ElGamalPopContextConstructorParamsOverrides,
) -> ElGamalPopContextConstructorParams {
    ElGamalPopContextConstructorParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
        suite_id_bytes: overrides
            .suite_id_bytes
            .unwrap_or([DEFAULT_SUITE_ID_BYTE; BYTES64_DIGEST_LENGTH]),
        recipient_principal: overrides.recipient_principal.unwrap_or(
            ElGamalPopPrincipalBytes::Evm20(
                [DEFAULT_EVM_PRINCIPAL_BYTE; EVM_PRINCIPAL_BYTE_LENGTH],
            ),
        ),
        signer_scheme_id: overrides
            .signer_scheme_id
            .unwrap_or(DEFAULT_SIGNER_SCHEME_ID),
        signer_key_commitment_bytes: overrides
            .signer_key_commitment_bytes
            .unwrap_or([DEFAULT_SIGNER_COMMITMENT_BYTE; BYTES64_DIGEST_LENGTH]),
        public_key_digest: overrides
            .public_key_digest
            .unwrap_or([DEFAULT_PUBLIC_KEY_DIGEST_BYTE; BYTES64_DIGEST_LENGTH]),
    }
}

/// Builds a real validated [`ElGamalPopContext`] via [`ElGamalPopContext::try_new`].
#[must_use]
pub fn build_elgamal_pop_context(
    overrides: ElGamalPopContextConstructorParamsOverrides,
) -> ElGamalPopContext {
    ElGamalPopContext::try_new(build_elgamal_pop_context_constructor_params(overrides))
        .expect("built ElGamalPopContextConstructorParams satisfy PoP context invariants")
}

/// Optional field overrides for [`build_elgamal_envelope_suite_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeSuiteDeclarationOverrides {
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement [`PairingVerifierFormIdentifier`].
    pub verifier_form: Option<PairingVerifierFormIdentifier>,
    /// Optional replacement [`TargetGroupEncodingIdentifier`].
    pub target_group_encoding: Option<TargetGroupEncodingIdentifier>,
    /// Optional replacement [`ScalarFieldModulusId`].
    pub scalar_modulus_id: Option<ScalarFieldModulusId>,
    /// Optional replacement [`HashToScalarAlgorithmId`].
    pub scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
}

/// Builds a curve-consistent [`ElGamalEnvelopeSuiteDeclaration`] (`Bn254` + `CShake256Wide` by default).
#[must_use]
pub fn build_elgamal_envelope_suite_declaration(
    overrides: ElGamalEnvelopeSuiteDeclarationOverrides,
) -> ElGamalEnvelopeSuiteDeclaration {
    let curve = overrides.curve.unwrap_or(PairingCurveIdentifier::Bn254);
    let default_modulus = match curve {
        PairingCurveIdentifier::Bn254 => ScalarFieldModulusId::Bn254,
        PairingCurveIdentifier::Bls12_381 => ScalarFieldModulusId::Bls12381,
    };
    ElGamalEnvelopeSuiteDeclaration {
        curve,
        verifier_form: overrides
            .verifier_form
            .unwrap_or_else(|| curve.verifier_form()),
        target_group_encoding: overrides
            .target_group_encoding
            .unwrap_or_else(|| curve.canonical_target_group_encoding()),
        scalar_modulus_id: overrides.scalar_modulus_id.unwrap_or(default_modulus),
        scalar_hash_algorithm: overrides
            .scalar_hash_algorithm
            .unwrap_or(HashToScalarAlgorithmId::CShake256Wide),
    }
}

/// Optional field overrides for [`build_elgamal_envelope_capability_constructor_params`] and [`build_elgamal_envelope_capability`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ElGamalEnvelopeCapabilityConstructorParamsOverrides {
    /// Optional replacement `expected_curve` (defaults to `pairing.declaration(...).curve()`).
    pub expected_curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `expected_scalar_hash_algorithm` (defaults to `scalar_hash.algorithm_id(...)`).
    pub expected_scalar_hash_algorithm: Option<HashToScalarAlgorithmId>,
}

/// Builds [`ElGamalEnvelopeCapabilityConstructorParams`] aligned with handed `pairing` and `scalar_hash` collaborators.
#[must_use]
pub fn build_elgamal_envelope_capability_constructor_params<
    P: IPairingCapability,
    H: IHashToScalarCapability,
>(
    pairing: P,
    scalar_hash: H,
    overrides: ElGamalEnvelopeCapabilityConstructorParamsOverrides,
) -> ElGamalEnvelopeCapabilityConstructorParams<P, H> {
    let expected_curve = overrides.expected_curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let expected_scalar_hash_algorithm = overrides
        .expected_scalar_hash_algorithm
        .unwrap_or_else(|| scalar_hash.algorithm_id(AlgorithmIdParams, AlgorithmIdPayload));
    ElGamalEnvelopeCapabilityConstructorParams {
        expected_curve,
        expected_scalar_hash_algorithm,
        pairing,
        scalar_hash,
    }
}

/// Builds a real validated [`ElGamalEnvelopeCapability`] via [`ElGamalEnvelopeCapability::try_new`].
#[must_use]
pub fn build_elgamal_envelope_capability<P: IPairingCapability, H: IHashToScalarCapability>(
    pairing: P,
    scalar_hash: H,
    overrides: ElGamalEnvelopeCapabilityConstructorParamsOverrides,
) -> ElGamalEnvelopeCapability<P, H> {
    ElGamalEnvelopeCapability::try_new(build_elgamal_envelope_capability_constructor_params(
        pairing,
        scalar_hash,
        overrides,
    ))
    .expect(
        "handed pairing and scalar_hash collaborators satisfy ElGamalEnvelopeCapability::try_new",
    )
}

/// Optional field overrides for [`build_suite_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SuiteDeclarationParamsOverrides;

/// Builds [`SuiteDeclarationParams`].
#[must_use]
pub const fn build_suite_declaration_params(
    _overrides: SuiteDeclarationParamsOverrides,
) -> SuiteDeclarationParams {
    SuiteDeclarationParams
}

/// Optional field overrides for [`build_derive_recipient_keypair_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeriveRecipientKeypairParamsOverrides {
    /// Optional replacement [`EnvelopeAlgebraIdentifier`].
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`DeriveRecipientKeypairParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_derive_recipient_keypair_params(
    overrides: DeriveRecipientKeypairParamsOverrides,
) -> DeriveRecipientKeypairParams {
    DeriveRecipientKeypairParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_decode_public_key_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePublicKeyProductParamsOverrides {
    /// Optional replacement `expected_algebra`.
    pub expected_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`DecodePublicKeyProductParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_decode_public_key_product_params(
    overrides: DecodePublicKeyProductParamsOverrides,
) -> DecodePublicKeyProductParams {
    DecodePublicKeyProductParams {
        expected_algebra: overrides
            .expected_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_decode_secret_key_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeSecretKeyProductParamsOverrides {
    /// Optional replacement `expected_algebra`.
    pub expected_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`DecodeSecretKeyProductParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_decode_secret_key_product_params(
    overrides: DecodeSecretKeyProductParamsOverrides,
) -> DecodeSecretKeyProductParams {
    DecodeSecretKeyProductParams {
        expected_algebra: overrides
            .expected_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_decode_pop_proof_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodePopProofProductParamsOverrides {
    /// Optional replacement `expected_algebra`.
    pub expected_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`DecodePopProofProductParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_decode_pop_proof_product_params(
    overrides: DecodePopProofProductParamsOverrides,
) -> DecodePopProofProductParams {
    DecodePopProofProductParams {
        expected_algebra: overrides
            .expected_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_prove_schnorr_pop_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProveSchnorrPopParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`ProveSchnorrPopParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_prove_schnorr_pop_params(
    overrides: ProveSchnorrPopParamsOverrides,
) -> ProveSchnorrPopParams {
    ProveSchnorrPopParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_verify_schnorr_pop_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifySchnorrPopParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`VerifySchnorrPopParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_verify_schnorr_pop_params(
    overrides: VerifySchnorrPopParamsOverrides,
) -> VerifySchnorrPopParams {
    VerifySchnorrPopParams {
        envelope_algebra: overrides
            .envelope_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_verify_pop_products_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct VerifyPopProductsParamsOverrides {
    /// Optional replacement `expected_algebra`.
    pub expected_algebra: Option<EnvelopeAlgebraIdentifier>,
}

/// Builds [`VerifyPopProductsParams`] (`ElGamalBn254` by default).
#[must_use]
pub fn build_verify_pop_products_params(
    overrides: VerifyPopProductsParamsOverrides,
) -> VerifyPopProductsParams {
    VerifyPopProductsParams {
        expected_algebra: overrides
            .expected_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254),
    }
}

/// Optional field overrides for [`build_decode_credential_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeCredentialMaterialParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `expected_credential_form`.
    pub expected_credential_form: Option<CredentialForm>,
}

/// Builds aligned [`DecodeCredentialMaterialParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_decode_credential_material_params(
    overrides: DecodeCredentialMaterialParamsOverrides,
) -> DecodeCredentialMaterialParams {
    let envelope_algebra = overrides
        .envelope_algebra
        .unwrap_or(EnvelopeAlgebraIdentifier::ElGamalBn254);
    let default_form = match envelope_algebra {
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => CredentialForm::BonehBoyenBls12_381Asset,
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => {
            CredentialForm::AlternativeDDualEntitlement
        }
        EnvelopeAlgebraIdentifier::ElGamalBn254
        | EnvelopeAlgebraIdentifier::ModuleLweCat5
        | EnvelopeAlgebraIdentifier::ModuleLweCat3
        | EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => CredentialForm::BonehBoyenBn254Asset,
    };
    DecodeCredentialMaterialParams {
        envelope_algebra,
        expected_credential_form: overrides.expected_credential_form.unwrap_or(default_form),
    }
}

/// Optional field overrides for [`build_decode_wrap_coins_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeWrapCoinsProductParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `expected_credential_form`.
    pub expected_credential_form: Option<CredentialForm>,
}

/// Builds aligned [`DecodeWrapCoinsProductParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_decode_wrap_coins_product_params(
    overrides: DecodeWrapCoinsProductParamsOverrides,
) -> DecodeWrapCoinsProductParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.expected_credential_form,
    });
    DecodeWrapCoinsProductParams {
        envelope_algebra: base.envelope_algebra,
        expected_credential_form: base.expected_credential_form,
    }
}

/// Optional field overrides for [`build_decode_envelope_product_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeEnvelopeProductParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `expected_credential_form`.
    pub expected_credential_form: Option<CredentialForm>,
}

/// Builds aligned [`DecodeEnvelopeProductParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_decode_envelope_product_params(
    overrides: DecodeEnvelopeProductParamsOverrides,
) -> DecodeEnvelopeProductParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.expected_credential_form,
    });
    DecodeEnvelopeProductParams {
        envelope_algebra: base.envelope_algebra,
        expected_credential_form: base.expected_credential_form,
    }
}

/// Optional field overrides for [`build_wrap_credential_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapCredentialMaterialParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
}

/// Builds aligned [`WrapCredentialMaterialParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_wrap_credential_material_params(
    overrides: WrapCredentialMaterialParamsOverrides,
) -> WrapCredentialMaterialParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.credential_form,
    });
    WrapCredentialMaterialParams {
        envelope_algebra: base.envelope_algebra,
        credential_form: base.expected_credential_form,
    }
}

/// Optional field overrides for [`build_wrap_classical_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapClassicalCredentialParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
}

/// Builds aligned [`WrapClassicalCredentialParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_wrap_classical_credential_params(
    overrides: WrapClassicalCredentialParamsOverrides,
) -> WrapClassicalCredentialParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.credential_form,
    });
    WrapClassicalCredentialParams {
        envelope_algebra: base.envelope_algebra,
        credential_form: base.expected_credential_form,
    }
}

/// Optional field overrides for [`build_unwrap_envelope_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapEnvelopeMaterialParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
}

/// Builds aligned [`UnwrapEnvelopeMaterialParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_unwrap_envelope_material_params(
    overrides: UnwrapEnvelopeMaterialParamsOverrides,
) -> UnwrapEnvelopeMaterialParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.credential_form,
    });
    UnwrapEnvelopeMaterialParams {
        envelope_algebra: base.envelope_algebra,
        credential_form: base.expected_credential_form,
    }
}

/// Optional field overrides for [`build_unwrap_classical_envelope_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct UnwrapClassicalEnvelopeParamsOverrides {
    /// Optional replacement `envelope_algebra`.
    pub envelope_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `credential_form`.
    pub credential_form: Option<CredentialForm>,
}

/// Builds aligned [`UnwrapClassicalEnvelopeParams`] (`ElGamalBn254` + `BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_unwrap_classical_envelope_params(
    overrides: UnwrapClassicalEnvelopeParamsOverrides,
) -> UnwrapClassicalEnvelopeParams {
    let base = build_decode_credential_material_params(DecodeCredentialMaterialParamsOverrides {
        envelope_algebra: overrides.envelope_algebra,
        expected_credential_form: overrides.credential_form,
    });
    UnwrapClassicalEnvelopeParams {
        envelope_algebra: base.envelope_algebra,
        credential_form: base.expected_credential_form,
    }
}
