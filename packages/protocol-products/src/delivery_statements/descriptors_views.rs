//! [`DeliveryStatementFormDescriptor::schema`] `EvmAbiCodec` schema construction, [`DeliveryPurpose`] transition projections, and typed form-descriptor and metadata projections on [`DeliveryStatementView`] and [`DeliveryProofView`].

use canonical_codec::field_frame::FieldDescriptor;

use crate::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope, WitnessOrigin,
};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
};
use crate::envelope_and_pop_forms::{
    BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES, BLS12_381_PUBLIC_KEY_ENCODED_BYTES,
    BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES, BN254_PUBLIC_KEY_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES, MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
    MAX_MLWE_ENVELOPE_ENCODED_BYTES, MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES,
};

use super::descriptors::{bounded_bytes_descriptor, build_schema, fixed_bytes_descriptor};
use super::interface::{
    CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ABI_BYTES, DeliveryFormSchemaReturn,
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, MAX_ALTERNATIVE_D_MINT_STATEMENT_ABI_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ABI_BYTES, MAX_UNCHAINED_LNP22_STATEMENT_ABI_BYTES,
    MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES, MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
    MIN_MLWE_ENVELOPE_ENCODED_BYTES, MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES, VerifierForm,
};
use super::interface_products::{
    DeliveryProofView, DeliveryStatementCommonContext, DeliveryStatementView,
};

fn common_statement_header_descriptors() -> Vec<FieldDescriptor> {
    let principal_bounds =
        bounded_bytes_descriptor(EVM_PRINCIPAL_ID_BYTES, BYTES64_IDENTIFIER_BYTES);
    let entitlement_bounds =
        bounded_bytes_descriptor(EVM_UINT256_ENTITLEMENT_ID_BYTES, BYTES64_IDENTIFIER_BYTES);
    vec![
        FieldDescriptor::Uint16,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint16,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint8,
        principal_bounds,
        FieldDescriptor::Uint8,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint8,
        entitlement_bounds,
        entitlement_bounds,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint64,
        principal_bounds,
        principal_bounds,
        FieldDescriptor::Uint16,
        FieldDescriptor::Bytes64,
        FieldDescriptor::Uint64,
    ]
}

impl DeliveryStatementFormDescriptor {
    /// Returns the validated `FieldFrameSchema` defining this statement form's `EvmAbiCodec` layout.
    pub fn schema(self) -> DeliveryFormSchemaReturn {
        let mut fields = common_statement_header_descriptors();
        let bls_pk = fixed_bytes_descriptor(BLS12_381_PUBLIC_KEY_ENCODED_BYTES);
        let bls_env = fixed_bytes_descriptor(BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES);
        let bn_pk = fixed_bytes_descriptor(BN254_PUBLIC_KEY_ENCODED_BYTES);
        let bn_env = fixed_bytes_descriptor(BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES);
        let mlwe_pk = bounded_bytes_descriptor(
            MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES,
            MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES,
        );
        let mlwe_env = bounded_bytes_descriptor(
            MIN_MLWE_ENVELOPE_ENCODED_BYTES,
            MAX_MLWE_ENVELOPE_ENCODED_BYTES,
        );
        let alt_d_pk = bounded_bytes_descriptor(
            MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
            MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES,
        );
        let alt_d_env = bounded_bytes_descriptor(
            MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES,
            MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES,
        );

        match self {
            Self::ChainedSchnorrBls12_381AssetMint
            | Self::ChainedSchnorrBls12_381EntitlementMint => {
                fields.extend_from_slice(&[bls_pk, bls_env]);
                build_schema(
                    fields,
                    CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ABI_BYTES,
                )
            }
            Self::ChainedSchnorrBls12_381AssetTransfer
            | Self::ChainedSchnorrBls12_381EntitlementTransfer => {
                fields.extend_from_slice(&[
                    bls_pk,
                    bls_pk,
                    FieldDescriptor::Bytes64,
                    bls_env,
                    bls_env,
                ]);
                build_schema(
                    fields,
                    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ABI_BYTES,
                )
            }
            Self::ChainedSchnorrBn254AssetMint | Self::ChainedSchnorrBn254EntitlementMint => {
                fields.extend_from_slice(&[bn_pk, bn_env]);
                build_schema(fields, CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ABI_BYTES)
            }
            Self::ChainedSchnorrBn254AssetTransfer
            | Self::ChainedSchnorrBn254EntitlementTransfer => {
                fields.extend_from_slice(&[bn_pk, bn_pk, FieldDescriptor::Bytes64, bn_env, bn_env]);
                build_schema(
                    fields,
                    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ABI_BYTES,
                )
            }
            Self::UnchainedLnp22Cat5RegimeBAsset
            | Self::UnchainedLnp22Cat5RegimeAAsset
            | Self::UnchainedLnp22Cat3RegimeBAsset
            | Self::UnchainedLnp22Cat3RegimeAAsset => {
                fields.extend_from_slice(&[mlwe_pk, mlwe_env]);
                build_schema(fields, MAX_UNCHAINED_LNP22_STATEMENT_ABI_BYTES)
            }
            Self::AlternativeDConjunctiveRegimeBMint | Self::AlternativeDConjunctiveRegimeAMint => {
                fields.extend_from_slice(&[FieldDescriptor::Bytes64, alt_d_pk, alt_d_env]);
                build_schema(fields, MAX_ALTERNATIVE_D_MINT_STATEMENT_ABI_BYTES)
            }
            Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeATransfer => {
                fields.extend_from_slice(&[
                    FieldDescriptor::Bytes64,
                    alt_d_pk,
                    alt_d_pk,
                    FieldDescriptor::Bytes64,
                    alt_d_env,
                    alt_d_env,
                ]);
                build_schema(fields, MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ABI_BYTES)
            }
        }
    }
}

impl DeliveryStatementView {
    /// Projects the closed [`DeliveryStatementFormDescriptor`] owned by this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryStatementFormDescriptor {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
            }
            Self::ChainedSchnorrBls12_381AssetTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer
            }
            Self::ChainedSchnorrBls12_381EntitlementMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint
            }
            Self::ChainedSchnorrBls12_381EntitlementTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer
            }
            Self::ChainedSchnorrBn254AssetMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint
            }
            Self::ChainedSchnorrBn254AssetTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer
            }
            Self::ChainedSchnorrBn254EntitlementMint(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint
            }
            Self::ChainedSchnorrBn254EntitlementTransfer(_) => {
                DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer
            }
            Self::UnchainedLnp22Cat5RegimeBAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset
            }
            Self::UnchainedLnp22Cat5RegimeAAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset
            }
            Self::AlternativeDConjunctiveRegimeBMint(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint
            }
            Self::AlternativeDConjunctiveRegimeBTransfer(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            }
            Self::AlternativeDConjunctiveRegimeAMint(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint
            }
            Self::AlternativeDConjunctiveRegimeATransfer(_) => {
                DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            }
            Self::UnchainedLnp22Cat3RegimeBAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset
            }
            Self::UnchainedLnp22Cat3RegimeAAsset(_) => {
                DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset
            }
        }
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.form_descriptor().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.form_descriptor().verifier_form()
    }

    /// Projects [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.form_descriptor().credential_form()
    }

    /// Projects [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.form_descriptor().capability_choice()
    }

    /// Projects [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.form_descriptor().identity_scope()
    }

    /// Projects [`DeliveryPurpose`] from `self.common()`.
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.common().purpose
    }

    /// Borrows the `22`-field [`DeliveryStatementCommonContext`].
    #[must_use]
    pub const fn common(&self) -> &DeliveryStatementCommonContext {
        match self {
            Self::ChainedSchnorrBls12_381AssetMint(m)
            | Self::ChainedSchnorrBls12_381EntitlementMint(m)
            | Self::ChainedSchnorrBn254AssetMint(m)
            | Self::ChainedSchnorrBn254EntitlementMint(m) => &m.common,
            Self::ChainedSchnorrBls12_381AssetTransfer(m)
            | Self::ChainedSchnorrBls12_381EntitlementTransfer(m)
            | Self::ChainedSchnorrBn254AssetTransfer(m)
            | Self::ChainedSchnorrBn254EntitlementTransfer(m) => &m.common,
            Self::UnchainedLnp22Cat5RegimeBAsset(m)
            | Self::UnchainedLnp22Cat5RegimeAAsset(m)
            | Self::UnchainedLnp22Cat3RegimeBAsset(m)
            | Self::UnchainedLnp22Cat3RegimeAAsset(m) => &m.common,
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => &m.common,
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => &m.common,
        }
    }

    /// Projects `Some(shared_t3_context_digest)` on `AlternativeDConjunctive*` forms and `None` otherwise.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => Some(m.shared_t3_context_digest),
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => Some(m.shared_t3_context_digest),
            Self::ChainedSchnorrBls12_381AssetMint(_)
            | Self::ChainedSchnorrBls12_381AssetTransfer(_)
            | Self::ChainedSchnorrBls12_381EntitlementMint(_)
            | Self::ChainedSchnorrBls12_381EntitlementTransfer(_)
            | Self::ChainedSchnorrBn254AssetMint(_)
            | Self::ChainedSchnorrBn254AssetTransfer(_)
            | Self::ChainedSchnorrBn254EntitlementMint(_)
            | Self::ChainedSchnorrBn254EntitlementTransfer(_)
            | Self::UnchainedLnp22Cat5RegimeBAsset(_)
            | Self::UnchainedLnp22Cat5RegimeAAsset(_)
            | Self::UnchainedLnp22Cat3RegimeBAsset(_)
            | Self::UnchainedLnp22Cat3RegimeAAsset(_) => None,
        }
    }
}

impl DeliveryProofView {
    /// Projects the closed [`DeliveryProofFormDescriptor`] owned by this view variant.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeliveryProofFormDescriptor {
        match self {
            Self::SchnorrG2DirectMint(_) => DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            Self::SchnorrG2DirectTransfer(_) => {
                DeliveryProofFormDescriptor::SchnorrG2DirectTransfer
            }
            Self::SchnorrBn254G2FirstMessageMint(_) => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint
            }
            Self::SchnorrBn254G2FirstMessageTransfer(_) => {
                DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer
            }
            Self::Lnp22VeCat5RegimeB(_) => DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
            Self::Lnp22VeCat5RegimeA(_) => DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            Self::AlternativeDConjunctiveRegimeBMint(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint
            }
            Self::AlternativeDConjunctiveRegimeBTransfer(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer
            }
            Self::AlternativeDConjunctiveRegimeAMint(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint
            }
            Self::AlternativeDConjunctiveRegimeATransfer(_) => {
                DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer
            }
            Self::Lnp22VeCat3RegimeB(_) => DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB,
            Self::Lnp22VeCat3RegimeA(_) => DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA,
        }
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.form_descriptor().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.form_descriptor().verifier_form()
    }

    /// Projects [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        match self {
            Self::SchnorrG2DirectMint(m) => m.purpose,
            Self::SchnorrG2DirectTransfer(m) => m.purpose,
            Self::SchnorrBn254G2FirstMessageMint(m) => m.purpose,
            Self::SchnorrBn254G2FirstMessageTransfer(m) => m.purpose,
            Self::Lnp22VeCat5RegimeB(m)
            | Self::Lnp22VeCat5RegimeA(m)
            | Self::Lnp22VeCat3RegimeB(m)
            | Self::Lnp22VeCat3RegimeA(m) => m.purpose,
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => m.purpose,
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => m.purpose,
        }
    }

    /// Projects `Some(shared_t3_context_digest)` on `AlternativeDConjunctive*` forms and `None` otherwise.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<[u8; BYTES64_IDENTIFIER_BYTES]> {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint(m)
            | Self::AlternativeDConjunctiveRegimeAMint(m) => Some(m.shared_t3_context_digest),
            Self::AlternativeDConjunctiveRegimeBTransfer(m)
            | Self::AlternativeDConjunctiveRegimeATransfer(m) => Some(m.shared_t3_context_digest),
            Self::SchnorrG2DirectMint(_)
            | Self::SchnorrG2DirectTransfer(_)
            | Self::SchnorrBn254G2FirstMessageMint(_)
            | Self::SchnorrBn254G2FirstMessageTransfer(_)
            | Self::Lnp22VeCat5RegimeB(_)
            | Self::Lnp22VeCat5RegimeA(_)
            | Self::Lnp22VeCat3RegimeB(_)
            | Self::Lnp22VeCat3RegimeA(_) => None,
        }
    }
}

impl DeliveryPurpose {
    /// Projects the required [`WitnessOrigin`] (`MintIssuance` for `Mint`/`Replacement`; `TransferReissue` for `Resale`/`Grant`).
    #[must_use]
    pub const fn witness_origin(self) -> WitnessOrigin {
        match self {
            Self::Mint | Self::Replacement => WitnessOrigin::MintIssuance,
            Self::Resale | Self::Grant => WitnessOrigin::TransferReissue,
        }
    }

    /// Returns `true` when pairing/conjunctive statements chain a prior envelope `E_o` (`Resale` and `Grant`).
    #[must_use]
    pub const fn chains_previous_envelope_in_schnorr(self) -> bool {
        match self {
            Self::Resale | Self::Grant => true,
            Self::Mint | Self::Replacement => false,
        }
    }

    /// Returns `true` solely for [`DeliveryPurpose::Grant`], which requires `IdentityScope::AssetScope` (`CD-08`).
    #[must_use]
    pub const fn requires_asset_identity_scope(self) -> bool {
        match self {
            Self::Grant => true,
            Self::Mint | Self::Resale | Self::Replacement => false,
        }
    }

    /// Returns `true` solely for [`DeliveryPurpose::Grant`], which requires `source_entitlement != target_entitlement`.
    #[must_use]
    pub const fn requires_distinct_entitlements(self) -> bool {
        match self {
            Self::Grant => true,
            Self::Mint | Self::Resale | Self::Replacement => false,
        }
    }

    /// Returns `true` for `Resale` and `Grant`, which require `author_principal != recipient_principal`.
    #[must_use]
    pub const fn requires_distinct_principals(self) -> bool {
        match self {
            Self::Resale | Self::Grant => true,
            Self::Mint | Self::Replacement => false,
        }
    }

    /// Returns `true` for `Mint` and `Grant`, which record `new_interval == 0`.
    #[must_use]
    pub const fn records_genesis_new_interval(self) -> bool {
        match self {
            Self::Mint | Self::Grant => true,
            Self::Resale | Self::Replacement => false,
        }
    }
}
