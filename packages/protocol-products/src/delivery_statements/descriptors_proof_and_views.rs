//! Closed bounded [`DeliveryProofFormDescriptor`] projections, purpose gating, form resolution, and `EvmAbiCodec` `FieldFrameSchema` construction.

use canonical_codec::field_frame::FieldDescriptor;

use crate::credential_forms::{BN254_EIP197_G2_BYTES, CredentialForm, IdentityScope};

use super::descriptors::{bounded_bytes_descriptor, build_schema, fixed_bytes_descriptor};
use super::identifiers::{admit_by_name, admit_by_u8_wire_code};
use super::interface::{
    DeliveryFormSchemaReturn, DeliveryProofFormDescriptor,
    DeliveryProofFormDescriptorAdmissionReturn, DeliveryProofFormResolveReturn, DeliveryPurpose,
    DeliveryStatementVersion, DeliveryStatementsDomain,
    MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ABI_BYTES, MAX_LNP22_REGIME_A_PROOF_ABI_BYTES,
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_B_PROOF_ABI_BYTES,
    MAX_LNP22_REGIME_B_PROOF_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES, MIN_LNP22_REGIME_B_PROOF_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ABI_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ABI_BYTES,
    SCHNORR_G2_DIRECT_MINT_PROOF_ABI_BYTES, SCHNORR_G2_DIRECT_TRANSFER_PROOF_ABI_BYTES,
    VerifierForm,
};
use super::interface_error::DeliveryStatementsError;

impl DeliveryProofFormDescriptor {
    /// Complete ordered array of all `12` closed [`DeliveryProofFormDescriptor`] variants.
    pub const ALL: [Self; 12] = [
        Self::SchnorrG2DirectMint,
        Self::SchnorrG2DirectTransfer,
        Self::SchnorrBn254G2FirstMessageMint,
        Self::SchnorrBn254G2FirstMessageTransfer,
        Self::Lnp22VeCat5RegimeB,
        Self::Lnp22VeCat5RegimeA,
        Self::AlternativeDConjunctiveRegimeBMint,
        Self::AlternativeDConjunctiveRegimeBTransfer,
        Self::AlternativeDConjunctiveRegimeAMint,
        Self::AlternativeDConjunctiveRegimeATransfer,
        Self::Lnp22VeCat3RegimeB,
        Self::Lnp22VeCat3RegimeA,
    ];

    /// Total canonical lowercase snake-case spelling (`"delivery_proof_*"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SchnorrG2DirectMint => "delivery_proof_schnorr_g2_direct_mint",
            Self::SchnorrG2DirectTransfer => "delivery_proof_schnorr_g2_direct_transfer",
            Self::SchnorrBn254G2FirstMessageMint => {
                "delivery_proof_schnorr_bn254_g2_first_message_mint"
            }
            Self::SchnorrBn254G2FirstMessageTransfer => {
                "delivery_proof_schnorr_bn254_g2_first_message_transfer"
            }
            Self::Lnp22VeCat5RegimeB => "delivery_proof_lnp22_ve_cat5_regime_b",
            Self::Lnp22VeCat5RegimeA => "delivery_proof_lnp22_ve_cat5_regime_a",
            Self::AlternativeDConjunctiveRegimeBMint => {
                "delivery_proof_alternative_d_conjunctive_regime_b_mint"
            }
            Self::AlternativeDConjunctiveRegimeBTransfer => {
                "delivery_proof_alternative_d_conjunctive_regime_b_transfer"
            }
            Self::AlternativeDConjunctiveRegimeAMint => {
                "delivery_proof_alternative_d_conjunctive_regime_a_mint"
            }
            Self::AlternativeDConjunctiveRegimeATransfer => {
                "delivery_proof_alternative_d_conjunctive_regime_a_transfer"
            }
            Self::Lnp22VeCat3RegimeB => "delivery_proof_lnp22_ve_cat3_regime_b",
            Self::Lnp22VeCat3RegimeA => "delivery_proof_lnp22_ve_cat3_regime_a",
        }
    }

    /// Admits boundary text into [`DeliveryProofFormDescriptor`].
    pub fn try_from_name(name: &str) -> DeliveryProofFormDescriptorAdmissionReturn {
        admit_by_name(
            &Self::ALL,
            Self::name,
            DeliveryStatementsDomain::DeliveryProofForm,
            name,
        )
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=12_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::SchnorrG2DirectMint => 1,
            Self::SchnorrG2DirectTransfer => 2,
            Self::SchnorrBn254G2FirstMessageMint => 3,
            Self::SchnorrBn254G2FirstMessageTransfer => 4,
            Self::Lnp22VeCat5RegimeB => 5,
            Self::Lnp22VeCat5RegimeA => 6,
            Self::AlternativeDConjunctiveRegimeBMint => 7,
            Self::AlternativeDConjunctiveRegimeBTransfer => 8,
            Self::AlternativeDConjunctiveRegimeAMint => 9,
            Self::AlternativeDConjunctiveRegimeATransfer => 10,
            Self::Lnp22VeCat3RegimeB => 11,
            Self::Lnp22VeCat3RegimeA => 12,
        }
    }

    /// Admits a boundary `u8` wire code into [`DeliveryProofFormDescriptor`].
    pub fn try_from_wire_code(wire_code: u8) -> DeliveryProofFormDescriptorAdmissionReturn {
        admit_by_u8_wire_code(
            &Self::ALL,
            Self::wire_code,
            DeliveryStatementsDomain::DeliveryProofForm,
            wire_code,
        )
    }

    /// Projects [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        self.verifier_form().statement_version()
    }

    /// Projects [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(self) -> VerifierForm {
        match self {
            Self::SchnorrG2DirectMint | Self::SchnorrG2DirectTransfer => {
                VerifierForm::SchnorrG2Direct
            }
            Self::SchnorrBn254G2FirstMessageMint | Self::SchnorrBn254G2FirstMessageTransfer => {
                VerifierForm::SchnorrBn254G2FirstMessage
            }
            Self::Lnp22VeCat5RegimeB => VerifierForm::Lnp22VeCat5RegimeB,
            Self::Lnp22VeCat5RegimeA => VerifierForm::Lnp22VeCat5RegimeA,
            Self::Lnp22VeCat3RegimeB => VerifierForm::Lnp22VeCat3RegimeB,
            Self::Lnp22VeCat3RegimeA => VerifierForm::Lnp22VeCat3RegimeA,
            Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeBTransfer => {
                VerifierForm::AlternativeDConjunctiveRegimeB
            }
            Self::AlternativeDConjunctiveRegimeAMint
            | Self::AlternativeDConjunctiveRegimeATransfer => {
                VerifierForm::AlternativeDConjunctiveRegimeA
            }
        }
    }

    /// Returns `true` when this proof form carries `Bytes64(shared_t3_context_digest)` (`S32@v2`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        match self {
            Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeAMint
            | Self::AlternativeDConjunctiveRegimeATransfer => true,
            Self::SchnorrG2DirectMint
            | Self::SchnorrG2DirectTransfer
            | Self::SchnorrBn254G2FirstMessageMint
            | Self::SchnorrBn254G2FirstMessageTransfer
            | Self::Lnp22VeCat5RegimeB
            | Self::Lnp22VeCat5RegimeA
            | Self::Lnp22VeCat3RegimeB
            | Self::Lnp22VeCat3RegimeA => false,
        }
    }

    /// Checks whether `purpose` is admitted by this proof form.
    #[must_use]
    pub const fn admits_purpose(self, purpose: DeliveryPurpose) -> bool {
        match self {
            Self::SchnorrG2DirectMint
            | Self::SchnorrBn254G2FirstMessageMint
            | Self::AlternativeDConjunctiveRegimeBMint
            | Self::AlternativeDConjunctiveRegimeAMint => match purpose {
                DeliveryPurpose::Mint | DeliveryPurpose::Replacement => true,
                DeliveryPurpose::Resale | DeliveryPurpose::Grant => false,
            },
            Self::SchnorrG2DirectTransfer | Self::SchnorrBn254G2FirstMessageTransfer => {
                match purpose {
                    DeliveryPurpose::Resale | DeliveryPurpose::Grant => true,
                    DeliveryPurpose::Mint | DeliveryPurpose::Replacement => false,
                }
            }
            Self::AlternativeDConjunctiveRegimeBTransfer
            | Self::AlternativeDConjunctiveRegimeATransfer => match purpose {
                DeliveryPurpose::Resale => true,
                DeliveryPurpose::Mint | DeliveryPurpose::Grant | DeliveryPurpose::Replacement => {
                    false
                }
            },
            Self::Lnp22VeCat5RegimeB
            | Self::Lnp22VeCat5RegimeA
            | Self::Lnp22VeCat3RegimeB
            | Self::Lnp22VeCat3RegimeA => match purpose {
                DeliveryPurpose::Mint
                | DeliveryPurpose::Resale
                | DeliveryPurpose::Grant
                | DeliveryPurpose::Replacement => true,
            },
        }
    }

    /// Resolves `(verifier_form, purpose)` into its unique [`DeliveryProofFormDescriptor`].
    pub fn resolve(
        verifier_form: VerifierForm,
        purpose: DeliveryPurpose,
    ) -> DeliveryProofFormResolveReturn {
        if purpose == DeliveryPurpose::Grant && verifier_form.is_conjunctive_hybrid() {
            return Err(
                DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope {
                    credential_form: CredentialForm::AlternativeDDualEntitlement,
                    identity_scope: IdentityScope::Entitlement,
                },
            );
        }
        let chains = purpose.chains_previous_envelope_in_schnorr();
        match (verifier_form, chains) {
            (VerifierForm::SchnorrG2Direct, false) => Ok(Self::SchnorrG2DirectMint),
            (VerifierForm::SchnorrG2Direct, true) => Ok(Self::SchnorrG2DirectTransfer),
            (VerifierForm::SchnorrBn254G2FirstMessage, false) => {
                Ok(Self::SchnorrBn254G2FirstMessageMint)
            }
            (VerifierForm::SchnorrBn254G2FirstMessage, true) => {
                Ok(Self::SchnorrBn254G2FirstMessageTransfer)
            }
            (VerifierForm::Lnp22VeCat5RegimeB, false | true) => Ok(Self::Lnp22VeCat5RegimeB),
            (VerifierForm::Lnp22VeCat5RegimeA, false | true) => Ok(Self::Lnp22VeCat5RegimeA),
            (VerifierForm::Lnp22VeCat3RegimeB, false | true) => Ok(Self::Lnp22VeCat3RegimeB),
            (VerifierForm::Lnp22VeCat3RegimeA, false | true) => Ok(Self::Lnp22VeCat3RegimeA),
            (VerifierForm::AlternativeDConjunctiveRegimeB, false) => {
                Ok(Self::AlternativeDConjunctiveRegimeBMint)
            }
            (VerifierForm::AlternativeDConjunctiveRegimeB, true) => {
                Ok(Self::AlternativeDConjunctiveRegimeBTransfer)
            }
            (VerifierForm::AlternativeDConjunctiveRegimeA, false) => {
                Ok(Self::AlternativeDConjunctiveRegimeAMint)
            }
            (VerifierForm::AlternativeDConjunctiveRegimeA, true) => {
                Ok(Self::AlternativeDConjunctiveRegimeATransfer)
            }
        }
    }

    /// Returns the validated `FieldFrameSchema` defining this proof form's `EvmAbiCodec` layout.
    pub fn schema(self) -> DeliveryFormSchemaReturn {
        let bn_g2 = fixed_bytes_descriptor(BN254_EIP197_G2_BYTES);
        let regime_b = bounded_bytes_descriptor(
            MIN_LNP22_REGIME_B_PROOF_BYTES,
            MAX_LNP22_REGIME_B_PROOF_BYTES,
        );
        let regime_a = bounded_bytes_descriptor(
            MIN_LNP22_REGIME_A_PROOF_BYTES,
            MAX_LNP22_REGIME_A_PROOF_BYTES,
        );
        match self {
            Self::SchnorrG2DirectMint => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                SCHNORR_G2_DIRECT_MINT_PROOF_ABI_BYTES,
            ),
            Self::SchnorrG2DirectTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                ],
                SCHNORR_G2_DIRECT_TRANSFER_PROOF_ABI_BYTES,
            ),
            Self::SchnorrBn254G2FirstMessageMint => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    bn_g2,
                    bn_g2,
                    bn_g2,
                ],
                SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ABI_BYTES,
            ),
            Self::SchnorrBn254G2FirstMessageTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    bn_g2,
                    bn_g2,
                    bn_g2,
                ],
                SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ABI_BYTES,
            ),
            Self::Lnp22VeCat5RegimeB | Self::Lnp22VeCat3RegimeB => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_b,
                ],
                MAX_LNP22_REGIME_B_PROOF_ABI_BYTES,
            ),
            Self::Lnp22VeCat5RegimeA | Self::Lnp22VeCat3RegimeA => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_a,
                ],
                MAX_LNP22_REGIME_A_PROOF_ABI_BYTES,
            ),
            Self::AlternativeDConjunctiveRegimeBMint => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_b,
                ],
                MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ABI_BYTES,
            ),
            Self::AlternativeDConjunctiveRegimeBTransfer => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_b,
                ],
                MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ABI_BYTES,
            ),
            Self::AlternativeDConjunctiveRegimeAMint => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_a,
                ],
                MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ABI_BYTES,
            ),
            Self::AlternativeDConjunctiveRegimeATransfer => build_schema(
                vec![
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint16,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes32,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    regime_a,
                ],
                MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ABI_BYTES,
            ),
        }
    }
}

impl TryFrom<&str> for DeliveryProofFormDescriptor {
    type Error = DeliveryStatementsError;

    fn try_from(value: &str) -> DeliveryProofFormDescriptorAdmissionReturn {
        Self::try_from_name(value)
    }
}

impl TryFrom<u8> for DeliveryProofFormDescriptor {
    type Error = DeliveryStatementsError;

    fn try_from(value: u8) -> DeliveryProofFormDescriptorAdmissionReturn {
        Self::try_from_wire_code(value)
    }
}
