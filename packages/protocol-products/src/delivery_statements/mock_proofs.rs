//! Test-support owned-object `Overrides` and `build_*` builders for [`DeliveryProofProduct`] and [`RelatedDeliveryStatementProofPair`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use crate::credential_forms::{BN254_EIP197_G2_BYTES, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    BN254_G2_FIRST_MESSAGE_COUNT, DeliveryProofFormDescriptor, DeliveryPurpose,
    DeliveryStatementFormDescriptor, LNP22_FIAT_SHAMIR_ROUND_COUNT, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, SCHNORR_MINT_SCALAR_COUNT, SCHNORR_TRANSFER_SCALAR_COUNT,
    VerifierForm,
};
use super::interface_error::RelatedDeliveryStatementProofPair;
use super::interface_products::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveTransferProofView,
    DeliveryProofConstructorParams, DeliveryProofProduct, DeliveryProofReceiptParams,
    DeliveryProofView, DeliveryStatementProduct, DeliveryStatementReceiptParams, Lnp22VeProofView,
    SchnorrBn254G2FirstMessageMintProofView, SchnorrBn254G2FirstMessageTransferProofView,
    SchnorrG2DirectMintProofView, SchnorrG2DirectTransferProofView,
};
use super::mock::{
    DEFAULT_SHARED_T3_DIGEST_BYTE, DeliveryStatementConstructorParamsOverrides,
    build_delivery_statement_product,
};

pub(super) fn default_mint_scalars(
    seed: u8,
) -> [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT] {
    let mut out = [[0_u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT];
    for (idx, scalar) in out.iter_mut().enumerate() {
        let low = u8::try_from(idx + 1).expect("5-scalar index fits in u8");
        scalar[1..].fill(seed.max(1));
        scalar[PAIRING_SCALAR_BYTES - 1] = low;
    }
    out
}

pub(super) fn default_transfer_scalars(
    seed: u8,
) -> [[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT] {
    let mut out = [[0_u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT];
    for (idx, scalar) in out.iter_mut().enumerate() {
        let low = u8::try_from(idx + 1).expect("6-scalar index fits in u8");
        scalar[1..].fill(seed.max(1));
        scalar[PAIRING_SCALAR_BYTES - 1] = low;
    }
    out
}

pub(super) fn default_bn254_g2_messages(
    seed: u8,
) -> [[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT] {
    let mut out = [[0_u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT];
    for (msg_idx, msg) in out.iter_mut().enumerate() {
        let tag = u8::try_from(msg_idx + 1).expect("3-message index fits in u8");
        for word in msg.as_chunks_mut::<PAIRING_SCALAR_BYTES>().0 {
            word[1..].fill(seed.max(1));
            word[PAIRING_SCALAR_BYTES - 1] = tag;
        }
    }
    out
}

pub(super) fn default_lnp22_round_digests(
    seed: u8,
) -> [[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT] {
    let mut out = [[0_u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT];
    for (round_idx, digest) in out.iter_mut().enumerate() {
        let round_tag = u8::try_from(round_idx + 1).expect("4-round index fits in u8");
        digest.fill(seed.max(1));
        digest[0] = round_tag;
    }
    out
}

pub(super) fn default_abdlop_bytes_for_verifier(verifier_form: VerifierForm, fill: u8) -> Vec<u8> {
    let min_bytes = if verifier_form.is_statistically_binding_regime_a() {
        MIN_LNP22_REGIME_A_PROOF_BYTES
    } else {
        MIN_LNP22_REGIME_B_PROOF_BYTES
    };
    vec![fill.max(1); min_bytes]
}

/// Optional field overrides for [`build_schnorr_g2_direct_mint_proof_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrG2DirectMintProofViewOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `5`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>,
}

/// Builds a valid [`SchnorrG2DirectMintProofView`].
pub fn build_schnorr_g2_direct_mint_proof_view(
    overrides: SchnorrG2DirectMintProofViewOverrides,
) -> SchnorrG2DirectMintProofView {
    SchnorrG2DirectMintProofView {
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_mint_scalars(0x11)),
    }
}

/// Optional field overrides for [`build_schnorr_g2_direct_transfer_proof_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrG2DirectTransferProofViewOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `6`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>,
}

/// Builds a valid [`SchnorrG2DirectTransferProofView`].
pub fn build_schnorr_g2_direct_transfer_proof_view(
    overrides: SchnorrG2DirectTransferProofViewOverrides,
) -> SchnorrG2DirectTransferProofView {
    SchnorrG2DirectTransferProofView {
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Resale),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_transfer_scalars(0x12)),
    }
}

/// Optional field overrides for [`build_schnorr_bn254_g2_first_message_mint_proof_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrBn254G2FirstMessageMintProofViewOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `5`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>,
    /// Optional replacement `3` `EIP-197` `G2` first messages.
    pub g2_first_messages: Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Builds a valid [`SchnorrBn254G2FirstMessageMintProofView`].
pub fn build_schnorr_bn254_g2_first_message_mint_proof_view(
    overrides: SchnorrBn254G2FirstMessageMintProofViewOverrides,
) -> SchnorrBn254G2FirstMessageMintProofView {
    SchnorrBn254G2FirstMessageMintProofView {
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_mint_scalars(0x13)),
        g2_first_messages: overrides
            .g2_first_messages
            .unwrap_or_else(|| default_bn254_g2_messages(0x21)),
    }
}

/// Optional field overrides for [`build_schnorr_bn254_g2_first_message_transfer_proof_view`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrBn254G2FirstMessageTransferProofViewOverrides {
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `6`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>,
    /// Optional replacement `3` `EIP-197` `G2` first messages.
    pub g2_first_messages: Option<[[u8; BN254_EIP197_G2_BYTES]; BN254_G2_FIRST_MESSAGE_COUNT]>,
}

/// Builds a valid [`SchnorrBn254G2FirstMessageTransferProofView`].
pub fn build_schnorr_bn254_g2_first_message_transfer_proof_view(
    overrides: SchnorrBn254G2FirstMessageTransferProofViewOverrides,
) -> SchnorrBn254G2FirstMessageTransferProofView {
    SchnorrBn254G2FirstMessageTransferProofView {
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Resale),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_transfer_scalars(0x14)),
        g2_first_messages: overrides
            .g2_first_messages
            .unwrap_or_else(|| default_bn254_g2_messages(0x22)),
    }
}

/// Optional field overrides for [`build_lnp22_ve_proof_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Lnp22VeProofViewOverrides {
    /// Optional replacement lattice [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `4` `E84` Fiat–Shamir round challenge digests.
    pub round_challenge_digests:
        Option<[[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT]>,
    /// Optional replacement `ABDLOP` commitment and opening bytes.
    pub abdlop_commitment_and_opening_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`Lnp22VeProofView`].
pub fn build_lnp22_ve_proof_view(overrides: Lnp22VeProofViewOverrides) -> Lnp22VeProofView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::Lnp22VeCat5RegimeB);
    Lnp22VeProofView {
        verifier_form,
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or_else(|| default_lnp22_round_digests(0x31)),
        abdlop_commitment_and_opening_bytes: overrides
            .abdlop_commitment_and_opening_bytes
            .unwrap_or_else(|| default_abdlop_bytes_for_verifier(verifier_form, 0x41)),
    }
}

/// Optional field overrides for [`build_alternative_d_conjunctive_mint_proof_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveMintProofViewOverrides {
    /// Optional replacement conjunctive [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `64`-byte `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `5`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_MINT_SCALAR_COUNT]>,
    /// Optional replacement `4` `E84` Fiat–Shamir round challenge digests.
    pub round_challenge_digests:
        Option<[[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT]>,
    /// Optional replacement `ABDLOP` commitment and opening bytes.
    pub abdlop_commitment_and_opening_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`AlternativeDConjunctiveMintProofView`].
pub fn build_alternative_d_conjunctive_mint_proof_view(
    overrides: AlternativeDConjunctiveMintProofViewOverrides,
) -> AlternativeDConjunctiveMintProofView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::AlternativeDConjunctiveRegimeB);
    AlternativeDConjunctiveMintProofView {
        verifier_form,
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Mint),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or([DEFAULT_SHARED_T3_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_mint_scalars(0x15)),
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or_else(|| default_lnp22_round_digests(0x32)),
        abdlop_commitment_and_opening_bytes: overrides
            .abdlop_commitment_and_opening_bytes
            .unwrap_or_else(|| default_abdlop_bytes_for_verifier(verifier_form, 0x42)),
    }
}

/// Optional field overrides for [`build_alternative_d_conjunctive_transfer_proof_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlternativeDConjunctiveTransferProofViewOverrides {
    /// Optional replacement conjunctive [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`DeliveryPurpose`].
    pub purpose: Option<DeliveryPurpose>,
    /// Optional replacement `64`-byte `shared_t3_context_digest`.
    pub shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `6`-scalar array.
    pub schnorr_scalars: Option<[[u8; PAIRING_SCALAR_BYTES]; SCHNORR_TRANSFER_SCALAR_COUNT]>,
    /// Optional replacement `4` `E84` Fiat–Shamir round challenge digests.
    pub round_challenge_digests:
        Option<[[u8; BYTES64_IDENTIFIER_BYTES]; LNP22_FIAT_SHAMIR_ROUND_COUNT]>,
    /// Optional replacement `ABDLOP` commitment and opening bytes.
    pub abdlop_commitment_and_opening_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`AlternativeDConjunctiveTransferProofView`].
pub fn build_alternative_d_conjunctive_transfer_proof_view(
    overrides: AlternativeDConjunctiveTransferProofViewOverrides,
) -> AlternativeDConjunctiveTransferProofView {
    let verifier_form = overrides
        .verifier_form
        .unwrap_or(VerifierForm::AlternativeDConjunctiveRegimeB);
    AlternativeDConjunctiveTransferProofView {
        verifier_form,
        purpose: overrides.purpose.unwrap_or(DeliveryPurpose::Resale),
        shared_t3_context_digest: overrides
            .shared_t3_context_digest
            .unwrap_or([DEFAULT_SHARED_T3_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        schnorr_scalars: overrides
            .schnorr_scalars
            .unwrap_or_else(|| default_transfer_scalars(0x16)),
        round_challenge_digests: overrides
            .round_challenge_digests
            .unwrap_or_else(|| default_lnp22_round_digests(0x33)),
        abdlop_commitment_and_opening_bytes: overrides
            .abdlop_commitment_and_opening_bytes
            .unwrap_or_else(|| default_abdlop_bytes_for_verifier(verifier_form, 0x43)),
    }
}

pub(super) fn proof_view_for_form_and_binding(
    form: DeliveryProofFormDescriptor,
    purpose_override: Option<DeliveryPurpose>,
    t3_override: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
) -> DeliveryProofView {
    let vf = form.verifier_form();
    match form {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => DeliveryProofView::SchnorrG2DirectMint(
            build_schnorr_g2_direct_mint_proof_view(SchnorrG2DirectMintProofViewOverrides {
                purpose: purpose_override,
                ..SchnorrG2DirectMintProofViewOverrides::default()
            }),
        ),
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => {
            DeliveryProofView::SchnorrG2DirectTransfer(build_schnorr_g2_direct_transfer_proof_view(
                SchnorrG2DirectTransferProofViewOverrides {
                    purpose: purpose_override,
                    ..SchnorrG2DirectTransferProofViewOverrides::default()
                },
            ))
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => {
            DeliveryProofView::SchnorrBn254G2FirstMessageMint(
                build_schnorr_bn254_g2_first_message_mint_proof_view(
                    SchnorrBn254G2FirstMessageMintProofViewOverrides {
                        purpose: purpose_override,
                        ..SchnorrBn254G2FirstMessageMintProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => {
            DeliveryProofView::SchnorrBn254G2FirstMessageTransfer(
                build_schnorr_bn254_g2_first_message_transfer_proof_view(
                    SchnorrBn254G2FirstMessageTransferProofViewOverrides {
                        purpose: purpose_override,
                        ..SchnorrBn254G2FirstMessageTransferProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => DeliveryProofView::Lnp22VeCat5RegimeB(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(vf),
                purpose: purpose_override,
                ..Lnp22VeProofViewOverrides::default()
            }),
        ),
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => DeliveryProofView::Lnp22VeCat5RegimeA(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(vf),
                purpose: purpose_override,
                ..Lnp22VeProofViewOverrides::default()
            }),
        ),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => DeliveryProofView::Lnp22VeCat3RegimeB(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(vf),
                purpose: purpose_override,
                ..Lnp22VeProofViewOverrides::default()
            }),
        ),
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => DeliveryProofView::Lnp22VeCat3RegimeA(
            build_lnp22_ve_proof_view(Lnp22VeProofViewOverrides {
                verifier_form: Some(vf),
                purpose: purpose_override,
                ..Lnp22VeProofViewOverrides::default()
            }),
        ),
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        verifier_form: Some(vf),
                        purpose: purpose_override,
                        shared_t3_context_digest: t3_override,
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeBTransfer(
                build_alternative_d_conjunctive_transfer_proof_view(
                    AlternativeDConjunctiveTransferProofViewOverrides {
                        verifier_form: Some(vf),
                        purpose: purpose_override,
                        shared_t3_context_digest: t3_override,
                        ..AlternativeDConjunctiveTransferProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => {
            DeliveryProofView::AlternativeDConjunctiveRegimeAMint(
                build_alternative_d_conjunctive_mint_proof_view(
                    AlternativeDConjunctiveMintProofViewOverrides {
                        verifier_form: Some(vf),
                        purpose: purpose_override,
                        shared_t3_context_digest: t3_override,
                        ..AlternativeDConjunctiveMintProofViewOverrides::default()
                    },
                ),
            )
        }
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => {
            DeliveryProofView::AlternativeDConjunctiveRegimeATransfer(
                build_alternative_d_conjunctive_transfer_proof_view(
                    AlternativeDConjunctiveTransferProofViewOverrides {
                        verifier_form: Some(vf),
                        purpose: purpose_override,
                        shared_t3_context_digest: t3_override,
                        ..AlternativeDConjunctiveTransferProofViewOverrides::default()
                    },
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_delivery_proof_constructor_params`] and [`build_delivery_proof_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryProofConstructorParamsOverrides {
    /// Optional replacement [`DeliveryProofFormDescriptor`].
    pub form_descriptor: Option<DeliveryProofFormDescriptor>,
    /// Optional replacement [`DeliveryProofView`].
    pub view: Option<DeliveryProofView>,
}

/// Builds valid [`DeliveryProofConstructorParams`], aligning unspecified `form_descriptor` or `view` when only one is overridden.
pub fn build_delivery_proof_constructor_params(
    overrides: DeliveryProofConstructorParamsOverrides,
) -> DeliveryProofConstructorParams {
    match overrides.form_descriptor {
        Some(form_descriptor) => match overrides.view {
            Some(view) => DeliveryProofConstructorParams {
                form_descriptor,
                view,
            },
            None => DeliveryProofConstructorParams {
                form_descriptor,
                view: proof_view_for_form_and_binding(form_descriptor, None, None),
            },
        },
        None => match overrides.view {
            Some(view) => DeliveryProofConstructorParams {
                form_descriptor: view.form_descriptor(),
                view,
            },
            None => {
                let default_form = DeliveryProofFormDescriptor::SchnorrG2DirectMint;
                DeliveryProofConstructorParams {
                    form_descriptor: default_form,
                    view: proof_view_for_form_and_binding(default_form, None, None),
                }
            }
        },
    }
}

/// Builds a real [`DeliveryProofProduct`] via [`DeliveryProofProduct::try_new`].
pub fn build_delivery_proof_product(
    overrides: DeliveryProofConstructorParamsOverrides,
) -> DeliveryProofProduct {
    DeliveryProofProduct::try_new(build_delivery_proof_constructor_params(overrides))
        .expect("built DeliveryProofConstructorParams satisfy DeliveryProofProduct invariants")
}

/// Optional field overrides for [`build_delivery_proof_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeliveryProofReceiptParamsOverrides {
    /// Optional replacement accepted [`DeliveryProofFormDescriptor`].
    pub accepted_form: Option<DeliveryProofFormDescriptor>,
}

/// Builds [`DeliveryProofReceiptParams`], taking handed `expected_statement` ahead of `overrides`.
pub fn build_delivery_proof_receipt_params(
    expected_statement: Option<&DeliveryStatementProduct>,
    overrides: DeliveryProofReceiptParamsOverrides,
) -> DeliveryProofReceiptParams<'_> {
    let default_form = expected_statement.map_or(
        DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        |statement| statement.form_descriptor().expected_proof_form(),
    );
    DeliveryProofReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or(default_form),
        expected_statement,
    }
}

/// Optional field overrides for [`build_related_delivery_statement_proof_pair`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelatedDeliveryStatementProofPairOverrides {
    /// Optional replacement [`DeliveryStatementProduct`].
    pub statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofProduct`].
    pub proof: Option<DeliveryProofProduct>,
}

/// Builds a relationally valid [`RelatedDeliveryStatementProofPair`].
pub fn build_related_delivery_statement_proof_pair(
    overrides: RelatedDeliveryStatementProofPairOverrides,
) -> RelatedDeliveryStatementProofPair {
    let statement = overrides.statement.unwrap_or_else(|| {
        build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
            form_descriptor: Some(
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            ),
            view: None,
        })
    });
    let proof = overrides.proof.unwrap_or_else(|| {
        let proof_form = statement.form_descriptor().expected_proof_form();
        let decoded = statement
            .decode_receipt(DeliveryStatementReceiptParams {
                accepted_form: statement.form_descriptor(),
            })
            .ok();
        let purpose_opt = decoded.as_ref().map(|view| view.purpose());
        let t3_opt = decoded
            .as_ref()
            .and_then(|view| view.shared_t3_context_digest());
        build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
            form_descriptor: Some(proof_form),
            view: Some(proof_view_for_form_and_binding(
                proof_form,
                purpose_opt,
                t3_opt,
            )),
        })
    });
    RelatedDeliveryStatementProofPair { statement, proof }
}
