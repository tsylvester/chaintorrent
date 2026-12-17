//! Reusable `test-support` `Overrides` and `build_*` builders for Schnorr first-message commitment bundles, challenge transcript outputs, and nonce seed bundles.

use pairing_capability::pairing_trait::{
    EncodePointParams, EncodeScalarParams, GroupElementBuilderOverrides, GroupInspectPayload,
    IPairingCapability, PairingScalarBuilderOverrides, SCALAR_CANONICAL_BYTES,
    ScalarInspectPayload, SourceGroupEncodingFormat, build_g1_element, build_g2_element,
    build_pairing_scalar,
};

use crate::elgamal_envelope::SecretScalarMaterialInput;

use super::interface_material::{
    SchnorrChallengeTranscriptOutput, SchnorrMintFirstMessages, SchnorrMintNonceSeeds,
    SchnorrTransferFirstMessages, SchnorrTransferNonceSeeds,
};

/// Generic optional field overrides for [`build_schnorr_mint_first_messages`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintFirstMessagesOverrides<G1, G2> {
    /// Optional replacement `r_c1_g1`.
    pub r_c1_g1: Option<G1>,
    /// Optional replacement `r_c2_g1`.
    pub r_c2_g1: Option<G1>,
    /// Optional replacement `r_hpub_g2`.
    pub r_hpub_g2: Option<G2>,
    /// Optional replacement `r_d1_g2`.
    pub r_d1_g2: Option<G2>,
    /// Optional replacement `r_d2_g2`.
    pub r_d2_g2: Option<G2>,
    /// Optional replacement `r_c1_g1_evm_bytes`.
    pub r_c1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_c2_g1_evm_bytes`.
    pub r_c2_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_hpub_g2_evm_bytes`.
    pub r_hpub_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_d1_g2_evm_bytes`.
    pub r_d1_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_d2_g2_evm_bytes`.
    pub r_d2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for SchnorrMintFirstMessagesOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            r_c1_g1: None,
            r_c2_g1: None,
            r_hpub_g2: None,
            r_d1_g2: None,
            r_d2_g2: None,
            r_c1_g1_evm_bytes: None,
            r_c2_g1_evm_bytes: None,
            r_hpub_g2_evm_bytes: None,
            r_d1_g2_evm_bytes: None,
            r_d2_g2_evm_bytes: None,
        }
    }
}

/// Builds valid non-identity [`SchnorrMintFirstMessages`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_mint_first_messages<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrMintFirstMessagesOverrides<P::G1Element, P::G2Element>,
) -> SchnorrMintFirstMessages<P::G1Element, P::G2Element> {
    let r_c1_g1 = overrides.r_c1_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(61) })
    });
    let r_c2_g1 = overrides.r_c2_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(67) })
    });
    let r_hpub_g2 = overrides.r_hpub_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(71) })
    });
    let r_d1_g2 = overrides.r_d1_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(73) })
    });
    let r_d2_g2 = overrides.r_d2_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(79) })
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let r_c1_g1_evm_bytes = overrides.r_c1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &r_c1_g1 })
            .bytes
    });
    let r_c2_g1_evm_bytes = overrides.r_c2_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &r_c2_g1 })
            .bytes
    });
    let r_hpub_g2_evm_bytes = overrides.r_hpub_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &r_hpub_g2,
                },
            )
            .bytes
    });
    let r_d1_g2_evm_bytes = overrides.r_d1_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &r_d1_g2 })
            .bytes
    });
    let r_d2_g2_evm_bytes = overrides.r_d2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &r_d2_g2 })
            .bytes
    });
    SchnorrMintFirstMessages {
        r_c1_g1,
        r_c2_g1,
        r_hpub_g2,
        r_d1_g2,
        r_d2_g2,
        r_c1_g1_evm_bytes,
        r_c2_g1_evm_bytes,
        r_hpub_g2_evm_bytes,
        r_d1_g2_evm_bytes,
        r_d2_g2_evm_bytes,
    }
}

/// Generic optional field overrides for [`build_schnorr_transfer_first_messages`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferFirstMessagesOverrides<G1, G2> {
    /// Optional replacement `r_pk1_g1`.
    pub r_pk1_g1: Option<G1>,
    /// Optional replacement `r_c1_g1`.
    pub r_c1_g1: Option<G1>,
    /// Optional replacement `r_c2_g1`.
    pub r_c2_g1: Option<G1>,
    /// Optional replacement `r_pk2_g2`.
    pub r_pk2_g2: Option<G2>,
    /// Optional replacement `r_d1_g2`.
    pub r_d1_g2: Option<G2>,
    /// Optional replacement `r_d2_g2`.
    pub r_d2_g2: Option<G2>,
    /// Optional replacement `r_pk1_g1_evm_bytes`.
    pub r_pk1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_c1_g1_evm_bytes`.
    pub r_c1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_c2_g1_evm_bytes`.
    pub r_c2_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_pk2_g2_evm_bytes`.
    pub r_pk2_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_d1_g2_evm_bytes`.
    pub r_d1_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `r_d2_g2_evm_bytes`.
    pub r_d2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for SchnorrTransferFirstMessagesOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            r_pk1_g1: None,
            r_c1_g1: None,
            r_c2_g1: None,
            r_pk2_g2: None,
            r_d1_g2: None,
            r_d2_g2: None,
            r_pk1_g1_evm_bytes: None,
            r_c1_g1_evm_bytes: None,
            r_c2_g1_evm_bytes: None,
            r_pk2_g2_evm_bytes: None,
            r_d1_g2_evm_bytes: None,
            r_d2_g2_evm_bytes: None,
        }
    }
}

/// Builds valid non-identity [`SchnorrTransferFirstMessages`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_transfer_first_messages<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrTransferFirstMessagesOverrides<P::G1Element, P::G2Element>,
) -> SchnorrTransferFirstMessages<P::G1Element, P::G2Element> {
    let r_pk1_g1 = overrides.r_pk1_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(83) })
    });
    let r_c1_g1 = overrides.r_c1_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(89) })
    });
    let r_c2_g1 = overrides.r_c2_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(97) })
    });
    let r_pk2_g2 = overrides.r_pk2_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(101) })
    });
    let r_d1_g2 = overrides.r_d1_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(103) })
    });
    let r_d2_g2 = overrides.r_d2_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(107) })
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let r_pk1_g1_evm_bytes = overrides.r_pk1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &r_pk1_g1 })
            .bytes
    });
    let r_c1_g1_evm_bytes = overrides.r_c1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &r_c1_g1 })
            .bytes
    });
    let r_c2_g1_evm_bytes = overrides.r_c2_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &r_c2_g1 })
            .bytes
    });
    let r_pk2_g2_evm_bytes = overrides.r_pk2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &r_pk2_g2 })
            .bytes
    });
    let r_d1_g2_evm_bytes = overrides.r_d1_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &r_d1_g2 })
            .bytes
    });
    let r_d2_g2_evm_bytes = overrides.r_d2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &r_d2_g2 })
            .bytes
    });
    SchnorrTransferFirstMessages {
        r_pk1_g1,
        r_c1_g1,
        r_c2_g1,
        r_pk2_g2,
        r_d1_g2,
        r_d2_g2,
        r_pk1_g1_evm_bytes,
        r_c1_g1_evm_bytes,
        r_c2_g1_evm_bytes,
        r_pk2_g2_evm_bytes,
        r_d1_g2_evm_bytes,
        r_d2_g2_evm_bytes,
    }
}

/// Generic optional field overrides for [`build_schnorr_challenge_transcript_output`] without `Default` bound on `S`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrChallengeTranscriptOutputOverrides<S> {
    /// Optional replacement `transcript_bytes`.
    pub transcript_bytes: Option<Vec<u8>>,
    /// Optional replacement `challenge_c`.
    pub challenge_c: Option<S>,
    /// Optional replacement `challenge_c_be_bytes`.
    pub challenge_c_be_bytes: Option<[u8; SCALAR_CANONICAL_BYTES]>,
}

impl<S> Default for SchnorrChallengeTranscriptOutputOverrides<S> {
    fn default() -> Self {
        Self {
            transcript_bytes: None,
            challenge_c: None,
            challenge_c_be_bytes: None,
        }
    }
}

/// Builds valid [`SchnorrChallengeTranscriptOutput`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_challenge_transcript_output<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrChallengeTranscriptOutputOverrides<P::Scalar>,
) -> SchnorrChallengeTranscriptOutput<P::Scalar> {
    let challenge_c = overrides.challenge_c.unwrap_or_else(|| {
        build_pairing_scalar(pairing, PairingScalarBuilderOverrides { seed: Some(109) })
    });
    let challenge_c_be_bytes = overrides.challenge_c_be_bytes.unwrap_or_else(|| {
        pairing
            .encode_scalar(
                EncodeScalarParams,
                ScalarInspectPayload {
                    scalar: &challenge_c,
                },
            )
            .bytes
    });
    SchnorrChallengeTranscriptOutput {
        transcript_bytes: overrides
            .transcript_bytes
            .unwrap_or_else(|| vec![0xA5_u8; 256]),
        challenge_c,
        challenge_c_be_bytes,
    }
}

/// Fieldless overrides for [`build_schnorr_mint_nonce_seeds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrMintNonceSeedsOverrides;

/// Builds [`SchnorrMintNonceSeeds`] over four handed `SecretScalarMaterialInput` borrows.
#[must_use]
pub const fn build_schnorr_mint_nonce_seeds<'a>(
    nonce_alpha_seed: SecretScalarMaterialInput<'a>,
    nonce_r_seed: SecretScalarMaterialInput<'a>,
    nonce_rho_seed: SecretScalarMaterialInput<'a>,
    nonce_sigma_seed: SecretScalarMaterialInput<'a>,
    _overrides: SchnorrMintNonceSeedsOverrides,
) -> SchnorrMintNonceSeeds<'a> {
    SchnorrMintNonceSeeds {
        nonce_alpha_seed,
        nonce_r_seed,
        nonce_rho_seed,
        nonce_sigma_seed,
    }
}

/// Fieldless overrides for [`build_schnorr_transfer_nonce_seeds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SchnorrTransferNonceSeedsOverrides;

/// Builds [`SchnorrTransferNonceSeeds`] over five handed `SecretScalarMaterialInput` borrows.
#[must_use]
pub const fn build_schnorr_transfer_nonce_seeds<'a>(
    nonce_x_s_seed: SecretScalarMaterialInput<'a>,
    nonce_y_s_seed: SecretScalarMaterialInput<'a>,
    nonce_s_seed: SecretScalarMaterialInput<'a>,
    nonce_rho_seed: SecretScalarMaterialInput<'a>,
    nonce_sigma_seed: SecretScalarMaterialInput<'a>,
    _overrides: SchnorrTransferNonceSeedsOverrides,
) -> SchnorrTransferNonceSeeds<'a> {
    SchnorrTransferNonceSeeds {
        nonce_x_s_seed,
        nonce_y_s_seed,
        nonce_s_seed,
        nonce_rho_seed,
        nonce_sigma_seed,
    }
}
