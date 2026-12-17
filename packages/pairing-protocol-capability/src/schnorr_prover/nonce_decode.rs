//! Non-consuming secret seed scalar decoding and pairwise-distinct blinding-nonce decoding for [`SchnorrProverCapability`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, DecodeSecretScalarPayload, IPairingCapability,
    ReduceSecretWideScalarPayload, ReduceWideScalarParams, ReduceWideScalarPayload,
    ScalarZeroPolicy,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::elgamal_envelope::SecretScalarMaterialInput;

use super::interface::{
    DecodedMintNonces, DecodedTransferNonces, InternalMintNoncesReturn, InternalProverReturn,
    InternalTransferNoncesReturn, InternalZeroizingScalarReturn, SchnorrSecretSlot,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{
    SchnorrMintNonceSeeds, SchnorrProverCapability, SchnorrTransferNonceSeeds,
};

fn checked_next_index(idx: usize) -> InternalProverReturn<usize> {
    idx.checked_add(1_usize)
        .ok_or(SchnorrProverError::TranscriptLengthOverflow {
            component_byte_length: 1_usize,
        })
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn decode_seed_scalar_for_slot(
        &self,
        slot: SchnorrSecretSlot,
        seed: SecretScalarMaterialInput<'_>,
    ) -> InternalZeroizingScalarReturn<P::Scalar> {
        let p = self.pairing();
        match seed {
            SecretScalarMaterialInput::CanonicalSecret(wrapper) => {
                let actual_form = wrapper.form_descriptor();
                if !slot.admits_seed_secret_form(false, actual_form) {
                    return Err(SchnorrProverError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(false),
                        actual_form,
                    });
                }
                let scalar = p
                    .decode_secret_scalar(
                        DecodeScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        DecodeSecretScalarPayload { secret: wrapper },
                    )
                    .map_err(SchnorrProverError::PairingCapability)?;
                Ok(Zeroizing::new(scalar))
            }
            SecretScalarMaterialInput::WideSecret(wrapper) => {
                let actual_form = wrapper.form_descriptor();
                if !slot.admits_seed_secret_form(true, actual_form) {
                    return Err(SchnorrProverError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(true),
                        actual_form,
                    });
                }
                let scalar = p
                    .reduce_secret_wide_scalar(
                        ReduceWideScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        ReduceSecretWideScalarPayload { secret: wrapper },
                    )
                    .map_err(SchnorrProverError::PairingCapability)?;
                Ok(Zeroizing::new(scalar))
            }
            SecretScalarMaterialInput::SingleUseCanonical {
                wrapper,
                accepted_form,
            } => {
                let Some(actual_form) = accepted_form.secret_form() else {
                    return Err(SchnorrProverError::PublicSingleUseSeedRejected {
                        slot,
                        actual_form: accepted_form,
                    });
                };
                let bytes = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(SchnorrProverError::SingleUseWrapper)?;
                if !slot.admits_seed_secret_form(false, actual_form) {
                    return Err(SchnorrProverError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(false),
                        actual_form,
                    });
                }
                let scalar = p
                    .decode_scalar(
                        DecodeScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        DecodeScalarPayload { bytes },
                    )
                    .map_err(SchnorrProverError::PairingCapability)?;
                Ok(Zeroizing::new(scalar))
            }
            SecretScalarMaterialInput::SingleUseWide {
                wrapper,
                accepted_form,
            } => {
                let Some(actual_form) = accepted_form.secret_form() else {
                    return Err(SchnorrProverError::PublicSingleUseSeedRejected {
                        slot,
                        actual_form: accepted_form,
                    });
                };
                let wide_bytes = wrapper
                    .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                    .map_err(SchnorrProverError::SingleUseWrapper)?;
                if !slot.admits_seed_secret_form(true, actual_form) {
                    return Err(SchnorrProverError::SecretSeedFormMismatch {
                        slot,
                        expected_form: slot.expected_seed_secret_form(true),
                        actual_form,
                    });
                }
                let scalar = p
                    .reduce_wide_scalar(
                        ReduceWideScalarParams {
                            zero_policy: ScalarZeroPolicy::Reject,
                        },
                        ReduceWideScalarPayload { wide_bytes },
                    )
                    .map_err(SchnorrProverError::PairingCapability)?;
                Ok(Zeroizing::new(scalar))
            }
        }
    }

    pub(super) fn decode_mint_nonces(
        &self,
        seeds: SchnorrMintNonceSeeds<'_>,
    ) -> InternalMintNoncesReturn<P::Scalar> {
        let k_alpha = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceAlpha, seeds.nonce_alpha_seed)?;
        let k_r = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceIssuanceR, seeds.nonce_r_seed)?;
        let k_rho = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceWrapRho, seeds.nonce_rho_seed)?;
        let k_sigma = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::NonceWrapSigma,
            seeds.nonce_sigma_seed,
        )?;

        let slots = [
            (SchnorrSecretSlot::NonceAlpha, &*k_alpha),
            (SchnorrSecretSlot::NonceIssuanceR, &*k_r),
            (SchnorrSecretSlot::NonceWrapRho, &*k_rho),
            (SchnorrSecretSlot::NonceWrapSigma, &*k_sigma),
        ];
        for i in 0..slots.len() {
            let next_start = checked_next_index(i)?;
            for j in next_start..slots.len() {
                if bool::from(slots[i].1.ct_eq(slots[j].1)) {
                    return Err(SchnorrProverError::DuplicateBlindingNonceScalars {
                        first_slot: slots[i].0,
                        second_slot: slots[j].0,
                    });
                }
            }
        }
        Ok(DecodedMintNonces {
            k_alpha,
            k_r,
            k_rho,
            k_sigma,
        })
    }

    pub(super) fn decode_transfer_nonces(
        &self,
        seeds: SchnorrTransferNonceSeeds<'_>,
    ) -> InternalTransferNoncesReturn<P::Scalar> {
        let k_x_s = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceAuthorX, seeds.nonce_x_s_seed)?;
        let k_y_s = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceAuthorY, seeds.nonce_y_s_seed)?;
        let k_s = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::NonceRerandomizationS,
            seeds.nonce_s_seed,
        )?;
        let k_rho = self
            .decode_seed_scalar_for_slot(SchnorrSecretSlot::NonceWrapRho, seeds.nonce_rho_seed)?;
        let k_sigma = self.decode_seed_scalar_for_slot(
            SchnorrSecretSlot::NonceWrapSigma,
            seeds.nonce_sigma_seed,
        )?;

        let slots = [
            (SchnorrSecretSlot::NonceAuthorX, &*k_x_s),
            (SchnorrSecretSlot::NonceAuthorY, &*k_y_s),
            (SchnorrSecretSlot::NonceRerandomizationS, &*k_s),
            (SchnorrSecretSlot::NonceWrapRho, &*k_rho),
            (SchnorrSecretSlot::NonceWrapSigma, &*k_sigma),
        ];
        for i in 0..slots.len() {
            let next_start = checked_next_index(i)?;
            for j in next_start..slots.len() {
                if bool::from(slots[i].1.ct_eq(slots[j].1)) {
                    return Err(SchnorrProverError::DuplicateBlindingNonceScalars {
                        first_slot: slots[i].0,
                        second_slot: slots[j].0,
                    });
                }
            }
        }
        Ok(DecodedTransferNonces {
            k_x_s,
            k_y_s,
            k_s,
            k_rho,
            k_sigma,
        })
    }
}
