//! `encapsulate`, `0`-byte Fujisaki–Okamoto `check_capsule`, and `512`-bit `KMAC256` `decapsulate` implementations
//! for [`super::C12MpKemEngine`].

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
use crate::ntt_ring::{
    EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability, NttForwardParams,
    NttForwardPayload, NttInnerProductParams, NttInnerProductPayload, NttInverseParams,
    NttInversePayload, NttPolynomial, RingSubModParams, RingSubModPayload,
};

use super::fo_kem::{
    decode_fo_seed_from_noisy_residue, derive_fo_mu_seed, derive_kmac256_encapsulated_key,
};
use super::interface::{
    C12MpCapsule, C12MpCapsuleConstructorParams, C12MpCredential, C12MpKemError,
    C12MpPublicParameters, C12MpSingleUseCoinError, C12MpSingleUseCoinErrorConstructorParams,
    InternalBytesReturn, MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
};
use super::interface_ops::{
    C12MpKemEngine, CheckCapsuleParams, CheckCapsulePayload, CheckCapsuleReturn,
    CheckCapsuleSuccessReturn, CheckCredentialParams, CheckCredentialPayload,
    DecapsulateC12MpParams, DecapsulateC12MpPayload, DecapsulateC12MpReturn,
    DecapsulateC12MpSuccessReturn, EncapsulateC12MpParams, EncapsulateC12MpPayload,
    EncapsulateC12MpReturn, EncapsulateC12MpSuccessReturn,
};
use super::setup_and_check::validate_coin_and_framing;

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    pub(super) fn encapsulate_impl(
        &self,
        _params: EncapsulateC12MpParams,
        payload: EncapsulateC12MpPayload<'_>,
    ) -> EncapsulateC12MpReturn {
        if let Err(reason) = validate_coin_and_framing(
            &payload.encapsulation_coin,
            payload.domain_tag,
            payload.capsule_context,
        ) {
            return Err(C12MpSingleUseCoinError::new(
                C12MpSingleUseCoinErrorConstructorParams {
                    reason,
                    unconsumed_coin: payload.encapsulation_coin,
                },
            ));
        }

        let desc = payload.public_parameters.descriptor();
        let mut mu_seed = derive_fo_mu_seed(
            payload.encapsulation_coin.expose_secret_bytes(),
            payload.public_parameters.pp_binding_digest(),
            payload.domain_tag,
            payload.capsule_context,
            desc.capsule_noise().fo_seed_byte_length(),
        );

        let synth = match self.synthesize_fo_capsule(
            payload.public_parameters,
            payload.capsule_context,
            &mu_seed,
        ) {
            Ok(out) => out,
            Err(reason) => {
                mu_seed.zeroize();
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason,
                        unconsumed_coin: payload.encapsulation_coin,
                    },
                ));
            }
        };

        let encapsulated_key = match derive_kmac256_encapsulated_key(
            desc,
            payload.public_parameters.pp_binding_digest(),
            &synth.packed,
            payload.capsule_context,
            &mu_seed,
        ) {
            Ok(key) => key,
            Err(reason) => {
                mu_seed.zeroize();
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason,
                        unconsumed_coin: payload.encapsulation_coin,
                    },
                ));
            }
        };
        mu_seed.zeroize();

        let capsule = match C12MpCapsule::try_new(C12MpCapsuleConstructorParams {
            descriptor: desc.clone(),
            c_a: synth.c_a,
            c_u: synth.c_u,
            packed_components: synth.packed,
        }) {
            Ok(cap) => cap,
            Err(reason) => {
                drop(encapsulated_key);
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason,
                        unconsumed_coin: payload.encapsulation_coin,
                    },
                ));
            }
        };

        let commit_receipt = match payload.encapsulation_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                drop(encapsulated_key);
                return Err(C12MpSingleUseCoinError::new(
                    C12MpSingleUseCoinErrorConstructorParams {
                        reason: C12MpKemError::SingleUseWrapper(commit_err.reason),
                        unconsumed_coin: commit_err.into_unconsumed(),
                    },
                ));
            }
        };

        Ok(EncapsulateC12MpSuccessReturn {
            capsule,
            encapsulated_key,
            commit_receipt,
        })
    }

    fn recover_and_verify_fo_seed(
        &self,
        public_parameters: &C12MpPublicParameters,
        credential: &C12MpCredential,
        capsule: &C12MpCapsule,
        capsule_context: &[u8],
    ) -> InternalBytesReturn {
        let desc = public_parameters.descriptor();
        if desc != credential.descriptor() || desc != capsule.descriptor() {
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        if capsule_context.len() > MAX_CAPSULE_CONTEXT_BYTE_LENGTH {
            return Err(C12MpKemError::ContextExceedsMaximum {
                max_byte_length: MAX_CAPSULE_CONTEXT_BYTE_LENGTH,
                actual_byte_length: capsule_context.len(),
            });
        }

        let reconstructed = self
            .check_credential_impl(
                CheckCredentialParams,
                CheckCredentialPayload {
                    public_parameters,
                    credential,
                },
            )?
            .reconstructed;

        let gad = desc.gadget_descriptor();
        let ring = gad.ring().clone();
        let mu = gad.extended_columns();

        let mut e_ntt: Vec<NttPolynomial> = Vec::with_capacity(mu);
        let mut ca_ntt: Vec<NttPolynomial> = Vec::with_capacity(mu);
        for idx in 0..mu {
            let e_emb = self
                .ring_capability
                .embed_signed(
                    EmbedSignedParams { ring: ring.clone() },
                    EmbedSignedPayload {
                        polynomial: &reconstructed.full_e()[idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .polynomial;
            let e_fwd = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload { polynomial: &e_emb },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .ntt_polynomial;
            e_ntt.push(e_fwd);

            let ca_fwd = self
                .ring_capability
                .ntt_forward(
                    NttForwardParams { ring: ring.clone() },
                    NttForwardPayload {
                        polynomial: &capsule.c_a()[idx],
                    },
                )
                .map_err(C12MpKemError::LatticeRing)?
                .ntt_polynomial;
            ca_ntt.push(ca_fwd);
        }
        drop(reconstructed);

        let ip_ntt = self
            .ring_capability
            .ntt_inner_product(
                NttInnerProductParams { ring: ring.clone() },
                NttInnerProductPayload {
                    lhs: &e_ntt,
                    rhs: &ca_ntt,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .inner_product;
        e_ntt.clear();
        ca_ntt.clear();

        let e_dot_ca = self
            .ring_capability
            .ntt_inverse(
                NttInverseParams { ring: ring.clone() },
                NttInversePayload {
                    ntt_polynomial: &ip_ntt,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .polynomial;
        let w_mod = self
            .ring_capability
            .sub_mod(
                RingSubModParams { ring: ring.clone() },
                RingSubModPayload {
                    lhs: capsule.c_u(),
                    rhs: &e_dot_ca,
                },
            )
            .map_err(C12MpKemError::LatticeRing)?
            .difference;

        let mut mu_hat = decode_fo_seed_from_noisy_residue(
            &w_mod,
            ring.modulus(),
            desc.capsule_noise().message_bits_per_coeff(),
        );
        let expected = match self.synthesize_fo_capsule(public_parameters, capsule_context, &mu_hat)
        {
            Ok(out) => out,
            Err(err) => {
                mu_hat.zeroize();
                return Err(err);
            }
        };

        let ca_eq = expected
            .packed
            .c_a_bytes
            .as_slice()
            .ct_eq(capsule.c_a_bytes());
        let cu_eq = expected
            .packed
            .c_u_bytes
            .as_slice()
            .ct_eq(capsule.c_u_bytes());
        if !bool::from(ca_eq & cu_eq) {
            mu_hat.zeroize();
            return Err(C12MpKemError::FoCapsuleCheckFailed);
        }
        Ok(mu_hat)
    }

    pub(super) fn check_capsule_impl(
        &self,
        _params: CheckCapsuleParams,
        payload: CheckCapsulePayload<'_>,
    ) -> CheckCapsuleReturn {
        let mut mu_hat = self.recover_and_verify_fo_seed(
            payload.public_parameters,
            payload.credential,
            payload.capsule,
            payload.capsule_context,
        )?;
        mu_hat.zeroize();
        let verified_capsule_bytes = payload
            .capsule
            .c_a_bytes()
            .len()
            .saturating_add(payload.capsule.c_u_bytes().len());
        Ok(CheckCapsuleSuccessReturn {
            verified_capsule_bytes,
        })
    }

    pub(super) fn decapsulate_impl(
        &self,
        _params: DecapsulateC12MpParams,
        payload: DecapsulateC12MpPayload<'_>,
    ) -> DecapsulateC12MpReturn {
        let mut mu_hat = self.recover_and_verify_fo_seed(
            payload.public_parameters,
            payload.credential,
            payload.capsule,
            payload.capsule_context,
        )?;
        let key_res = derive_kmac256_encapsulated_key(
            payload.public_parameters.descriptor(),
            payload.public_parameters.pp_binding_digest(),
            payload.capsule.packed_components(),
            payload.capsule_context,
            &mu_hat,
        );
        mu_hat.zeroize();
        let encapsulated_key = key_res?;
        Ok(DecapsulateC12MpSuccessReturn { encapsulated_key })
    }
}
