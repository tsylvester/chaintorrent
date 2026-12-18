//! `issue` implementation (`ErasedRzLinearHint` and `PlantedBezoutHint`) for [`super::C12MpKemEngine`].

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseWrapper,
};

use crate::discrete_gaussian::{
    IDiscreteGaussianCapability, SampleGaussianVectorParams, SampleGaussianVectorPayload,
};
use crate::mp12_trapdoor::{
    IMp12TrapdoorCapability, Mp12HintColumnKind, SampleDExtendedParams, SampleDExtendedPayload,
    SampleDParams, SampleDPayload,
};
use crate::ntt_ring::{
    CyclotomicDegree, EmbedSignedParams, EmbedSignedPayload, ILatticeRingCapability,
    RingMultiplyParams, RingMultiplyPayload, RingSubModParams, RingSubModPayload,
};

use super::interface::{
    C12MpCredential, C12MpCredentialConstructorParams, C12MpIssuanceSecret, C12MpKemError,
    C12MpMintWitness, C12MpMintWitnessFromCredentialParams, C12MpPublicParameters,
    C12MpSingleUseCoinError, C12MpSingleUseCoinErrorConstructorParams, InternalCredentialReturn,
};
use super::interface_ops::{
    C12MpKemEngine, CheckCredentialParams, CheckCredentialPayload, IssueCredentialParams,
    IssueCredentialPayload, IssueCredentialReturn, IssueCredentialSuccessReturn,
};
use super::setup_and_check::{
    derive_kem_subcoin_wrapper, derive_kem_subseed_wrapper, validate_coin_and_framing,
};

pub(super) fn coin_refusal(
    reason: C12MpKemError,
    unconsumed_coin: SingleUseWrapper,
) -> C12MpSingleUseCoinError {
    C12MpSingleUseCoinError::new(C12MpSingleUseCoinErrorConstructorParams {
        reason,
        unconsumed_coin,
    })
}

impl<R, G, T> C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    pub(super) fn issue_impl(
        &self,
        _params: IssueCredentialParams,
        payload: IssueCredentialPayload<'_>,
    ) -> IssueCredentialReturn {
        if payload.public_parameters.descriptor() != payload.issuance_secret.descriptor()
            || payload.public_parameters.parity_matrix().seed_a_bar()
                != payload.issuance_secret.trapdoor().seed_a_bar()
        {
            return Err(coin_refusal(
                C12MpKemError::ParameterDescriptorMismatch,
                payload.issuance_coin,
            ));
        }
        if let Err(reason) = validate_coin_and_framing(
            &payload.issuance_coin,
            payload.domain_tag,
            payload.transcript_context,
        ) {
            return Err(coin_refusal(reason, payload.issuance_coin));
        }

        let credential = match self.issue_credential_from_coin_bytes(
            payload.public_parameters,
            payload.issuance_secret,
            payload.issuance_coin.expose_secret_bytes(),
            payload.domain_tag,
            payload.transcript_context,
        ) {
            Ok(cred) => cred,
            Err(reason) => return Err(coin_refusal(reason, payload.issuance_coin)),
        };

        let commit_receipt = match payload.issuance_coin.commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        }) {
            Ok(receipt) => receipt,
            Err(commit_err) => {
                drop(credential);
                return Err(coin_refusal(
                    C12MpKemError::SingleUseWrapper(commit_err.reason),
                    commit_err.into_unconsumed(),
                ));
            }
        };

        let mint_witness =
            C12MpMintWitness::from_credential(C12MpMintWitnessFromCredentialParams {
                credential: credential.clone(),
            });
        Ok(IssueCredentialSuccessReturn {
            credential,
            mint_witness,
            commit_receipt,
        })
    }

    fn issue_credential_from_coin_bytes(
        &self,
        public_parameters: &C12MpPublicParameters,
        issuance_secret: &C12MpIssuanceSecret,
        coin_bytes: &[u8],
        domain_tag: &[u8],
        transcript_context: &[u8],
    ) -> InternalCredentialReturn {
        let desc = public_parameters.descriptor();
        let gad = desc.gadget_descriptor();
        let nu = gad.module_rank();
        let ring = gad.ring().clone();

        let e_rest = match desc.hint_kind() {
            Mp12HintColumnKind::ErasedRzLinearHint => {
                let sale_seed = derive_kem_subseed_wrapper(
                    coin_bytes,
                    b"CT-C12-MP-ISSUE-SALE-B-V1",
                    desc,
                    domain_tag,
                    transcript_context,
                )?;
                let sample_d_coin = derive_kem_subcoin_wrapper(
                    coin_bytes,
                    b"CT-C12-MP-ISSUE-SAMPLED-COIN-V1",
                    desc,
                    domain_tag,
                    transcript_context,
                )?;

                let b_pair = self
                    .gaussian_capability
                    .sample_gaussian_vector(
                        SampleGaussianVectorParams {
                            degree: CyclotomicDegree::Primary256,
                            width: desc.sale_width(),
                            polynomial_count: 2,
                            stream_counter: 0,
                        },
                        SampleGaussianVectorPayload {
                            seed: &sale_seed,
                            domain_tag: b"CT-C12-MP-ISSUE-B1B2-V1",
                            transcript_context,
                        },
                    )
                    .map_err(C12MpKemError::DiscreteGaussian)?
                    .polynomials;

                let a1_cols = public_parameters.public_hint().a1_columns();
                let mut u_prime = public_parameters.target_syndrome_u().to_vec();
                for (hint_idx, b_poly) in b_pair.iter().enumerate().take(2) {
                    let b_emb = self
                        .ring_capability
                        .embed_signed(
                            EmbedSignedParams { ring: ring.clone() },
                            EmbedSignedPayload { polynomial: b_poly },
                        )
                        .map_err(C12MpKemError::LatticeRing)?
                        .polynomial;
                    for row_idx in 0..nu {
                        let prod = self
                            .ring_capability
                            .multiply_polynomials(
                                RingMultiplyParams { ring: ring.clone() },
                                RingMultiplyPayload {
                                    lhs: &a1_cols[hint_idx][row_idx],
                                    rhs: &b_emb,
                                },
                            )
                            .map_err(C12MpKemError::LatticeRing)?
                            .product;
                        u_prime[row_idx] = self
                            .ring_capability
                            .sub_mod(
                                RingSubModParams { ring: ring.clone() },
                                RingSubModPayload {
                                    lhs: &u_prime[row_idx],
                                    rhs: &prod,
                                },
                            )
                            .map_err(C12MpKemError::LatticeRing)?
                            .difference;
                    }
                }

                let mut preimage_a = self
                    .trapdoor_capability
                    .sample_d(
                        SampleDParams {
                            gadget_width: desc.gadget_width(),
                            target_width: desc.issuance_target_width(),
                        },
                        SampleDPayload {
                            parity_matrix: public_parameters.parity_matrix(),
                            trapdoor: issuance_secret.trapdoor(),
                            syndrome: &u_prime,
                            sampling_coin: sample_d_coin,
                            domain_tag: b"CT-C12-MP-ISSUE-SAMPLED-V1",
                            transcript_context,
                        },
                    )
                    .map_err(|e| C12MpKemError::Mp12Trapdoor(e.reason))?
                    .preimage;

                let mut compact = Vec::with_capacity(gad.extended_columns().saturating_sub(nu));
                compact.extend_from_slice(preimage_a.get(nu..).unwrap_or(&[]));
                preimage_a.clear();
                compact.extend(b_pair);
                compact
            }
            Mp12HintColumnKind::PlantedBezoutHint => {
                let sample_d_ext_coin = derive_kem_subcoin_wrapper(
                    coin_bytes,
                    b"CT-C12-MP-ISSUE-SAMPLED-EXT-COIN-V1",
                    desc,
                    domain_tag,
                    transcript_context,
                )?;
                let mut extended = self
                    .trapdoor_capability
                    .sample_d_extended(
                        SampleDExtendedParams {
                            gadget_width: desc.gadget_width(),
                            target_width: desc.issuance_target_width(),
                        },
                        SampleDExtendedPayload {
                            parity_matrix: public_parameters.parity_matrix(),
                            trapdoor: issuance_secret.trapdoor(),
                            a1_columns: public_parameters.public_hint().a1_columns(),
                            syndrome: public_parameters.target_syndrome_u(),
                            sampling_coin: sample_d_ext_coin,
                            domain_tag: b"CT-C12-MP-ISSUE-SAMPLED-EXT-V1",
                            transcript_context,
                        },
                    )
                    .map_err(|e| C12MpKemError::Mp12Trapdoor(e.reason))?
                    .extended_preimage;
                let compact = extended.get(nu..).unwrap_or(&[]).to_vec();
                extended.clear();
                compact
            }
        };

        let credential = C12MpCredential::try_new(C12MpCredentialConstructorParams {
            descriptor: desc.clone(),
            e_rest,
        })?;
        let checked = self.check_credential_impl(
            CheckCredentialParams,
            CheckCredentialPayload {
                public_parameters,
                credential: &credential,
            },
        )?;
        drop(checked);
        Ok(credential)
    }
}
