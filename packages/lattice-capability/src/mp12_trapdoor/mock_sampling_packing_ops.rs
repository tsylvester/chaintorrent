//! Test-support `Overrides` and `build_*` builders for single-use perturbation/sampling (`sample_perturbation`,
//! `complete_sample_d`, `sample_d`, `sample_d_extended`) and `SecretWrapper` / `SingleUseWrapper` `T_0` packing types
//! in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceipt, SingleUseCommitReceiptOverrides,
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_receipt,
    build_single_use_wrapper,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, GaussianWidth,
    GaussianWidthConstructorParamsOverrides, MIN_SAMPLER_SEED_BYTE_LENGTH,
    build_discrete_gaussian_engine, build_gaussian_width,
};
use crate::ntt_ring::{
    LatticeRingEngine, LatticeRingEngineConstructorParams, RingPolynomial,
    SeededRingPolynomialParams, SignedPolynomial, build_seeded_ring_polynomial,
};

use super::interface::{Mp12Perturbation, Mp12PublicParityMatrix, Mp12TrapdoorSecret};
use super::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, CompleteSampleDSuccessReturn,
    IMp12TrapdoorCapability, SampleDExtendedParams, SampleDExtendedPayload,
    SampleDExtendedSuccessReturn, SampleDParams, SampleDPayload, SampleDSuccessReturn,
    SamplePerturbationParams, SamplePerturbationPayload, SamplePerturbationSuccessReturn,
};
use super::mock::{
    DEFAULT_MP12_DOMAIN_TAG, DEFAULT_MP12_TRANSCRIPT_CONTEXT, DEFAULT_MP12_TRAPDOOR_TEST_SEED,
    Mp12PerturbationConstructorParamsOverrides, Mp12TrapdoorEngineConstructorParamsOverrides,
    Mp12TrapdoorSecretConstructorParamsOverrides, build_mp12_erased_rz_hint_bundle,
    build_mp12_perturbation, build_mp12_public_parity_matrix, build_mp12_trapdoor_engine,
    build_mp12_trapdoor_secret, schur_target_width_numerator,
};
pub use super::mock_packing_ops::{
    InspectSingleUseTrapdoorSecretParamsOverrides, InspectSingleUseTrapdoorSecretPayloadOverrides,
    InspectSingleUseTrapdoorSecretSuccessReturnOverrides,
    PackSingleUseTrapdoorSecretParamsOverrides, PackSingleUseTrapdoorSecretPayloadOverrides,
    PackSingleUseTrapdoorSecretSuccessReturnOverrides, PackTrapdoorSecretParamsOverrides,
    PackTrapdoorSecretPayloadOverrides, PackTrapdoorSecretSuccessReturnOverrides,
    UnpackTrapdoorSecretParamsOverrides, UnpackTrapdoorSecretPayloadOverrides,
    UnpackTrapdoorSecretSuccessReturnOverrides, build_inspect_single_use_trapdoor_secret_params,
    build_inspect_single_use_trapdoor_secret_payload,
    build_inspect_single_use_trapdoor_secret_success_return,
    build_pack_single_use_trapdoor_secret_params, build_pack_single_use_trapdoor_secret_payload,
    build_pack_single_use_trapdoor_secret_success_return, build_pack_trapdoor_secret_params,
    build_pack_trapdoor_secret_payload, build_pack_trapdoor_secret_success_return,
    build_unpack_trapdoor_secret_params, build_unpack_trapdoor_secret_payload,
    build_unpack_trapdoor_secret_success_return,
};

/// Optional overrides for [`build_sample_perturbation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SamplePerturbationParamsOverrides {
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `target_width`.
    pub target_width: Option<GaussianWidth>,
}

fn default_coin_form_descriptor() -> SingleUseFormDescriptor {
    SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        },
    }
}

/// Builds [`SamplePerturbationParams`] aligned with default [`build_mp12_trapdoor_secret`] spectral bounds.
pub fn build_sample_perturbation_params(
    overrides: SamplePerturbationParamsOverrides,
) -> SamplePerturbationParams {
    let trapdoor =
        build_mp12_trapdoor_secret(Mp12TrapdoorSecretConstructorParamsOverrides::default());
    let gadget_width = overrides.gadget_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(trapdoor.descriptor().gadget_base().saturating_add(1)),
            denominator: Some(1),
        })
    });
    let target_width = overrides.target_width.unwrap_or_else(|| {
        build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(schur_target_width_numerator(&trapdoor, gadget_width)),
            denominator: Some(1),
        })
    });
    SamplePerturbationParams {
        gadget_width,
        target_width,
    }
}

/// Optional overrides for [`build_sample_perturbation_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SamplePerturbationPayloadOverrides {
    /// Optional replacement move-only `perturbation_coin`.
    pub perturbation_coin: Option<SingleUseWrapper>,
}

/// Builds [`SamplePerturbationPayload`], taking borrowed `parity_matrix`, `trapdoor`, `domain_tag`, and `transcript_context` ahead of `overrides`.
pub fn build_sample_perturbation_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    trapdoor: &'a Mp12TrapdoorSecret,
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    overrides: SamplePerturbationPayloadOverrides,
) -> SamplePerturbationPayload<'a> {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    SamplePerturbationPayload {
        parity_matrix,
        trapdoor,
        perturbation_coin: overrides.perturbation_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        }),
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_perturbation_success_return`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SamplePerturbationSuccessReturnOverrides {
    /// Optional replacement move-only `perturbation`.
    pub perturbation: Option<Mp12Perturbation>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds [`SamplePerturbationSuccessReturn`].
pub fn build_sample_perturbation_success_return(
    overrides: SamplePerturbationSuccessReturnOverrides,
) -> SamplePerturbationSuccessReturn {
    let default_form = default_coin_form_descriptor();
    SamplePerturbationSuccessReturn {
        perturbation: overrides.perturbation.unwrap_or_else(|| {
            build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides::default())
        }),
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional overrides for [`build_complete_sample_d_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CompleteSampleDParamsOverrides;

/// Builds [`CompleteSampleDParams`].
pub fn build_complete_sample_d_params(
    _overrides: CompleteSampleDParamsOverrides,
) -> CompleteSampleDParams {
    CompleteSampleDParams
}

/// Optional overrides for [`build_complete_sample_d_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompleteSampleDPayloadOverrides {
    /// Optional replacement move-only `perturbation`.
    pub perturbation: Option<Mp12Perturbation>,
    /// Optional replacement move-only `online_coin`.
    pub online_coin: Option<SingleUseWrapper>,
}

/// Builds [`CompleteSampleDPayload`], taking borrowed `trapdoor`, `syndrome`, `domain_tag`, and `transcript_context` ahead of `overrides`.
pub fn build_complete_sample_d_payload<'a>(
    trapdoor: &'a Mp12TrapdoorSecret,
    syndrome: &'a [RingPolynomial],
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    overrides: CompleteSampleDPayloadOverrides,
) -> CompleteSampleDPayload<'a> {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    CompleteSampleDPayload {
        trapdoor,
        perturbation: overrides.perturbation.unwrap_or_else(|| {
            build_mp12_perturbation(Mp12PerturbationConstructorParamsOverrides {
                descriptor: Some(trapdoor.descriptor().clone()),
                ..Default::default()
            })
        }),
        syndrome,
        online_coin: overrides.online_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        }),
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_complete_sample_d_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompleteSampleDSuccessReturnOverrides {
    /// Optional replacement `preimage`.
    pub preimage: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds [`CompleteSampleDSuccessReturn`].
pub fn build_complete_sample_d_success_return(
    overrides: CompleteSampleDSuccessReturnOverrides,
) -> CompleteSampleDSuccessReturn {
    let default_form = default_coin_form_descriptor();
    let preimage = overrides.preimage.unwrap_or_else(|| {
        let engine = build_mp12_trapdoor_engine(
            LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
            Mp12TrapdoorEngineConstructorParamsOverrides::default(),
        );
        let parity_matrix = build_mp12_public_parity_matrix(Default::default());
        let trapdoor = build_mp12_trapdoor_secret(Default::default());
        let gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(trapdoor.descriptor().gadget_base().saturating_add(1)),
            denominator: Some(1),
        });
        let target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(schur_target_width_numerator(&trapdoor, gadget_width)),
            denominator: Some(1),
        });
        let syndrome: Vec<RingPolynomial> = (0..trapdoor.descriptor().module_rank())
            .map(|row| {
                build_seeded_ring_polynomial(SeededRingPolynomialParams {
                    ring: trapdoor.descriptor().ring().clone(),
                    seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
                    sample_index: u64::try_from(row).expect("row fits in u64"),
                })
            })
            .collect();
        let secret_form = SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        };
        let sampling_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                },
            ))),
        });
        engine
            .sample_d(
                SampleDParams {
                    gadget_width,
                    target_width,
                },
                SampleDPayload {
                    parity_matrix: &parity_matrix,
                    trapdoor: &trapdoor,
                    syndrome: &syndrome,
                    sampling_coin,
                    domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                    transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default sample_d succeeds")
            .preimage
    });
    CompleteSampleDSuccessReturn {
        preimage,
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}

/// Optional overrides for [`build_sample_d_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleDParamsOverrides {
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `target_width`.
    pub target_width: Option<GaussianWidth>,
}

/// Builds [`SampleDParams`].
pub fn build_sample_d_params(overrides: SampleDParamsOverrides) -> SampleDParams {
    let pert_params = build_sample_perturbation_params(SamplePerturbationParamsOverrides {
        gadget_width: overrides.gadget_width,
        target_width: overrides.target_width,
    });
    SampleDParams {
        gadget_width: pert_params.gadget_width,
        target_width: pert_params.target_width,
    }
}

/// Optional overrides for [`build_sample_d_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SampleDPayloadOverrides {
    /// Optional replacement move-only `sampling_coin`.
    pub sampling_coin: Option<SingleUseWrapper>,
}

/// Builds [`SampleDPayload`], taking borrowed `parity_matrix`, `trapdoor`, `syndrome`, `domain_tag`, and `transcript_context` ahead of `overrides`.
pub fn build_sample_d_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    trapdoor: &'a Mp12TrapdoorSecret,
    syndrome: &'a [RingPolynomial],
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    overrides: SampleDPayloadOverrides,
) -> SampleDPayload<'a> {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    SampleDPayload {
        parity_matrix,
        trapdoor,
        syndrome,
        sampling_coin: overrides.sampling_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        }),
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_d_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleDSuccessReturnOverrides {
    /// Optional replacement `preimage`.
    pub preimage: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds [`SampleDSuccessReturn`].
pub fn build_sample_d_success_return(
    overrides: SampleDSuccessReturnOverrides,
) -> SampleDSuccessReturn {
    let completed = build_complete_sample_d_success_return(CompleteSampleDSuccessReturnOverrides {
        preimage: overrides.preimage,
        commit_receipt: overrides.commit_receipt,
    });
    SampleDSuccessReturn {
        preimage: completed.preimage,
        commit_receipt: completed.commit_receipt,
    }
}

/// Optional overrides for [`build_sample_d_extended_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleDExtendedParamsOverrides {
    /// Optional replacement `gadget_width`.
    pub gadget_width: Option<GaussianWidth>,
    /// Optional replacement `target_width`.
    pub target_width: Option<GaussianWidth>,
}

/// Builds [`SampleDExtendedParams`].
pub fn build_sample_d_extended_params(
    overrides: SampleDExtendedParamsOverrides,
) -> SampleDExtendedParams {
    let base = build_sample_d_params(SampleDParamsOverrides {
        gadget_width: overrides.gadget_width,
        target_width: overrides.target_width,
    });
    SampleDExtendedParams {
        gadget_width: base.gadget_width,
        target_width: base.target_width,
    }
}

/// Optional overrides for [`build_sample_d_extended_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SampleDExtendedPayloadOverrides {
    /// Optional replacement move-only `sampling_coin`.
    pub sampling_coin: Option<SingleUseWrapper>,
}

/// Builds [`SampleDExtendedPayload`], taking borrowed inputs in field order ahead of `overrides`.
pub fn build_sample_d_extended_payload<'a>(
    parity_matrix: &'a Mp12PublicParityMatrix,
    trapdoor: &'a Mp12TrapdoorSecret,
    a1_columns: &'a [Vec<RingPolynomial>],
    syndrome: &'a [RingPolynomial],
    domain_tag: &'a [u8],
    transcript_context: &'a [u8],
    overrides: SampleDExtendedPayloadOverrides,
) -> SampleDExtendedPayload<'a> {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
    };
    SampleDExtendedPayload {
        parity_matrix,
        trapdoor,
        a1_columns,
        syndrome,
        sampling_coin: overrides.sampling_coin.unwrap_or_else(|| {
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                    },
                ))),
            })
        }),
        domain_tag,
        transcript_context,
    }
}

/// Optional overrides for [`build_sample_d_extended_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SampleDExtendedSuccessReturnOverrides {
    /// Optional replacement `extended_preimage`.
    pub extended_preimage: Option<Vec<SignedPolynomial>>,
    /// Optional replacement `commit_receipt`.
    pub commit_receipt: Option<SingleUseCommitReceipt>,
}

/// Builds [`SampleDExtendedSuccessReturn`].
pub fn build_sample_d_extended_success_return(
    overrides: SampleDExtendedSuccessReturnOverrides,
) -> SampleDExtendedSuccessReturn {
    let default_form = default_coin_form_descriptor();
    let extended_preimage = overrides.extended_preimage.unwrap_or_else(|| {
        let engine = build_mp12_trapdoor_engine(
            LatticeRingEngine::new(LatticeRingEngineConstructorParams),
            build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides),
            Mp12TrapdoorEngineConstructorParamsOverrides::default(),
        );
        let parity_matrix = build_mp12_public_parity_matrix(Default::default());
        let trapdoor = build_mp12_trapdoor_secret(Default::default());
        let hint = build_mp12_erased_rz_hint_bundle(Default::default());
        let gadget_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(trapdoor.descriptor().gadget_base().saturating_add(1)),
            denominator: Some(1),
        });
        let target_width = build_gaussian_width(GaussianWidthConstructorParamsOverrides {
            numerator: Some(schur_target_width_numerator(&trapdoor, gadget_width)),
            denominator: Some(1),
        });
        let syndrome: Vec<RingPolynomial> = (0..trapdoor.descriptor().module_rank())
            .map(|row| {
                build_seeded_ring_polynomial(SeededRingPolynomialParams {
                    ring: trapdoor.descriptor().ring().clone(),
                    seed: DEFAULT_MP12_TRAPDOOR_TEST_SEED,
                    sample_index: u64::try_from(row).expect("row fits in u64"),
                })
            })
            .collect();
        let secret_form = SecretFormDescriptor::EntropyDraw {
            declared_byte_length: MIN_SAMPLER_SEED_BYTE_LENGTH,
        };
        let sampling_coin = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(DEFAULT_MP12_TRAPDOOR_TEST_SEED.to_vec()),
                },
            ))),
        });
        engine
            .sample_d_extended(
                SampleDExtendedParams {
                    gadget_width,
                    target_width,
                },
                SampleDExtendedPayload {
                    parity_matrix: &parity_matrix,
                    trapdoor: &trapdoor,
                    a1_columns: hint.a1_columns(),
                    syndrome: &syndrome,
                    sampling_coin,
                    domain_tag: DEFAULT_MP12_DOMAIN_TAG,
                    transcript_context: DEFAULT_MP12_TRANSCRIPT_CONTEXT,
                },
            )
            .expect("default sample_d_extended succeeds")
            .extended_preimage
    });
    SampleDExtendedSuccessReturn {
        extended_preimage,
        commit_receipt: overrides.commit_receipt.unwrap_or_else(|| {
            build_single_use_commit_receipt(SingleUseCommitReceiptOverrides {
                form_descriptor: Some(default_form),
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
            })
        }),
    }
}
