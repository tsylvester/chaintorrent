//! Custody-protected `SecretWrapper` and non-consumingly borrow-inspected `SingleUseWrapper` `T_0` packing and
//! unpacking plus [`super::IMp12TrapdoorCapability`] delegation for [`super::Mp12TrapdoorEngine`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use zeroize::Zeroize;

use crate::discrete_gaussian::{
    GaussianWidth, GaussianWidthConstructorParams, IDiscreteGaussianCapability,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PackSecretPolynomialsParams,
    PackSecretPolynomialsPayload, PrimeRingDescriptor, PrimeRingDescriptorConstructorParams,
    UnpackSecretPolynomialsParams, UnpackSecretPolynomialsPayload,
};

use super::gentrap_and_hints::descriptor_mismatch_err;
use super::interface::{
    MAX_TRAPDOOR_COEFF_ABS_BOUND, Mp12GadgetDescriptor, Mp12GadgetDescriptorConstructorParams,
    Mp12TrapdoorDistribution, Mp12TrapdoorDistributionKind, Mp12TrapdoorError, Mp12TrapdoorSecret,
    Mp12TrapdoorSecretConstructorParams, PACKED_TRAPDOOR_MAGIC, ParsedPackedTrapdoorHeader,
    TRAPDOOR_SEED_A_BAR_BYTE_LENGTH,
};
use super::interface_ops::{
    CompleteSampleDParams, CompleteSampleDPayload, CompleteSampleDReturn, ExpandABarPrimeParams,
    ExpandABarPrimePayload, ExpandABarPrimeReturn, GenTrapParams, GenTrapPayload, GenTrapReturn,
    GenerateErasedRzHintColumnsParams, GenerateErasedRzHintColumnsPayload,
    GenerateErasedRzHintColumnsReturn, IMp12TrapdoorCapability,
    InspectSingleUseTrapdoorSecretParams, InspectSingleUseTrapdoorSecretPayload,
    InspectSingleUseTrapdoorSecretReturn, InspectSingleUseTrapdoorSecretSuccessReturn,
    Mp12TrapdoorEngine, PackSingleUseTrapdoorSecretParams, PackSingleUseTrapdoorSecretPayload,
    PackSingleUseTrapdoorSecretReturn, PackSingleUseTrapdoorSecretSuccessReturn,
    PackTrapdoorSecretParams, PackTrapdoorSecretPayload, PackTrapdoorSecretReturn,
    PackTrapdoorSecretSuccessReturn, PlantBezoutHintColumnsParams, PlantBezoutHintColumnsPayload,
    PlantBezoutHintColumnsReturn, SampleDExtendedParams, SampleDExtendedPayload,
    SampleDExtendedReturn, SampleDParams, SampleDPayload, SampleDReturn, SampleGParams,
    SampleGPayload, SampleGReturn, SamplePerturbationParams, SamplePerturbationPayload,
    SamplePerturbationReturn, UnpackTrapdoorSecretParams, UnpackTrapdoorSecretPayload,
    UnpackTrapdoorSecretReturn, UnpackTrapdoorSecretSuccessReturn, VerifyHintKernelRelationParams,
    VerifyHintKernelRelationPayload, VerifyHintKernelRelationReturn, VerifyTrapdoorRelationParams,
    VerifyTrapdoorRelationPayload, VerifyTrapdoorRelationReturn,
};

const PACKED_TRAPDOOR_HEADER_BYTE_LENGTH: usize = 89;

fn exact_secret_row_byte_length(
    degree: CyclotomicDegree,
    polynomial_count: usize,
    coefficient_bound: u64,
) -> usize {
    let two_bound = coefficient_bound.saturating_mul(2);
    let required_bits = u64::BITS.saturating_sub(two_bound.leading_zeros()).max(1);
    let bits_usize = usize::try_from(required_bits).unwrap_or(1);
    let per_poly_bytes = degree
        .degree()
        .checked_div(8)
        .unwrap_or(16)
        .saturating_mul(bits_usize);
    polynomial_count.saturating_mul(per_poly_bytes)
}

fn encode_packed_trapdoor_header(trapdoor: &Mp12TrapdoorSecret) -> Vec<u8> {
    let descriptor = trapdoor.descriptor();
    let dist = trapdoor.distribution();
    let (width_num, width_den) = match *dist {
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width } => {
            (width.numerator(), width.denominator())
        }
        Mp12TrapdoorDistribution::CenteredBinomialEta2
        | Mp12TrapdoorDistribution::UniformTernary => (0_u64, 0_u64),
    };

    let mut header = Vec::with_capacity(PACKED_TRAPDOOR_HEADER_BYTE_LENGTH);
    header.extend_from_slice(&PACKED_TRAPDOOR_MAGIC);
    let d_u64 = u64::try_from(descriptor.degree().degree()).unwrap_or(0);
    let rank_u64 = u64::try_from(descriptor.module_rank()).unwrap_or(0);
    header.extend_from_slice(&d_u64.to_le_bytes());
    header.extend_from_slice(&descriptor.ring().modulus().to_le_bytes());
    header.extend_from_slice(&rank_u64.to_le_bytes());
    header.extend_from_slice(&descriptor.gadget_base().to_le_bytes());
    header.push(dist.kind().tag());
    header.extend_from_slice(&width_num.to_le_bytes());
    header.extend_from_slice(&width_den.to_le_bytes());
    header.extend_from_slice(trapdoor.seed_a_bar());
    header
}

fn read_u64_le(bytes: &[u8], start: usize) -> Option<u64> {
    let end = start.checked_add(8)?;
    let slice = bytes.get(start..end)?;
    let arr: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn decode_and_validate_packed_trapdoor_header(
    raw: &[u8],
    expected_descriptor: &Mp12GadgetDescriptor,
) -> Result<ParsedPackedTrapdoorHeader, Mp12TrapdoorError> {
    if raw.len() < PACKED_TRAPDOOR_HEADER_BYTE_LENGTH {
        return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
    }
    if raw.get(0..8) != Some(PACKED_TRAPDOOR_MAGIC.as_slice()) {
        return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
    }

    let degree_u64 = read_u64_le(raw, 8).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let modulus = read_u64_le(raw, 16).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let rank_u64 = read_u64_le(raw, 24).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let gadget_base = read_u64_le(raw, 32).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let dist_tag = *raw
        .get(40)
        .ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let width_num = read_u64_le(raw, 41).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let width_den = read_u64_le(raw, 49).ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let seed_slice = raw
        .get(57..89)
        .ok_or(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] = seed_slice
        .try_into()
        .map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;

    let degree_usize =
        usize::try_from(degree_u64).map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let degree = CyclotomicDegree::try_from_degree(degree_usize)
        .map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let ring = if degree == expected_descriptor.degree()
        && modulus == expected_descriptor.ring().modulus()
    {
        expected_descriptor.ring().clone()
    } else {
        PrimeRingDescriptor::try_new(PrimeRingDescriptorConstructorParams { degree, modulus })
            .map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?
    };
    let module_rank =
        usize::try_from(rank_u64).map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
    let header_descriptor = Mp12GadgetDescriptor::try_new(Mp12GadgetDescriptorConstructorParams {
        ring,
        module_rank,
        gadget_base,
    })
    .map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;

    if &header_descriptor != expected_descriptor {
        return Err(descriptor_mismatch_err(
            expected_descriptor,
            &header_descriptor,
        ));
    }

    let distribution = if dist_tag == Mp12TrapdoorDistributionKind::ZeroCenteredGaussian.tag() {
        let width = GaussianWidth::try_new(GaussianWidthConstructorParams {
            numerator: width_num,
            denominator: width_den,
        })
        .map_err(|_| Mp12TrapdoorError::PackedTrapdoorHeaderInvalid)?;
        if width.numerator() != width_num || width.denominator() != width_den {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        Mp12TrapdoorDistribution::ZeroCenteredGaussian { width }
    } else if dist_tag == Mp12TrapdoorDistributionKind::CenteredBinomialEta2.tag() {
        if width_num != 0 || width_den != 0 {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        Mp12TrapdoorDistribution::CenteredBinomialEta2
    } else if dist_tag == Mp12TrapdoorDistributionKind::UniformTernary.tag() {
        if width_num != 0 || width_den != 0 {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        Mp12TrapdoorDistribution::UniformTernary
    } else {
        return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
    };

    let coeff_bound = distribution.coefficient_tail_bound();
    if coeff_bound > MAX_TRAPDOOR_COEFF_ABS_BOUND {
        return Err(Mp12TrapdoorError::TrapdoorDistributionBoundExceedsMaximum {
            max_abs_bound: MAX_TRAPDOOR_COEFF_ABS_BOUND,
            actual_abs_bound: coeff_bound,
        });
    }

    let per_row_bytes = exact_secret_row_byte_length(
        header_descriptor.degree(),
        header_descriptor.gadget_columns(),
        coeff_bound,
    );
    let expected_total = PACKED_TRAPDOOR_HEADER_BYTE_LENGTH.saturating_add(
        header_descriptor
            .semi_random_columns()
            .saturating_mul(per_row_bytes),
    );
    if raw.len() != expected_total {
        return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
    }

    Ok(ParsedPackedTrapdoorHeader {
        descriptor: header_descriptor,
        distribution,
        seed_a_bar,
        per_row_bytes,
    })
}

fn single_use_form_for_scope(
    scope: SingleUseScope,
    secret_form: SecretFormDescriptor,
) -> SingleUseFormDescriptor {
    match scope {
        SingleUseScope::Unscoped => SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseScope::AssetScope => SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseScope::EntitlementScope => {
            SingleUseFormDescriptor::EntitlementScoped { secret_form }
        }
    }
}

impl<R, G> Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    fn unpack_trapdoor_secret_from_bytes(
        &self,
        raw: &[u8],
        expected_descriptor: &Mp12GadgetDescriptor,
    ) -> Result<Mp12TrapdoorSecret, Mp12TrapdoorError> {
        let parsed = decode_and_validate_packed_trapdoor_header(raw, expected_descriptor)?;
        let two_nu = parsed.descriptor.semi_random_columns();
        let w = parsed.descriptor.gadget_columns();
        let degree = parsed.descriptor.degree();
        let coeff_bound = parsed.distribution.coefficient_tail_bound();

        let mut r0_rows = Vec::with_capacity(two_nu);
        for row_idx in 0..two_nu {
            let offset = PACKED_TRAPDOOR_HEADER_BYTE_LENGTH
                .saturating_add(row_idx.saturating_mul(parsed.per_row_bytes));
            let end = offset.saturating_add(parsed.per_row_bytes);
            let Some(row_slice) = raw.get(offset..end) else {
                r0_rows.clear();
                return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
            };
            let row_vec = row_slice.to_vec();
            let temp_wrapper = match SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: parsed.per_row_bytes,
                },
                secret_bytes: row_vec,
            }) {
                Ok(sw) => sw,
                Err(err) => {
                    r0_rows.clear();
                    return Err(Mp12TrapdoorError::SecretWrapper(err));
                }
            };
            let unpacked_row = match self.ring_capability.unpack_secret_polynomials(
                UnpackSecretPolynomialsParams {
                    degree,
                    polynomial_count: w,
                    coefficient_bound: coeff_bound,
                    expected_material_kind: SecretMaterialKind::IssuanceSecret,
                },
                UnpackSecretPolynomialsPayload {
                    secret_wrapper: &temp_wrapper,
                },
            ) {
                Ok(res) => res.polynomials,
                Err(err) => {
                    r0_rows.clear();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            };
            r0_rows.push(unpacked_row);
        }

        Mp12TrapdoorSecret::try_new(Mp12TrapdoorSecretConstructorParams {
            descriptor: parsed.descriptor,
            distribution: parsed.distribution,
            seed_a_bar: parsed.seed_a_bar,
            r0_rows,
        })
    }

    pub(super) fn pack_trapdoor_secret_impl(
        &self,
        _params: PackTrapdoorSecretParams,
        payload: PackTrapdoorSecretPayload<'_>,
    ) -> PackTrapdoorSecretReturn {
        let descriptor = payload.trapdoor.descriptor();
        let degree = descriptor.degree();
        let two_nu = descriptor.semi_random_columns();
        let w = descriptor.gadget_columns();
        let coeff_bound = payload.trapdoor.distribution().coefficient_tail_bound();
        let per_row_bytes = exact_secret_row_byte_length(degree, w, coeff_bound);
        let total_bytes =
            PACKED_TRAPDOOR_HEADER_BYTE_LENGTH.saturating_add(two_nu.saturating_mul(per_row_bytes));

        let mut header = encode_packed_trapdoor_header(payload.trapdoor);
        let mut secret_bytes = Vec::with_capacity(total_bytes);
        secret_bytes.extend_from_slice(&header);
        header.as_mut_slice().zeroize();
        header.zeroize();

        for row in payload.trapdoor.r0_rows() {
            let packed_row = match self.ring_capability.pack_secret_polynomials(
                PackSecretPolynomialsParams {
                    degree,
                    coefficient_bound: coeff_bound,
                    material_kind: SecretMaterialKind::IssuanceSecret,
                },
                PackSecretPolynomialsPayload { polynomials: row },
            ) {
                Ok(res) => res.secret_wrapper,
                Err(err) => {
                    secret_bytes.as_mut_slice().zeroize();
                    secret_bytes.zeroize();
                    return Err(Mp12TrapdoorError::LatticeRing(err));
                }
            };
            secret_bytes.extend_from_slice(packed_row.expose_secret_bytes());
            drop(packed_row);
        }

        let declared_byte_length = secret_bytes.len();
        let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::IssuanceSecret {
                declared_byte_length,
            },
            secret_bytes,
        })
        .map_err(Mp12TrapdoorError::SecretWrapper)?;
        Ok(PackTrapdoorSecretSuccessReturn { secret_wrapper })
    }

    pub(super) fn unpack_trapdoor_secret_impl(
        &self,
        params: UnpackTrapdoorSecretParams,
        payload: UnpackTrapdoorSecretPayload<'_>,
    ) -> UnpackTrapdoorSecretReturn {
        if payload.secret_wrapper.form_descriptor().material_kind()
            != SecretMaterialKind::IssuanceSecret
        {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        let raw = payload.secret_wrapper.expose_secret_bytes();
        if payload
            .secret_wrapper
            .form_descriptor()
            .declared_byte_length()
            != raw.len()
        {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        let trapdoor = self.unpack_trapdoor_secret_from_bytes(raw, &params.expected_descriptor)?;
        Ok(UnpackTrapdoorSecretSuccessReturn { trapdoor })
    }

    pub(super) fn pack_single_use_trapdoor_secret_impl(
        &self,
        params: PackSingleUseTrapdoorSecretParams,
        payload: PackSingleUseTrapdoorSecretPayload<'_>,
    ) -> PackSingleUseTrapdoorSecretReturn {
        let secret_wrapper = self
            .pack_trapdoor_secret_impl(
                PackTrapdoorSecretParams,
                PackTrapdoorSecretPayload {
                    trapdoor: payload.trapdoor,
                },
            )?
            .secret_wrapper;
        let form_descriptor =
            single_use_form_for_scope(params.scope, secret_wrapper.form_descriptor());
        let single_use_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor,
            material: SingleUseMaterial::Secret(secret_wrapper),
        })
        .map_err(Mp12TrapdoorError::SingleUseWrapper)?;
        Ok(PackSingleUseTrapdoorSecretSuccessReturn { single_use_wrapper })
    }

    pub(super) fn inspect_single_use_trapdoor_secret_impl(
        &self,
        params: InspectSingleUseTrapdoorSecretParams,
        payload: InspectSingleUseTrapdoorSecretPayload<'_>,
    ) -> InspectSingleUseTrapdoorSecretReturn {
        let raw = payload
            .single_use_wrapper
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: params.accepted_form,
            })
            .map_err(Mp12TrapdoorError::SingleUseWrapper)?;
        if params.accepted_form.material_kind() != Some(SecretMaterialKind::IssuanceSecret) {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        if params.accepted_form.declared_byte_length() != raw.len() {
            return Err(Mp12TrapdoorError::PackedTrapdoorHeaderInvalid);
        }
        let trapdoor = self.unpack_trapdoor_secret_from_bytes(raw, &params.expected_descriptor)?;
        Ok(InspectSingleUseTrapdoorSecretSuccessReturn { trapdoor })
    }
}

impl<R, G> IMp12TrapdoorCapability for Mp12TrapdoorEngine<R, G>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
{
    fn expand_a_bar_prime(
        &self,
        params: ExpandABarPrimeParams,
        payload: ExpandABarPrimePayload<'_>,
    ) -> ExpandABarPrimeReturn {
        self.expand_a_bar_prime_impl(params, payload)
    }

    fn gen_trap(&self, params: GenTrapParams, payload: GenTrapPayload<'_>) -> GenTrapReturn {
        self.gen_trap_impl(params, payload)
    }

    fn generate_erased_rz_hint_columns(
        &self,
        params: GenerateErasedRzHintColumnsParams,
        payload: GenerateErasedRzHintColumnsPayload<'_>,
    ) -> GenerateErasedRzHintColumnsReturn {
        self.generate_erased_rz_hint_columns_impl(params, payload)
    }

    fn plant_bezout_hint_columns(
        &self,
        params: PlantBezoutHintColumnsParams,
        payload: PlantBezoutHintColumnsPayload<'_>,
    ) -> PlantBezoutHintColumnsReturn {
        self.plant_bezout_hint_columns_impl(params, payload)
    }

    fn verify_trapdoor_relation(
        &self,
        params: VerifyTrapdoorRelationParams,
        payload: VerifyTrapdoorRelationPayload<'_>,
    ) -> VerifyTrapdoorRelationReturn {
        self.verify_trapdoor_relation_impl(params, payload)
    }

    fn verify_hint_kernel_relation(
        &self,
        params: VerifyHintKernelRelationParams,
        payload: VerifyHintKernelRelationPayload<'_>,
    ) -> VerifyHintKernelRelationReturn {
        self.verify_hint_kernel_relation_impl(params, payload)
    }

    fn sample_g(&self, params: SampleGParams, payload: SampleGPayload<'_>) -> SampleGReturn {
        self.sample_g_impl(params, payload)
    }

    fn sample_perturbation(
        &self,
        params: SamplePerturbationParams,
        payload: SamplePerturbationPayload<'_>,
    ) -> SamplePerturbationReturn {
        self.sample_perturbation_impl(params, payload)
    }

    fn complete_sample_d(
        &self,
        params: CompleteSampleDParams,
        payload: CompleteSampleDPayload<'_>,
    ) -> CompleteSampleDReturn {
        self.complete_sample_d_impl(params, payload)
    }

    fn sample_d(&self, params: SampleDParams, payload: SampleDPayload<'_>) -> SampleDReturn {
        self.sample_d_impl(params, payload)
    }

    fn sample_d_extended(
        &self,
        params: SampleDExtendedParams,
        payload: SampleDExtendedPayload<'_>,
    ) -> SampleDExtendedReturn {
        self.sample_d_extended_impl(params, payload)
    }

    fn pack_trapdoor_secret(
        &self,
        params: PackTrapdoorSecretParams,
        payload: PackTrapdoorSecretPayload<'_>,
    ) -> PackTrapdoorSecretReturn {
        self.pack_trapdoor_secret_impl(params, payload)
    }

    fn unpack_trapdoor_secret(
        &self,
        params: UnpackTrapdoorSecretParams,
        payload: UnpackTrapdoorSecretPayload<'_>,
    ) -> UnpackTrapdoorSecretReturn {
        self.unpack_trapdoor_secret_impl(params, payload)
    }

    fn pack_single_use_trapdoor_secret(
        &self,
        params: PackSingleUseTrapdoorSecretParams,
        payload: PackSingleUseTrapdoorSecretPayload<'_>,
    ) -> PackSingleUseTrapdoorSecretReturn {
        self.pack_single_use_trapdoor_secret_impl(params, payload)
    }

    fn inspect_single_use_trapdoor_secret(
        &self,
        params: InspectSingleUseTrapdoorSecretParams,
        payload: InspectSingleUseTrapdoorSecretPayload<'_>,
    ) -> InspectSingleUseTrapdoorSecretReturn {
        self.inspect_single_use_trapdoor_secret_impl(params, payload)
    }
}
