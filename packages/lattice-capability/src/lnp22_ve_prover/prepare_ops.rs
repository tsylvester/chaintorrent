//! Deterministic public parameter-set preparation (`prepare_public_parameters`) for [`super`].

use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialFormsError, ParameterSetProduct,
    ParameterSetProductReceiptParams, ParameterSetView,
};
use protocol_products::deployment_identity::{
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use tiny_keccak::{Hasher, Shake, Xof};

use crate::abdlop_commitment::{
    ABDLOP_MATRIX_SEED_BYTES, CSHAKE256_512_DIGEST_BYTES, ExpandPublicMatrixParams,
    ExpandPublicMatrixPayload, IAbdlopCommitmentCapability,
};
use crate::c12_mp_kem::{C12MpPublicHint, C12MpPublicParameters};

use super::containers::is_all_zero_bytes;
use super::interface::{
    LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG, Lnp22VeHintInvariantKind, Lnp22VeProverError,
};
use super::interface_containers::{
    Lnp22VePublicHintRelation, Lnp22VePublicParameters, Lnp22VePublicParametersConstructorParams,
};
use super::interface_ops::{
    PreparePublicParametersParams, PreparePublicParametersPayload, PreparePublicParametersReturn,
    PreparePublicParametersSuccessReturn,
};
pub(super) use super::prepare_statement_ops::prepare_delivery_statement_with_ring;

/// Validates and prepares [`Lnp22VePublicParameters`] from `C12MpPublicParameters` and optional `ParameterSetProduct`.
pub(super) fn prepare_public_parameters_impl<A: IAbdlopCommitmentCapability>(
    abdlop_cap: &A,
    params: PreparePublicParametersParams,
    payload: PreparePublicParametersPayload<'_>,
) -> PreparePublicParametersReturn {
    let c12_desc = payload.c12_public_parameters.descriptor();
    let gad = c12_desc.gadget_descriptor();
    let actual_erest_len = gad.extended_columns().saturating_sub(gad.module_rank());
    if gad.ring() != params.parameters.payload_ring()
        || gad.module_rank() != params.parameters.module_rank()
        || actual_erest_len != params.parameters.e_rest_len()
    {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }

    let c12_form = payload.c12_public_parameters.credential_form();
    if !c12_form.capability_choice().uses_lattice_algebra() {
        return Err(Lnp22VeProverError::UnsupportedCredentialForm {
            credential_form: c12_form,
        });
    }
    let cat_matches = match params.parameters.capability_choice() {
        AlgebraicCapabilityChoice::ModuleLweCat3 => {
            c12_form.capability_choice() == AlgebraicCapabilityChoice::ModuleLweCat3
        }
        AlgebraicCapabilityChoice::ModuleLweCat5 => matches!(
            c12_form.capability_choice(),
            AlgebraicCapabilityChoice::ModuleLweCat5
                | AlgebraicCapabilityChoice::DualModuleLweBls12_381
        ),
        AlgebraicCapabilityChoice::Bls12_381
        | AlgebraicCapabilityChoice::Bn254
        | AlgebraicCapabilityChoice::DualModuleLweBls12_381 => false,
    };
    if !cat_matches {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }

    let pp_digest = *payload.c12_public_parameters.pp_binding_digest();
    if is_all_zero_bytes(&pp_digest) {
        return Err(Lnp22VeProverError::ZeroParameterSetDigest);
    }

    let (a1_cols, hint_relation) = match payload.c12_public_parameters.public_hint() {
        C12MpPublicHint::ErasedRz(bundle) => {
            if params.parameters.hint_invariant_kind() != Lnp22VeHintInvariantKind::ErasedRzLinear {
                return Err(Lnp22VeProverError::HintInvariantKindMismatch {
                    expected_kind: params.parameters.hint_invariant_kind(),
                    actual_kind: Lnp22VeHintInvariantKind::ErasedRzLinear,
                });
            }
            (
                bundle.a1_columns(),
                Lnp22VePublicHintRelation::ErasedRzLinear {
                    z_top: bundle.z_top().to_vec(),
                    m2_hint: bundle.m2().clone(),
                },
            )
        }
        C12MpPublicHint::PlantedBezout(bundle) => {
            if params.parameters.hint_invariant_kind()
                != Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal
            {
                return Err(Lnp22VeProverError::HintInvariantKindMismatch {
                    expected_kind: params.parameters.hint_invariant_kind(),
                    actual_kind: Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal,
                });
            }
            let mut d_pub = bundle.d_tilde().to_vec();
            d_pub.push(bundle.bezout_one_plus_fg().clone());
            d_pub.push(bundle.bezout_f().clone());
            (
                bundle.a1_columns(),
                Lnp22VePublicHintRelation::PlantedBezoutOrthogonal {
                    d_pub,
                    self_adjoint_gd: bundle.gram_polynomial().clone(),
                },
            )
        }
    };

    if let Some(product) = payload.parameter_set_product {
        validate_parameter_set_product(product, payload.c12_public_parameters, &pp_digest)?;
    }

    let nu = params.parameters.module_rank();
    let erest_len = params.parameters.e_rest_len();
    let parity = payload.c12_public_parameters.parity_matrix();
    let mut a_rest_rows = Vec::with_capacity(nu);
    for row_idx in 0..nu {
        let abar = parity
            .a_bar_prime_row(row_idx)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let agad = parity
            .a_gadget_row(row_idx)
            .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
        let mut row = Vec::with_capacity(erest_len);
        row.extend_from_slice(abar);
        row.extend_from_slice(agad);
        for col in a1_cols {
            let entry = col
                .get(row_idx)
                .cloned()
                .ok_or(Lnp22VeProverError::ParameterSetMismatch)?;
            row.push(entry);
        }
        a_rest_rows.push(row);
    }

    let mut abdlop_matrix_seed = [0_u8; ABDLOP_MATRIX_SEED_BYTES];
    let mut shake = Shake::v256();
    shake.update(LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG);
    shake.update(&[params.parameters.binding_regime().tag()]);
    shake.update(&[params.parameters.hint_invariant_kind().tag()]);
    shake.update(&pp_digest);
    shake.squeeze(&mut abdlop_matrix_seed);
    if is_all_zero_bytes(&abdlop_matrix_seed) {
        abdlop_matrix_seed[0] = 1;
    }

    let abdlop_matrix = abdlop_cap
        .expand_public_matrix(
            ExpandPublicMatrixParams {
                abdlop: params.parameters.abdlop().clone(),
                matrix_seed: abdlop_matrix_seed,
            },
            ExpandPublicMatrixPayload {
                domain_tag: LNP22_VE_ABDLOP_MATRIX_DOMAIN_TAG,
            },
        )
        .map_err(Lnp22VeProverError::AbdlopCommitment)?
        .matrix;

    let public_parameters =
        Lnp22VePublicParameters::try_new(Lnp22VePublicParametersConstructorParams {
            parameter_set: params.parameters,
            parameter_set_digest: pp_digest,
            abdlop_matrix_seed,
            abdlop_matrix,
            a_rest_rows,
            target_syndrome_u: payload.c12_public_parameters.target_syndrome_u().to_vec(),
            public_hint_relation: hint_relation,
        })?;

    Ok(PreparePublicParametersSuccessReturn { public_parameters })
}

/// Cross-checks optional `ParameterSetProduct` against `c12_public_parameters` and `pp_digest`.
fn validate_parameter_set_product(
    product: &ParameterSetProduct,
    c12_pp: &C12MpPublicParameters,
    pp_digest: &[u8; CSHAKE256_512_DIGEST_BYTES],
) -> Result<(), Lnp22VeProverError> {
    let ps_form = product.form_descriptor();
    if ps_form.credential_form() != c12_pp.credential_form() {
        return Err(Lnp22VeProverError::ParameterSetMismatch);
    }
    if ps_form.identity_scope() != c12_pp.identity_scope() {
        return Err(Lnp22VeProverError::IdentityScopeMismatch {
            expected_scope: c12_pp.identity_scope(),
            actual_scope: ps_form.identity_scope(),
        });
    }
    let view = product
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: ps_form,
        })
        .map_err(Lnp22VeProverError::CredentialForms)?;
    let (digest_prod, mat_bytes, u_bytes, z_bytes) = match &view {
        ParameterSetView::C12MpCat3Asset(m) | ParameterSetView::C12MpCat5Asset(m) => (
            &m.parameter_set_digest,
            &m.matrix_a_bytes,
            &m.target_syndrome_u_bytes,
            &m.public_hint_z_pub_bytes,
        ),
        ParameterSetView::AlternativeDDualEntitlement(m) => (
            &m.parameter_set_digest,
            &m.matrix_a_bytes,
            &m.target_syndrome_u_bytes,
            &m.public_hint_z_pub_bytes,
        ),
        ParameterSetView::BonehBoyenBls12_381Asset(_)
        | ParameterSetView::BonehBoyenBls12_381Entitlement(_)
        | ParameterSetView::BonehBoyenBn254Asset(_)
        | ParameterSetView::BonehBoyenBn254Entitlement(_) => {
            return Err(Lnp22VeProverError::UnsupportedCredentialForm {
                credential_form: ps_form.credential_form(),
            });
        }
    };
    let prod_digest_bytes = digest_prod
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map_err(|e| {
            Lnp22VeProverError::CredentialForms(CredentialFormsError::DeploymentIdentity(e))
        })?
        .bytes;
    let packed = c12_pp.packed_components();
    if &prod_digest_bytes != pp_digest
        || mat_bytes != &packed.matrix_a_bytes
        || u_bytes != &packed.target_syndrome_u_bytes
        || z_bytes != &packed.public_hint_z_pub_bytes
    {
        return Err(Lnp22VeProverError::ParameterSetDigestMismatch);
    }
    Ok(())
}
