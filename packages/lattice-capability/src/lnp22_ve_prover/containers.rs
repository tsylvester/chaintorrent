//! Validated public-hint, public-parameter, and prepared-statement value objects, constructors, getters, manual
//! `PartialEq`/`Eq`, and inherent statement preparation for [`super`].

use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementVersion, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::MLWE_MATRIX_SEED_B_BYTES;

use crate::abdlop_commitment::{
    ABDLOP_MATRIX_SEED_BYTES, AbdlopPublicMatrix, AbdlopRingElement, CSHAKE256_512_DIGEST_BYTES,
};
use crate::ntt_ring::{
    CyclotomicDegree, ILatticeRingCapability, PrimeRingDescriptor, RingPolynomial, SignedPolynomial,
};

use super::interface::{Lnp22VeHintInvariantKind, Lnp22VeParameterSet, Lnp22VeProverError};
use super::interface_containers::{
    Lnp22VePreparedStatement, Lnp22VePreparedStatementConstructorParams,
    Lnp22VePreparedStatementTryNewReturn, Lnp22VePublicHintRelation,
    Lnp22VePublicHintRelationConstructorParams, Lnp22VePublicHintRelationTryNewReturn,
    Lnp22VePublicParameters, Lnp22VePublicParametersConstructorParams,
    Lnp22VePublicParametersTryNewReturn,
};
use super::interface_ops::{
    PrepareDeliveryStatementParams, PrepareDeliveryStatementPayload,
    PrepareDeliveryStatementReturn, PrepareDeliveryStatementSuccessReturn,
    PrepareStatementWithRingDeps,
};
use super::prepare_ops::prepare_delivery_statement_with_ring;

/// Returns `true` iff `bytes` is empty or consists solely of `0_u8`.
pub(super) fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

/// Returns `true` iff every coefficient across `polys` equals `0`.
pub(super) fn is_all_zero_signed_polys(polys: &[SignedPolynomial]) -> bool {
    polys
        .iter()
        .all(|p| p.coefficients().iter().all(|&c| c == 0))
}

/// Returns `true` iff every coefficient across `polys` equals `0`.
pub(super) fn is_all_zero_ring_polys(polys: &[RingPolynomial]) -> bool {
    polys
        .iter()
        .all(|p| p.coefficients().iter().all(|&c| c == 0))
}

/// Checks structural equality of two [`AbdlopRingElement`] values across default and `test-support` builds.
pub(super) fn ring_elements_eq(lhs: &AbdlopRingElement, rhs: &AbdlopRingElement) -> bool {
    lhs.modulus_ring() == rhs.modulus_ring()
        && lhs.primary_coefficients() == rhs.primary_coefficients()
        && lhs.auxiliary_coefficients() == rhs.auxiliary_coefficients()
}

/// Checks structural equality of two slices of [`AbdlopRingElement`].
pub(super) fn ring_element_slices_eq(lhs: &[AbdlopRingElement], rhs: &[AbdlopRingElement]) -> bool {
    lhs.len() == rhs.len()
        && lhs
            .iter()
            .zip(rhs.iter())
            .all(|(a, b)| ring_elements_eq(a, b))
}

/// Checks structural equality of two 2D matrices of [`AbdlopRingElement`].
fn ring_element_matrices_eq(
    lhs: &[Vec<AbdlopRingElement>],
    rhs: &[Vec<AbdlopRingElement>],
) -> bool {
    lhs.len() == rhs.len()
        && lhs
            .iter()
            .zip(rhs.iter())
            .all(|(r1, r2)| ring_element_slices_eq(r1, r2))
}

/// Checks structural equality of two [`AbdlopPublicMatrix`] values.
fn public_matrices_eq(lhs: &AbdlopPublicMatrix, rhs: &AbdlopPublicMatrix) -> bool {
    lhs.parameters() == rhs.parameters()
        && ring_element_matrices_eq(lhs.a1_rows(), rhs.a1_rows())
        && ring_element_matrices_eq(lhs.a2_prime_rows(), rhs.a2_prime_rows())
        && ring_element_matrices_eq(lhs.b1_rows(), rhs.b1_rows())
}

/// Checks that every polynomial in `polys` carries `expected_ring`.
pub(super) fn check_ring_poly_slice(
    polys: &[RingPolynomial],
    expected_len: usize,
    expected_ring: &PrimeRingDescriptor,
) -> Result<(), Lnp22VeProverError> {
    if polys.len() != expected_len {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: expected_len,
            actual_length: polys.len(),
        });
    }
    for poly in polys {
        if poly.ring().degree() != CyclotomicDegree::Primary256 {
            return Err(Lnp22VeProverError::PolynomialDegreeMismatch {
                expected_degree: CyclotomicDegree::Primary256,
                actual_degree: poly.ring().degree(),
            });
        }
        if poly.ring() != expected_ring {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
    }
    Ok(())
}

/// Checks that every signed polynomial in `polys` has `Primary256` degree and length `expected_len`.
pub(super) fn check_signed_poly_slice(
    polys: &[SignedPolynomial],
    expected_len: usize,
) -> Result<(), Lnp22VeProverError> {
    if polys.len() != expected_len {
        return Err(Lnp22VeProverError::VectorLengthMismatch {
            expected_length: expected_len,
            actual_length: polys.len(),
        });
    }
    for poly in polys {
        if poly.degree() != CyclotomicDegree::Primary256 {
            return Err(Lnp22VeProverError::PolynomialDegreeMismatch {
                expected_degree: CyclotomicDegree::Primary256,
                actual_degree: poly.degree(),
            });
        }
    }
    Ok(())
}

impl Lnp22VePublicHintRelation {
    /// Validates `params.relation` against `params.parameter_set`'s hint kind, `μ_0` / `μ` arity, `Primary256` degree,
    /// and non-degenerate non-zero public components.
    pub fn try_new(
        params: Lnp22VePublicHintRelationConstructorParams,
    ) -> Lnp22VePublicHintRelationTryNewReturn {
        let actual_kind = params.relation.kind();
        let expected_kind = params.parameter_set.hint_invariant_kind();
        if actual_kind != expected_kind {
            return Err(Lnp22VeProverError::HintInvariantKindMismatch {
                expected_kind,
                actual_kind,
            });
        }
        let mu = params
            .parameter_set
            .module_rank()
            .saturating_add(params.parameter_set.e_rest_len());
        match &params.relation {
            Self::ErasedRzLinear { z_top, m2_hint } => {
                let mu0 = mu.saturating_sub(2);
                check_signed_poly_slice(z_top, mu0)?;
                check_signed_poly_slice(std::slice::from_ref(m2_hint), 1)?;
                if is_all_zero_signed_polys(z_top)
                    || is_all_zero_signed_polys(std::slice::from_ref(m2_hint))
                {
                    return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
                }
            }
            Self::PlantedBezoutOrthogonal {
                d_pub,
                self_adjoint_gd,
            } => {
                check_signed_poly_slice(d_pub, mu)?;
                check_signed_poly_slice(std::slice::from_ref(self_adjoint_gd), 1)?;
                if is_all_zero_signed_polys(d_pub)
                    || is_all_zero_signed_polys(std::slice::from_ref(self_adjoint_gd))
                    || self_adjoint_gd.coefficients().first().copied().unwrap_or(0) <= 0
                {
                    return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
                }
            }
        }
        Ok(params.relation)
    }

    /// Projects the closed [`Lnp22VeHintInvariantKind`] of this public hint relation.
    #[must_use]
    pub const fn kind(&self) -> Lnp22VeHintInvariantKind {
        match self {
            Self::ErasedRzLinear { .. } => Lnp22VeHintInvariantKind::ErasedRzLinear,
            Self::PlantedBezoutOrthogonal { .. } => {
                Lnp22VeHintInvariantKind::PlantedBezoutOrthogonal
            }
        }
    }
}

impl Lnp22VePublicParameters {
    /// Validates public-parameter digests, `ABDLOP` matrix alignment, `A_{rest}` and `u` dimensions, and hint relation.
    pub fn try_new(
        params: Lnp22VePublicParametersConstructorParams,
    ) -> Lnp22VePublicParametersTryNewReturn {
        if is_all_zero_bytes(&params.parameter_set_digest) {
            return Err(Lnp22VeProverError::ZeroParameterSetDigest);
        }
        if is_all_zero_bytes(&params.abdlop_matrix_seed) {
            return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
        }
        if params.abdlop_matrix.parameters() != params.parameter_set.abdlop() {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
        let rank = params.parameter_set.module_rank();
        let erest_len = params.parameter_set.e_rest_len();
        let ring = params.parameter_set.payload_ring();
        if params.a_rest_rows.len() != rank {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: rank,
                actual_length: params.a_rest_rows.len(),
            });
        }
        let mut any_arest_nonzero = false;
        for row in &params.a_rest_rows {
            check_ring_poly_slice(row, erest_len, ring)?;
            if !is_all_zero_ring_polys(row) {
                any_arest_nonzero = true;
            }
        }
        check_ring_poly_slice(&params.target_syndrome_u, rank, ring)?;
        if !any_arest_nonzero || is_all_zero_ring_polys(&params.target_syndrome_u) {
            return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
        }
        let validated_hint =
            Lnp22VePublicHintRelation::try_new(Lnp22VePublicHintRelationConstructorParams {
                parameter_set: params.parameter_set.clone(),
                relation: params.public_hint_relation,
            })?;

        Ok(Self {
            parameter_set: params.parameter_set,
            parameter_set_digest: params.parameter_set_digest,
            abdlop_matrix_seed: params.abdlop_matrix_seed,
            abdlop_matrix: params.abdlop_matrix,
            a_rest_rows: params.a_rest_rows,
            target_syndrome_u: params.target_syndrome_u,
            public_hint_relation: validated_hint,
            a_rest_ntt_cache: std::sync::Arc::new(std::sync::OnceLock::new()),
        })
    }

    /// Borrows the governing [`Lnp22VeParameterSet`].
    #[must_use]
    pub const fn parameter_set(&self) -> &Lnp22VeParameterSet {
        &self.parameter_set
    }

    /// Borrows the `64`-byte `C12-MP` parameter-set binding digest.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &[u8; CSHAKE256_512_DIGEST_BYTES] {
        &self.parameter_set_digest
    }

    /// Borrows the `32`-byte `ABDLOP` public matrix expansion seed.
    #[must_use]
    pub const fn abdlop_matrix_seed(&self) -> &[u8; ABDLOP_MATRIX_SEED_BYTES] {
        &self.abdlop_matrix_seed
    }

    /// Borrows the expanded [`AbdlopPublicMatrix`].
    #[must_use]
    pub const fn abdlop_matrix(&self) -> &AbdlopPublicMatrix {
        &self.abdlop_matrix
    }

    /// Borrows the non-identity `C12-MP` parity rows `A_{rest} ∈ R_p^{ν × e_rest_len}`.
    #[must_use]
    pub fn a_rest_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.a_rest_rows
    }

    /// Borrows the target `C12-MP` syndrome vector `u ∈ R_p^ν`.
    #[must_use]
    pub fn target_syndrome_u(&self) -> &[RingPolynomial] {
        &self.target_syndrome_u
    }

    /// Borrows the public `2`-column `∞`-hop hint relation.
    #[must_use]
    pub const fn public_hint_relation(&self) -> &Lnp22VePublicHintRelation {
        &self.public_hint_relation
    }

    /// Associated four-slot entry point preparing an [`Lnp22VePreparedStatement`] using only `&ILatticeRingCapability`.
    pub fn prepare_delivery_statement<R: ILatticeRingCapability>(
        deps: &PrepareStatementWithRingDeps<'_, R>,
        params: PrepareDeliveryStatementParams,
        payload: PrepareDeliveryStatementPayload<'_>,
    ) -> PrepareDeliveryStatementReturn {
        if payload.public_parameters.parameter_set() != &params.parameters {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
        let prepared_statement = prepare_delivery_statement_with_ring(
            deps.lattice_ring,
            payload.public_parameters,
            payload.statement_product,
        )?;
        Ok(PrepareDeliveryStatementSuccessReturn { prepared_statement })
    }
}

impl PartialEq for Lnp22VePublicParameters {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set == other.parameter_set
            && self.parameter_set_digest == other.parameter_set_digest
            && self.abdlop_matrix_seed == other.abdlop_matrix_seed
            && public_matrices_eq(&self.abdlop_matrix, &other.abdlop_matrix)
            && self.a_rest_rows == other.a_rest_rows
            && self.target_syndrome_u == other.target_syndrome_u
            && self.public_hint_relation == other.public_hint_relation
    }
}

impl Eq for Lnp22VePublicParameters {}

impl Lnp22VePreparedStatement {
    /// Validates `VerifierForm`, `CredentialForm`, `IdentityScope`, `CD-08` `Grant` gating, `shared_t3_context_digest`,
    /// expanded `(B_0, B_0^T, A_{str})` and `(t_B, E_n)` dimensions, and non-empty `transcript_statement_bytes`.
    pub fn try_new(
        params: Lnp22VePreparedStatementConstructorParams,
    ) -> Lnp22VePreparedStatementTryNewReturn {
        if !params
            .parameter_set
            .admits_verifier_form(params.verifier_form)
        {
            return Err(Lnp22VeProverError::UnsupportedVerifierForm {
                verifier_form: params.verifier_form,
            });
        }
        if !params
            .credential_form
            .capability_choice()
            .uses_lattice_algebra()
        {
            return Err(Lnp22VeProverError::UnsupportedCredentialForm {
                credential_form: params.credential_form,
            });
        }
        if !params
            .verifier_form
            .admits_credential_form(params.credential_form)
            || params.statement_form.verifier_form() != params.verifier_form
            || params.statement_form.credential_form() != params.credential_form
            || params.statement_form.statement_version() != params.statement_version
        {
            return Err(Lnp22VeProverError::ParameterSetMismatch);
        }
        if params.credential_form.identity_scope() != params.identity_scope {
            return Err(Lnp22VeProverError::IdentityScopeMismatch {
                expected_scope: params.credential_form.identity_scope(),
                actual_scope: params.identity_scope,
            });
        }
        if params.purpose == DeliveryPurpose::Grant
            && (!params.identity_scope.admits_holder_assisted_grant()
                || params.verifier_form.is_conjunctive_hybrid())
        {
            return Err(
                Lnp22VeProverError::HolderAssistedGrantRefusedForEntitlement {
                    purpose: params.purpose,
                },
            );
        }
        if !params.statement_form.admits_purpose(params.purpose) {
            return Err(Lnp22VeProverError::PurposeDisallowedForStatement {
                statement_form: params.statement_form,
                purpose: params.purpose,
            });
        }
        if is_all_zero_bytes(&params.parameter_set_digest) {
            return Err(Lnp22VeProverError::ZeroParameterSetDigest);
        }
        match (
            params.statement_version.carries_shared_t3_context_digest(),
            params.shared_t3_context_digest,
        ) {
            (true, Some(t3)) => {
                if is_all_zero_bytes(&t3) {
                    return Err(Lnp22VeProverError::MissingSharedT3ContextDigest);
                }
            }
            (true, None) => return Err(Lnp22VeProverError::MissingSharedT3ContextDigest),
            (false, Some(_)) => return Err(Lnp22VeProverError::UnexpectedSharedT3ContextDigest),
            (false, None) => {}
        }
        if is_all_zero_bytes(&params.matrix_seed_b) || params.transcript_statement_bytes.is_empty()
        {
            return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
        }

        let nu_env = params.parameter_set.nu_env();
        let erest_len = params.parameter_set.e_rest_len();
        let ring = params.parameter_set.payload_ring();
        if params.matrix_b0_rows.len() != nu_env || params.matrix_b0_transpose_rows.len() != nu_env
        {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: nu_env,
                actual_length: params.matrix_b0_rows.len(),
            });
        }
        for row in &params.matrix_b0_rows {
            check_ring_poly_slice(row, nu_env, ring)?;
        }
        for row in &params.matrix_b0_transpose_rows {
            check_ring_poly_slice(row, nu_env, ring)?;
        }
        if params.stream_matrix_rows.len() != erest_len {
            return Err(Lnp22VeProverError::VectorLengthMismatch {
                expected_length: erest_len,
                actual_length: params.stream_matrix_rows.len(),
            });
        }
        for row in &params.stream_matrix_rows {
            check_ring_poly_slice(row, nu_env, ring)?;
        }
        check_ring_poly_slice(&params.public_vector_tb, nu_env, ring)?;
        check_ring_poly_slice(&params.u_kem, nu_env, ring)?;
        check_ring_poly_slice(std::slice::from_ref(&params.v_kem), 1, ring)?;
        check_ring_poly_slice(&params.ct_pay, erest_len, ring)?;
        if is_all_zero_ring_polys(&params.public_vector_tb)
            || (is_all_zero_ring_polys(&params.u_kem)
                && is_all_zero_ring_polys(std::slice::from_ref(&params.v_kem)))
            || is_all_zero_ring_polys(&params.ct_pay)
        {
            return Err(Lnp22VeProverError::DegenerateZeroPublicComponent);
        }

        Ok(Self {
            parameter_set: params.parameter_set,
            statement_form: params.statement_form,
            statement_version: params.statement_version,
            verifier_form: params.verifier_form,
            credential_form: params.credential_form,
            identity_scope: params.identity_scope,
            purpose: params.purpose,
            parameter_set_digest: params.parameter_set_digest,
            shared_t3_context_digest: params.shared_t3_context_digest,
            matrix_seed_b: params.matrix_seed_b,
            matrix_b0_rows: params.matrix_b0_rows,
            matrix_b0_transpose_rows: params.matrix_b0_transpose_rows,
            public_vector_tb: params.public_vector_tb,
            stream_matrix_rows: params.stream_matrix_rows,
            u_kem: params.u_kem,
            v_kem: params.v_kem,
            ct_pay: params.ct_pay,
            transcript_statement_bytes: params.transcript_statement_bytes,
            rp_ntt_cache: std::sync::Arc::new(std::sync::OnceLock::new()),
        })
    }

    /// Borrows the governing [`Lnp22VeParameterSet`].
    #[must_use]
    pub const fn parameter_set(&self) -> &Lnp22VeParameterSet {
        &self.parameter_set
    }
    /// Returns the closed [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.statement_form
    }
    /// Returns the closed [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_version
    }
    /// Returns the admitted [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }
    /// Returns the admitted [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }
    /// Returns the [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.identity_scope
    }
    /// Returns the settlement [`DeliveryPurpose`].
    #[must_use]
    pub const fn purpose(&self) -> DeliveryPurpose {
        self.purpose
    }
    /// Borrows the `64`-byte `C12-MP` `parameter_set_digest`.
    #[must_use]
    pub const fn parameter_set_digest(&self) -> &[u8; CSHAKE256_512_DIGEST_BYTES] {
        &self.parameter_set_digest
    }
    /// Returns the optional `64`-byte `Alternative D` `shared_t3_context_digest`.
    #[must_use]
    pub const fn shared_t3_context_digest(&self) -> Option<&[u8; CSHAKE256_512_DIGEST_BYTES]> {
        self.shared_t3_context_digest.as_ref()
    }
    /// Borrows the `32`-byte recipient `Module-LWE` public matrix seed `seed_B`.
    #[must_use]
    pub const fn matrix_seed_b(&self) -> &[u8; MLWE_MATRIX_SEED_B_BYTES] {
        &self.matrix_seed_b
    }
    /// Borrows expanded `B_0 ∈ R_p^{ν_{env} × ν_{env}}`.
    #[must_use]
    pub fn matrix_b0_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.matrix_b0_rows
    }
    /// Borrows transpose `B_0^T ∈ R_p^{ν_{env} × ν_{env}}`.
    #[must_use]
    pub fn matrix_b0_transpose_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.matrix_b0_transpose_rows
    }
    /// Borrows unpacked recipient public vector `t_B ∈ R_p^{ν_{env}}`.
    #[must_use]
    pub fn public_vector_tb(&self) -> &[RingPolynomial] {
        &self.public_vector_tb
    }
    /// Borrows expanded `E81` stream matrix `A_{str} ∈ R_p^{e_rest_len × ν_{env}}`.
    #[must_use]
    pub fn stream_matrix_rows(&self) -> &[Vec<RingPolynomial>] {
        &self.stream_matrix_rows
    }
    /// Borrows unpacked KEM first component `u_{kem} ∈ R_p^{ν_{env}}`.
    #[must_use]
    pub fn u_kem(&self) -> &[RingPolynomial] {
        &self.u_kem
    }
    /// Borrows unpacked KEM second component `v_{kem} ∈ R_p`.
    #[must_use]
    pub const fn v_kem(&self) -> &RingPolynomial {
        &self.v_kem
    }
    /// Borrows unpacked `E81` payload stream ciphertext `ct_{pay} ∈ R_p^{e_rest_len}`.
    #[must_use]
    pub fn ct_pay(&self) -> &[RingPolynomial] {
        &self.ct_pay
    }
    /// Borrows canonical length-prefixed `LNP22_VE_STATEMENT_FRAME_TAG` transcript framing bytes.
    #[must_use]
    pub fn transcript_statement_bytes(&self) -> &[u8] {
        &self.transcript_statement_bytes
    }
}

impl PartialEq for Lnp22VePreparedStatement {
    fn eq(&self, other: &Self) -> bool {
        self.parameter_set == other.parameter_set
            && self.statement_form == other.statement_form
            && self.statement_version == other.statement_version
            && self.verifier_form == other.verifier_form
            && self.credential_form == other.credential_form
            && self.identity_scope == other.identity_scope
            && self.purpose == other.purpose
            && self.parameter_set_digest == other.parameter_set_digest
            && self.shared_t3_context_digest == other.shared_t3_context_digest
            && self.matrix_seed_b == other.matrix_seed_b
            && self.matrix_b0_rows == other.matrix_b0_rows
            && self.matrix_b0_transpose_rows == other.matrix_b0_transpose_rows
            && self.public_vector_tb == other.public_vector_tb
            && self.stream_matrix_rows == other.stream_matrix_rows
            && self.u_kem == other.u_kem
            && self.v_kem == other.v_kem
            && self.ct_pay == other.ct_pay
            && self.transcript_statement_bytes == other.transcript_statement_bytes
    }
}

impl Eq for Lnp22VePreparedStatement {}
