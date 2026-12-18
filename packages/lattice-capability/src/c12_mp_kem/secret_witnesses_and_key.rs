//! Zeroize-on-drop constructors, infallible `from_credential`, diagnostic redaction, `Drop` scrubbing, and
//! `test-support` constant-time equality for [`super::C12MpMintWitness`], [`super::C12MpTransferWitness`], and
//! [`super::C12MpEncapsulatedKey`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleAndKeyFormsError, EncapsulatedKeyFormDescriptor,
};
use protocol_products::credential_forms::WitnessOrigin;
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::ZeroizeOnDrop;

use crate::ntt_ring::{CyclotomicDegree, SignedPolynomial};

use super::interface::{
    C12MpComponentKind, C12MpCredential, C12MpEncapsulatedKey,
    C12MpEncapsulatedKeyConstructorParams, C12MpEncapsulatedKeyTryNewReturn, C12MpKemError,
    C12MpMintWitness, C12MpMintWitnessConstructorParams, C12MpMintWitnessFromCredentialParams,
    C12MpMintWitnessTryNewReturn, C12MpParameterDescriptor, C12MpSingleUseKeyReturn,
    C12MpTransferWitness, C12MpTransferWitnessConstructorParams, C12MpTransferWitnessTryNewReturn,
};
use super::public_bundles::is_slice_all_zero_ct;
#[cfg(any(test, feature = "test-support"))]
use super::secret_containers::ct_eq_signed_poly;
use super::secret_containers::{is_signed_poly_all_zero_ct, max_abs_exceeds_ct};

impl Debug for C12MpMintWitnessConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpMintWitnessConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .finish_non_exhaustive()
    }
}

impl Debug for C12MpMintWitnessFromCredentialParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpMintWitnessFromCredentialParams")
            .field(
                "credential_form",
                &self.credential.descriptor().credential_form(),
            )
            .finish_non_exhaustive()
    }
}

impl C12MpMintWitness {
    /// Validates `params.descriptor == *params.credential.descriptor()` at a boundary, scrubbing `credential` on refusal.
    pub fn try_new(params: C12MpMintWitnessConstructorParams) -> C12MpMintWitnessTryNewReturn {
        if &params.descriptor != params.credential.descriptor() {
            drop(params.credential);
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        Ok(Self {
            descriptor: params.descriptor,
            credential: params.credential,
        })
    }

    /// Infallibly constructs a [`WitnessOrigin::MintIssuance`] witness from a validated [`C12MpCredential`].
    #[must_use]
    pub fn from_credential(params: C12MpMintWitnessFromCredentialParams) -> Self {
        let descriptor = params.credential.descriptor().clone();
        Self {
            descriptor,
            credential: params.credential,
        }
    }

    /// Returns [`WitnessOrigin::MintIssuance`].
    #[must_use]
    pub const fn origin(&self) -> WitnessOrigin {
        WitnessOrigin::MintIssuance
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Borrows the issued compact [`C12MpCredential`].
    #[must_use]
    pub const fn credential(&self) -> &C12MpCredential {
        &self.credential
    }
}

impl Debug for C12MpMintWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpMintWitness")
            .field("origin", &self.origin().name())
            .field("credential_form", &self.descriptor.credential_form().name())
            .finish()
    }
}

impl Display for C12MpMintWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpMintWitness(origin={}, form={}, <redacted>)",
            self.origin().name(),
            self.descriptor.credential_form().name()
        )
    }
}

impl Drop for C12MpMintWitness {
    fn drop(&mut self) {
        #[cfg(test)]
        super::test::record_scrubbed_secret_drop(0);
    }
}

impl ZeroizeOnDrop for C12MpMintWitness {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpMintWitness {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(self.descriptor == other.descriptor));
        desc_eq & self.credential.ct_eq(&other.credential)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpMintWitness {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpMintWitness {}

impl Debug for C12MpTransferWitnessConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpTransferWitnessConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .finish_non_exhaustive()
    }
}

impl C12MpTransferWitness {
    /// Validates descriptor alignment, `Primary256` degree, non-zero `coset_perturbation_r`, and
    /// `|r_i| <= max_coset_r_linf`, scrubbing all secret inputs on refusal.
    pub fn try_new(
        params: C12MpTransferWitnessConstructorParams,
    ) -> C12MpTransferWitnessTryNewReturn {
        if &params.descriptor != params.credential.descriptor() {
            drop(params.credential);
            drop(params.coset_perturbation_r);
            return Err(C12MpKemError::ParameterDescriptorMismatch);
        }
        let actual_degree = params.coset_perturbation_r.degree();
        if actual_degree != CyclotomicDegree::Primary256 {
            drop(params.credential);
            drop(params.coset_perturbation_r);
            return Err(C12MpKemError::Primary256DegreeRequired { actual_degree });
        }
        if bool::from(is_signed_poly_all_zero_ct(&params.coset_perturbation_r)) {
            drop(params.credential);
            drop(params.coset_perturbation_r);
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::CosetPerturbationR,
            });
        }
        let max_r = params.descriptor.invariant_bounds().max_coset_r_linf();
        if bool::from(max_abs_exceeds_ct(&params.coset_perturbation_r, max_r)) {
            drop(params.credential);
            drop(params.coset_perturbation_r);
            return Err(C12MpKemError::CredentialNormBoundExceeded {
                max_linf: max_r,
                max_l2_squared: 0,
            });
        }
        Ok(Self {
            descriptor: params.descriptor,
            credential: params.credential,
            coset_perturbation_r: params.coset_perturbation_r,
        })
    }

    /// Returns [`WitnessOrigin::TransferReissue`].
    #[must_use]
    pub const fn origin(&self) -> WitnessOrigin {
        WitnessOrigin::TransferReissue
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Borrows the reissued compact [`C12MpCredential`].
    #[must_use]
    pub const fn credential(&self) -> &C12MpCredential {
        &self.credential
    }

    /// Borrows the 1D coset perturbation `r ∈ R`.
    #[must_use]
    pub const fn coset_perturbation_r(&self) -> &SignedPolynomial {
        &self.coset_perturbation_r
    }
}

impl Debug for C12MpTransferWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpTransferWitness")
            .field("origin", &self.origin().name())
            .field("credential_form", &self.descriptor.credential_form().name())
            .finish()
    }
}

impl Display for C12MpTransferWitness {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpTransferWitness(origin={}, form={}, <redacted>)",
            self.origin().name(),
            self.descriptor.credential_form().name()
        )
    }
}

impl Drop for C12MpTransferWitness {
    fn drop(&mut self) {
        #[cfg(test)]
        super::test::record_scrubbed_secret_drop(0);
    }
}

impl ZeroizeOnDrop for C12MpTransferWitness {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpTransferWitness {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(self.descriptor == other.descriptor));
        desc_eq
            & self.credential.ct_eq(&other.credential)
            & ct_eq_signed_poly(&self.coset_perturbation_r, &other.coset_perturbation_r)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpTransferWitness {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpTransferWitness {}

impl Debug for C12MpEncapsulatedKeyConstructorParams {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpEncapsulatedKeyConstructorParams")
            .field("credential_form", &self.descriptor.credential_form())
            .field("key_material", &self.key_material)
            .finish()
    }
}

impl C12MpEncapsulatedKey {
    /// Validates `SecretMaterialKind::DerivedKeyMaterial`, exact `64`-byte width, and non-zero key content.
    pub fn try_new(
        params: C12MpEncapsulatedKeyConstructorParams,
    ) -> C12MpEncapsulatedKeyTryNewReturn {
        let actual_kind = params.key_material.form_descriptor().material_kind();
        if actual_kind != SecretMaterialKind::DerivedKeyMaterial {
            return Err(C12MpKemError::CapsuleAndKeyForms(
                CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch {
                    expected_kind: SecretMaterialKind::DerivedKeyMaterial,
                    actual_kind,
                },
            ));
        }
        let actual_bytes = params.key_material.form_descriptor().declared_byte_length();
        if actual_bytes != C12_MP_ENCAPSULATED_KEY_BYTES {
            return Err(C12MpKemError::ComponentByteLengthOutOfBounds {
                component: C12MpComponentKind::EncapsulatedKey,
                min_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                max_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                actual_bytes,
            });
        }
        if is_slice_all_zero_ct(params.key_material.expose_secret_bytes()) {
            return Err(C12MpKemError::ZeroComponentMaterial {
                component: C12MpComponentKind::EncapsulatedKey,
            });
        }
        let form_descriptor = EncapsulatedKeyFormDescriptor::from_credential_form(
            params.descriptor.credential_form(),
        );
        Ok(Self {
            descriptor: params.descriptor,
            form_descriptor,
            key_material: params.key_material,
        })
    }

    /// Borrows the validated [`C12MpParameterDescriptor`].
    #[must_use]
    pub const fn descriptor(&self) -> &C12MpParameterDescriptor {
        &self.descriptor
    }

    /// Returns the closed [`EncapsulatedKeyFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> EncapsulatedKeyFormDescriptor {
        self.form_descriptor
    }

    /// Borrows the `64`-byte `DerivedKeyMaterial` [`SecretWrapper`].
    #[must_use]
    pub const fn key_material(&self) -> &SecretWrapper {
        &self.key_material
    }

    /// Consumes this encapsulated key and moves out its zeroize-on-drop [`SecretWrapper`] without copying bytes.
    #[must_use]
    pub fn into_secret_wrapper(self) -> SecretWrapper {
        self.key_material
    }

    /// Fallibly moves this encapsulated key into scoped move-only [`SingleUseWrapper`] custody without copying bytes.
    pub fn into_single_use_wrapper(self) -> C12MpSingleUseKeyReturn {
        let secret_form = self.key_material.form_descriptor();
        let su_form = self
            .descriptor
            .identity_scope()
            .to_single_use_form_descriptor(secret_form);
        SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: su_form,
            material: SingleUseMaterial::Secret(self.key_material),
        })
        .map_err(C12MpKemError::SingleUseWrapper)
    }
}

impl Debug for C12MpEncapsulatedKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpEncapsulatedKey")
            .field("form_descriptor", &self.form_descriptor.name())
            .field("key_material", &self.key_material)
            .finish()
    }
}

impl Display for C12MpEncapsulatedKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "C12MpEncapsulatedKey({}, {})",
            self.form_descriptor.name(),
            self.key_material
        )
    }
}

impl ZeroizeOnDrop for C12MpEncapsulatedKey {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for C12MpEncapsulatedKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        let desc_eq = Choice::from(u8::from(
            self.descriptor == other.descriptor && self.form_descriptor == other.form_descriptor,
        ));
        desc_eq & self.key_material.ct_eq(&other.key_material)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for C12MpEncapsulatedKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for C12MpEncapsulatedKey {}
