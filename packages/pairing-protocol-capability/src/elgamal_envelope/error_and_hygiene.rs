//! Secret-free `Display` and `std::error::Error` for [`ElGamalEnvelopeError`], secret-redacting `Debug`, `Drop` zeroization, and `test-support` `ConstantTimeEq` / `PartialEq` / `Eq`.

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::interface::ElGamalCredentialSource;
#[cfg(any(test, feature = "test-support"))]
use super::interface_capability::{ProveSchnorrPopPayload, UnwrapEnvelopeMaterialPayload};
use super::interface_error::ElGamalEnvelopeError;
use super::interface_material::{
    ElGamalClassicalUnwrapOutput, ElGamalClassicalWrapOutput, ElGamalCredentialMaterial,
    ElGamalDerivedKeypair, ElGamalSecretKeyMaterial, ElGamalWrapCoinsMaterial,
    ElGamalWrappedMaterialOutput,
};

impl Display for ElGamalEnvelopeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretWrapper(inner) => write!(f, "secret wrapper error: {inner}"),
            Self::SingleUseWrapper(inner) => write!(f, "single-use wrapper error: {inner}"),
            Self::CredentialForms(inner) => write!(f, "credential forms error: {inner}"),
            Self::EnvelopeForms(inner) => write!(f, "envelope forms error: {inner}"),
            Self::PairingCapability(inner) => write!(f, "pairing capability error: {inner}"),
            Self::ScalarHash(inner) => write!(f, "scalar hash error: {inner}"),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier '{unrecognized_name}' in elgamal_envelope domain {}",
                domain.name()
            ),
            Self::ScalarHashAlgorithmMismatch {
                expected_algorithm,
                actual_algorithm,
            } => write!(
                f,
                "scalar-hash algorithm {} does not match expected {}",
                actual_algorithm.name(),
                expected_algorithm.name()
            ),
            Self::ScalarModulusDisagreesWithCurve { curve, modulus_id } => write!(
                f,
                "scalar-field modulus {} disagrees with pairing curve {}",
                modulus_id.name(),
                curve.name()
            ),
            Self::NonPairingEnvelopeAlgebra { envelope_algebra } => write!(
                f,
                "envelope algebra {} does not use bilinear pairing algebra",
                envelope_algebra.name()
            ),
            Self::EnvelopeAlgebraIncompatibleWithCurve {
                curve,
                envelope_algebra,
            } => write!(
                f,
                "envelope algebra {} is incompatible with pairing curve {}",
                envelope_algebra.name(),
                curve.name()
            ),
            Self::CurveDisagreement {
                expected_curve,
                actual_curve,
            } => write!(
                f,
                "material curve {} disagrees with suite curve {}",
                actual_curve.name(),
                expected_curve.name()
            ),
            Self::EnvelopeAlgebraDisagreement {
                expected_algebra,
                actual_algebra,
            } => write!(
                f,
                "envelope algebra {} disagrees with expected {}",
                actual_algebra.name(),
                expected_algebra.name()
            ),
            Self::NonPairingCredentialForm { credential_form } => write!(
                f,
                "credential form {} does not use bilinear pairing algebra",
                credential_form.name()
            ),
            Self::CredentialFormIncompatibleWithAlgebra {
                envelope_algebra,
                credential_form,
            } => write!(
                f,
                "credential form {} is incompatible with envelope algebra {}",
                credential_form.name(),
                envelope_algebra.name()
            ),
            Self::CredentialFormDisagreement {
                expected_form,
                actual_form,
            } => write!(
                f,
                "credential form {} disagrees with expected {}",
                actual_form.name(),
                expected_form.name()
            ),
            Self::ClassicalProductOperationRejectsDualAlgebra { envelope_algebra } => write!(
                f,
                "standalone classical product operation refuses dual algebra {}",
                envelope_algebra.name()
            ),
            Self::InconsistentMaterialEncoding => {
                f.write_str("material cached encoding disagrees with canonical algebraic bytes")
            }
            Self::PublicSingleUseSeedRejected { slot, actual_form } => write!(
                f,
                "secret slot {} refuses non-secret public single-use seed form {actual_form}",
                slot.name()
            ),
            Self::SecretSeedFormMismatch {
                slot,
                expected_form,
                actual_form,
            } => write!(
                f,
                "secret slot {} expected seed form {expected_form}, received {actual_form}",
                slot.name()
            ),
            Self::DuplicateRecipientSecretScalars => {
                f.write_str("recipient ElGamal G1 and G2 secret scalars must be distinct")
            }
            Self::DuplicatePopNonceScalars => {
                f.write_str("Schnorr PoP G1 and G2 nonce scalars must be distinct")
            }
            Self::IdentityPublicKeyElement { group } => write!(
                f,
                "recipient ElGamal public-key element in {} must not be identity",
                group.name()
            ),
            Self::IdentityPopCommitmentElement { group } => write!(
                f,
                "Schnorr PoP commitment element in {} must not be identity",
                group.name()
            ),
            Self::ZeroPopContextComponent { field } => write!(
                f,
                "Schnorr PoP registration context field {} must not be all-zero",
                field.name()
            ),
            Self::ZeroPopSignerSchemeId => {
                f.write_str("Schnorr PoP registration context signer_scheme_id must be non-zero")
            }
            Self::PopTranscriptLengthOverflow {
                component_byte_length,
            } => write!(
                f,
                "Schnorr PoP transcript framing overflowed on {component_byte_length}-byte component"
            ),
            Self::SecretKeyPublicKeyMismatch { group } => write!(
                f,
                "recipient secret scalar does not match public-key element in {}",
                group.name()
            ),
            Self::SuiteIdDisagreementBetweenPublicKeyAndPop => f.write_str(
                "EnvelopePublicKeyProduct and PopStatementProduct disagreed in suite_id",
            ),
            Self::PublicKeyDigestDisagreementInPop => {
                f.write_str("Schnorr PoP public_key_digest disagreed with registration context")
            }
            Self::ZeroSchnorrPopResponse { group } => write!(
                f,
                "Schnorr PoP response scalar in {} must be non-zero",
                group.name()
            ),
            Self::SchnorrPopVerificationFailed { group } => write!(
                f,
                "Schnorr PoP verification equation failed in {}",
                group.name()
            ),
            Self::DuplicateWrapCoinScalars => {
                f.write_str("ElGamal wrap coins rho and sigma must be distinct")
            }
            Self::IdentityCredentialElement { group } => write!(
                f,
                "credential group element in {} must not be identity",
                group.name()
            ),
            Self::IdentityEnvelopeCiphertextElement { group } => write!(
                f,
                "ElGamal ciphertext group element in {} must not be identity",
                group.name()
            ),
            Self::IdentityRecoveredCredentialElement { group } => write!(
                f,
                "recovered credential element in {} unmasked to group identity",
                group.name()
            ),
        }
    }
}

impl Error for ElGamalEnvelopeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::SingleUseWrapper(inner) => Some(inner),
            Self::CredentialForms(inner) => Some(inner),
            Self::EnvelopeForms(inner) => Some(inner),
            Self::PairingCapability(inner) => Some(inner),
            Self::ScalarHash(inner) => Some(inner),
            Self::UnknownIdentifierName { .. }
            | Self::ScalarHashAlgorithmMismatch { .. }
            | Self::ScalarModulusDisagreesWithCurve { .. }
            | Self::NonPairingEnvelopeAlgebra { .. }
            | Self::EnvelopeAlgebraIncompatibleWithCurve { .. }
            | Self::CurveDisagreement { .. }
            | Self::EnvelopeAlgebraDisagreement { .. }
            | Self::NonPairingCredentialForm { .. }
            | Self::CredentialFormIncompatibleWithAlgebra { .. }
            | Self::CredentialFormDisagreement { .. }
            | Self::ClassicalProductOperationRejectsDualAlgebra { .. }
            | Self::InconsistentMaterialEncoding
            | Self::PublicSingleUseSeedRejected { .. }
            | Self::SecretSeedFormMismatch { .. }
            | Self::DuplicateRecipientSecretScalars
            | Self::DuplicatePopNonceScalars
            | Self::IdentityPublicKeyElement { .. }
            | Self::IdentityPopCommitmentElement { .. }
            | Self::ZeroPopContextComponent { .. }
            | Self::ZeroPopSignerSchemeId
            | Self::PopTranscriptLengthOverflow { .. }
            | Self::SecretKeyPublicKeyMismatch { .. }
            | Self::SuiteIdDisagreementBetweenPublicKeyAndPop
            | Self::PublicKeyDigestDisagreementInPop
            | Self::ZeroSchnorrPopResponse { .. }
            | Self::SchnorrPopVerificationFailed { .. }
            | Self::DuplicateWrapCoinScalars
            | Self::IdentityCredentialElement { .. }
            | Self::IdentityEnvelopeCiphertextElement { .. }
            | Self::IdentityRecoveredCredentialElement { .. } => None,
        }
    }
}

impl Debug for ElGamalCredentialSource<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credential(product) => f
                .debug_struct("ElGamalCredentialSource::Credential")
                .field("form_descriptor", &product.form_descriptor())
                .finish(),
            Self::SingleUseCredential(product) => f
                .debug_struct("ElGamalCredentialSource::SingleUseCredential")
                .field("form_descriptor", &product.form_descriptor())
                .finish(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for ElGamalCredentialSource<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Credential(l), Self::Credential(r)) => l == r,
            (Self::SingleUseCredential(l), Self::SingleUseCredential(r)) => l == r,
            (Self::Credential(_), Self::SingleUseCredential(_))
            | (Self::SingleUseCredential(_), Self::Credential(_)) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for ElGamalCredentialSource<'_> {}

impl<S: zeroize::Zeroize> Debug for ElGamalSecretKeyMaterial<S> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalSecretKeyMaterial")
            .field("curve", &self.curve)
            .field("envelope_algebra", &self.envelope_algebra)
            .field("scalar_x", &"[REDACTED]")
            .field("scalar_y", &"[REDACTED]")
            .field("scalar_x_secret", &self.scalar_x_secret)
            .field("scalar_y_secret", &self.scalar_y_secret)
            .finish()
    }
}

impl<S: zeroize::Zeroize> Drop for ElGamalSecretKeyMaterial<S> {
    fn drop(&mut self) {
        self.scalar_x.zeroize();
        self.scalar_y.zeroize();
    }
}

impl<S: zeroize::Zeroize, G1: Debug, G2: Debug> Debug for ElGamalDerivedKeypair<S, G1, G2> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalDerivedKeypair")
            .field("public_key", &self.public_key)
            .field("secret_key", &self.secret_key)
            .finish()
    }
}

impl<G1, G2> Debug for ElGamalCredentialMaterial<G1, G2> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalCredentialMaterial")
            .field("curve", &self.curve)
            .field("credential_form", &self.credential_form)
            .field("point_a_g1", &"[REDACTED]")
            .field("point_b_g2", &"[REDACTED]")
            .field("point_a_g1_secret", &self.point_a_g1_secret)
            .field("point_b_g2_secret", &self.point_b_g2_secret)
            .finish()
    }
}

impl<S: zeroize::Zeroize> Debug for ElGamalWrapCoinsMaterial<S> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalWrapCoinsMaterial")
            .field("curve", &self.curve)
            .field("credential_form", &self.credential_form)
            .field("identity_scope", &self.identity_scope)
            .field("coin_rho", &"[REDACTED]")
            .field("coin_sigma", &"[REDACTED]")
            .field("coin_rho_secret", &self.coin_rho_secret)
            .field("coin_sigma_secret", &self.coin_sigma_secret)
            .field("coin_rho_single_use", &self.coin_rho_single_use)
            .field("coin_sigma_single_use", &self.coin_sigma_single_use)
            .finish()
    }
}

impl<S: zeroize::Zeroize> Drop for ElGamalWrapCoinsMaterial<S> {
    fn drop(&mut self) {
        self.coin_rho.zeroize();
        self.coin_sigma.zeroize();
    }
}

impl<S: zeroize::Zeroize, G1: Debug, G2: Debug> Debug for ElGamalWrappedMaterialOutput<S, G1, G2> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalWrappedMaterialOutput")
            .field("ciphertext", &self.ciphertext)
            .field("wrap_coins", &self.wrap_coins)
            .finish()
    }
}

impl<S: zeroize::Zeroize, G1: Debug, G2: Debug> Debug for ElGamalClassicalWrapOutput<S, G1, G2> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalClassicalWrapOutput")
            .field("envelope_product", &self.envelope_product)
            .field("wrap_coins_product", &self.wrap_coins_product)
            .field("ciphertext", &self.ciphertext)
            .field("wrap_coins", &self.wrap_coins)
            .finish()
    }
}

impl<G1, G2> Debug for ElGamalClassicalUnwrapOutput<G1, G2> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElGamalClassicalUnwrapOutput")
            .field("credential_product", &self.credential_product)
            .field("credential", &self.credential)
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> ConstantTimeEq for ElGamalSecretKeyMaterial<S> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.curve.tag().ct_eq(&other.curve.tag())
            & self
                .envelope_algebra
                .wire_code()
                .ct_eq(&other.envelope_algebra.wire_code())
            & self.scalar_x.ct_eq(&other.scalar_x)
            & self.scalar_y.ct_eq(&other.scalar_y)
            & self.scalar_x_secret.ct_eq(&other.scalar_x_secret)
            & self.scalar_y_secret.ct_eq(&other.scalar_y_secret)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> PartialEq for ElGamalSecretKeyMaterial<S> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> Eq for ElGamalSecretKeyMaterial<S> {}

#[cfg(any(test, feature = "test-support"))]
impl<G1: PartialEq, G2: PartialEq> ConstantTimeEq for ElGamalCredentialMaterial<G1, G2> {
    fn ct_eq(&self, other: &Self) -> Choice {
        let curve_eq = self.curve.tag().ct_eq(&other.curve.tag());
        let form_eq = self
            .credential_form
            .wire_code()
            .ct_eq(&other.credential_form.wire_code());
        let g1_eq = Choice::from(u8::from(self.point_a_g1 == other.point_a_g1));
        let g2_eq = Choice::from(u8::from(self.point_b_g2 == other.point_b_g2));
        let a_sec_eq = self.point_a_g1_secret.ct_eq(&other.point_a_g1_secret);
        let b_sec_eq = self.point_b_g2_secret.ct_eq(&other.point_b_g2_secret);
        curve_eq & form_eq & g1_eq & g2_eq & a_sec_eq & b_sec_eq
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<G1: PartialEq, G2: PartialEq> PartialEq for ElGamalCredentialMaterial<G1, G2> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<G1: Eq, G2: Eq> Eq for ElGamalCredentialMaterial<G1, G2> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> ConstantTimeEq for ElGamalWrapCoinsMaterial<S> {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.curve.tag().ct_eq(&other.curve.tag())
            & self
                .credential_form
                .wire_code()
                .ct_eq(&other.credential_form.wire_code())
            & self
                .identity_scope
                .wire_code()
                .ct_eq(&other.identity_scope.wire_code())
            & self.coin_rho.ct_eq(&other.coin_rho)
            & self.coin_sigma.ct_eq(&other.coin_sigma)
            & self.coin_rho_secret.ct_eq(&other.coin_rho_secret)
            & self.coin_sigma_secret.ct_eq(&other.coin_sigma_secret)
            & self.coin_rho_single_use.ct_eq(&other.coin_rho_single_use)
            & self
                .coin_sigma_single_use
                .ct_eq(&other.coin_sigma_single_use)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> PartialEq for ElGamalWrapCoinsMaterial<S> {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq> Eq for ElGamalWrapCoinsMaterial<S> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalDerivedKeypair<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key && self.secret_key == other.secret_key
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq for ElGamalDerivedKeypair<S, G1, G2> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalWrappedMaterialOutput<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.ciphertext == other.ciphertext && self.wrap_coins == other.wrap_coins
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ElGamalWrappedMaterialOutput<S, G1, G2>
{
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ElGamalClassicalWrapOutput<S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.envelope_product == other.envelope_product
            && self.wrap_coins_product == other.wrap_coins_product
            && self.ciphertext == other.ciphertext
            && self.wrap_coins == other.wrap_coins
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ElGamalClassicalWrapOutput<S, G1, G2>
{
}

#[cfg(any(test, feature = "test-support"))]
impl<G1: PartialEq, G2: PartialEq> PartialEq for ElGamalClassicalUnwrapOutput<G1, G2> {
    fn eq(&self, other: &Self) -> bool {
        self.credential_product == other.credential_product && self.credential == other.credential
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<G1: Eq, G2: Eq> Eq for ElGamalClassicalUnwrapOutput<G1, G2> {}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for ProveSchnorrPopPayload<'_, S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
            && self.secret_key == other.secret_key
            && self.pop_context == other.pop_context
            && self.nonce_k1_seed == other.nonce_k1_seed
            && self.nonce_k2_seed == other.nonce_k2_seed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for ProveSchnorrPopPayload<'_, S, G1, G2>
{
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: PartialEq, G2: PartialEq> PartialEq
    for UnwrapEnvelopeMaterialPayload<'_, S, G1, G2>
{
    fn eq(&self, other: &Self) -> bool {
        self.recipient_secret_key == other.recipient_secret_key
            && self.ciphertext == other.ciphertext
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<S: zeroize::Zeroize + ConstantTimeEq, G1: Eq, G2: Eq> Eq
    for UnwrapEnvelopeMaterialPayload<'_, S, G1, G2>
{
}
