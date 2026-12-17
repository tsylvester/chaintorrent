//! Custody-protected `SecretWrapper` and non-consumingly borrow-inspected `SingleUseWrapper` `T_0` packing and
//! unpacking signature types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
};

use crate::discrete_gaussian::GaussianWidth;
use crate::ntt_ring::{RingPolynomial, SignedPolynomial};

use super::interface::{
    Mp12GadgetDescriptor, Mp12PublicParityMatrix, Mp12SingleUseCoinError, Mp12TrapdoorError,
    Mp12TrapdoorSecret,
};
#[cfg(doc)]
use super::interface_ops::IMp12TrapdoorCapability;

/// Parameters slot for [`IMp12TrapdoorCapability::sample_d`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleDParams {
    /// Gadget Gaussian width `σ_G` satisfying `σ_G^2 >= b^2 + 1`.
    pub gadget_width: GaussianWidth,
    /// Spherical target preimage Gaussian width `s` satisfying `Σ'_{1|2}(ζ_k) > 0`.
    pub target_width: GaussianWidth,
}

/// Move-only payload slot for [`IMp12TrapdoorCapability::sample_d`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct SampleDPayload<'a> {
    /// Public HNF parity matrix `A_0 = [I_ν | A'_bar | A_{gad}]`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: &'a Mp12TrapdoorSecret,
    /// Target `ν`-element syndrome `u ∈ R_p^ν`.
    pub syndrome: &'a [RingPolynomial],
    /// Move-only secret-backed single-use sampling coin (`32..=1024` bytes), committed only on emission.
    pub sampling_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::sample_d`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleDSuccessReturn {
    /// Sampled spherical short preimage `a ∈ R^{μ_0}` (`A_0 * a ≡ syndrome mod p`).
    pub preimage: Vec<SignedPolynomial>,
    /// Secret-free consumption receipt for `sampling_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::sample_d`].
pub type SampleDReturn = Result<SampleDSuccessReturn, Mp12SingleUseCoinError>;

/// Parameters slot for [`IMp12TrapdoorCapability::sample_d_extended`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SampleDExtendedParams {
    /// Gadget Gaussian width `σ_G` satisfying `σ_G^2 >= b^2 + 1`.
    pub gadget_width: GaussianWidth,
    /// Spherical target preimage Gaussian width `s` satisfying `Σ'_{1|2}(ζ_k) > 0`.
    pub target_width: GaussianWidth,
}

/// Move-only payload slot for [`IMp12TrapdoorCapability::sample_d_extended`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct SampleDExtendedPayload<'a> {
    /// Public HNF parity matrix `A_0 ∈ R_p^{ν × μ_0}`.
    pub parity_matrix: &'a Mp12PublicParityMatrix,
    /// Secret trapdoor `T_0` (`R_0 ∈ R^{(2ν) × w}`).
    pub trapdoor: &'a Mp12TrapdoorSecret,
    /// Two `ν`-element public hint columns `A_1 ∈ R_p^{ν × 2}` forming `A = [A_0 | A_1]`.
    pub a1_columns: &'a [Vec<RingPolynomial>],
    /// Target `ν`-element syndrome `u ∈ R_p^ν`.
    pub syndrome: &'a [RingPolynomial],
    /// Move-only secret-backed single-use sampling coin (`32..=1024` bytes), committed only on emission.
    pub sampling_coin: SingleUseWrapper,
    /// Non-empty caller domain-separation tag (`1..=256` bytes).
    pub domain_tag: &'a [u8],
    /// Public transcript context (`0..=65_536` bytes).
    pub transcript_context: &'a [u8],
}

/// Success return value of [`IMp12TrapdoorCapability::sample_d_extended`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleDExtendedSuccessReturn {
    /// Sampled spherical extended preimage `(a, p_{h, 0}, p_{h, 1}) ∈ R^{μ_0 + 2}` (`A * extended_preimage ≡ syndrome mod p`).
    pub extended_preimage: Vec<SignedPolynomial>,
    /// Secret-free consumption receipt for `sampling_coin` under `SingleUseCommitMode::OutputEmission`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::sample_d_extended`].
pub type SampleDExtendedReturn = Result<SampleDExtendedSuccessReturn, Mp12SingleUseCoinError>;

/// Fieldless control parameters slot for [`IMp12TrapdoorCapability::pack_trapdoor_secret`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PackTrapdoorSecretParams;

/// Borrowed payload slot for [`IMp12TrapdoorCapability::pack_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackTrapdoorSecretPayload<'a> {
    /// Validated secret trapdoor `T_0` to pack under `SecretFormDescriptor::IssuanceSecret`.
    pub trapdoor: &'a Mp12TrapdoorSecret,
}

/// Success return value of [`IMp12TrapdoorCapability::pack_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct PackTrapdoorSecretSuccessReturn {
    /// Custody-protected `IssuanceSecret` [`SecretWrapper`] holding `PACKED_TRAPDOOR_MAGIC` header and `R_0` rows.
    pub secret_wrapper: SecretWrapper,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::pack_trapdoor_secret`].
pub type PackTrapdoorSecretReturn = Result<PackTrapdoorSecretSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::unpack_trapdoor_secret`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackTrapdoorSecretParams {
    /// Expected `[MP12]` gadget and ring dimension descriptor matched against the packed header.
    pub expected_descriptor: Mp12GadgetDescriptor,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::unpack_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct UnpackTrapdoorSecretPayload<'a> {
    /// Borrowed `IssuanceSecret` [`SecretWrapper`] decoded in place.
    pub secret_wrapper: &'a SecretWrapper,
}

/// Success return value of [`IMp12TrapdoorCapability::unpack_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct UnpackTrapdoorSecretSuccessReturn {
    /// Unpacked zeroize-on-drop [`Mp12TrapdoorSecret`] (`T_0`).
    pub trapdoor: Mp12TrapdoorSecret,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::unpack_trapdoor_secret`].
pub type UnpackTrapdoorSecretReturn = Result<UnpackTrapdoorSecretSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::pack_single_use_trapdoor_secret`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PackSingleUseTrapdoorSecretParams {
    /// Identity scope (`Unscoped`, `AssetScope`, or `EntitlementScope`) assigned to the emitted [`SingleUseWrapper`].
    pub scope: SingleUseScope,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::pack_single_use_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct PackSingleUseTrapdoorSecretPayload<'a> {
    /// Validated secret trapdoor `T_0` to pack into move-only single-use custody.
    pub trapdoor: &'a Mp12TrapdoorSecret,
}

/// Success return value of [`IMp12TrapdoorCapability::pack_single_use_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct PackSingleUseTrapdoorSecretSuccessReturn {
    /// Move-only [`SingleUseWrapper`] carrying the packed `IssuanceSecret` `T_0` payload.
    pub single_use_wrapper: SingleUseWrapper,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::pack_single_use_trapdoor_secret`].
pub type PackSingleUseTrapdoorSecretReturn =
    Result<PackSingleUseTrapdoorSecretSuccessReturn, Mp12TrapdoorError>;

/// Parameters slot for [`IMp12TrapdoorCapability::inspect_single_use_trapdoor_secret`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectSingleUseTrapdoorSecretParams {
    /// Expected `[MP12]` gadget and ring dimension descriptor matched against the packed header.
    pub expected_descriptor: Mp12GadgetDescriptor,
    /// Accepted secret-backed `IssuanceSecret` [`SingleUseFormDescriptor`] verified by `inspect_for_receipt`.
    pub accepted_form: SingleUseFormDescriptor,
}

/// Borrowed payload slot for [`IMp12TrapdoorCapability::inspect_single_use_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Copy, Debug)]
pub struct InspectSingleUseTrapdoorSecretPayload<'a> {
    /// Shared reference to an unconsumed [`SingleUseWrapper`] inspected non-consumingly in place.
    pub single_use_wrapper: &'a SingleUseWrapper,
}

/// Success return value of [`IMp12TrapdoorCapability::inspect_single_use_trapdoor_secret`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Clone, Debug)]
pub struct InspectSingleUseTrapdoorSecretSuccessReturn {
    /// Decoded zeroize-on-drop [`Mp12TrapdoorSecret`] (`T_0`), leaving `single_use_wrapper` unconsumed.
    pub trapdoor: Mp12TrapdoorSecret,
}

/// Two-arm return type for [`IMp12TrapdoorCapability::inspect_single_use_trapdoor_secret`].
pub type InspectSingleUseTrapdoorSecretReturn =
    Result<InspectSingleUseTrapdoorSecretSuccessReturn, Mp12TrapdoorError>;
