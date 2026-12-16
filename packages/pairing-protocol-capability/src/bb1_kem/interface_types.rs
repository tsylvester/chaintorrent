//! Owned algebraic, borrowed-reference, and paired material/product output types for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseCommitReceipt;
use pairing_capability::pairing_trait::PairingCurveIdentifier;
use protocol_products::capsule_and_key_forms::{CapsuleProduct, EncapsulatedKeyProduct};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProduct, IdentityScope, ReissueWitnessProduct,
    SingleUseCredentialProduct,
};

/// Public generator derivation or precomputed point input payload for [`super::IBb1KemCapability::setup`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum Bb1PublicGeneratorsPayload<'a> {
    /// Derives `u0 = g1^{c_0}` and `u1 = g1^{c_1}` from `{32, 64}`-byte nonzero secret coins and scrubs `c_0, c_1`.
    FromSecretCoins {
        /// Secret coin generating `u0` (`Bb1CoinRole::GeneratorU0`).
        u0_coin: &'a SecretWrapper,
        /// Secret coin generating `u1` (`Bb1CoinRole::GeneratorU1`).
        u1_coin: &'a SecretWrapper,
    },
    /// Decodes precomputed non-identity prime-subgroup `G1` generators `u0` and `u1` from EVM precompile wire bytes.
    PrecomputedPoints {
        /// Canonical EVM precompile wire encoding of non-identity `u0` in `G1`.
        u0_evm_bytes: &'a [u8],
        /// Canonical EVM precompile wire encoding of non-identity `u1` in `G1`.
        u1_evm_bytes: &'a [u8],
    },
}

/// Validated prime-subgroup Boneh–Boyen public parameter-set elements decoded by [`super::IBb1KemCapability::decode_parameter_set`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1DecodedParameterSet<G1, G2> {
    /// Suite [`CredentialForm`] declared by the parameter set.
    pub credential_form: CredentialForm,
    /// Asset or entitlement [`IdentityScope`] declared by the parameter set.
    pub identity_scope: IdentityScope,
    /// Admitted pairing curve (`BN254` or `BLS12-381`).
    pub curve: PairingCurveIdentifier,
    /// Canonical prime-order `G1` generator `g1`.
    pub g1: G1,
    /// Non-identity prime-subgroup `G1` public generator `u0`.
    pub u0: G1,
    /// Non-identity prime-subgroup `G1` public generator `u1`.
    pub u1: G1,
    /// Canonical prime-order `G2` generator `g2`.
    pub g2: G2,
    /// Non-identity prime-subgroup `G2` issuer verification key `hpub = g2^alpha`.
    pub hpub: G2,
}

/// Setup output pairing validated Boneh–Boyen public generators and EVM wire encodings with `CustodyProtected` `master_scalar_alpha`.
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1SetupSuccessReturn<G1, G2> {
    /// Suite [`CredentialForm`] for which setup executed.
    pub credential_form: CredentialForm,
    /// Projected [`IdentityScope`] of `credential_form`.
    pub identity_scope: IdentityScope,
    /// Pairing curve of the capability instance.
    pub curve: PairingCurveIdentifier,
    /// Canonical prime-order `G1` generator `g1`.
    pub g1: G1,
    /// Non-identity prime-subgroup `G1` public generator `u0`.
    pub u0: G1,
    /// Non-identity prime-subgroup `G1` public generator `u1`.
    pub u1: G1,
    /// Canonical prime-order `G2` generator `g2`.
    pub g2: G2,
    /// Non-identity prime-subgroup `G2` issuer public verification key `hpub = g2^alpha`.
    pub hpub: G2,
    /// Canonical EVM precompile wire encoding of `g1`.
    pub g1_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `u0`.
    pub u0_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `u1`.
    pub u1_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `g2`.
    pub g2_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `hpub`.
    pub hpub_evm_bytes: Vec<u8>,
    /// Canonical `32`-byte master scalar `alpha` wrapped under `SecretFormDescriptor::IssuanceSecret` (`CustodyProtected`).
    pub master_scalar_alpha: SecretWrapper,
}

/// Borrowed asset-scoped or entitlement-scoped identity components supplied to [`super::IBb1KemCapability::bind_identity`].
///
/// # Examples
///
/// ```
/// // Covers: CD-08, BRANCH-IDENTITY-TARGET-SCOPE-PROJECTION
/// // Contract: Bb1IdentityTarget::target_scope projects Asset to IdentityScope::Asset and Entitlement to IdentityScope::Entitlement.
/// // Arrange: one Asset target and one Entitlement target over non-empty byte slices.
/// // Act: query target_scope() on both targets.
/// // Assert: Asset returns IdentityScope::Asset and Entitlement returns IdentityScope::Entitlement.
/// use pairing_protocol_capability::bb1_kem::Bb1IdentityTarget;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let asset_target = Bb1IdentityTarget::Asset {
///     asset_id_bytes: b"asset-01",
/// };
/// let entitlement_target = Bb1IdentityTarget::Entitlement {
///     asset_id_bytes: b"asset-01",
///     entitlement_id_bytes: b"entitlement-01",
/// };
///
/// // Act
/// let asset_scope = asset_target.target_scope();
/// let entitlement_scope = entitlement_target.target_scope();
///
/// // Assert
/// assert_eq!(asset_scope, IdentityScope::Asset);
/// assert_eq!(entitlement_scope, IdentityScope::Entitlement);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bb1IdentityTarget<'a> {
    /// Asset-scoped identity target (`IdentityScope::Asset`).
    Asset {
        /// Non-empty asset identity slice (`1..=512` B).
        asset_id_bytes: &'a [u8],
    },
    /// Entitlement-scoped identity target (`IdentityScope::Entitlement`).
    Entitlement {
        /// Non-empty asset identity slice (`1..=512` B).
        asset_id_bytes: &'a [u8],
        /// Non-empty entitlement identity slice (`1..=512` B).
        entitlement_id_bytes: &'a [u8],
    },
}

/// Domain-separated Boneh–Boyen identity scalar `I` and non-identity prime-subgroup target point `F_I = u0 · u1^I`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1BoundIdentity<S, G1> {
    /// Suite [`CredentialForm`] of the parameter set against which `F_I` was bound.
    pub credential_form: CredentialForm,
    /// [`IdentityScope`] of the bound identity target.
    pub identity_scope: IdentityScope,
    /// Pairing curve on which `identity_scalar_i` and `target_point_f_i` reside.
    pub curve: PairingCurveIdentifier,
    /// Domain-hashed canonical scalar `I` in `Fr`.
    pub identity_scalar_i: S,
    /// Non-identity prime-subgroup `G1` target point `F_I = u0 · u1^I`.
    pub target_point_f_i: G1,
    /// Canonical EVM precompile wire encoding of `target_point_f_i`.
    pub target_point_f_i_evm_bytes: Vec<u8>,
}

/// Borrowed credential input accepted by [`super::IBb1KemCapability::check_credential`], [`super::IBb1KemCapability::decapsulate_material`], and [`super::IBb1KemCapability::decapsulate`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum Bb1CredentialRef<'a> {
    /// Borrowed multi-use [`CredentialProduct`].
    MultiUse(&'a CredentialProduct),
    /// Borrowed move-only [`SingleUseCredentialProduct`] inspected without consuming single-use custody.
    SingleUse(&'a SingleUseCredentialProduct),
    /// Borrowed EVM-encoded secret credential points `(A, B)` under `SecretFormDescriptor::DecryptedCredential`.
    RawPoints {
        /// Secret EVM-encoded `G1` credential point `A`.
        point_a_g1: &'a SecretWrapper,
        /// Secret EVM-encoded `G2` credential point `B`.
        point_b_g2: &'a SecretWrapper,
    },
}

/// Borrowed capsule input accepted by [`super::IBb1KemCapability::check_capsule`], [`super::IBb1KemCapability::decapsulate_material`], and [`super::IBb1KemCapability::decapsulate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bb1CapsuleRef<'a> {
    /// Borrowed ABI-framed public [`CapsuleProduct`].
    Product(&'a CapsuleProduct),
    /// Borrowed compressed wire bytes `U || V || W` (`128` B on `BN254`; `192` B on `BLS12-381`).
    CompressedBytes(&'a [u8]),
}

/// Raw pairing credential points and mint witness material emitted by [`super::IBb1KemCapability::issue_material`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1IssuedMaterial {
    /// Secret EVM-encoded `G1` credential point `A = g1^alpha · F_I^r` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_a_g1: SecretWrapper,
    /// Secret EVM-encoded `G2` credential point `B = g2^r` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_b_g2: SecretWrapper,
    /// Canonical `32`-byte master scalar `alpha` witness (`SecretFormDescriptor::ProtocolWitness`).
    pub master_scalar_alpha_witness: SecretWrapper,
    /// Canonical `32`-byte issuance scalar `r` witness (`SecretFormDescriptor::ProtocolWitness`).
    pub issuance_scalar_r_witness: SecretWrapper,
}

/// Move-only standalone issuance output emitted by [`super::IBb1KemCapability::issue`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1IssueSuccessReturn {
    /// Move-only single-use Boneh–Boyen credential product.
    pub credential: SingleUseCredentialProduct,
    /// Move-only single-use mint issuance witness product (`WitnessOrigin::MintIssuance`).
    pub reissue_witness: ReissueWitnessProduct,
    /// Secret-free consumption receipt for the committed `IssuanceSecretProduct`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Raw rerandomized pairing credential points and transfer witness material emitted by [`super::IBb1KemCapability::reissue_material`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1ReissuedMaterial {
    /// Secret EVM-encoded rerandomized `G1` credential point `A' = A · F_I^s` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_a_g1: SecretWrapper,
    /// Secret EVM-encoded rerandomized `G2` credential point `B' = B · g2^s` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_b_g2: SecretWrapper,
    /// Canonical `32`-byte rerandomization scalar `s` witness (`SecretFormDescriptor::ProtocolWitness`).
    pub rerandomization_scalar_s_witness: SecretWrapper,
}

/// Move-only standalone reissuance output emitted by [`super::IBb1KemCapability::reissue`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1ReissueSuccessReturn {
    /// Move-only single-use rerandomized Boneh–Boyen credential product.
    pub credential: SingleUseCredentialProduct,
    /// Move-only single-use transfer reissue witness product (`WitnessOrigin::TransferReissue`).
    pub reissue_witness: ReissueWitnessProduct,
    /// Secret-free consumption receipt for the committed input `SingleUseCredentialProduct`.
    pub commit_receipt: SingleUseCommitReceipt,
}

/// Boolean Boneh–Boyen credential pairing-equation verdict returned by [`super::IBb1KemCapability::check_credential`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1CheckCredentialSuccessReturn {
    /// `true` iff `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT`.
    pub is_valid: bool,
}

/// Raw capsule wire encodings and target-group `GT` key material emitted by [`super::IBb1KemCapability::encapsulate_material`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1EncapsulatedMaterial {
    /// Canonical EVM precompile wire encoding of `U = g2^t` in `G2`.
    pub point_u_g2_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `V = u0^t` in `G1`.
    pub point_v_g1_evm_bytes: Vec<u8>,
    /// Canonical EVM precompile wire encoding of `W = u1^t` in `G1`.
    pub point_w_g1_evm_bytes: Vec<u8>,
    /// Compressed wire concatenation `U || V || W` (`128` B on `BN254`; `192` B on `BLS12-381`).
    pub compressed_capsule_bytes: Vec<u8>,
    /// Exact `(p^12 - 1) / r` target-group `K = e(g1^t, hpub)` bytes under `SecretFormDescriptor::DerivedKeyMaterial`.
    pub gt_key_material: SecretWrapper,
}

/// Standalone capsule and encapsulated-key product output emitted by [`super::IBb1KemCapability::encapsulate`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1EncapsulateSuccessReturn {
    /// Public ABI-framed Boneh–Boyen [`CapsuleProduct`].
    pub capsule: CapsuleProduct,
    /// Secret-wrapped Boneh–Boyen target-group [`EncapsulatedKeyProduct`].
    pub encapsulated_key: EncapsulatedKeyProduct,
    /// Compressed wire concatenation `U || V || W` (`128` B on `BN254`; `192` B on `BLS12-381`).
    pub compressed_capsule_bytes: Vec<u8>,
}

/// Boolean Boneh–Boyen capsule well-formedness verdict returned by [`super::IBb1KemCapability::check_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsuleSuccessReturn {
    /// `true` iff both `e(V, g2) · e(-u0, U) == 1_GT` and `e(W, g2) · e(-u1, U) == 1_GT` hold independently.
    pub is_valid: bool,
}

/// Raw decapsulated target-group `GT` key material emitted by [`super::IBb1KemCapability::decapsulate_material`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1DecapsulatedMaterial {
    /// Exact `(p^12 - 1) / r` target-group `K = e(A, U) · e(-D_I, B)` bytes under `SecretFormDescriptor::DerivedKeyMaterial`.
    pub gt_key_material: SecretWrapper,
}

/// Standalone decapsulated key product output emitted by [`super::IBb1KemCapability::decapsulate`].
#[derive(Clone, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1DecapsulateSuccessReturn {
    /// Secret-wrapped Boneh–Boyen target-group [`EncapsulatedKeyProduct`].
    pub encapsulated_key: EncapsulatedKeyProduct,
}
