//! Named parameter, payload, and two-arm return types and generic [`IBb1KemCapability`] trait for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapper;
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use pairing_capability::pairing_trait::{IPairingCapability, PairingCapabilityDeclaration};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretProduct, ParameterSetFormDescriptor, ParameterSetProduct,
    SingleUseCredentialProduct,
};

use super::interface::{Bb1IssueError, Bb1KemError, Bb1ReissueError, Bb1ReissuePurpose};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CapsuleRef, Bb1CheckCapsuleSuccessReturn, Bb1CheckCredentialSuccessReturn,
    Bb1CredentialRef, Bb1DecapsulateSuccessReturn, Bb1DecapsulatedMaterial, Bb1DecodedParameterSet,
    Bb1EncapsulateSuccessReturn, Bb1EncapsulatedMaterial, Bb1IdentityTarget, Bb1IssueSuccessReturn,
    Bb1IssuedMaterial, Bb1PublicGeneratorsPayload, Bb1ReissueSuccessReturn, Bb1ReissuedMaterial,
    Bb1SetupSuccessReturn,
};

/// Fieldless control parameters for [`IBb1KemCapability::pairing_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DeclarationParams;

/// Fieldless runtime payload for [`IBb1KemCapability::pairing_declaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DeclarationPayload;

/// Fieldless control parameters for [`IBb1KemCapability::hash_algorithm_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1HashAlgorithmParams;

/// Fieldless runtime payload for [`IBb1KemCapability::hash_algorithm_id`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1HashAlgorithmPayload;

/// Control parameters for [`IBb1KemCapability::decode_parameter_set`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DecodeParameterSetParams {
    /// Accepted [`ParameterSetFormDescriptor`] validated ahead of receipt and subgroup point decoding.
    pub accepted_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter-set payload for [`IBb1KemCapability::decode_parameter_set`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DecodeParameterSetPayload<'a> {
    /// Borrowed public [`ParameterSetProduct`] to receipt-decode and subgroup-verify.
    pub parameter_set: &'a ParameterSetProduct,
}

/// Named two-arm outcome for [`IBb1KemCapability::decode_parameter_set`].
pub type Bb1DecodeParameterSetReturn<G1, G2> = Result<Bb1DecodedParameterSet<G1, G2>, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::setup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1SetupParams {
    /// Pairing-bearing [`CredentialForm`] for which setup derives public parameters and `master_scalar_alpha`.
    pub credential_form: CredentialForm,
}

/// Borrowed master coin and public-generator derivation payload for [`IBb1KemCapability::setup`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1SetupPayload<'a> {
    /// Nonzero `{32, 64}`-byte master scalar `alpha` coin (`Bb1CoinRole::MasterScalarAlpha`).
    pub master_scalar_coin: &'a SecretWrapper,
    /// Coin-derived or precomputed `G1` public generators `(u0, u1)`.
    pub public_generators: Bb1PublicGeneratorsPayload<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::setup`].
pub type Bb1SetupReturn<G1, G2> = Result<Bb1SetupSuccessReturn<G1, G2>, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::seal_issuance_secret`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1SealIssuanceSecretParams {
    /// Standalone `BonehBoyen*` [`ParameterSetFormDescriptor`] governing the sealed [`IssuanceSecretProduct`].
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set and master scalar payload for [`IBb1KemCapability::seal_issuance_secret`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1SealIssuanceSecretPayload<'a> {
    /// Borrowed standalone [`ParameterSetProduct`] whose `hpub` and `parameter_set_digest` bind `master_scalar_alpha`.
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed `32`-byte `SecretFormDescriptor::IssuanceSecret` wrapper holding `alpha`.
    pub master_scalar_alpha: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::seal_issuance_secret`].
pub type Bb1SealIssuanceSecretReturn = Result<IssuanceSecretProduct, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::bind_identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1BindIdentityParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] whose `(u0, u1)` and [`protocol_products::credential_forms::IdentityScope`] bind `target`.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set and identity target payload for [`IBb1KemCapability::bind_identity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1BindIdentityPayload<'a> {
    /// Borrowed [`ParameterSetProduct`] supplying `(u0, u1)`.
    pub parameter_set: &'a ParameterSetProduct,
    /// Asset-scoped or entitlement-scoped identity component slices.
    pub target: Bb1IdentityTarget<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::bind_identity`].
pub type Bb1BindIdentityReturn<S, G1> = Result<Bb1BoundIdentity<S, G1>, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::issue_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1IssueMaterialParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] governing issuance material generation.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set, bound identity, master scalar, and randomization coin payload for [`IBb1KemCapability::issue_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1IssueMaterialPayload<'a, S, G1> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Borrowed `32`-byte `SecretFormDescriptor::IssuanceSecret` master scalar `alpha`.
    pub master_scalar_alpha: &'a SecretWrapper,
    /// Borrowed nonzero `{32, 64}`-byte per-issuance coin `r` (`Bb1CoinRole::IssuanceScalarR`).
    pub issuance_coin_r: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::issue_material`].
pub type Bb1IssueMaterialReturn = Result<Bb1IssuedMaterial, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::issue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1IssueParams {
    /// Standalone `BonehBoyen*` [`ParameterSetFormDescriptor`] governing credential and mint witness emission.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Move-only single-use `issuance_secret` and borrowed issuance inputs for [`IBb1KemCapability::issue`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1IssuePayload<'a, S, G1> {
    /// Borrowed standalone [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Move-only single-use [`IssuanceSecretProduct`] committed under `OutputEmission` only after all checks succeed.
    pub issuance_secret: IssuanceSecretProduct,
    /// Borrowed nonzero `{32, 64}`-byte per-issuance coin `r` (`Bb1CoinRole::IssuanceScalarR`).
    pub issuance_coin_r: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::issue`].
pub type Bb1IssueReturn = Result<Bb1IssueSuccessReturn, Bb1IssueError>;

/// Control parameters for [`IBb1KemCapability::reissue_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1ReissueMaterialParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] governing reissuance material generation.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Reissuance purpose (`SaleTransfer` or `CD-08`-gated `HolderAssistedGrant`).
    pub purpose: Bb1ReissuePurpose,
}

/// Borrowed parameter set, bound identity, credential points, and rerandomization coin payload for [`IBb1KemCapability::reissue_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1ReissueMaterialPayload<'a, S, G1> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Borrowed EVM-encoded `G1` credential point `A` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_a_g1: &'a SecretWrapper,
    /// Borrowed EVM-encoded `G2` credential point `B` (`SecretFormDescriptor::DecryptedCredential`).
    pub point_b_g2: &'a SecretWrapper,
    /// Borrowed nonzero `{32, 64}`-byte rerandomization coin `s` (`Bb1CoinRole::RerandomizationScalarS`).
    pub rerandomization_coin_s: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::reissue_material`].
pub type Bb1ReissueMaterialReturn = Result<Bb1ReissuedMaterial, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::reissue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1ReissueParams {
    /// Standalone `BonehBoyen*` [`ParameterSetFormDescriptor`] governing credential reissuance.
    pub parameter_set_form: ParameterSetFormDescriptor,
    /// Reissuance purpose (`SaleTransfer` or `CD-08`-gated `HolderAssistedGrant`).
    pub purpose: Bb1ReissuePurpose,
}

/// Move-only single-use `credential` and borrowed reissuance inputs for [`IBb1KemCapability::reissue`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1ReissuePayload<'a, S, G1> {
    /// Borrowed standalone [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Move-only single-use [`SingleUseCredentialProduct`] committed only after all checks succeed.
    pub credential: SingleUseCredentialProduct,
    /// Borrowed nonzero `{32, 64}`-byte rerandomization coin `s` (`Bb1CoinRole::RerandomizationScalarS`).
    pub rerandomization_coin_s: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::reissue`].
pub type Bb1ReissueReturn = Result<Bb1ReissueSuccessReturn, Bb1ReissueError>;

/// Control parameters for [`IBb1KemCapability::check_credential`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1CheckCredentialParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] against which `credential` is verified.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set, bound identity, and credential payload for [`IBb1KemCapability::check_credential`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1CheckCredentialPayload<'a, S, G1> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Borrowed multi-use, single-use, or raw-point credential handle.
    pub credential: Bb1CredentialRef<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::check_credential`].
pub type Bb1CheckCredentialReturn = Result<Bb1CheckCredentialSuccessReturn, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::encapsulate_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulateMaterialParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] governing capsule and target-group key generation.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set and encapsulation coin payload for [`IBb1KemCapability::encapsulate_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1EncapsulateMaterialPayload<'a> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed nonzero `{32, 64}`-byte encapsulation coin `t` (`Bb1CoinRole::EncapsulationScalarT`).
    pub encapsulation_coin_t: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::encapsulate_material`].
pub type Bb1EncapsulateMaterialReturn = Result<Bb1EncapsulatedMaterial, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::encapsulate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1EncapsulateParams {
    /// Standalone `BonehBoyen*` [`ParameterSetFormDescriptor`] governing capsule and encapsulated-key product emission.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set and encapsulation coin payload for [`IBb1KemCapability::encapsulate`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1EncapsulatePayload<'a> {
    /// Borrowed standalone [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed nonzero `{32, 64}`-byte encapsulation coin `t` (`Bb1CoinRole::EncapsulationScalarT`).
    pub encapsulation_coin_t: &'a SecretWrapper,
}

/// Named two-arm outcome for [`IBb1KemCapability::encapsulate`].
pub type Bb1EncapsulateReturn = Result<Bb1EncapsulateSuccessReturn, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::check_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsuleParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] against which `capsule` is verified.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set and capsule payload for [`IBb1KemCapability::check_capsule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1CheckCapsulePayload<'a> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`protocol_products::capsule_and_key_forms::CapsuleProduct`] or compressed `U || V || W` byte slice.
    pub capsule: Bb1CapsuleRef<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::check_capsule`].
pub type Bb1CheckCapsuleReturn = Result<Bb1CheckCapsuleSuccessReturn, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::decapsulate_material`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulateMaterialParams {
    /// Pairing-bearing [`ParameterSetFormDescriptor`] governing capsule decapsulation.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set, bound identity, credential, and capsule payload for [`IBb1KemCapability::decapsulate_material`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1DecapsulateMaterialPayload<'a, S, G1> {
    /// Borrowed [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding scalar `I` and target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Borrowed multi-use, single-use, or raw-point credential handle.
    pub credential: Bb1CredentialRef<'a>,
    /// Borrowed [`protocol_products::capsule_and_key_forms::CapsuleProduct`] or compressed `U || V || W` byte slice.
    pub capsule: Bb1CapsuleRef<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::decapsulate_material`].
pub type Bb1DecapsulateMaterialReturn = Result<Bb1DecapsulatedMaterial, Bb1KemError>;

/// Control parameters for [`IBb1KemCapability::decapsulate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1DecapsulateParams {
    /// Standalone `BonehBoyen*` [`ParameterSetFormDescriptor`] governing encapsulated-key product decapsulation.
    pub parameter_set_form: ParameterSetFormDescriptor,
}

/// Borrowed parameter set, bound identity, credential, and capsule payload for [`IBb1KemCapability::decapsulate`].
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct Bb1DecapsulatePayload<'a, S, G1> {
    /// Borrowed standalone [`ParameterSetProduct`].
    pub parameter_set: &'a ParameterSetProduct,
    /// Borrowed [`Bb1BoundIdentity`] binding scalar `I` and target point `F_I`.
    pub bound_identity: &'a Bb1BoundIdentity<S, G1>,
    /// Borrowed multi-use, single-use, or raw-point credential handle.
    pub credential: Bb1CredentialRef<'a>,
    /// Borrowed [`protocol_products::capsule_and_key_forms::CapsuleProduct`] or compressed `U || V || W` byte slice.
    pub capsule: Bb1CapsuleRef<'a>,
}

/// Named two-arm outcome for [`IBb1KemCapability::decapsulate`].
pub type Bb1DecapsulateReturn = Result<Bb1DecapsulateSuccessReturn, Bb1KemError>;

/// Generic depth-one Boneh–Boyen credential KEM algebraic capability trait.
pub trait IBb1KemCapability: Send + Sync + 'static {
    /// Underlying prime-order Type-3 bilinear pairing capability.
    type Pairing: IPairingCapability;

    /// Returns the validated [`PairingCapabilityDeclaration`] bound to this capability instance.
    fn pairing_declaration(
        &self,
        params: Bb1DeclarationParams,
        payload: Bb1DeclarationPayload,
    ) -> PairingCapabilityDeclaration;

    /// Returns the validated [`HashToScalarAlgorithmId`] bound to this capability instance.
    fn hash_algorithm_id(
        &self,
        params: Bb1HashAlgorithmParams,
        payload: Bb1HashAlgorithmPayload,
    ) -> HashToScalarAlgorithmId;

    /// Receipt-decodes `payload.parameter_set` and verifies canonical generators and non-identity prime-subgroup public points.
    fn decode_parameter_set(
        &self,
        params: Bb1DecodeParameterSetParams,
        payload: Bb1DecodeParameterSetPayload<'_>,
    ) -> Bb1DecodeParameterSetReturn<
        <Self::Pairing as IPairingCapability>::G1Element,
        <Self::Pairing as IPairingCapability>::G2Element,
    >;

    /// Generates Boneh–Boyen public parameters `(g1, u0, u1, g2, hpub)` and `CustodyProtected` `master_scalar_alpha`.
    fn setup(
        &self,
        params: Bb1SetupParams,
        payload: Bb1SetupPayload<'_>,
    ) -> Bb1SetupReturn<
        <Self::Pairing as IPairingCapability>::G1Element,
        <Self::Pairing as IPairingCapability>::G2Element,
    >;

    /// Verifies `g2^alpha == hpub` against a standalone `BonehBoyen*` parameter set and seals move-only [`IssuanceSecretProduct`].
    fn seal_issuance_secret(
        &self,
        params: Bb1SealIssuanceSecretParams,
        payload: Bb1SealIssuanceSecretPayload<'_>,
    ) -> Bb1SealIssuanceSecretReturn;

    /// Domain-hashes `payload.target` into scalar `I` and computes non-identity prime-subgroup target point `F_I = u0 · u1^I`.
    fn bind_identity(
        &self,
        params: Bb1BindIdentityParams,
        payload: Bb1BindIdentityPayload<'_>,
    ) -> Bb1BindIdentityReturn<
        <Self::Pairing as IPairingCapability>::Scalar,
        <Self::Pairing as IPairingCapability>::G1Element,
    >;

    /// Issues raw pairing credential points `(A, B) = (g1^alpha · F_I^r, g2^r)` and mint scalar witnesses.
    fn issue_material(
        &self,
        params: Bb1IssueMaterialParams,
        payload: Bb1IssueMaterialPayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1IssueMaterialReturn;

    /// Issues a standalone move-only [`SingleUseCredentialProduct`] and mint [`protocol_products::credential_forms::ReissueWitnessProduct`], recovering `issuance_secret` unconsumed on any pre-commit refusal.
    fn issue(
        &self,
        params: Bb1IssueParams,
        payload: Bb1IssuePayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1IssueReturn;

    /// Verifies input `(A, B)` for `F_I` and rerandomizes into `(A', B') = (A · F_I^s, B · g2^s)` with `CD-08` grant scope enforcement.
    fn reissue_material(
        &self,
        params: Bb1ReissueMaterialParams,
        payload: Bb1ReissueMaterialPayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1ReissueMaterialReturn;

    /// Reissues a standalone move-only [`SingleUseCredentialProduct`] and transfer [`protocol_products::credential_forms::ReissueWitnessProduct`], recovering `credential` unconsumed on any pre-commit refusal.
    fn reissue(
        &self,
        params: Bb1ReissueParams,
        payload: Bb1ReissuePayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1ReissueReturn;

    /// Verifies non-identity prime-subgroup membership and `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT` without consuming single-use custody.
    fn check_credential(
        &self,
        params: Bb1CheckCredentialParams,
        payload: Bb1CheckCredentialPayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1CheckCredentialReturn;

    /// Encapsulates capsule points `(U, V, W) = (g2^t, u0^t, u1^t)` in EVM and compressed wire formats and target-group key `K = e(g1^t, hpub)`.
    fn encapsulate_material(
        &self,
        params: Bb1EncapsulateMaterialParams,
        payload: Bb1EncapsulateMaterialPayload<'_>,
    ) -> Bb1EncapsulateMaterialReturn;

    /// Encapsulates standalone [`protocol_products::capsule_and_key_forms::CapsuleProduct`] and [`protocol_products::capsule_and_key_forms::EncapsulatedKeyProduct`] alongside compressed `U || V || W` wire bytes.
    fn encapsulate(
        &self,
        params: Bb1EncapsulateParams,
        payload: Bb1EncapsulatePayload<'_>,
    ) -> Bb1EncapsulateReturn;

    /// Verifies non-identity prime-subgroup membership and independent `e(V, g2) · e(-u0, U) == 1_GT` and `e(W, g2) · e(-u1, U) == 1_GT` checks.
    fn check_capsule(
        &self,
        params: Bb1CheckCapsuleParams,
        payload: Bb1CheckCapsulePayload<'_>,
    ) -> Bb1CheckCapsuleReturn;

    /// Enforces pre-decapsulation capsule and credential validity and computes `K = e(A, U) · e(-(V · W^I), B)` into `SecretWrapper` custody.
    fn decapsulate_material(
        &self,
        params: Bb1DecapsulateMaterialParams,
        payload: Bb1DecapsulateMaterialPayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1DecapsulateMaterialReturn;

    /// Enforces pre-decapsulation capsule and credential validity and emits standalone [`protocol_products::capsule_and_key_forms::EncapsulatedKeyProduct`].
    fn decapsulate(
        &self,
        params: Bb1DecapsulateParams,
        payload: Bb1DecapsulatePayload<
            '_,
            <Self::Pairing as IPairingCapability>::Scalar,
            <Self::Pairing as IPairingCapability>::G1Element,
        >,
    ) -> Bb1DecapsulateReturn;
}
