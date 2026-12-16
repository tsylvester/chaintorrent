//! Public constants, closed typed identifier enums, `Bb1KemCapability` adapter struct and constructor types, typed errors, and `test-support` conformance types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
use hash_to_scalar_capability::scalar_hash_trait::{
    HashToScalarAlgorithmId, ScalarFieldModulusId, ScalarHashError,
};
use pairing_capability::pairing_trait::{
    BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G2_COMPRESSED_BYTES, BN254_G1_COMPRESSED_BYTES,
    BN254_G2_COMPRESSED_BYTES, PairingCapabilityDeclaration, PairingCapabilityError,
    PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::{
    CredentialForm, CredentialFormsError, IdentityScope, IssuanceSecretProduct,
    SingleUseCredentialProduct,
};

/// Visible printable-ASCII domain-separation label isolating asset-scoped Boneh–Boyen identity scalar hashing.
pub const BB1_ASSET_IDENTITY_DOMAIN_TAG: &str = "chaintorrent.bb1-kem.identity.asset.v1";

/// Visible printable-ASCII domain-separation label isolating entitlement-scoped Boneh–Boyen identity scalar hashing.
pub const BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG: &str =
    "chaintorrent.bb1-kem.identity.entitlement.v1";

/// Minimum non-empty byte length required for each asset or entitlement identity slice (`1`).
pub const MIN_BB1_IDENTITY_COMPONENT_BYTES: usize = 1;

/// Maximum byte length permitted for each asset or entitlement identity slice (`512`).
pub const MAX_BB1_IDENTITY_COMPONENT_BYTES: usize = 512;

/// Compressed wire byte length of a `BN254` Boneh–Boyen capsule `U || V || W` (`128`, `64 + 32 + 32`).
pub const BN254_COMPRESSED_BB1_CAPSULE_BYTES: usize =
    BN254_G2_COMPRESSED_BYTES.saturating_add(BN254_G1_COMPRESSED_BYTES.saturating_mul(2));

/// Compressed wire byte length of a `BLS12-381` Boneh–Boyen capsule `U || V || W` (`192`, `96 + 48 + 48`).
pub const BLS12_381_COMPRESSED_BB1_CAPSULE_BYTES: usize =
    BLS12_381_G2_COMPRESSED_BYTES.saturating_add(BLS12_381_G1_COMPRESSED_BYTES.saturating_mul(2));

/// Closed identifier domain classifying unrecognized boundary identifier text in [`super`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-IDENTIFIER-SPELLING-AND-TAG, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// // Contract: Bb1KemIdentifierDomain maps variants to canonical spellings and nonzero tags, admits known spellings, and refuses unknown text.
/// // Arrange: boundary strings "reissue_purpose" and "unknown_domain".
/// // Act: admit "reissue_purpose" via try_from_name, inspect name() and tag(), and attempt admission of "unknown_domain".
/// // Assert: "reissue_purpose" maps to ReissuePurpose with tag 2_u8, and "unknown_domain" returns UnknownIdentifierName.
/// use pairing_protocol_capability::bb1_kem::{Bb1KemError, Bb1KemIdentifierDomain};
///
/// // Arrange
/// let valid_text = "reissue_purpose";
/// let invalid_text = "unknown_domain";
///
/// // Act
/// let admitted = Bb1KemIdentifierDomain::try_from_name(valid_text)?;
/// let rejected = Bb1KemIdentifierDomain::try_from_name(invalid_text);
///
/// // Assert
/// assert_eq!(admitted, Bb1KemIdentifierDomain::ReissuePurpose);
/// assert_eq!(admitted.name(), "reissue_purpose");
/// assert_eq!(admitted.tag(), 2_u8);
/// assert_eq!(
///     rejected,
///     Err(Bb1KemError::UnknownIdentifierName {
///         domain: Bb1KemIdentifierDomain::Domain,
///         unrecognized_name: String::from("unknown_domain"),
///     })
/// );
/// # Ok::<(), Bb1KemError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1KemIdentifierDomain {
    /// Domain identifier set itself (`"domain"`, tag `1_u8`).
    Domain,
    /// Reissue-purpose identifier set (`"reissue_purpose"`, tag `2_u8`).
    ReissuePurpose,
    /// Secret-coin role identifier set (`"coin_role"`, tag `3_u8`).
    CoinRole,
}

impl Bb1KemIdentifierDomain {
    /// Complete ordered array of all closed [`Bb1KemIdentifierDomain`] variants.
    pub const ALL: [Self; 3] = [Self::Domain, Self::ReissuePurpose, Self::CoinRole];
}

/// Named two-arm boundary admission outcome for [`Bb1KemIdentifierDomain::try_from_name`].
pub type Bb1KemIdentifierDomainAdmissionReturn = Result<Bb1KemIdentifierDomain, Bb1KemError>;

/// Closed reissuance purpose distinguishing standard resale transfer from `CD-08`-gated holder-assisted zero-price grant authorship.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, BRANCH-REISSUE-PURPOSE-SCOPE-AND-COMMIT-MODE
/// // Contract: SaleTransfer admits both identity scopes under OutputEmission, while HolderAssistedGrant admits Asset alone under HolderAssistedGrantEmission.
/// // Arrange: Bb1ReissuePurpose::SaleTransfer and Bb1ReissuePurpose::HolderAssistedGrant alongside IdentityScope::Asset and IdentityScope::Entitlement.
/// // Act: evaluate admits_identity_scope and single_use_commit_mode on both purposes.
/// // Assert: SaleTransfer admits Asset and Entitlement with OutputEmission; HolderAssistedGrant admits Asset, refuses Entitlement, and maps to HolderAssistedGrantEmission.
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
/// use pairing_protocol_capability::bb1_kem::Bb1ReissuePurpose;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let transfer = Bb1ReissuePurpose::SaleTransfer;
/// let grant = Bb1ReissuePurpose::HolderAssistedGrant;
///
/// // Act
/// let transfer_asset = transfer.admits_identity_scope(IdentityScope::Asset);
/// let transfer_entitlement = transfer.admits_identity_scope(IdentityScope::Entitlement);
/// let grant_asset = grant.admits_identity_scope(IdentityScope::Asset);
/// let grant_entitlement = grant.admits_identity_scope(IdentityScope::Entitlement);
///
/// // Assert
/// assert!(transfer_asset);
/// assert!(transfer_entitlement);
/// assert_eq!(transfer.single_use_commit_mode(), SingleUseCommitMode::OutputEmission);
/// assert!(grant_asset);
/// assert!(!grant_entitlement);
/// assert_eq!(grant.single_use_commit_mode(), SingleUseCommitMode::HolderAssistedGrantEmission);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1ReissuePurpose {
    /// Standard resale or transfer reissuance admitting both asset and entitlement scopes (`"sale_transfer"`, tag `1_u8`).
    SaleTransfer,
    /// Holder-assisted zero-price grant authorship restricted to `IdentityScope::Asset` (`"holder_assisted_grant"`, tag `2_u8`).
    HolderAssistedGrant,
}

impl Bb1ReissuePurpose {
    /// Complete ordered array of all closed [`Bb1ReissuePurpose`] variants.
    pub const ALL: [Self; 2] = [Self::SaleTransfer, Self::HolderAssistedGrant];
}

/// Named two-arm boundary admission outcome for [`Bb1ReissuePurpose::try_from_name`].
pub type Bb1ReissuePurposeAdmissionReturn = Result<Bb1ReissuePurpose, Bb1KemError>;

/// Closed secret-coin role classifying setup, issuance, reissuance, and encapsulation scalar coins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1CoinRole {
    /// Master issuance scalar `alpha` coin (`"master_scalar_alpha"`, tag `1_u8`).
    MasterScalarAlpha,
    /// Public generator `u0` discrete-log setup coin (`"generator_u0"`, tag `2_u8`).
    GeneratorU0,
    /// Public generator `u1` discrete-log setup coin (`"generator_u1"`, tag `3_u8`).
    GeneratorU1,
    /// Per-issuance randomization scalar `r` coin (`"issuance_scalar_r"`, tag `4_u8`).
    IssuanceScalarR,
    /// Per-reissuance rerandomization scalar `s` coin (`"rerandomization_scalar_s"`, tag `5_u8`).
    RerandomizationScalarS,
    /// Per-capsule encapsulation scalar `t` coin (`"encapsulation_scalar_t"`, tag `6_u8`).
    EncapsulationScalarT,
}

impl Bb1CoinRole {
    /// Complete ordered array of all closed [`Bb1CoinRole`] variants.
    pub const ALL: [Self; 6] = [
        Self::MasterScalarAlpha,
        Self::GeneratorU0,
        Self::GeneratorU1,
        Self::IssuanceScalarR,
        Self::RerandomizationScalarS,
        Self::EncapsulationScalarT,
    ];
}

/// Named two-arm boundary admission outcome for [`Bb1CoinRole::try_from_name`].
pub type Bb1CoinRoleAdmissionReturn = Result<Bb1CoinRole, Bb1KemError>;

/// Typed collaborator-admission constructor parameters for [`Bb1KemCapability::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bb1KemCapabilityConstructorParams<P, H> {
    /// Expected pairing curve required by the consuming suite.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected domain-tagged hash-to-scalar algorithm required by the consuming suite.
    pub expected_hash_algorithm: HashToScalarAlgorithmId,
    /// Candidate bilinear-pairing capability collaborator.
    pub pairing: P,
    /// Candidate domain-tagged hash-to-scalar capability collaborator.
    pub scalar_hash: H,
}

/// Collaborator-admitting generic depth-one Boneh–Boyen credential KEM algebraic capability adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1KemCapability<P, H> {
    pub(super) declaration: PairingCapabilityDeclaration,
    pub(super) hash_algorithm: HashToScalarAlgorithmId,
    pub(super) scalar_modulus_id: ScalarFieldModulusId,
    pub(super) pairing: P,
    pub(super) scalar_hash: H,
}

/// Named two-arm constructor outcome for [`Bb1KemCapability::try_new`].
pub type Bb1KemCapabilityTryNewReturn<P, H> = Result<Bb1KemCapability<P, H>, Bb1KemError>;

/// Uniquely owned thread-safe secret-free error surface for [`super`].
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATION-AND-LEAF
/// // Contract: Bb1KemError renders secret-free Display text, delegates Error::source on callee errors, and returns None on local refusals.
/// // Arrange: Bb1KemError::SecretWrapper wrapping SecretWrapperError::ZeroDeclaredByteLength and local Bb1KemError::InvalidCapsulePairingEquation.
/// // Act: format both via Display and query std::error::Error::source.
/// // Assert: callee variant downcasts to ZeroDeclaredByteLength and local variant returns None for source().
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use pairing_protocol_capability::bb1_kem::Bb1KemError;
///
/// // Arrange
/// let wrapped = Bb1KemError::SecretWrapper(SecretWrapperError::ZeroDeclaredByteLength);
/// let leaf = Bb1KemError::InvalidCapsulePairingEquation;
///
/// // Act
/// let wrapped_text = wrapped.to_string();
/// let wrapped_source = wrapped
///     .source()
///     .and_then(|src| src.downcast_ref::<SecretWrapperError>())
///     .copied();
/// let leaf_text = leaf.to_string();
/// let leaf_source = leaf.source();
///
/// // Assert
/// assert!(wrapped_text.contains("secret wrapper"));
/// assert_eq!(wrapped_source, Some(SecretWrapperError::ZeroDeclaredByteLength));
/// assert!(leaf_text.contains("capsule pairing equation"));
/// assert!(leaf_source.is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bb1KemError {
    /// Underlying [`boundary_wrappers::secret_wrapper::SecretWrapper`] custody or bound refusal.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] scope or custody refusal.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`protocol_products::credential_forms`] form or receipt-decoder refusal.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] form or receipt-decoder refusal.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`pairing_capability::pairing_trait::IPairingCapability`] collaborator, scalar, point, or pairing refusal.
    PairingCapability(PairingCapabilityError),
    /// Underlying [`hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability`] domain-tag or framing refusal.
    ScalarHash(ScalarHashError),
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: Bb1KemIdentifierDomain,
        /// Unrecognized boundary text supplied for admission.
        unrecognized_name: String,
    },
    /// Candidate scalar-hash collaborator reported an algorithm differing from `expected_hash_algorithm`.
    CollaboratorHashAlgorithmMismatch {
        /// Expected [`HashToScalarAlgorithmId`].
        expected: HashToScalarAlgorithmId,
        /// Actual [`HashToScalarAlgorithmId`] reported by the collaborator.
        actual: HashToScalarAlgorithmId,
    },
    /// Credential or parameter-set form is unsupported by standalone or pairing Boneh–Boyen evaluation.
    UnsupportedCredentialForm {
        /// Unsupported [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Credential or parameter-set form requires a pairing curve differing from `expected_curve`.
    CredentialFormCurveMismatch {
        /// Expected [`PairingCurveIdentifier`] bound to this capability instance.
        expected_curve: PairingCurveIdentifier,
        /// Offending [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Cross-slot [`CredentialForm`] metadata disagreed with the decoded parameter set.
    CredentialFormDisagreement {
        /// Expected [`CredentialForm`] of the decoded parameter set.
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] observed on the mismatched slot.
        actual_form: CredentialForm,
    },
    /// Identity target or bound identity [`IdentityScope`] disagreed with the parameter set's [`IdentityScope`].
    IdentityTargetScopeMismatch {
        /// [`IdentityScope`] declared by the parameter set.
        parameter_set_scope: IdentityScope,
        /// [`IdentityScope`] carried by the target or bound identity.
        target_scope: IdentityScope,
    },
    /// Holder-assisted zero-price grant authorship was requested under an ineligible [`IdentityScope`] (`CD-08`).
    HolderAssistedGrantRefusedForScope {
        /// Non-asset [`IdentityScope`] that refused holder-assisted grant authorship.
        scope: IdentityScope,
    },
    /// Cross-slot `ParameterSetDigest` disagreed with the decoded parameter set's header digest.
    ParameterSetDigestMismatch,
    /// `Bb1BoundIdentity` target point `F_I` or canonical EVM encoding disagreed with `u0 · u1^I`.
    BoundIdentityTargetPointMismatch,
    /// Borrowed `SecretWrapper` carried a [`SecretFormDescriptor`] differing from the required slot descriptor.
    SecretFormMismatch {
        /// Required [`SecretFormDescriptor`] for this secret slot.
        expected_form: SecretFormDescriptor,
        /// Actual [`SecretFormDescriptor`] carried by the supplied `SecretWrapper`.
        actual_form: SecretFormDescriptor,
    },
    /// Secret coin `SecretWrapper` had declared byte length outside `{32, 64}`.
    InvalidSecretCoinByteLength {
        /// Closed [`Bb1CoinRole`] whose secret coin width was invalid.
        role: Bb1CoinRole,
        /// Actual declared byte length observed on the coin wrapper.
        actual_bytes: usize,
    },
    /// Asset or entitlement identity slice byte length fell outside `MIN_BB1_IDENTITY_COMPONENT_BYTES..=MAX_BB1_IDENTITY_COMPONENT_BYTES` or overflowed transcript sizing.
    IdentityComponentLengthOutOfBounds {
        /// Minimum permitted identity component byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted identity component byte length (`512`).
        max_bytes: usize,
        /// Actual identity component byte length observed.
        actual_bytes: usize,
    },
    /// Compressed Boneh–Boyen capsule byte slice length differed from the curve's exact `U || V || W` byte length.
    InvalidCompressedCapsuleByteLength {
        /// Expected compressed capsule byte length (`128` on `BN254`; `192` on `BLS12-381`).
        expected_bytes: usize,
        /// Actual byte slice length supplied.
        actual_bytes: usize,
    },
    /// Decoded parameter-set generator `g1` or `g2` differed from the pairing capability's canonical generator.
    ParameterSetGeneratorMismatch {
        /// Source group (`G1` or `G2`) whose canonical generator check failed.
        group: PairingGroupIdentifier,
    },
    /// Computed or supplied Boneh–Boyen identity target point `F_I = u0 · u1^I` equaled the `G1` identity `O`.
    IdentityTargetPointIsIdentity,
    /// Decoded issuance scalar `alpha` failed `g2^alpha == hpub` against the decoded parameter set.
    IssuanceSecretPublicKeyMismatch,
    /// Issued or rerandomized credential point `A` (`G1`) or `B` (`G2`) collapsed to the group identity `O`.
    DegenerateCredentialPoint {
        /// Source group (`G1` or `G2`) in which the degenerate identity point occurred.
        group: PairingGroupIdentifier,
    },
    /// Credential points `(A, B)` failed the Boneh–Boyen pairing equation `e(A, g2) · e(-g1, hpub) · e(-F_I, B) == 1_GT`.
    InvalidCredentialPairingEquation,
    /// Capsule points `(U, V, W)` failed `e(V, g2) · e(-u0, U) == 1_GT` or `e(W, g2) · e(-u1, U) == 1_GT`.
    InvalidCapsulePairingEquation,
}

/// Move-only pre-commit single-use recovery error returned by [`super::IBb1KemCapability::issue`], pairing a secret-free [`Bb1KemError`] reason with the intact unconsumed [`IssuanceSecretProduct`].
pub struct Bb1IssueError {
    pub(super) reason: Bb1KemError,
    pub(super) unconsumed_issuance_secret: Box<IssuanceSecretProduct>,
}

/// Move-only pre-commit single-use recovery error returned by [`super::IBb1KemCapability::reissue`], pairing a secret-free [`Bb1KemError`] reason with the intact unconsumed [`SingleUseCredentialProduct`].
pub struct Bb1ReissueError {
    pub(super) reason: Bb1KemError,
    pub(super) unconsumed_credential: Box<SingleUseCredentialProduct>,
}

/// Closed identifier naming each Boneh–Boyen `CR-08` and `CD-08` conformance obligation verified by [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bb1KemConformanceCheck {
    /// Collaborator declaration/algorithm admission and pure-lattice / cross-curve form gating.
    CollaboratorAdmissionAndCurveGating,
    /// Setup generator derivation, precomputed generator decoding, parameter-set decoding, and standalone issuance-secret sealing.
    SetupAndIssuanceSecretSealing,
    /// Asset vs entitlement domain-separated identity binding and degenerate `F_I == O` target-point rejection.
    IdentityScopeBindingAndIdentityPointRejection,
    /// Encapsulation/decapsulation target-group `GT` key agreement across independent issued credentials for the same identity.
    CrossHolderEncapsulationAgreement,
    /// Multi-hop credential reissuance preserving Boneh–Boyen pairing validity and bit-exact decapsulated `GT` key agreement.
    UnboundedMultiHopReissueInvariance,
    /// `CD-08` holder-assisted grant admission on `IdentityScope::Asset` and refusal on `IdentityScope::Entitlement` with unconsumed single-use recovery.
    HolderAssistedGrantScopeEnforcement,
    /// `CR-08` cross-entitlement non-convertibility and independent two-equation malformed capsule rejection.
    CrossEntitlementNonConvertibilityAndCapsuleRejection,
}

#[cfg(any(test, feature = "test-support"))]
impl Bb1KemConformanceCheck {
    /// Complete ordered array of all seven closed [`Bb1KemConformanceCheck`] variants.
    pub const ALL: [Self; 7] = [
        Self::CollaboratorAdmissionAndCurveGating,
        Self::SetupAndIssuanceSecretSealing,
        Self::IdentityScopeBindingAndIdentityPointRejection,
        Self::CrossHolderEncapsulationAgreement,
        Self::UnboundedMultiHopReissueInvariance,
        Self::HolderAssistedGrantScopeEnforcement,
        Self::CrossEntitlementNonConvertibilityAndCapsuleRejection,
    ];
}

/// Collaborator dependency slot for [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1KemConformanceDeps<P, H> {
    /// Admitted Boneh–Boyen capability instance under conformance verification.
    pub capability: Bb1KemCapability<P, H>,
}

/// Suite expectation and multi-hop depth parameters for [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1KemConformanceParams {
    /// Expected [`PairingCurveIdentifier`] reported by `deps.capability`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected [`HashToScalarAlgorithmId`] reported by `deps.capability`.
    pub expected_hash_algorithm: HashToScalarAlgorithmId,
    /// Number of sequential reissuance hops exercised during multi-hop invariance verification.
    pub multi_hop_reissue_depth: usize,
}

/// Identity-slice runtime fixtures exercised by [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Bb1KemConformancePayload {
    /// Non-empty asset identity bytes (`1..=512` B).
    pub primary_asset_id: Vec<u8>,
    /// Primary non-empty entitlement identity bytes (`1..=512` B).
    pub primary_entitlement_id: Vec<u8>,
    /// Distinct secondary non-empty entitlement identity bytes (`1..=512` B) exercising cross-entitlement isolation.
    pub secondary_entitlement_id: Vec<u8>,
}

/// Summary returned when [`super::run_bb1_kem_conformance`] passes every obligation in [`Bb1KemConformanceCheck::ALL`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bb1KemConformanceSuccessReturn {
    /// Total number of closed conformance obligations verified.
    pub checks_verified: usize,
}

/// Secret-free typed conformance violation returned by [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bb1KemConformanceError {
    /// Closed [`Bb1KemConformanceCheck`] obligation that failed.
    pub failed_check: Bb1KemConformanceCheck,
    /// Pairing curve under verification when the check failed.
    pub curve: PairingCurveIdentifier,
    /// Secret-free diagnostic describing the violated Boneh–Boyen obligation.
    pub detail: String,
}

/// Named two-arm outcome for [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type Bb1KemConformanceReturn = Result<Bb1KemConformanceSuccessReturn, Bb1KemConformanceError>;

/// Four-slot standalone function type for [`super::run_bb1_kem_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type Bb1KemConformanceFn<P, H> = fn(
    &Bb1KemConformanceDeps<P, H>,
    Bb1KemConformanceParams,
    Bb1KemConformancePayload,
) -> Bb1KemConformanceReturn;

pub(super) type InternalKemReturn<T> = Result<T, Bb1KemError>;
pub(super) type InternalUnitReturn = Result<(), Bb1KemError>;
pub(super) type InternalCurveReturn = Result<PairingCurveIdentifier, Bb1KemError>;
pub(super) type InternalBytesReturn = Result<Vec<u8>, Bb1KemError>;
pub(super) type InternalFixedBytesReturn<const N: usize> = Result<[u8; N], Bb1KemError>;
pub(super) type InternalScalarReturn<S> = Result<zeroize::Zeroizing<S>, Bb1KemError>;

pub(super) struct DecodedParameterSetWithView<G1, G2> {
    pub(super) decoded: super::interface_types::Bb1DecodedParameterSet<G1, G2>,
    pub(super) view: protocol_products::credential_forms::ParameterSetView,
}

pub(super) type InternalDecodedParamSetWithViewReturn<G1, G2> =
    Result<DecodedParameterSetWithView<G1, G2>, Bb1KemError>;

pub(super) struct DecodedCredentialPoints<G1, G2> {
    pub(super) point_a: G1,
    pub(super) point_b: G2,
}

pub(super) type InternalCredentialPointsReturn<G1, G2> =
    Result<DecodedCredentialPoints<G1, G2>, Bb1KemError>;

pub(super) struct DecodedCapsulePoints<G1, G2> {
    pub(super) point_u: G2,
    pub(super) point_v: G1,
    pub(super) point_w: G1,
}

pub(super) type InternalCapsulePointsReturn<G1, G2> =
    Result<DecodedCapsulePoints<G1, G2>, Bb1KemError>;

pub(super) struct IdentityTranscriptAndTag {
    pub(super) domain_tag: hash_to_scalar_capability::scalar_hash_trait::ScalarHashDomainTag,
    pub(super) transcript: Vec<u8>,
}

pub(super) type InternalIdentityTranscriptReturn = Result<IdentityTranscriptAndTag, Bb1KemError>;

pub(super) struct PreparedCredentialAndWitness {
    pub(super) credential: SingleUseCredentialProduct,
    pub(super) reissue_witness: protocol_products::credential_forms::ReissueWitnessProduct,
}

pub(super) type InternalPreparedCredentialReturn =
    Result<PreparedCredentialAndWitness, Bb1KemError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceUnitReturn = Result<(), Bb1KemConformanceError>;
