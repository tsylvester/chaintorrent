//! Secret-free uniquely owned thread-safe [`C12MpKemError`] enum and move-only pre-effect single-use recovery errors
//! [`C12MpSingleUseCoinError`], [`RecoveredReissueInputs`], and [`C12MpReissueRecoveryError`] for [`super`].

use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    SingleUsePayloadKind, SingleUseWrapper, SingleUseWrapperError,
};
use protocol_products::capsule_and_key_forms::CapsuleAndKeyFormsError;
use protocol_products::credential_forms::{CredentialForm, CredentialFormsError, IdentityScope};

use crate::discrete_gaussian::DiscreteGaussianError;
use crate::mp12_trapdoor::{Mp12HintColumnKind, Mp12TrapdoorError};
use crate::ntt_ring::{CyclotomicDegree, LatticeRingError};

use super::interface::{C12MpComponentKind, C12MpSecurityCategory};

/// Secret-free uniquely owned thread-safe error surface for [`super`] `C12-MP` parameter descriptors, public
/// parameter/capsule bundles, secret credential/witness/key containers, setup, issuance, `∞`-hop 1D coset reissuance,
/// `SHAKE256` `G_FO` encapsulation, `0`-byte `FO` capsule checks, `512`-bit `KMAC256` decapsulation, and component packing.
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, BRANCH-ERRORS-AND-PRE-EFFECT-SINGLE-USE-RECOVERY
/// // Contract: C12MpKemError formats secret-free typed scope and component identifiers without exposing raw secret bytes.
/// // Arrange: C12MpKemError::HolderAssistedGrantRefusedForScope for IdentityScope::Entitlement.
/// // Act: render the error via std::fmt::Display and inspect std::error::Error::source.
/// // Assert: formatted text contains "entitlement_scope" and source() is None.
/// use std::error::Error;
/// use lattice_capability::c12_mp_kem::C12MpKemError;
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let err = C12MpKemError::HolderAssistedGrantRefusedForScope {
///     scope: IdentityScope::Entitlement,
/// };
///
/// // Act
/// let rendered = err.to_string();
///
/// // Assert
/// assert!(rendered.contains("entitlement_scope"));
/// assert!(err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpKemError {
    /// Boundary text matched no closed spelling in [`C12MpSecurityCategory::ALL`].
    UnknownSecurityCategoryName {
        /// Unrecognized boundary spelling supplied to [`C12MpSecurityCategory::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in [`super::C12MpPresetProfile::ALL`].
    UnknownPresetProfileName {
        /// Unrecognized boundary spelling supplied to [`super::C12MpPresetProfile::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in [`super::C12MpCapsuleNoiseKind::ALL`].
    UnknownCapsuleNoiseKindName {
        /// Unrecognized boundary spelling supplied to [`super::C12MpCapsuleNoiseKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in [`super::C12MpReissuePurpose::ALL`].
    UnknownReissuePurposeName {
        /// Unrecognized boundary spelling supplied to [`super::C12MpReissuePurpose::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no closed spelling in [`C12MpComponentKind::ALL`].
    UnknownComponentKindName {
        /// Unrecognized boundary spelling supplied to [`C12MpComponentKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Cyclotomic degree differed from [`CyclotomicDegree::Primary256`] (`d = 256`).
    Primary256DegreeRequired {
        /// Rejected cyclotomic degree encountered.
        actual_degree: CyclotomicDegree,
    },
    /// Module rank `ν` fell outside `MIN_C12_MP_RANK..=MAX_C12_MP_RANK` (`3..=63`, `X30`).
    RankOutOfBounds {
        /// Minimum admitted `C12-MP` module rank (`3`).
        min_rank: usize,
        /// Maximum admitted `C12-MP` module rank (`63`).
        max_rank: usize,
        /// Actual module rank supplied.
        actual_rank: usize,
    },
    /// Requested [`CredentialForm`] carries no post-quantum lattice capability component.
    NonLatticeCredentialForm {
        /// Non-lattice [`CredentialForm`] rejected.
        credential_form: CredentialForm,
    },
    /// [`C12MpSecurityCategory`] disagreed with the requested [`CredentialForm`].
    CategoryCredentialFormMismatch {
        /// Requested [`C12MpSecurityCategory`].
        security_category: C12MpSecurityCategory,
        /// Discrepant [`CredentialForm`].
        credential_form: CredentialForm,
    },
    /// Public hint or invariant bundle carried a [`Mp12HintColumnKind`] different from the expected descriptor.
    HintKindMismatch {
        /// Expected [`Mp12HintColumnKind`] declared on the descriptor.
        expected_kind: Mp12HintColumnKind,
        /// Actual [`Mp12HintColumnKind`] encountered.
        actual_kind: Mp12HintColumnKind,
    },
    /// Under [`Mp12HintColumnKind::ErasedRzLinearHint`], `2 * reissue_width` disagreed with `sale_width`.
    ReissueWidthMismatch {
        /// Declared `sale_width` numerator.
        sale_numerator: u64,
        /// Declared `sale_width` denominator.
        sale_denominator: u64,
        /// Rejected `reissue_width` numerator.
        reissue_numerator: u64,
        /// Rejected `reissue_width` denominator.
        reissue_denominator: u64,
    },
    /// Capsule rounding bit width fell outside its declared component bit-width range.
    CapsuleBitWidthOutOfBounds {
        /// Capsule sub-component whose bit width violated bounds.
        component: C12MpComponentKind,
        /// Inclusive minimum admitted bit width.
        min_bits: u32,
        /// Inclusive maximum admitted bit width.
        max_bits: u32,
        /// Actual bit width supplied.
        actual_bits: u32,
    },
    /// Packed public or secret component byte length fell outside its declared product byte bounds.
    ComponentByteLengthOutOfBounds {
        /// Closed [`C12MpComponentKind`] whose byte length violated bounds.
        component: C12MpComponentKind,
        /// Inclusive minimum admitted byte length.
        min_bytes: usize,
        /// Inclusive maximum admitted byte length.
        max_bytes: usize,
        /// Actual byte length encountered.
        actual_bytes: usize,
    },
    /// A public or secret component buffer or polynomial vector was all-zero.
    ZeroComponentMaterial {
        /// Closed [`C12MpComponentKind`] whose material was all-zero.
        component: C12MpComponentKind,
    },
    /// Norm or `mod^± p` `a_head` injectivity threshold in [`super::C12MpInvariantBounds`] was zero, unordered, or above ceiling.
    InvariantThresholdInvalid,
    /// Operands disagreed on [`super::C12MpParameterDescriptor`] or `seed_a_bar`.
    ParameterDescriptorMismatch,
    /// Requested [`IdentityScope`] disagreed with the public parameter set's [`IdentityScope`].
    IdentityScopeMismatch {
        /// Expected [`IdentityScope`] bound to the public parameters.
        expected_scope: IdentityScope,
        /// Discrepant [`IdentityScope`] supplied by caller.
        actual_scope: IdentityScope,
    },
    /// [`super::C12MpReissuePurpose::HolderAssistedGrant`] was requested on a scope refusing holder-assisted grants (`CD-08`).
    HolderAssistedGrantRefusedForScope {
        /// Refusing [`IdentityScope`] (`IdentityScope::Entitlement`).
        scope: IdentityScope,
    },
    /// Single-use sampling coin carried [`SingleUsePayloadKind::Public`] instead of [`SingleUsePayloadKind::Secret`].
    SingleUseCoinNotSecret {
        /// Actual non-secret [`SingleUsePayloadKind`] observed on the coin.
        actual_kind: SingleUsePayloadKind,
    },
    /// Single-use sampling coin declared byte length outside `32..=1024`.
    SeedByteLengthOutOfBounds {
        /// Minimum admitted seed byte length (`32`).
        min_byte_length: usize,
        /// Maximum admitted seed byte length (`1024`).
        max_byte_length: usize,
        /// Actual declared byte length observed.
        actual_byte_length: usize,
    },
    /// Caller `domain_tag` slice was empty.
    EmptyDomainTag,
    /// Caller `domain_tag` slice exceeded `256` bytes.
    DomainTagExceedsMaximum {
        /// Maximum admitted domain-tag byte length (`256`).
        max_byte_length: usize,
        /// Actual domain-tag byte length supplied.
        actual_byte_length: usize,
    },
    /// Public `transcript_context` or `capsule_context` slice exceeded `MAX_CAPSULE_CONTEXT_BYTE_LENGTH` (`65_536`).
    ContextExceedsMaximum {
        /// Maximum admitted context byte length (`65_536`).
        max_byte_length: usize,
        /// Actual context byte length supplied.
        actual_byte_length: usize,
    },
    /// Packed `matrix_a` or `public_hint_z_pub` buffer carried an invalid magic header, tag, or framing length.
    PackedHeaderInvalid {
        /// Closed [`C12MpComponentKind`] whose header failed validation.
        component: C12MpComponentKind,
    },
    /// Polynomial vector count disagreed with the dimension required by the parameter descriptor.
    PolynomialCountMismatch {
        /// Closed [`C12MpComponentKind`] whose polynomial vector count disagreed.
        component: C12MpComponentKind,
        /// Expected polynomial count.
        expected_count: usize,
        /// Actual polynomial count supplied.
        actual_count: usize,
    },
    /// Reconstructed `a_head = (u - A_{rest} * e_{rest}) mod^± p` exceeded `max_a_head_linf` (secret norm omitted).
    AHeadInfinityBoundExceeded {
        /// Inclusive maximum permitted `‖a_head‖_∞` (`<= (p - 1) / 2`).
        max_a_head_linf: u64,
    },
    /// Reconstructed full credential failed `(A * e)[row_index] == u[row_index]` in `R_p`.
    CredentialSyndromeMismatch {
        /// Lowest zero-based offending row index in `0..ν`.
        row_index: usize,
    },
    /// Full credential or transfer coset perturbation exceeded its `L_∞` or squared `L_2` bound (secret norms omitted).
    CredentialNormBoundExceeded {
        /// Inclusive maximum permitted `L_∞` norm.
        max_linf: u64,
        /// Inclusive maximum permitted squared `L_2` norm.
        max_l2_squared: u128,
    },
    /// Evaluated exact `∞`-hop integer invariant (`b_1`, `Φ_1`, `Φ_2`, or `w_⊥`) exceeded its squared `L_2` ceiling.
    InvariantNormBoundExceeded {
        /// Hint-column construction whose invariant bound was exceeded.
        hint_kind: Mp12HintColumnKind,
    },
    /// Reissued credential drifted from the exact `Z`-invariant (`Φ_1, Φ_2` or `w_⊥`) of the input credential.
    ReissueInvariantDrift {
        /// Hint-column construction whose exact `Z`-invariant drifted.
        hint_kind: Mp12HintColumnKind,
    },
    /// `0`-byte Fujisaki–Okamoto deterministic `G_FO` re-encapsulation byte check rejected a malformed or tampered capsule.
    FoCapsuleCheckFailed,
    /// Underlying [`crate::ntt_ring`] error surfaced intact.
    LatticeRing(LatticeRingError),
    /// Underlying [`crate::discrete_gaussian`] error surfaced intact.
    DiscreteGaussian(DiscreteGaussianError),
    /// Underlying [`crate::mp12_trapdoor`] error surfaced intact.
    Mp12Trapdoor(Mp12TrapdoorError),
    /// Underlying [`protocol_products::credential_forms`] error surfaced intact.
    CredentialForms(CredentialFormsError),
    /// Underlying [`protocol_products::capsule_and_key_forms`] error surfaced intact.
    CapsuleAndKeyForms(CapsuleAndKeyFormsError),
    /// Underlying [`boundary_wrappers::secret_wrapper`] error surfaced intact.
    SecretWrapper(SecretWrapperError),
    /// Underlying [`boundary_wrappers::single_use_wrapper`] error surfaced intact.
    SingleUseWrapper(SingleUseWrapperError),
}

/// Typed constructor parameters for [`C12MpSingleUseCoinError::new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct C12MpSingleUseCoinErrorConstructorParams {
    /// Secret-free typed refusal reason explaining why the operation refused before committing `unconsumed_coin`.
    pub reason: C12MpKemError,
    /// Unconsumed move-only [`SingleUseWrapper`] coin preserved intact for pre-effect caller recovery.
    pub unconsumed_coin: SingleUseWrapper,
}

/// Move-only (`!Clone`, `!Copy`) pre-effect single-use sampling/setup/issuance/reissue/encapsulation refusal pairing
/// a secret-free [`C12MpKemError`] reason with the intact unconsumed [`SingleUseWrapper`] coin.
pub struct C12MpSingleUseCoinError {
    /// Private secret-free typed refusal reason.
    pub(super) reason: C12MpKemError,
    /// Privately boxed unconsumed move-only [`SingleUseWrapper`] coin recoverable via [`Self::into_unconsumed_coin`].
    pub(super) unconsumed_coin: Box<SingleUseWrapper>,
}

/// Move-only pair of unconsumed [`SingleUseWrapper`] credential and reissue coin recovered from
/// [`C12MpReissueRecoveryError::into_unconsumed`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct RecoveredReissueInputs {
    /// Intact unconsumed move-only single-use credential wrapper.
    pub single_use_credential: SingleUseWrapper,
    /// Intact unconsumed move-only single-use reissue sampling coin.
    pub reissue_coin: SingleUseWrapper,
}

/// Typed constructor parameters for [`C12MpReissueRecoveryError::new`].
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
#[derive(Debug)]
pub struct C12MpReissueRecoveryErrorConstructorParams {
    /// Secret-free typed refusal reason explaining why `reissue_single_use_credential` refused before consumption.
    pub reason: C12MpKemError,
    /// Unconsumed move-only credential and reissue coin preserved intact for pre-effect caller recovery.
    pub unconsumed: RecoveredReissueInputs,
}

/// Move-only (`!Clone`, `!Copy`) pre-effect `reissue_single_use_credential` refusal pairing a secret-free
/// [`C12MpKemError`] reason with the intact unconsumed [`RecoveredReissueInputs`].
pub struct C12MpReissueRecoveryError {
    /// Private secret-free typed refusal reason.
    pub(super) reason: C12MpKemError,
    /// Privately boxed unconsumed move-only credential and reissue coin recoverable via [`Self::into_unconsumed`].
    pub(super) unconsumed: Box<RecoveredReissueInputs>,
}
