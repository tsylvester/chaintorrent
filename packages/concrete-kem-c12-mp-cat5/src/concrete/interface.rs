//! Public constants, closed Category 5 parameter-profile identifier and admission error, post-fold constructor parameters, named return aliases, and [`C12MpCat5Kem`] adapter class declarations for [`super`].

use std::sync::{Arc, Mutex};

use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::EntropyDeclaration;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingMemberDeclaration;
use kdf_port::call::KdfCallDeps;
use kdf_port::declaration::KdfMemberDeclaration;
use lattice_capability::c12_mp_kem::{
    C12MpKemEngine, C12MpParameterDescriptor, C12MpPublicParameters,
};
use lattice_capability::discrete_gaussian::DiscreteGaussianEngine;
use lattice_capability::mp12_trapdoor::Mp12TrapdoorEngine;
use lattice_capability::ntt_ring::LatticeRingEngine;
#[cfg(any(test, feature = "test-support"))]
use proptest::strategy::BoxedStrategy;
use protocol_products::credential_forms::C12MpParameterSetMaterialView;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ParameterSetDigest};

use crate::declaration::C12MpCat5Declaration;
use crate::error::C12MpCat5Error;

/// Canonical `E93` Category 5 `p = 4_294_967_197 ≡ 5 mod 8` `R_Z`-erased target profile ([`C12MpCat5ParameterProfile::SubgaussianFo`]).
pub const C12_MP_CAT5_CANONICAL_PROFILE: C12MpCat5ParameterProfile =
    C12MpCat5ParameterProfile::SubgaussianFo;

/// Fixed `512`-bit (`64`-byte) random or XOF-derived setup sampler coin width within `32..=512` bytes (`CR-08`).
pub const C12_MP_CAT5_SETUP_SEED_BYTES: usize = 64;

/// Fixed `512`-bit (`64`-byte) random issuance sampler coin width within `32..=512` bytes (`CR-08`).
pub const C12_MP_CAT5_ISSUE_SEED_BYTES: usize = 64;

/// Fixed `512`-bit (`64`-byte) random 1D integer Gaussian coset reissue sampler coin width within `32..=512` bytes (`CR-08`, `R09`).
pub const C12_MP_CAT5_REISSUE_SEED_BYTES: usize = 64;

/// Explicit non-empty `hashing-port` domain-separation tag for canonical `64`-byte `ParameterSetDigest` computation (`CR-08`).
pub const C12_MP_CAT5_PARAMSET_DIGEST_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.paramset-digest.v1";

/// Explicit non-empty `hashing-port` domain-separation tag for publisher-derived `setup` XOF seed expansion (`CR-08`).
pub const C12_MP_CAT5_SETUP_XOF_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.setup-seed.v1";

/// Explicit non-empty `hashing-port` domain-separation tag for publisher-derived `encapsulate` XOF coin expansion (`CR-08`).
pub const C12_MP_CAT5_CAPSULE_XOF_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.capsule-seed.v1";

/// Non-empty domain-separation tag passed into `IC12MpKemCapability::setup` (`E93`, `E94`).
pub const C12_MP_CAT5_SETUP_SAMPLER_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.setup.v1";

/// Non-empty domain-separation tag passed into `IC12MpKemCapability::issue` (`E93`, `E94`).
pub const C12_MP_CAT5_ISSUE_SAMPLER_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.issue.v1";

/// Non-empty domain-separation tag passed into `IC12MpKemCapability::reissue` (`E93`, `E94`, `R09`).
pub const C12_MP_CAT5_REISSUE_SAMPLER_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.reissue.v1";

/// Non-empty domain-separation tag passed into `IC12MpKemCapability::encapsulate` (`E93`, `E94`, `R01`).
pub const C12_MP_CAT5_ENCAPSULATE_SAMPLER_DOMAIN_TAG: &[u8] = b"ct.kem.c12-mp-cat5.encapsulate.v1";

/// Child `StageIdempotencyKey` label for inner `entropy-port` draws during `setup`.
pub const C12_MP_CAT5_CHILD_ENTROPY_SETUP_LABEL: &[u8] = b"c12_mp_cat5.setup.entropy";

/// Child `StageIdempotencyKey` label for inner `hashing-port` `ExpandXof` during publisher-derived `setup`.
pub const C12_MP_CAT5_CHILD_HASHING_SETUP_XOF_LABEL: &[u8] = b"c12_mp_cat5.setup.seed_xof";

/// Child `StageIdempotencyKey` label for inner `hashing-port` `DigestBytes64` parameter-set digesting.
pub const C12_MP_CAT5_CHILD_HASHING_PARAM_DIGEST_LABEL: &[u8] = b"c12_mp_cat5.param_digest";

/// Child `StageIdempotencyKey` label for inner `entropy-port` draws during `issue`.
pub const C12_MP_CAT5_CHILD_ENTROPY_ISSUE_LABEL: &[u8] = b"c12_mp_cat5.issue.entropy";

/// Child `StageIdempotencyKey` label for inner `entropy-port` draws during `reissue`.
pub const C12_MP_CAT5_CHILD_ENTROPY_REISSUE_LABEL: &[u8] = b"c12_mp_cat5.reissue.entropy";

/// Child `StageIdempotencyKey` label for inner `entropy-port` draws during `encapsulate`.
pub const C12_MP_CAT5_CHILD_ENTROPY_ENCAPS_LABEL: &[u8] = b"c12_mp_cat5.encapsulate.entropy";

/// Child `StageIdempotencyKey` label for inner `hashing-port` `ExpandXof` during publisher-derived `encapsulate`.
pub const C12_MP_CAT5_CHILD_HASHING_ENCAPS_XOF_LABEL: &[u8] = b"c12_mp_cat5.encapsulate.seed_xof";

/// Child `StageIdempotencyKey` label for inner `kdf-port` `KMAC256` derivation during `encapsulate`.
pub const C12_MP_CAT5_CHILD_KDF_ENCAPS_LABEL: &[u8] = b"c12_mp_cat5.encapsulate.kdf";

/// Child `StageIdempotencyKey` label for inner `kdf-port` `KMAC256` derivation during `decapsulate`.
pub const C12_MP_CAT5_CHILD_KDF_DECAPS_LABEL: &[u8] = b"c12_mp_cat5.decapsulate.kdf";

/// Direct workspace `tracing` operation span name attached across every `IKemPort` invocation on [`C12MpCat5Kem`].
pub const C12_MP_CAT5_OP_SPAN_NAME: &str = "concrete_kem_c12_mp_cat5.op";

/// Closed Core-SVP BKZ verified Category 5 `[MP12]` `Module-LWE` `C12-MP` parameter-profile identifier (`E93`, `E94`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, E93, E94, BRANCH-PROFILE-METADATA-AND-DISPLAY, BRANCH-PROFILE-ADMIT-KNOWN-NAME, BRANCH-PROFILE-REFUSE-UNKNOWN-NAME, BRANCH-PROFILE-ADMIT-KNOWN-TAG, BRANCH-PROFILE-REFUSE-UNKNOWN-TAG, BRANCH-CLOSED-SET-ORDER
/// // Contract: C12MpCat5ParameterProfile enumerates exclusively the three Core-SVP BKZ verified Category 5 profiles in ascending Ord and nonzero tag order, formats canonical names via Display, admits known names/tags, and refuses unknown names or tag 0 closed.
/// // Arrange: C12MpCat5ParameterProfile::ALL alongside unrecognized name "cat3_subgaussian_fo" and reserved zero tag 0_u8.
/// // Act: inspect metadata, Display text, try_from_name, try_from_tag, and BTreeSet ordering.
/// // Assert: names, tags 1..=3, FO seed byte lengths, and R_Z erasure flags match E93/E94, known inputs round-trip, and unknown/zero inputs return typed C12MpCat5ProfileAdmissionError variants.
/// use std::collections::BTreeSet;
///
/// use concrete_kem_c12_mp_cat5::concrete::{
///     C12MpCat5ParameterProfile, C12MpCat5ProfileAdmissionError,
/// };
///
/// // Arrange
/// let all = C12MpCat5ParameterProfile::ALL;
///
/// // Act
/// let names = all.map(C12MpCat5ParameterProfile::name);
/// let tags = all.map(C12MpCat5ParameterProfile::tag);
/// let fo_lens = all.map(C12MpCat5ParameterProfile::fo_seed_byte_length);
/// let erases_rz = all.map(C12MpCat5ParameterProfile::erases_rz_linear_hint);
/// let ordered: Vec<C12MpCat5ParameterProfile> = BTreeSet::from([all[2], all[0], all[1]])
///     .into_iter()
///     .collect();
/// let parsed_name = C12MpCat5ParameterProfile::try_from_name("cat5_subgaussian_fo")?;
/// let parsed_tag = C12MpCat5ParameterProfile::try_from_tag(3_u8)?;
/// let refused_name = C12MpCat5ParameterProfile::try_from_name("cat3_subgaussian_fo");
/// let refused_tag = C12MpCat5ParameterProfile::try_from_tag(0_u8);
///
/// // Assert
/// assert_eq!(
///     names,
///     [
///         "cat5_subgaussian_fo",
///         "cat5_cauchy_schwarz_zero_error",
///         "cat5_ntt_planted_bezout_zero_error",
///     ]
/// );
/// assert_eq!(tags, [1_u8, 2_u8, 3_u8]);
/// assert_eq!(fo_lens, [32_usize, 32_usize, 64_usize]);
/// assert_eq!(erases_rz, [true, true, false]);
/// assert_eq!(ordered, all.to_vec());
/// assert_eq!(parsed_name, C12MpCat5ParameterProfile::SubgaussianFo);
/// assert_eq!(parsed_name.to_string(), "cat5_subgaussian_fo");
/// assert_eq!(parsed_tag, C12MpCat5ParameterProfile::PlantedBezoutNtt);
/// assert_eq!(
///     refused_name,
///     Err(C12MpCat5ProfileAdmissionError::Name {
///         unrecognized_name: String::from("cat3_subgaussian_fo"),
///     })
/// );
/// assert_eq!(refused_tag, Err(C12MpCat5ProfileAdmissionError::Tag { tag: 0_u8 }));
/// # Ok::<(), C12MpCat5ProfileAdmissionError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum C12MpCat5ParameterProfile {
    /// `E93` Category 5 statistical sub-Gaussian `FO` profile (`p = 4_294_967_197 ≡ 5 mod 8`, `ν = 10`, `b_gad = 256`, `τ = 4`, `μ = 62`, `β = 906`, `R_Z`-erased linear hints; `"cat5_subgaussian_fo"`, tag `1_u8`).
    SubgaussianFo,
    /// `E93` Category 5 deterministic Cauchy–Schwarz zero-error profile (`p = 34_359_737_917 ≡ 5 mod 8`, `ν = 11`, `b_gad = 128`, `τ = 5`, `μ = 79`, `β = 915`, `R_Z`-erased linear hints; `"cat5_cauchy_schwarz_zero_error"`, tag `2_u8`).
    CauchySchwarz,
    /// `E94` Category 5 NTT-native Planted-Bézout zero-error profile (`p = 137_438_949_889`, `(1 + f g, f)` hints erasing `z_rand` and `g`, `CBD_2` capsule noise, `DLP14` negacyclic `w_⊥` coset resampling; `"cat5_ntt_planted_bezout_zero_error"`, tag `3_u8`).
    PlantedBezoutNtt,
}

impl C12MpCat5ParameterProfile {
    /// Complete ordered array of all three closed Category 5 [`C12MpCat5ParameterProfile`] variants in declared and strictly ascending `Ord` and `tag` order.
    pub const ALL: [Self; 3] = [
        Self::SubgaussianFo,
        Self::CauchySchwarz,
        Self::PlantedBezoutNtt,
    ];
}

/// Secret-free boundary admission error for [`C12MpCat5ParameterProfile`] holding zero `Arc`/`Rc` handles and zero secret bytes (`CR-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-08, BRANCH-PROFILE-ADMISSION-ERROR-DISPLAY-AND-SOURCE
/// // Contract: C12MpCat5ProfileAdmissionError formats secret-free diagnostics for unrecognized names and tags and returns None from std::error::Error::source.
/// // Arrange: Name and Tag variants of C12MpCat5ProfileAdmissionError.
/// // Act: format both variants via Display and query std::error::Error::source.
/// // Assert: Display includes the unrecognized name or tag and source() returns None for both.
/// use std::error::Error;
///
/// use concrete_kem_c12_mp_cat5::concrete::C12MpCat5ProfileAdmissionError;
///
/// // Arrange
/// let name_err = C12MpCat5ProfileAdmissionError::Name {
///     unrecognized_name: String::from("unknown_profile"),
/// };
/// let tag_err = C12MpCat5ProfileAdmissionError::Tag { tag: 99_u8 };
///
/// // Act
/// let name_msg = name_err.to_string();
/// let tag_msg = tag_err.to_string();
///
/// // Assert
/// assert!(name_msg.contains("unknown_profile"));
/// assert!(tag_msg.contains("99"));
/// assert!(name_err.source().is_none());
/// assert!(tag_err.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum C12MpCat5ProfileAdmissionError {
    /// Boundary text matched no closed variant spelling in [`C12MpCat5ParameterProfile::ALL`].
    Name {
        /// Unrecognized boundary profile name.
        unrecognized_name: String,
    },
    /// Boundary `u8` tag matched no declared nonzero tag in [`C12MpCat5ParameterProfile::ALL`].
    Tag {
        /// Unrecognized or reserved zero `u8` tag.
        tag: u8,
    },
}

/// Two-arm boundary admission return alias for [`C12MpCat5ParameterProfile`].
pub type C12MpCat5ParameterProfileAdmissionReturn =
    Result<C12MpCat5ParameterProfile, C12MpCat5ProfileAdmissionError>;

/// Post-fold concrete constructor parameters wiring validated declarations and narrow family-port collaborator maps into [`C12MpCat5Kem::try_new`] with zero `lattice-capability` or vendor types exposed (`CR-08`).
#[derive(Clone, Debug)]
pub struct C12MpCat5KemConstructorParams {
    /// Static Category 5 `C12-MP` member declaration resolved from zero-setting configuration.
    pub declaration: C12MpCat5Declaration,
    /// Selected Core-SVP BKZ verified Category 5 parameter profile (`E93` or `E94`).
    pub parameter_profile: C12MpCat5ParameterProfile,
    /// Inner `entropy-port` member declaration narrowed to `32..=512` bytes during construction.
    pub entropy_declaration: EntropyDeclaration,
    /// Inner `entropy-port` family collaborator map carrying `EntropyIdentifier::Os`.
    pub entropy_call_deps: EntropyCallDeps,
    /// Inner `hashing-port` member declaration validated for `CtMerkle` Category 5 XOF/digest bounds.
    pub hashing_declaration: HashingMemberDeclaration,
    /// Inner `hashing-port` family collaborator map carrying `HashingIdentifier::CtMerkle`.
    pub hashing_call_deps: HashingCallDeps,
    /// Inner `kdf-port` member declaration validated for Option H1 `Kmac256` `512`-bit `KemEncapsulatedKey` bounds.
    pub kdf_declaration: KdfMemberDeclaration,
    /// Inner `kdf-port` family collaborator map carrying `KdfIdentifier::Kmac256`.
    pub kdf_call_deps: KdfCallDeps,
}

/// Two-arm construction return alias for [`C12MpCat5Kem::try_new`].
pub type C12MpCat5KemConstructReturn = Result<C12MpCat5Kem, C12MpCat5Error>;

/// Named `proptest` boxed strategy alias emitting all closed [`C12MpCat5ParameterProfile`] variants.
#[cfg(any(test, feature = "test-support"))]
pub type C12MpCat5ParameterProfileStrategy = BoxedStrategy<C12MpCat5ParameterProfile>;

pub(super) type ConcreteC12MpKemEngine = C12MpKemEngine<
    LatticeRingEngine,
    DiscreteGaussianEngine,
    Mp12TrapdoorEngine<LatticeRingEngine, DiscreteGaussianEngine>,
>;

pub(super) type InternalResult<T> = Result<T, C12MpCat5Error>;

pub(super) type InternalChildKeyReturn =
    InternalResult<boundary_wrappers::idempotency_primitives::StageIdempotencyKey>;

pub(super) type InternalCoinReturn =
    InternalResult<boundary_wrappers::single_use_wrapper::SingleUseWrapper>;

pub(super) type InternalDigestReturn = InternalResult<ParameterSetDigest>;

pub(super) type InternalSecretWrapperReturn =
    InternalResult<boundary_wrappers::secret_wrapper::SecretWrapper>;

pub(super) type InternalDeploymentBytesReturn = InternalResult<[u8; BYTES64_IDENTIFIER_BYTES]>;

pub(super) type InternalVerifiedPublicParamsReturn = InternalResult<VerifiedPublicParameters>;

pub(super) const MAX_VERIFIED_PP_CACHE_ENTRIES: usize = 4;

pub(super) type SharedPublicParameters = Arc<C12MpPublicParameters>;

pub(super) type CachedPublicParametersLookupReturn = Option<SharedPublicParameters>;

pub(super) struct CachedPublicParametersEntry {
    pub(super) digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) public_parameters: SharedPublicParameters,
}

pub(super) struct VerifiedPublicParameters {
    pub(super) parameter_set_digest: ParameterSetDigest,
    pub(super) digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) public_parameters: SharedPublicParameters,
}

pub(super) struct VerifiedPublicParametersInput<'a> {
    pub(super) operation: kem_port::declaration::KemOperation,
    pub(super) idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    pub(super) view: &'a C12MpParameterSetMaterialView,
}

pub(super) struct DrawEntropyCoinParams<'a> {
    pub(super) parent_key: &'a boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    pub(super) child_label: &'a [u8],
    pub(super) draw_byte_length: usize,
    pub(super) operation: kem_port::declaration::KemOperation,
    pub(super) output_slot: kem_port::declaration::KemOutputSlot,
}

pub(super) struct ExpandPublisherXofCoinParams<'a> {
    pub(super) parent_key: &'a boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    pub(super) child_label: &'a [u8],
    pub(super) domain_tag_bytes: &'a [u8],
    pub(super) public_prefix_bytes: Vec<u8>,
    pub(super) asset_derivation_seed: boundary_wrappers::secret_wrapper::SecretWrapper,
    pub(super) output_byte_length: usize,
    pub(super) operation: kem_port::declaration::KemOperation,
    pub(super) output_slot: kem_port::declaration::KemOutputSlot,
}

pub(super) struct ComputeParamsetDigestParams<'a> {
    pub(super) parent_key: &'a boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    pub(super) matrix_a_bytes: &'a [u8],
    pub(super) target_syndrome_u_bytes: &'a [u8],
    pub(super) public_hint_z_pub_bytes: &'a [u8],
    pub(super) operation: kem_port::declaration::KemOperation,
    pub(super) output_slot: kem_port::declaration::KemOutputSlot,
}

pub(super) type InternalParameterSetViewReturn = InternalResult<C12MpParameterSetMaterialView>;

pub(super) type InternalIssuanceSecretViewReturn =
    InternalResult<protocol_products::credential_forms::C12MpIssuanceSecretMaterialView>;

pub(super) type InternalCredentialViewReturn =
    InternalResult<protocol_products::credential_forms::C12MpCredentialMaterialView>;

pub(super) type InternalCapsuleViewReturn =
    InternalResult<protocol_products::capsule_and_key_forms::C12MpCapsuleMaterialView>;

pub(super) type BoxedKemError = Box<kem_port::error::KemError>;

pub(super) type InternalSetupReturn = Result<kem_port::port::KemSetupOutput, BoxedKemError>;

pub(super) type InternalIssueReturn = Result<kem_port::port::KemIssueOutput, BoxedKemError>;

pub(super) type InternalReissueReturn = Result<kem_port::port::KemReissueOutput, BoxedKemError>;

pub(super) type InternalEncapsulateReturn =
    Result<kem_port::port::KemEncapsulateOutput, BoxedKemError>;

pub(super) type InternalDecapsulateReturn =
    Result<kem_port::port::KemDecapsulateOutput, BoxedKemError>;

/// Thin pure-Rust Category 5 `[MP12]` `Module-LWE` `C12-MP` (`IdentityScope::Asset`, `Alternative B`) concrete adapter implementing [`kem_port::port::IKemPort`] with complete algebraic-capability isolation (`CD-08`, `CR-08`, `E93`, `E94`, `R01`, `R09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-08, CR-08, E93, R01, R09, BRANCH-TRY-NEW-ADMIT-VALID-AND-PROJECT-METADATA, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL, BRANCH-SETUP-SUCCESS, BRANCH-ISSUE-SUCCESS-COMMITTED, BRANCH-REISSUE-SUCCESS-COMMITTED, BRANCH-ENCAPSULATE-SUCCESS, BRANCH-DECAPSULATE-SUCCESS
/// // Contract: C12MpCat5Kem::try_new validates narrow inner collaborator declarations and wiring, exposes canonical Category 5 asset-scope O(1)-capsule and unbounded-reissue metadata projections and secret-free Debug, refuses Entitlement-scope setup calls pre-decode with whole-error ReceiptFormRefusal, and completes setup -> issue -> 1D coset reissue -> O(1) encapsulate -> 0-byte FO decapsulate with exact 64-byte key agreement.
/// // Arrange: valid C12MpCat5Kem constructed with real CtMerkle hashing, Kmac256 KDF, and EntropyPortSubstitute collaborators, an Entitlement-scope KemSetupParams request, and Asset-scope setup/issue/reissue/encapsulate/decapsulate parameters.
/// // Act: inspect metadata projections and Debug output, poll IKemPort::setup on Entitlement scope, and execute Asset-scope setup, Mint issue, Resale reissue, O(1) encapsulate, and decapsulate with the reissued credential.
/// // Assert: projections match C12MpCat5 / Asset / SubgaussianFo / SupplyIndependentConstant / Unbounded / 32..=512 entropy scope, Entitlement setup equals whole KemError::from_receipt_form_refusal, reissue preserves compact e_rest byte width, encapsulate emits C12MpCat5Asset O(1) capsule, and decapsulate recovers the identical 64-byte key.
/// use std::collections::BTreeMap;
/// use std::future::Future;
/// use std::pin::{Pin, pin};
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
/// use concrete_hashing_ct_merkle::concrete::{
///     CtMerkleHashingConcreteConstructorParamsOverrides, build_ct_merkle_hashing_concrete,
/// };
/// use concrete_kdf_kmac256::concrete::{
///     Kmac256KdfConstructorParamsOverrides, build_kmac256_kdf,
/// };
/// use concrete_kem_c12_mp_cat5::concrete::{
///     C12_MP_CAT5_CANONICAL_PROFILE, C12MpCat5Kem, C12MpCat5KemConstructorParams,
/// };
/// use concrete_kem_c12_mp_cat5::declaration::{
///     ResolveC12MpCat5DeclarationDeps, ResolveC12MpCat5DeclarationParams,
///     ResolveC12MpCat5DeclarationPayload, resolve_c12_mp_cat5_declaration,
/// };
/// use concrete_kem_c12_mp_cat5::settings::{
///     C12MpCat5Settings, C12MpCat5SettingsConstructorParams,
/// };
/// use entropy_port::call::EntropyCallDeps;
/// use entropy_port::declaration::{
///     EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier, build_entropy_declaration,
/// };
/// use entropy_port::port_substitute::{
///     EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
/// };
/// use hashing_port::call::{HashingCallDeps, HashingCallMember};
/// use hashing_port::declaration::HashingIdentifier;
/// use kdf_port::call::KdfCallDeps;
/// use kdf_port::declaration::KdfIdentifier;
/// use kem_port::declaration::{
///     KemCapsuleGeometry, KemIdentifier, KemOperation, KemReissueHopBound,
///     KemStagePlanParamsOverrides, build_kem_stage_plan_params,
/// };
/// use kem_port::error::KemError;
/// use kem_port::port::{
///     IKemPort, KemDecapsulateInputOverrides, KemDecapsulateParamsOverrides,
///     KemDecapsulatePayloadOverrides, KemEncapsulateInputOverrides,
///     KemEncapsulateParamsOverrides, KemEncapsulatePayloadOverrides, KemIssueInputOverrides,
///     KemIssueParamsOverrides, KemIssuePayloadOverrides, KemReissueInputOverrides,
///     KemReissueParamsOverrides, KemReissuePayloadOverrides, KemSetupParamsOverrides,
///     KemSetupPayloadOverrides, build_kem_decapsulate_input, build_kem_decapsulate_params,
///     build_kem_decapsulate_payload, build_kem_encapsulate_input, build_kem_encapsulate_params,
///     build_kem_encapsulate_payload, build_kem_issue_input, build_kem_issue_params,
///     build_kem_issue_payload, build_kem_reissue_input, build_kem_reissue_params,
///     build_kem_reissue_payload, build_kem_setup_params, build_kem_setup_payload,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor,
///     SingleUseEncapsulatedKeyProductReceiptParams,
/// };
/// use protocol_products::compatibility_suite::{
///     CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
/// };
/// use protocol_products::credential_forms::{
///     CredentialForm, CredentialProductFormDescriptor, CredentialProductReceiptParams,
///     CredentialView, IdentityScope,
/// };
///
/// fn poll_ready<F: Future>(future: Pin<&mut F>) -> F::Output {
///     let mut cx = Context::from_waker(Waker::noop());
///     match future.poll(&mut cx) {
///         Poll::Ready(out) => out,
///         Poll::Pending => panic!("in-process C12MpCat5Kem doctest future resolved Pending"),
///     }
/// }
///
/// // Arrange
/// let settings = C12MpCat5Settings::try_new(C12MpCat5SettingsConstructorParams {
///     expected_member: KemIdentifier::C12MpCat5,
///     raw_document: serde_json::json!({}),
/// })?;
/// let declaration = resolve_c12_mp_cat5_declaration(
///     &ResolveC12MpCat5DeclarationDeps {},
///     ResolveC12MpCat5DeclarationParams {
///         expected_member: KemIdentifier::C12MpCat5,
///     },
///     ResolveC12MpCat5DeclarationPayload { settings },
/// )?
/// .declaration;
/// let entropy_decl =
///     build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides::default());
/// let entropy_sub: Arc<dyn entropy_port::port::IEntropyPort> = Arc::new(
///     build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
///         declaration: Some(entropy_decl),
///         ..EntropyPortSubstituteConstructorParamsOverrides::default()
///     }),
/// );
/// let ct_merkle = build_ct_merkle_hashing_concrete(
///     CtMerkleHashingConcreteConstructorParamsOverrides::default(),
/// );
/// let hashing_decl = ct_merkle.declaration().member_declaration().clone();
/// let kmac = build_kmac256_kdf(Kmac256KdfConstructorParamsOverrides::default());
/// let kdf_decl = kmac.member_declaration().clone();
/// let params = C12MpCat5KemConstructorParams {
///     declaration,
///     parameter_profile: C12_MP_CAT5_CANONICAL_PROFILE,
///     entropy_declaration: entropy_decl,
///     entropy_call_deps: EntropyCallDeps {
///         members: BTreeMap::from([(EntropyIdentifier::Os, entropy_sub)]),
///     },
///     hashing_declaration: hashing_decl.clone(),
///     hashing_call_deps: HashingCallDeps {
///         members: BTreeMap::from([(
///             HashingIdentifier::CtMerkle,
///             HashingCallMember {
///                 declaration: hashing_decl,
///                 port: Arc::new(ct_merkle),
///             },
///         )]),
///     },
///     kdf_declaration: kdf_decl,
///     kdf_call_deps: KdfCallDeps {
///         members: BTreeMap::from([(KdfIdentifier::Kmac256, kmac.into_port_handle())]),
///     },
/// };
///
/// // Act
/// let kem = C12MpCat5Kem::try_new(params)?;
/// let debug_text = format!("{kem:?}");
/// let entitlement_res = poll_ready(pin!(kem.setup(
///     build_kem_setup_params(KemSetupParamsOverrides {
///         plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
///             operation: Some(KemOperation::Setup),
///             identity_scope: Some(IdentityScope::Entitlement),
///             delivery_purpose: Some(None),
///         })),
///     }),
///     build_kem_setup_payload(KemSetupPayloadOverrides::default()),
/// )));
/// let setup_out = poll_ready(pin!(kem.setup(
///     build_kem_setup_params(KemSetupParamsOverrides::default()),
///     build_kem_setup_payload(KemSetupPayloadOverrides::default()),
/// )))?;
/// let issue_out = poll_ready(pin!(kem.issue(
///     build_kem_issue_params(KemIssueParamsOverrides::default()),
///     build_kem_issue_payload(KemIssuePayloadOverrides {
///         input: Some(build_kem_issue_input(KemIssueInputOverrides {
///             parameter_set: Some(setup_out.parameter_set.clone()),
///             issuance_secret: Some(setup_out.issuance_secret),
///             ..KemIssueInputOverrides::default()
///         })),
///         ..KemIssuePayloadOverrides::default()
///     }),
/// )))?;
/// let reissue_out = poll_ready(pin!(kem.reissue(
///     build_kem_reissue_params(KemReissueParamsOverrides::default()),
///     build_kem_reissue_payload(KemReissuePayloadOverrides {
///         input: Some(build_kem_reissue_input(KemReissueInputOverrides {
///             parameter_set: Some(setup_out.parameter_set.clone()),
///             source_credential: Some(issue_out.issued_credential.clone().into_single_use()?),
///             ..KemReissueInputOverrides::default()
///         })),
///         ..KemReissuePayloadOverrides::default()
///     }),
/// )))?;
/// let enc_out = poll_ready(pin!(kem.encapsulate(
///     build_kem_encapsulate_params(KemEncapsulateParamsOverrides::default()),
///     build_kem_encapsulate_payload(KemEncapsulatePayloadOverrides {
///         input: Some(build_kem_encapsulate_input(KemEncapsulateInputOverrides {
///             parameter_set: Some(setup_out.parameter_set.clone()),
///             ..KemEncapsulateInputOverrides::default()
///         })),
///         ..KemEncapsulatePayloadOverrides::default()
///     }),
/// )))?;
/// let dec_out = poll_ready(pin!(kem.decapsulate(
///     build_kem_decapsulate_params(KemDecapsulateParamsOverrides::default()),
///     build_kem_decapsulate_payload(KemDecapsulatePayloadOverrides {
///         input: Some(build_kem_decapsulate_input(KemDecapsulateInputOverrides {
///             parameter_set: Some(setup_out.parameter_set),
///             credential: Some(reissue_out.reissued_credential.clone()),
///             capsule: Some(enc_out.capsule.clone()),
///             ..KemDecapsulateInputOverrides::default()
///         })),
///         ..KemDecapsulatePayloadOverrides::default()
///     }),
/// )))?;
///
/// // Assert
/// assert_eq!(kem.member_identifier(), KemIdentifier::C12MpCat5);
/// assert_eq!(kem.parameter_profile(), C12_MP_CAT5_CANONICAL_PROFILE);
/// assert_eq!(kem.identity_scope(), IdentityScope::Asset);
/// assert_eq!(kem.single_use_scope(), SingleUseScope::AssetScope);
/// assert_eq!(kem.credential_form(), CredentialForm::C12MpCat5Asset);
/// assert_eq!(kem.kem_construction(), SuiteKemConstructionIdentifier::C12Mp);
/// assert_eq!(
///     kem.compatibility_statement_form(),
///     CompatibilityStatementFormDescriptor::PurePostQuantumLattice
/// );
/// assert_eq!(
///     kem.kem_declaration().capsule_geometry(),
///     KemCapsuleGeometry::SupplyIndependentConstant
/// );
/// assert_eq!(
///     kem.kem_declaration().reissue_hop_bound(),
///     KemReissueHopBound::Unbounded
/// );
/// assert_eq!(kem.scoped_entropy_declaration().draw_bounds().min_draw_byte_length(), 32);
/// assert_eq!(kem.scoped_entropy_declaration().draw_bounds().max_draw_byte_length(), 512);
/// assert!(debug_text.contains("c12_mp_cat5"));
/// assert!(debug_text.contains("cat5_subgaussian_fo"));
/// assert_eq!(
///     entitlement_res,
///     Err(KemError::from_receipt_form_refusal(KemOperation::Setup, None, None))
/// );
/// assert_eq!(enc_out.capsule.form_descriptor(), CapsuleFormDescriptor::C12MpCat5Asset);
/// let e_rest_lengths = [&issue_out.issued_credential, &reissue_out.reissued_credential].map(|cred| {
///     match cred
///         .decode_receipt(CredentialProductReceiptParams {
///             accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
///         })
///         .expect("C12MpCat5Asset credential decodes")
///     {
///         CredentialView::C12MpCat5Asset(mat) => mat.e_rest.expose_secret_bytes().len(),
///         other => panic!("unexpected credential view: {other:?}"),
///     }
/// });
/// assert_eq!(e_rest_lengths[0], e_rest_lengths[1]);
/// let [enc_key, dec_key] = [&enc_out.encapsulated_key, &dec_out.encapsulated_key].map(|product| {
///     product
///         .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
///             accepted_form: EncapsulatedKeyFormDescriptor::C12MpCat5Asset,
///         })
///         .expect("C12MpCat5Asset encapsulated key decodes")
/// });
/// assert_eq!(
///     enc_key.key_material.expose_secret_bytes(),
///     dec_key.key_material.expose_secret_bytes()
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct C12MpCat5Kem {
    pub(super) declaration: C12MpCat5Declaration,
    pub(super) parameter_profile: C12MpCat5ParameterProfile,
    pub(super) scoped_entropy_declaration: EntropyDeclaration,
    pub(super) entropy_call_deps: EntropyCallDeps,
    pub(super) hashing_declaration: HashingMemberDeclaration,
    pub(super) hashing_call_deps: HashingCallDeps,
    pub(super) kdf_declaration: KdfMemberDeclaration,
    pub(super) kdf_call_deps: KdfCallDeps,
    pub(super) parameter_descriptor: C12MpParameterDescriptor,
    pub(super) engine: ConcreteC12MpKemEngine,
    pub(super) verified_pp_cache: Arc<Mutex<Vec<CachedPublicParametersEntry>>>,
}
