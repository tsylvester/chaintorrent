//! Fixed `CR-01` `AES-256-CTR` `64/64` constants, bound concrete declaration value object, and
//! four-slot standalone declaration signature types for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseScope,
};
use cipher_port::declaration::{
    AES_CTR_64_64_MAX_COUNTER_VALUE, AES_CTR_COUNTER_BLOCK_BYTES, CIPHER_IV_64_ENCODED_BYTES,
    CipherCrashRepetitionBehavior, CipherDeclarationError, CipherEffectPosture, CipherIdentifier,
    CipherInnerSelectionPolicy, CipherMemberDeclaration, MAX_CIPHER_SLICE_BYTES,
};
use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use protocol_products::compatibility_suite::{AES_CTR_64_IV_BYTES, SuitePayloadCipherIdentifier};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, AES_CTR_BLOCK_BYTES,
    CounterLayout,
};

use crate::settings::Aes256CtrSettings;

/// Fixed payload-cipher member identifier for this concrete package (`CR-01`).
pub const AES_256_CTR_MEMBER_IDENTIFIER: CipherIdentifier = CipherIdentifier::Aes256Ctr;

/// Fixed compatibility-suite payload-cipher identifier bound to `AES-256-CTR` (`CR-01`).
pub const AES_256_CTR_SUITE_PAYLOAD_CIPHER: SuitePayloadCipherIdentifier =
    SuitePayloadCipherIdentifier::Aes256Ctr;

/// Fixed disjoint `64`-bit IV ‖ `64`-bit block-counter layout (`2^68` bytes = `256 EiB`) (`CR-01`).
pub const AES_256_CTR_COUNTER_LAYOUT: CounterLayout = CounterLayout::SixtyFourIvSixtyFour;

/// Symmetric `256`-bit piece-group key width in bytes (`32`) (`CR-01`).
pub const AES_256_CTR_KEY_BYTES: usize = AES_256_PIECE_GROUP_KEY_BYTES;

/// Disjoint `64`-bit deployment initialization-vector width in bytes (`8`) (`CR-01`).
pub const AES_256_CTR_IV_BYTES: usize = AES_CTR_64_IV_BYTES;

/// Disjoint `128`-bit AES-CTR counter-block width in bytes (`16`) (`CR-01`).
pub const AES_256_CTR_COUNTER_BLOCK_BYTES: usize = AES_CTR_COUNTER_BLOCK_BYTES;

/// AES-CTR cipher block width in bytes (`16`) (`CR-01`).
pub const AES_256_CTR_BLOCK_BYTES: u32 = AES_CTR_BLOCK_BYTES;

/// Maximum non-wrapping `16`-byte block count under `64/64` (`2^64`) (`CR-01`).
pub const AES_256_CTR_MAX_BLOCKS: u128 = AES_CTR_64_64_MAX_BLOCKS;

/// Highest valid `64`-bit block counter value before checked overflow (`u64::MAX`) (`CR-01`).
pub const AES_256_CTR_MAX_COUNTER_VALUE: u64 = AES_CTR_64_64_MAX_COUNTER_VALUE;

/// Maximum non-wrapping addressable deployment byte extent under `64/64` (`2^68` = `256 EiB`)
/// (`CR-01`).
pub const AES_256_CTR_MAX_ADDRESSABLE_BYTES: u128 = AES_CTR_64_64_MAX_ADDRESSABLE_BYTES;

/// Inclusive per-call slice payload byte ceiling (`4_194_304`, `4 MiB`) (`CR-01`).
pub const AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES: u32 = MAX_CIPHER_SLICE_BYTES;

/// Exact `V1`-encoded byte length of a `64`-bit `CipherIvProduct` (`75`) (`CR-01`).
pub const AES_256_CTR_IV_ENCODED_BYTES: usize = CIPHER_IV_64_ENCODED_BYTES;

/// Secret material classification for `256`-bit AES-CTR piece-group keys (`CR-01`).
pub const AES_256_CTR_KEY_MATERIAL_KIND: SecretMaterialKind = SecretMaterialKind::PieceGroupKey;

/// Persistence custody classification confining `256`-bit piece-group keys to process memory
/// (`CR-01`).
pub const AES_256_CTR_KEY_CUSTODY_CLASS: SecretCustodyClass = SecretCustodyClass::MemoryOnly;

/// Non-secret single-use artifact classification for initial encryption IV allocations (`CR-01`).
pub const AES_256_CTR_SINGLE_USE_IV_MATERIAL_KIND: PublicSingleUseMaterialKind =
    PublicSingleUseMaterialKind::PayloadCipherIv;

/// Identity-scope classification for single-use `AES-256-CTR` initialization vectors (`CR-01`).
pub const AES_256_CTR_SINGLE_USE_IV_SCOPE: SingleUseScope = SingleUseScope::Unscoped;

/// Closed bounded [`SingleUseFormDescriptor`] admitted on [`cipher_port::declaration::CipherOperation::Encrypt`]
/// for single-use `64`-bit deployment IV allocations (`75` encoded bytes) (`CR-01`).
pub const AES_256_CTR_SINGLE_USE_IV_FORM: SingleUseFormDescriptor =
    SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };

/// Fixed inner family selection policy (`None`: zero inner family calls) (`CR-01`).
pub const AES_256_CTR_INNER_SELECTION_POLICY: CipherInnerSelectionPolicy =
    CipherInnerSelectionPolicy::None;

/// Fixed side-effect posture (`PureInProcessTransform`: zero irreversible side effects) (`CR-01`).
pub const AES_256_CTR_EFFECT_POSTURE: CipherEffectPosture =
    CipherEffectPosture::PureInProcessTransform;

/// Fixed crash-repetition posture (`DeterministicIdempotentRecomputation`) (`CR-01`).
pub const AES_256_CTR_CRASH_REPETITION: CipherCrashRepetitionBehavior =
    CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation;

/// Bound static concrete declaration value object pairing pre-fold admitted [`Aes256CtrSettings`]
/// with the validated `64/64` [`CipherMemberDeclaration`] for [`CipherIdentifier::Aes256Ctr`]
/// (`CR-01`).
///
/// Omits `Default` and every public constructor outside [`super::declare_aes_256_ctr`] so
/// downstream `error`, `concrete`, and composition roots cannot forge an unvalidated or
/// `CounterLayout::NinetySixIvThirtyTwo` declaration.
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-DECLARE-AES-256-CTR-VALID, BRANCH-DECLARATION-ACCESSORS
/// // Contract: declare_aes_256_ctr binds admitted Aes256CtrSettings to the validated 64/64 CipherMemberDeclaration for CipherIdentifier::Aes256Ctr and exposes every read-only scalar, custody, posture, and declaration accessor.
/// // Arrange: admit empty JSON {} settings via admit_settings and prepare fieldless DeclareAes256CtrDeps and DeclareAes256CtrParams.
/// // Act: invoke declare_aes_256_ctr and query settings(), member(), suite_payload_cipher(), counter_layout(), key_material_kind(), key_custody_class(), single_use_iv_form(), inner_selection_policy(), effect_posture(), crash_repetition(), member_declaration(), and into_member_declaration().
/// // Assert: every accessor matches the fixed CR-01 64/64 constants and member_declaration equals CipherIdentifier::Aes256Ctr.declaration().
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use cipher_port::declaration::{
///     CipherCrashRepetitionBehavior, CipherEffectPosture, CipherIdentifier,
///     CipherInnerSelectionPolicy,
/// };
/// use concrete_cipher_aes_256_ctr::declaration::{
///     AES_256_CTR_SINGLE_USE_IV_FORM, DeclareAes256CtrDeps, DeclareAes256CtrParams,
///     DeclareAes256CtrPayload, declare_aes_256_ctr,
/// };
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
/// use protocol_products::piece_geometry::CounterLayout;
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let deps = DeclareAes256CtrDeps {};
/// let params = DeclareAes256CtrParams {};
/// let payload = DeclareAes256CtrPayload { settings };
///
/// // Act
/// let declaration = declare_aes_256_ctr(&deps, params, payload)?.declaration;
///
/// // Assert
/// assert_eq!(declaration.settings(), settings);
/// assert_eq!(declaration.member(), CipherIdentifier::Aes256Ctr);
/// assert_eq!(
///     declaration.suite_payload_cipher(),
///     SuitePayloadCipherIdentifier::Aes256Ctr
/// );
/// assert_eq!(
///     declaration.counter_layout(),
///     CounterLayout::SixtyFourIvSixtyFour
/// );
/// assert_eq!(
///     declaration.key_material_kind(),
///     SecretMaterialKind::PieceGroupKey
/// );
/// assert_eq!(
///     declaration.key_custody_class(),
///     SecretCustodyClass::MemoryOnly
/// );
/// assert_eq!(
///     declaration.single_use_iv_form(),
///     AES_256_CTR_SINGLE_USE_IV_FORM
/// );
/// assert_eq!(
///     declaration.inner_selection_policy(),
///     CipherInnerSelectionPolicy::None
/// );
/// assert_eq!(
///     declaration.effect_posture(),
///     CipherEffectPosture::PureInProcessTransform
/// );
/// assert_eq!(
///     declaration.crash_repetition(),
///     CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation
/// );
/// let expected_member_decl = CipherIdentifier::Aes256Ctr.declaration();
/// assert_eq!(declaration.member_declaration(), &expected_member_decl);
/// assert_eq!(declaration.into_member_declaration(), expected_member_decl);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aes256CtrDeclaration {
    pub(super) settings: Aes256CtrSettings,
    pub(super) member_declaration: CipherMemberDeclaration,
}

/// Fieldless collaborator slot for [`super::declare_aes_256_ctr`], empty because constructing the
/// static `AES-256-CTR` [`CipherMemberDeclaration`] is a pure synchronous in-memory operation
/// calling zero ports, OS services, or inner families (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrDeps {}

/// Fieldless trusted parameter slot for [`super::declare_aes_256_ctr`], empty because this folder
/// binds [`CipherIdentifier::Aes256Ctr`], [`SuitePayloadCipherIdentifier::Aes256Ctr`], and
/// [`CounterLayout::SixtyFourIvSixtyFour`] directly (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrParams {}

/// Trusted payload slot for [`super::declare_aes_256_ctr`] carrying the pre-fold admitted
/// zero-setting value object from [`crate::settings`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeclareAes256CtrPayload {
    /// Pre-fold admitted zero-setting value object bound to [`CipherIdentifier::Aes256Ctr`].
    pub settings: Aes256CtrSettings,
}

/// Named success arm returned by [`super::declare_aes_256_ctr`] carrying the bound static
/// [`Aes256CtrDeclaration`] (`CR-01`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeclareAes256CtrSuccessReturn {
    /// Validated static `AES-256-CTR` `64/64` concrete declaration.
    pub declaration: Aes256CtrDeclaration,
}

/// Named error arm alias returned by [`super::declare_aes_256_ctr`], propagating
/// [`CipherDeclarationError`] from [`CipherMemberDeclaration::try_new`] unchanged (`CR-01`).
pub type DeclareAes256CtrErrorReturn = CipherDeclarationError;

/// Named two-arm outcome returned by [`super::declare_aes_256_ctr`] (`CR-01`).
pub type DeclareAes256CtrReturn =
    Result<DeclareAes256CtrSuccessReturn, DeclareAes256CtrErrorReturn>;

/// Named four-slot trusted function pointer signature for [`super::declare_aes_256_ctr`] (`CR-01`).
pub type DeclareAes256CtrFn = fn(
    &DeclareAes256CtrDeps,
    DeclareAes256CtrParams,
    DeclareAes256CtrPayload,
) -> DeclareAes256CtrReturn;
