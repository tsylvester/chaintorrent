//! Closed single-use scope, payload-confidentiality, public-material, commit-mode, and form-descriptor classifications and framing constants for [`super`].

use crate::secret_wrapper::SecretFormDescriptor;

/// Minimum declared and actual single-use payload length in bytes (`1`, matching [`crate::secret_wrapper::MIN_SECRET_BYTE_LENGTH`]).
pub const MIN_SINGLE_USE_BYTE_LENGTH: usize = 1;

/// Maximum declared and actual single-use payload length in bytes (`8_388_608`, 8 MiB, matching [`crate::secret_wrapper::MAX_SECRET_BYTE_LENGTH`]).
pub const MAX_SINGLE_USE_BYTE_LENGTH: usize = 8_388_608;

/// Maximum public transcript `context` byte length accepted by [`super::SingleUseWrapper::keyed_digest`] (`65_535`, leaving 1 byte for [`SingleUseScope::tag`] framing inside [`crate::secret_wrapper::MAX_DIGEST_CONTEXT_BYTE_LENGTH`]).
pub const MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH: usize = 65_535;

/// Distinct domain-separation prefix tag (`0x80_u8`, disjoint from [`crate::secret_wrapper::SecretMaterialKind::tag`] `1_u8..=16_u8`) framing [`SingleUseFormDescriptor::PublicUnscoped`] inputs in [`super::SingleUseWrapper::keyed_digest`].
pub const PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG: u8 = 0x80_u8;

/// Closed identity-scope classification governing a [`super::SingleUseWrapper`] and holder-assisted grant admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CD-08, BRANCH-SCOPE-SPELLING, BRANCH-SCOPE-TAG, BRANCH-SCOPE-ADMITS-HOLDER-GRANT-ASSET, BRANCH-SCOPE-REFUSES-HOLDER-GRANT-NON-ASSET
/// // Contract: SingleUseScope::name and tag return canonical spellings and nonzero tags, and admits_holder_assisted_grant admits AssetScope alone.
/// // Arrange: all three closed SingleUseScope variants.
/// // Act: read canonical spellings, nonzero tags, and evaluate admits_holder_assisted_grant on each variant.
/// // Assert: spellings match "unscoped", "asset_scope", and "entitlement_scope", tags equal 1..=3, and only AssetScope returns true.
/// use ct_boundary_wrappers::single_use_wrapper::SingleUseScope;
///
/// // Arrange
/// let unscoped = SingleUseScope::Unscoped;
/// let asset = SingleUseScope::AssetScope;
/// let entitlement = SingleUseScope::EntitlementScope;
///
/// // Act
/// let unscoped_admitted = unscoped.admits_holder_assisted_grant();
/// let asset_admitted = asset.admits_holder_assisted_grant();
/// let entitlement_admitted = entitlement.admits_holder_assisted_grant();
///
/// // Assert
/// assert_eq!(unscoped.name(), "unscoped");
/// assert_eq!(asset.name(), "asset_scope");
/// assert_eq!(entitlement.name(), "entitlement_scope");
/// assert_eq!(unscoped.tag(), 1_u8);
/// assert_eq!(asset.tag(), 2_u8);
/// assert_eq!(entitlement.tag(), 3_u8);
/// assert!(!unscoped_admitted);
/// assert!(asset_admitted);
/// assert!(!entitlement_admitted);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseScope {
    /// Single-use secret or public material carrying no asset or entitlement credential-KEM scope.
    Unscoped,
    /// Single-use material bound to an asset-scoped credential-KEM suite eligible for holder-assisted grant authorship.
    AssetScope,
    /// Single-use material bound to an entitlement-scoped credential-KEM suite where holder-assisted grant authorship is refused.
    EntitlementScope,
}

/// Closed payload-confidentiality classification distinguishing secret-backed and non-secret public single-use material.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, FF-04, BRANCH-PAYLOAD-KIND-SPELLING, BRANCH-PAYLOAD-KIND-TAG
/// // Contract: SingleUsePayloadKind::name and tag map Secret and Public to distinct canonical spellings and nonzero u8 tags.
/// // Arrange: both closed SingleUsePayloadKind variants.
/// // Act: read name() and tag() on Secret and Public.
/// // Assert: Secret maps to ("secret", 1_u8) and Public maps to ("public", 2_u8).
/// use ct_boundary_wrappers::single_use_wrapper::SingleUsePayloadKind;
///
/// // Arrange
/// let secret_kind = SingleUsePayloadKind::Secret;
/// let public_kind = SingleUsePayloadKind::Public;
///
/// // Act
/// let secret_pair = (secret_kind.name(), secret_kind.tag());
/// let public_pair = (public_kind.name(), public_kind.tag());
///
/// // Assert
/// assert_eq!(secret_pair, ("secret", 1_u8));
/// assert_eq!(public_pair, ("public", 2_u8));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUsePayloadKind {
    /// Secret-backed single-use material carried inside a private [`crate::secret_wrapper::SecretWrapper`].
    Secret,
    /// Non-secret single-use artifact carried inside a private zeroize-on-drop byte buffer.
    Public,
}

/// Closed non-secret single-use artifact identifier classifying [`SingleUseFormDescriptor::PublicUnscoped`] payloads.
///
/// # Examples
///
/// ```
/// // Covers: FF-04, BRANCH-PUBLIC-MATERIAL-KIND-SPELLING, BRANCH-PUBLIC-MATERIAL-KIND-TAG
/// // Contract: PublicSingleUseMaterialKind::name and tag map every closed variant to its distinct snake-case spelling and nonzero tag 1..=5.
/// // Arrange: all five closed PublicSingleUseMaterialKind variants.
/// // Act: read name() and tag() for each variant.
/// // Assert: spellings and tags equal the declared canonical (name, tag) pairs across 1_u8..=5_u8.
/// use ct_boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
///
/// // Arrange
/// let variants = [
///     PublicSingleUseMaterialKind::DeploymentId,
///     PublicSingleUseMaterialKind::PayloadCipherIv,
///     PublicSingleUseMaterialKind::SignedIntent,
///     PublicSingleUseMaterialKind::ClaimVoucher,
///     PublicSingleUseMaterialKind::PresenceConfirmationNonce,
/// ];
///
/// // Act
/// let actual = variants.map(|kind| (kind.name(), kind.tag()));
///
/// // Assert
/// assert_eq!(
///     actual,
///     [
///         ("deployment_id", 1_u8),
///         ("payload_cipher_iv", 2_u8),
///         ("signed_intent", 3_u8),
///         ("claim_voucher", 4_u8),
///         ("presence_confirmation_nonce", 5_u8),
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublicSingleUseMaterialKind {
    /// Non-secret single-use deployment identifier artifact (`"deployment_id"`, tag `1_u8`).
    DeploymentId,
    /// Non-secret single-use payload cipher initialization vector (`"payload_cipher_iv"`, tag `2_u8`).
    PayloadCipherIv,
    /// Non-secret single-use signed account intent frame (`"signed_intent"`, tag `3_u8`).
    SignedIntent,
    /// Non-secret single-use claim-verifier voucher frame (`"claim_voucher"`, tag `4_u8`).
    ClaimVoucher,
    /// Non-secret single-use operator or device presence-confirmation nonce (`"presence_confirmation_nonce"`, tag `5_u8`).
    PresenceConfirmationNonce,
}

/// Closed consumption-transition mode supplied to [`super::SingleUseWrapper::commit`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-COMMIT-MODE-SPELLING, BRANCH-COMMIT-MODE-TAG
/// // Contract: SingleUseCommitMode::name and tag map every closed commit mode to its canonical snake-case spelling and nonzero tag.
/// // Arrange: all three closed SingleUseCommitMode variants.
/// // Act: read canonical spellings and framing tags via SingleUseCommitMode::name and tag.
/// // Assert: spellings and tags match ("durable_store_custody", 1_u8), ("output_emission", 2_u8), and ("holder_assisted_grant_emission", 3_u8).
/// use ct_boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
///
/// // Arrange
/// let custody = SingleUseCommitMode::DurableStoreCustody;
/// let emission = SingleUseCommitMode::OutputEmission;
/// let grant = SingleUseCommitMode::HolderAssistedGrantEmission;
///
/// // Act
/// let custody_pair = (custody.name(), custody.tag());
/// let emission_pair = (emission.name(), emission.tag());
/// let grant_pair = (grant.name(), grant.tag());
///
/// // Assert
/// assert_eq!(custody_pair, ("durable_store_custody", 1_u8));
/// assert_eq!(emission_pair, ("output_emission", 2_u8));
/// assert_eq!(grant_pair, ("holder_assisted_grant_emission", 3_u8));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseCommitMode {
    /// Consumption upon transferring single-use custody to a durable idempotency store (`CustodyProtected` secret or `PublicUnscoped` material).
    DurableStoreCustody,
    /// Consumption upon emitting stage or transform output with no irreversible effect.
    OutputEmission,
    /// Consumption upon emitting a holder-assisted zero-price grant (`AssetScope` material only).
    HolderAssistedGrantEmission,
}

/// Closed bounded form descriptor enumerating secret-backed scoped forms alongside non-secret [`SingleUseFormDescriptor::PublicUnscoped`] forms.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, CD-08, BRANCH-FORM-DESCRIPTOR-DISPLAY@v2
/// // Contract: Display formats secret-backed SingleUseFormDescriptor variants as <scope>:<secret_form>.
/// // Arrange: SingleUseFormDescriptor::AssetScoped wrapping a 32-byte DecryptedCredential SecretFormDescriptor.
/// // Act: format the descriptor via std::fmt::Display.
/// // Assert: rendered string equals "asset_scope:decrypted_credential:memory_only:32B".
/// use ct_boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use ct_boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
///
/// // Arrange
/// let descriptor = SingleUseFormDescriptor::AssetScoped {
///     secret_form: SecretFormDescriptor::DecryptedCredential {
///         declared_byte_length: 32,
///     },
/// };
///
/// // Act
/// let rendered = descriptor.to_string();
///
/// // Assert
/// assert_eq!(rendered, "asset_scope:decrypted_credential:memory_only:32B");
/// ```
///
/// ```
/// // Covers: FF-04, BRANCH-FORM-DESCRIPTOR-DISPLAY-PUBLIC
/// // Contract: Display formats SingleUseFormDescriptor::PublicUnscoped as unscoped:public:<material_kind>:<declared_byte_length>B.
/// // Arrange: SingleUseFormDescriptor::PublicUnscoped for SignedIntent with declared_byte_length 128.
/// // Act: format the public descriptor via std::fmt::Display.
/// // Assert: rendered string equals "unscoped:public:signed_intent:128B".
/// use ct_boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseFormDescriptor,
/// };
///
/// // Arrange
/// let descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 128,
/// };
///
/// // Act
/// let rendered = descriptor.to_string();
///
/// // Assert
/// assert_eq!(rendered, "unscoped:public:signed_intent:128B");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleUseFormDescriptor {
    /// Unscoped secret-backed single-use form descriptor wrapping `secret_form`.
    Unscoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Asset-scoped secret-backed single-use form descriptor wrapping `secret_form`.
    AssetScoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Entitlement-scoped secret-backed single-use form descriptor wrapping `secret_form`.
    EntitlementScoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Non-secret unscoped single-use form descriptor pairing `material_kind` with `declared_byte_length`.
    PublicUnscoped {
        /// Closed non-secret single-use artifact identifier.
        material_kind: PublicSingleUseMaterialKind,
        /// Declared payload byte length bounded on wrapper construction to `[MIN_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_BYTE_LENGTH]`.
        declared_byte_length: usize,
    },
}
