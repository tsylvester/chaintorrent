//! Public boundary types, closed single-use scope and commit-mode identifiers, form descriptors, move-only wrapper, commit outcomes, constants, and typed error surface for [`super`].

use crate::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperError};

/// Maximum public transcript `context` byte length accepted by [`SingleUseWrapper::keyed_digest`] (`65_535`, leaving 1 byte for [`SingleUseScope::tag`] framing inside [`crate::secret_wrapper::MAX_DIGEST_CONTEXT_BYTE_LENGTH`]).
pub const MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH: usize = 65_535;

/// Closed identity-scope classification governing a [`SingleUseWrapper`] and holder-assisted grant admission.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, CD-08, BRANCH-SCOPE-SPELLING, BRANCH-SCOPE-ADMITS-HOLDER-GRANT-ASSET, BRANCH-SCOPE-REFUSES-HOLDER-GRANT-NON-ASSET
/// // Contract: SingleUseScope::name returns canonical snake-case spellings and admits holder-assisted grants only for AssetScope.
/// // Arrange: all three closed SingleUseScope variants.
/// // Act: read canonical spellings and evaluate admits_holder_assisted_grant on each variant.
/// // Assert: spellings match "unscoped", "asset_scope", and "entitlement_scope"; only AssetScope returns true.
/// use boundary_wrappers::single_use_wrapper::SingleUseScope;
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
/// assert!(!unscoped_admitted);
/// assert!(asset_admitted);
/// assert!(!entitlement_admitted);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleUseScope {
    /// Single-use secret material carrying no asset or entitlement credential-KEM scope.
    Unscoped,
    /// Single-use material bound to an asset-scoped credential-KEM suite eligible for holder-assisted grant authorship.
    AssetScope,
    /// Single-use material bound to an entitlement-scoped credential-KEM suite where holder-assisted grant authorship is refused.
    EntitlementScope,
}

/// Closed consumption-transition mode supplied to [`SingleUseWrapper::commit`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-COMMIT-MODE-SPELLING
/// // Contract: SingleUseCommitMode::name maps every closed commit mode to its canonical snake-case spelling.
/// // Arrange: all three closed SingleUseCommitMode variants.
/// // Act: read canonical spellings via SingleUseCommitMode::name.
/// // Assert: spellings match "durable_store_custody", "output_emission", and "holder_assisted_grant_emission".
/// use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
///
/// // Arrange
/// let custody = SingleUseCommitMode::DurableStoreCustody;
/// let emission = SingleUseCommitMode::OutputEmission;
/// let grant = SingleUseCommitMode::HolderAssistedGrantEmission;
///
/// // Act
/// let custody_name = custody.name();
/// let emission_name = emission.name();
/// let grant_name = grant.name();
///
/// // Assert
/// assert_eq!(custody_name, "durable_store_custody");
/// assert_eq!(emission_name, "output_emission");
/// assert_eq!(grant_name, "holder_assisted_grant_emission");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleUseCommitMode {
    /// Consumption upon transferring single-use custody to an encrypted durable idempotency store (`CustodyProtected` material only).
    DurableStoreCustody,
    /// Consumption upon emitting stage or transform output with no irreversible effect.
    OutputEmission,
    /// Consumption upon emitting a holder-assisted zero-price grant (`AssetScope` material only).
    HolderAssistedGrantEmission,
}

/// Closed bounded form descriptor pairing a [`SingleUseScope`] variant with its underlying [`SecretFormDescriptor`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, CD-08, BRANCH-FORM-DESCRIPTOR-DISPLAY
/// // Contract: Display formats SingleUseFormDescriptor as <scope>:<secret_form>.
/// // Arrange: SingleUseFormDescriptor::AssetScoped wrapping a 32-byte DecryptedCredential SecretFormDescriptor.
/// // Act: format the descriptor via std::fmt::Display.
/// // Assert: rendered string equals "asset_scope:decrypted_credential:memory_only:32B".
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleUseFormDescriptor {
    /// Unscoped single-use form descriptor wrapping `secret_form`.
    Unscoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Asset-scoped single-use form descriptor wrapping `secret_form`.
    AssetScoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
    /// Entitlement-scoped single-use form descriptor wrapping `secret_form`.
    EntitlementScoped {
        /// Underlying closed secret form descriptor declaring material kind, custody class, and byte length.
        secret_form: SecretFormDescriptor,
    },
}

/// Constructor input moving a validated [`SecretWrapper`] into move-only [`SingleUseWrapper`] custody.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseWrapperConstructorParams {
    /// Closed single-use form descriptor whose [`SingleUseFormDescriptor::secret_form`] must match `secret.form_descriptor()`.
    pub form_descriptor: SingleUseFormDescriptor,
    /// Owned [`SecretWrapper`] moved into private non-cloneable single-use custody (or dropped and zeroized immediately on mismatch).
    pub secret: SecretWrapper,
}

/// Move-only single-use boundary wrapper enforcing borrow-only receipt inspection, scope-gated grant admission, single commit consumption, and zeroize-on-drop custody.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, BRANCH-INSPECT-FOR-RECEIPT-BORROW, BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS
/// // Contract: inspect_for_receipt borrows secret bytes without consuming the wrapper, and commit consumes it once into a secret-free receipt.
/// // Arrange: construct an Unscoped 4-byte ProtocolWitness SingleUseWrapper.
/// // Act: borrow bytes via inspect_for_receipt, then consume the wrapper via commit under OutputEmission.
/// // Assert: borrowed slice matches the 4-byte secret and commit returns SingleUseCommitReceipt for OutputEmission.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::ProtocolWitness {
///     declared_byte_length: 4,
/// };
/// let form_descriptor = SingleUseFormDescriptor::Unscoped { secret_form };
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: secret_form,
///     secret_bytes: vec![0x10, 0x20, 0x30, 0x40],
/// })?;
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     secret,
/// })?;
///
/// // Act
/// let receipt_bytes = wrapper
///     .inspect_for_receipt(ReceiptInspectionParams {
///         accepted_form: form_descriptor,
///     })?
///     .to_vec();
/// let receipt = wrapper
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::OutputEmission,
///     })
///     .map_err(|err| err.reason)?;
///
/// // Assert
/// assert_eq!(receipt_bytes, vec![0x10, 0x20, 0x30, 0x40]);
/// assert_eq!(
///     receipt,
///     SingleUseCommitReceipt {
///         form_descriptor,
///         commit_mode: SingleUseCommitMode::OutputEmission,
///     }
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-07, CD-08, BRANCH-HOLDER-GRANT-ADMITTED-ASSET-SCOPE, BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE
/// // Contract: admit_holder_assisted_grant admits AssetScoped material and refuses EntitlementScoped material without consuming either wrapper.
/// // Arrange: construct one AssetScoped and one EntitlementScoped DecryptedCredential SingleUseWrapper.
/// // Act: evaluate admit_holder_assisted_grant on both wrappers by shared reference.
/// // Assert: AssetScoped returns Ok(asset_form) and EntitlementScoped returns Err(HolderAssistedGrantRefusedForScope).
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
///     SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::DecryptedCredential {
///     declared_byte_length: 4,
/// };
/// let asset_form = SingleUseFormDescriptor::AssetScoped { secret_form };
/// let entitlement_form = SingleUseFormDescriptor::EntitlementScoped { secret_form };
/// let asset_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: asset_form,
///     secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![1, 2, 3, 4],
///     })?,
/// })?;
/// let entitlement_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: entitlement_form,
///     secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![5, 6, 7, 8],
///     })?,
/// })?;
///
/// // Act
/// let admitted = asset_wrapper.admit_holder_assisted_grant();
/// let refused = entitlement_wrapper.admit_holder_assisted_grant();
///
/// // Assert
/// assert_eq!(admitted, Ok(asset_form));
/// assert_eq!(
///     refused,
///     Err(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///         scope: SingleUseScope::EntitlementScope,
///     })
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-07, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY, BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY
/// // Contract: Debug and Display on SingleUseWrapper emit form_descriptor metadata alone and never expose secret bytes.
/// // Arrange: construct an AssetScoped WrappingKey SingleUseWrapper holding ASCII secret payload "SINGLE_USE_KEY!!".
/// // Act: format the wrapper with Debug and Display.
/// // Assert: formatted strings match form-descriptor-only text and omit "SINGLE_USE_KEY".
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseWrapper, SingleUseWrapperConstructorParams,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 16,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form },
///     secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: b"SINGLE_USE_KEY!!".to_vec(),
///     })?,
/// })?;
///
/// // Act
/// let debug_text = format!("{wrapper:?}");
/// let display_text = format!("{wrapper}");
///
/// // Assert
/// assert_eq!(
///     debug_text,
///     "SingleUseWrapper { form_descriptor: AssetScoped { secret_form: WrappingKey { declared_byte_length: 16 } } }"
/// );
/// assert_eq!(
///     display_text,
///     "SingleUseWrapper(asset_scope:wrapping_key:custody_protected:16B)"
/// );
/// assert!(!debug_text.contains("SINGLE_USE_KEY"));
/// assert!(!display_text.contains("SINGLE_USE_KEY"));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUseWrapper {
    pub(super) form_descriptor: SingleUseFormDescriptor,
    pub(super) secret: SecretWrapper,
}

/// Borrow-only receipt-decoder inspection parameters consumed by [`SingleUseWrapper::inspect_for_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReceiptInspectionParams {
    /// Expected [`SingleUseFormDescriptor`] required by the receiving stage or receipt decoder before borrowing secret bytes.
    pub accepted_form: SingleUseFormDescriptor,
}

/// Consuming commit transition parameters supplied to [`SingleUseWrapper::commit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCommitParams {
    /// Target [`SingleUseCommitMode`] governing custody or emission admission before wrapper consumption.
    pub mode: SingleUseCommitMode,
}

/// Secret-free consumption receipt returned when [`SingleUseWrapper::commit`] admits and consumes a wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SingleUseCommitReceipt {
    /// Closed [`SingleUseFormDescriptor`] of the consumed single-use wrapper.
    pub form_descriptor: SingleUseFormDescriptor,
    /// Admitted [`SingleUseCommitMode`] under which consumption completed.
    pub commit_mode: SingleUseCommitMode,
}

/// Move-only pre-effect commit refusal pairing a secret-free [`SingleUseWrapperError`] reason with the intact unconsumed [`SingleUseWrapper`].
///
/// # Examples
///
/// ```
/// // Covers: CR-07, CD-08, BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE, BRANCH-COMMIT-ERROR-INTO-UNCONSUMED
/// // Contract: refused commit returns SingleUseCommitError preserving the unconsumed SingleUseWrapper for move recovery.
/// // Arrange: construct an EntitlementScoped DecryptedCredential SingleUseWrapper.
/// // Act: attempt commit under HolderAssistedGrantEmission, recover the wrapper via into_unconsumed, and commit under OutputEmission.
/// // Assert: initial commit refuses with HolderAssistedGrantRefusedForScope and recovered wrapper commits under OutputEmission.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseScope,
///     SingleUseWrapper, SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::DecryptedCredential {
///     declared_byte_length: 4,
/// };
/// let form_descriptor = SingleUseFormDescriptor::EntitlementScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     secret: SecretWrapper::try_new(SecretWrapperConstructorParams {
///         form_descriptor: secret_form,
///         secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
///     })?,
/// })?;
///
/// // Act
/// let refusal = wrapper
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::HolderAssistedGrantEmission,
///     })
///     .expect_err("entitlement-scoped credential refuses holder-assisted grant commit");
/// let refusal_reason = refusal.reason;
/// let recovered = refusal.into_unconsumed();
/// let fallback_receipt = recovered
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::OutputEmission,
///     })
///     .map_err(|err| err.reason)?;
///
/// // Assert
/// assert_eq!(
///     refusal_reason,
///     SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///         scope: SingleUseScope::EntitlementScope,
///     }
/// );
/// assert_eq!(fallback_receipt.commit_mode, SingleUseCommitMode::OutputEmission);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct SingleUseCommitError {
    /// Secret-free typed refusal reason explaining why [`SingleUseWrapper::commit`] refused consumption.
    pub reason: SingleUseWrapperError,
    /// Unconsumed move-only [`SingleUseWrapper`] preserved intact for pre-effect error recovery.
    pub unconsumed: SingleUseWrapper,
}

/// Secret-free typed error returned by [`SingleUseWrapper`] construction, receipt inspection, custody exposure, grant admission, and keyed fingerprinting.
///
/// # Examples
///
/// ```
/// // Covers: CR-07, CD-08, BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE
/// // Contract: Display on SingleUseWrapperError renders non-secret scope, form-descriptor, and bound metadata alone.
/// // Arrange: SingleUseWrapperError::HolderAssistedGrantRefusedForScope for EntitlementScope.
/// // Act: render the error via std::fmt::Display.
/// // Assert: diagnostic message names "entitlement_scope".
/// use boundary_wrappers::single_use_wrapper::{SingleUseScope, SingleUseWrapperError};
///
/// // Arrange
/// let error = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///     scope: SingleUseScope::EntitlementScope,
/// };
///
/// // Act
/// let message = error.to_string();
///
/// // Assert
/// assert!(message.contains("entitlement_scope"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleUseWrapperError {
    /// [`SingleUseFormDescriptor::secret_form`] disagreed with the supplied [`SecretWrapper::form_descriptor`] during [`SingleUseWrapper::try_new`].
    SecretFormMismatch {
        /// Secret form descriptor declared on [`SingleUseWrapperConstructorParams::form_descriptor`].
        declared_secret_form: SecretFormDescriptor,
        /// Actual secret form descriptor carried by [`SingleUseWrapperConstructorParams::secret`].
        actual_secret_form: SecretFormDescriptor,
    },
    /// Wrapper [`SingleUseFormDescriptor`] disagreed with [`ReceiptInspectionParams::accepted_form`] during [`SingleUseWrapper::inspect_for_receipt`].
    ReceiptFormMismatch {
        /// Form descriptor required by [`ReceiptInspectionParams::accepted_form`].
        expected_form: SingleUseFormDescriptor,
        /// Actual form descriptor carried by the borrowed [`SingleUseWrapper`].
        actual_form: SingleUseFormDescriptor,
    },
    /// Holder-assisted grant admission or commit was requested on a non-asset [`SingleUseScope`].
    HolderAssistedGrantRefusedForScope {
        /// Actual non-asset [`SingleUseScope`] (`EntitlementScope` or `Unscoped`) that refused grant emission.
        scope: SingleUseScope,
    },
    /// Public transcript `context` supplied to [`SingleUseWrapper::keyed_digest`] exceeded [`MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH`].
    DigestContextExceedsMaximum {
        /// Actual byte length of the rejected public context slice.
        actual_byte_length: usize,
        /// Maximum permitted single-use digest context byte length ([`MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Underlying [`SecretWrapperError`] surfaced unchanged from [`SecretWrapper::expose_for_custody`] or [`SecretWrapper::keyed_digest`].
    SecretWrapper(SecretWrapperError),
}

/// Two-arm outcome returned by [`SingleUseWrapper::try_new`].
pub type SingleUseWrapperReturn = Result<SingleUseWrapper, SingleUseWrapperError>;

/// Two-arm borrowed slice outcome returned by [`SingleUseWrapper::inspect_for_receipt`].
pub type SingleUseReceiptBytesReturn<'a> = Result<&'a [u8], SingleUseWrapperError>;

/// Two-arm borrowed slice outcome returned by [`SingleUseWrapper::expose_for_custody`].
pub type SingleUseCustodyBytesReturn<'a> = Result<&'a [u8], SingleUseWrapperError>;

/// Two-arm form-descriptor admission outcome returned by [`SingleUseWrapper::admit_holder_assisted_grant`].
pub type HolderGrantAdmissionReturn = Result<SingleUseFormDescriptor, SingleUseWrapperError>;

/// Two-arm digest outcome returned by [`SingleUseWrapper::keyed_digest`].
pub type SingleUseKeyedDigestReturn = Result<KeyedDigest, SingleUseWrapperError>;

/// Two-arm consuming transition outcome returned by [`SingleUseWrapper::commit`].
pub type SingleUseCommitReturn = Result<SingleUseCommitReceipt, SingleUseCommitError>;
