//! Public boundary types, move-only payload material, move-only single-use wrapper, commit outcomes, and typed error surface for [`super`].

use crate::secret_wrapper::{KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperError};

pub use super::interface_identifiers::{
    MAX_SINGLE_USE_BYTE_LENGTH, MAX_SINGLE_USE_DIGEST_CONTEXT_BYTE_LENGTH,
    MIN_SINGLE_USE_BYTE_LENGTH, PUBLIC_SINGLE_USE_KMAC_DOMAIN_TAG, PublicSingleUseMaterialKind,
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};

/// Move-only constructor payload moved into [`SingleUseWrapper::try_new`] custody.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, FF-04, BRANCH-MATERIAL-PAYLOAD-KIND, BRANCH-MATERIAL-DEBUG-METADATA-ONLY
/// // Contract: SingleUseMaterial classifies Secret vs Public without reading bytes and renders metadata-only Debug output.
/// // Arrange: one Secret SingleUseMaterial and one Public SingleUseMaterial carrying ASCII marker "RAW_PUBLIC_BYTES".
/// // Act: inspect payload_kind() and format both values via std::fmt::Debug.
/// // Assert: payload kinds equal Secret and Public, and Debug output omits secret and public raw payload bytes.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ct_boundary_wrappers::single_use_wrapper::{SingleUseMaterial, SingleUsePayloadKind};
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 16,
///     },
///     secret_bytes: b"RAW_SECRET_BYTES".to_vec(),
/// })?;
/// let secret_material = SingleUseMaterial::Secret(secret);
/// let public_material = SingleUseMaterial::Public(b"RAW_PUBLIC_BYTES".to_vec());
///
/// // Act
/// let secret_kind = secret_material.payload_kind();
/// let public_kind = public_material.payload_kind();
/// let secret_debug = format!("{secret_material:?}");
/// let public_debug = format!("{public_material:?}");
///
/// // Assert
/// assert_eq!(secret_kind, SingleUsePayloadKind::Secret);
/// assert_eq!(public_kind, SingleUsePayloadKind::Public);
/// assert!(!secret_debug.contains("RAW_SECRET_BYTES"));
/// assert!(!public_debug.contains("RAW_PUBLIC_BYTES"));
/// assert!(public_debug.contains("byte_length: 16"));
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub enum SingleUseMaterial {
    /// Owned [`SecretWrapper`] moved into private non-cloneable single-use custody.
    Secret(SecretWrapper),
    /// Owned non-secret single-use byte buffer moved into private zeroize-on-drop single-use custody.
    Public(Vec<u8>),
}

/// Constructor input moving validated [`SingleUseMaterial`] into move-only [`SingleUseWrapper`] custody.
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct SingleUseWrapperConstructorParams {
    /// Closed single-use form descriptor governing scope, payload kind, material classification, and declared byte length.
    pub form_descriptor: SingleUseFormDescriptor,
    /// Move-only [`SingleUseMaterial`] moved into private single-use custody (or scrubbed and dropped immediately on mismatch).
    pub material: SingleUseMaterial,
}

/// Move-only single-use boundary wrapper enforcing borrow-only receipt inspection, scope-gated grant admission, single commit consumption, and zeroize-on-drop custody.
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-TRY-NEW-VALID@v2, BRANCH-INSPECT-FOR-RECEIPT-BORROW@v2, BRANCH-COMMIT-OUTPUT-EMISSION-SUCCESS@v2
/// // Contract: inspect_for_receipt borrows payload bytes without consuming the wrapper, and commit consumes it once into a secret-free receipt.
/// // Arrange: construct an Unscoped 4-byte ProtocolWitness SingleUseWrapper.
/// // Act: borrow bytes via inspect_for_receipt, then consume the wrapper via commit under OutputEmission.
/// // Assert: borrowed slice matches the 4-byte secret and commit returns SingleUseCommitReceipt for OutputEmission.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ct_boundary_wrappers::single_use_wrapper::{
///     ReceiptInspectionParams, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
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
///     material: SingleUseMaterial::Secret(secret),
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
/// // Covers: FF-04, BRANCH-TRY-NEW-VALID@v2, BRANCH-EXPOSE-FOR-CUSTODY-PUBLIC-ADMITTED, BRANCH-COMMIT-DURABLE-CUSTODY-SUCCESS@v2
/// // Contract: PublicUnscoped SingleUseWrapper admits durable store custody exposure and DurableStoreCustody commit without misclassifying as secret material.
/// // Arrange: construct a 4-byte PublicUnscoped SignedIntent SingleUseWrapper.
/// // Act: borrow bytes for durable custody via expose_for_custody, then commit under DurableStoreCustody.
/// // Assert: custody bytes match [0xA1, 0xB2, 0xC3, 0xD4] and commit returns SingleUseCommitReceipt for DurableStoreCustody.
/// use ct_boundary_wrappers::single_use_wrapper::{
///     PublicSingleUseMaterialKind, SingleUseCommitMode, SingleUseCommitParams,
///     SingleUseCommitReceipt, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
///
/// // Arrange
/// let form_descriptor = SingleUseFormDescriptor::PublicUnscoped {
///     material_kind: PublicSingleUseMaterialKind::SignedIntent,
///     declared_byte_length: 4,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     material: SingleUseMaterial::Public(vec![0xA1, 0xB2, 0xC3, 0xD4]),
/// })?;
///
/// // Act
/// let custody_bytes = wrapper.expose_for_custody()?.to_vec();
/// let receipt = wrapper
///     .commit(SingleUseCommitParams {
///         mode: SingleUseCommitMode::DurableStoreCustody,
///     })
///     .map_err(|err| err.reason)?;
///
/// // Assert
/// assert_eq!(custody_bytes, vec![0xA1, 0xB2, 0xC3, 0xD4]);
/// assert_eq!(
///     receipt,
///     SingleUseCommitReceipt {
///         form_descriptor,
///         commit_mode: SingleUseCommitMode::DurableStoreCustody,
///     }
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: CR-07@v2, CD-08, BRANCH-HOLDER-GRANT-ADMITTED-ASSET-SCOPE, BRANCH-HOLDER-GRANT-REFUSED-NON-ASSET-SCOPE
/// // Contract: admit_holder_assisted_grant admits AssetScoped material and refuses EntitlementScoped material without consuming either wrapper.
/// // Arrange: construct one AssetScoped and one EntitlementScoped DecryptedCredential SingleUseWrapper.
/// // Act: evaluate admit_holder_assisted_grant on both wrappers by shared reference.
/// // Assert: AssetScoped returns Ok(asset_form) and EntitlementScoped returns Err(HolderAssistedGrantRefusedForScope).
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ct_boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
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
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![1, 2, 3, 4],
///         },
///     )?),
/// })?;
/// let entitlement_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: entitlement_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![5, 6, 7, 8],
///         },
///     )?),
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
/// // Covers: CR-07@v2, BRANCH-DEBUG-FORM-DESCRIPTOR-ONLY@v2, BRANCH-DISPLAY-FORM-DESCRIPTOR-ONLY@v2
/// // Contract: Debug and Display on SingleUseWrapper emit form_descriptor metadata alone and never expose payload bytes.
/// // Arrange: construct an AssetScoped WrappingKey SingleUseWrapper holding ASCII secret payload "SINGLE_USE_KEY!!".
/// // Act: format the wrapper with Debug and Display.
/// // Assert: formatted strings match form-descriptor-only text and omit "SINGLE_USE_KEY".
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ct_boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::WrappingKey {
///     declared_byte_length: 16,
/// };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form },
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: b"SINGLE_USE_KEY!!".to_vec(),
///         },
///     )?),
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
    pub(super) material: SingleUseMaterial,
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
/// // Covers: CR-07@v2, CD-08, BRANCH-COMMIT-HOLDER-GRANT-REFUSED-SCOPE, BRANCH-COMMIT-ERROR-INTO-UNCONSUMED
/// // Contract: refused commit returns SingleUseCommitError preserving the unconsumed SingleUseWrapper for move recovery.
/// // Arrange: construct an EntitlementScoped DecryptedCredential SingleUseWrapper.
/// // Act: attempt commit under HolderAssistedGrantEmission, recover the wrapper via into_unconsumed, and commit under OutputEmission.
/// // Assert: initial commit refuses with HolderAssistedGrantRefusedForScope and recovered wrapper commits under OutputEmission.
/// use ct_boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use ct_boundary_wrappers::single_use_wrapper::{
///     SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
///     SingleUseScope, SingleUseWrapper, SingleUseWrapperConstructorParams, SingleUseWrapperError,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::DecryptedCredential {
///     declared_byte_length: 4,
/// };
/// let form_descriptor = SingleUseFormDescriptor::EntitlementScoped { secret_form };
/// let wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: vec![0xAA, 0xBB, 0xCC, 0xDD],
///         },
///     )?),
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
/// // Covers: CR-07@v2, CD-08, FF-04, BRANCH-WRAPPER-ERROR-DISPLAY-SECRET-FREE@v2
/// // Contract: Display on SingleUseWrapperError renders non-secret payload-kind, scope, form-descriptor, and bound metadata alone.
/// // Arrange: SingleUseWrapperError::PayloadKindMismatch and SingleUseWrapperError::HolderAssistedGrantRefusedForScope.
/// // Act: render both errors via std::fmt::Display.
/// // Assert: diagnostic messages name "secret", "public", and "entitlement_scope".
/// use ct_boundary_wrappers::single_use_wrapper::{
///     SingleUsePayloadKind, SingleUseScope, SingleUseWrapperError,
/// };
///
/// // Arrange
/// let kind_error = SingleUseWrapperError::PayloadKindMismatch {
///     expected_kind: SingleUsePayloadKind::Secret,
///     actual_kind: SingleUsePayloadKind::Public,
/// };
/// let scope_error = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
///     scope: SingleUseScope::EntitlementScope,
/// };
///
/// // Act
/// let kind_message = kind_error.to_string();
/// let scope_message = scope_error.to_string();
///
/// // Assert
/// assert!(kind_message.contains("secret"));
/// assert!(kind_message.contains("public"));
/// assert!(scope_message.contains("entitlement_scope"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleUseWrapperError {
    /// [`SingleUseFormDescriptor::payload_kind`] disagreed with [`SingleUseMaterial::payload_kind`] during [`SingleUseWrapper::try_new`].
    PayloadKindMismatch {
        /// Payload confidentiality kind required by [`SingleUseWrapperConstructorParams::form_descriptor`].
        expected_kind: SingleUsePayloadKind,
        /// Payload confidentiality kind carried by [`SingleUseWrapperConstructorParams::material`].
        actual_kind: SingleUsePayloadKind,
    },
    /// [`SingleUseFormDescriptor::secret_form`] disagreed with the supplied [`SecretWrapper::form_descriptor`] during [`SingleUseWrapper::try_new`].
    SecretFormMismatch {
        /// Secret form descriptor declared on [`SingleUseWrapperConstructorParams::form_descriptor`].
        declared_secret_form: SecretFormDescriptor,
        /// Actual secret form descriptor carried by [`SingleUseMaterial::Secret`].
        actual_secret_form: SecretFormDescriptor,
    },
    /// [`SingleUseFormDescriptor::PublicUnscoped`] declared `0` bytes, below [`MIN_SINGLE_USE_BYTE_LENGTH`].
    ZeroDeclaredByteLength,
    /// [`SingleUseFormDescriptor::PublicUnscoped`] `declared_byte_length` exceeded [`MAX_SINGLE_USE_BYTE_LENGTH`].
    DeclaredByteLengthExceedsMaximum {
        /// Declared byte length carried by the rejected public single-use form descriptor.
        declared_byte_length: usize,
        /// Maximum permitted single-use payload byte length ([`MAX_SINGLE_USE_BYTE_LENGTH`]).
        max_byte_length: usize,
    },
    /// Supplied [`SingleUseMaterial::Public`] buffer length disagreed with [`SingleUseFormDescriptor::declared_byte_length`].
    ByteLengthMismatch {
        /// Declared byte length required by the public single-use form descriptor.
        declared_byte_length: usize,
        /// Actual byte length of the rejected public payload buffer.
        actual_byte_length: usize,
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
    /// Underlying [`SecretWrapperError`] surfaced unchanged from [`SecretWrapper::expose_for_custody`] or [`SingleUseWrapper::keyed_digest`].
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
