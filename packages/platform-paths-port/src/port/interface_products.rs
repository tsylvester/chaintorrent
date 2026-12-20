//! Constants, closed-set port identifiers, host-target and store-root boundary products, typed views, and six-root discovery bundle types for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{KeyedDigest, SecretWrapper};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    HostArchitectureIdentifier, HostTargetFormDescriptor, PathSyntaxKind, PlatformPathsOutputForms,
    PrincipalPermissionScope, StoreRootFormDescriptor, StoreRootKind, StoreRootPathByteLimit,
};

use super::interface_port::PlatformPathsPortProductError;

/// Leading `u8` [`PlatformPathsProductEncodingVersion`] wire-tag byte width ahead of every private product frame (`1`).
pub const PLATFORM_PATHS_PRODUCT_VERSION_TAG_BYTES: usize = 1;

/// Exact `V1` [`HostTargetProduct`] encoded byte width (`[version, path_syntax, architecture, permission_scope]`, `4`).
pub const HOST_TARGET_V1_ENCODED_BYTES: usize = 4;

/// Fixed `V1` [`StoreRootDirectoryProduct`] header byte width preceding the UTF-8 directory path bytes (`9`).
pub const STORE_ROOT_V1_HEADER_BYTES: usize = 9;

/// Exact pre-decode maximum encoded byte ceiling for a `V1` [`StoreRootDirectoryProduct`] (`STORE_ROOT_V1_HEADER_BYTES + 4_096 = 4_105`).
pub const MAX_STORE_ROOT_V1_ENCODED_BYTES: usize = 4_105;

/// Leading `[product_kind_tag, descriptor_wire_code]` transcript header width in bytes (`2`).
pub const PORT_DIGEST_HEADER_BYTES: usize = 2;

/// Little-endian `u32` length-prefix width in keyed-digest transcripts (`4`).
pub const PORT_DIGEST_LENGTH_PREFIX_BYTES: usize = 4;

/// Maximum caller-supplied `context` byte length accepted by `keyed_digest` and `compute_input_fingerprint` (`32_768`).
pub const MAX_PORT_DIGEST_CONTEXT_BYTES: usize = 32_768;

/// `NIST SP 800-185` `KMAC256` customization domain tag isolating per-product keyed digests across [`super`].
pub const PLATFORM_PATHS_PORT_DIGEST_CUSTOMIZATION: &[u8] =
    b"chaintorrent.platform-paths-port.digest.v1";

/// `NIST SP 800-185` `KMAC256` customization domain tag isolating composite discovery input fingerprints across [`super`].
pub const PLATFORM_PATHS_INPUT_FINGERPRINT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.platform-paths-port.input-fingerprint.v1";

/// Internal generic two-arm return alias for closed-set boundary name and wire-code admissions.
pub(super) type InternalPortIdentifierAdmissionReturn<T> = Result<T, PlatformPathsPortProductError>;

/// Closed identifier typing unknown-spelling and out-of-range wire-code refusals across [`super`] without storing closed-set names as text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsPortDomain {
    /// Domain for [`PlatformPathsPortDomain`] (`port_domain`).
    PortDomain,
    /// Domain for [`PlatformPathsProductEncodingVersion`] (`product_encoding_version`).
    ProductEncodingVersion,
}

/// Two-arm boundary admission return type for [`PlatformPathsPortDomain`].
pub type PlatformPathsPortDomainAdmissionReturn =
    Result<PlatformPathsPortDomain, PlatformPathsPortProductError>;

/// Closed additive canonical byte-encoding version tag carried ahead of [`HostTargetProduct`] and [`StoreRootDirectoryProduct`] frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsProductEncodingVersion {
    /// Initial `V1` canonical byte encoding (`v1`, wire code `1_u8`).
    V1,
}

/// Two-arm boundary admission return type for [`PlatformPathsProductEncodingVersion`].
pub type PlatformPathsProductEncodingVersionAdmissionReturn =
    Result<PlatformPathsProductEncodingVersion, PlatformPathsPortProductError>;

/// Two-arm form-encoder return type for [`HostTargetProduct::try_new`].
pub type HostTargetProductTryNewReturn = Result<HostTargetProduct, PlatformPathsPortProductError>;

/// Two-arm form-encoder return type for [`StoreRootDirectoryProduct::try_new`].
pub type StoreRootDirectoryProductTryNewReturn =
    Result<StoreRootDirectoryProduct, PlatformPathsPortProductError>;

/// Two-arm constructor return type for [`DiscoveredPlatformPaths::try_new`].
pub type DiscoveredPlatformPathsTryNewReturn =
    Result<DiscoveredPlatformPaths, PlatformPathsPortProductError>;

/// Two-arm receipt-decoder return type for [`HostTargetProduct::decode_receipt`].
pub type HostTargetDecodeReceiptReturn = Result<HostTargetView, PlatformPathsPortProductError>;

/// Two-arm receipt-decoder return type for [`StoreRootDirectoryProduct::decode_receipt`].
pub type StoreRootDecodeReceiptReturn =
    Result<StoreRootDirectoryView, PlatformPathsPortProductError>;

/// Two-arm receipt-decoder and bundle-validation return type for [`DiscoveredPlatformPathsView::try_new`] and [`DiscoveredPlatformPaths::decode_receipt`].
pub type DiscoveredPlatformPathsDecodeReceiptReturn =
    Result<DiscoveredPlatformPathsView, PlatformPathsPortProductError>;

/// Two-arm `KMAC256` keyed-digest return type for [`HostTargetProduct::keyed_digest`], [`StoreRootDirectoryProduct::keyed_digest`], and [`DiscoveredPlatformPaths::keyed_digest`].
pub type PlatformPathsKeyedDigestReturn = Result<KeyedDigest, PlatformPathsPortProductError>;

/// Decoded typed view for [`HostTargetProduct`] (`SI-03`, `SI-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetView {
    /// Target host absolute path syntax (`SI-03`).
    pub path_syntax: PathSyntaxKind,
    /// Target host CPU architecture (`SI-03`).
    pub architecture: HostArchitectureIdentifier,
    /// Principal-exclusive permission scope enforced across discovered store roots (`SI-05`).
    pub permission_scope: PrincipalPermissionScope,
}

/// Domain-separated `NIST SP 800-185` `KMAC256` keyed-digest parameters shared across port boundary products.
#[derive(Clone, Copy, Debug)]
pub struct PlatformPathsKeyedDigestParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to [`SecretWrapper::keyed_digest`].
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_PORT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Form-encoder constructor parameters for [`HostTargetProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetProductConstructorParams {
    /// Declared [`HostTargetFormDescriptor`] that `view` must match.
    pub form_descriptor: HostTargetFormDescriptor,
    /// Host target parameters to encode into a private `V1` frame.
    pub view: HostTargetView,
}

/// Receipt-decoder conformance parameters for [`HostTargetProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetReceiptParams {
    /// Expected [`HostTargetFormDescriptor`] accepted by the receiving boundary.
    pub accepted_form: HostTargetFormDescriptor,
}

/// Owned host-target boundary input product pairing [`HostTargetFormDescriptor`] with a private `V1` canonical encoding (`SI-03`, `SI-05`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, BRANCH-HOST-TARGET-VIEW-PROJECTION, BRANCH-HOST-TARGET-ENCODE-VALID, BRANCH-HOST-TARGET-DECODE-VALID
/// // Contract: HostTargetProduct::try_new encodes a matching HostTargetView into a private V1 frame that round-trips identically through decode_receipt.
/// // Arrange: a POSIX x86_64 HolderUserExclusive HostTargetView and its projected HostTargetFormDescriptor.
/// // Act: encode HostTargetProduct via try_new and decode via decode_receipt.
/// // Assert: form_descriptor() matches the expected descriptor and decode_receipt returns the exact original HostTargetView.
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PrincipalPermissionScope,
/// };
/// use platform_paths_port::port::{
///     HostTargetProduct, HostTargetProductConstructorParams, HostTargetReceiptParams,
///     HostTargetView, PlatformPathsPortProductError,
/// };
///
/// // Arrange
/// let view = HostTargetView {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     architecture: HostArchitectureIdentifier::X86_64,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
/// };
/// let descriptor = view.form_descriptor();
///
/// // Act
/// let product = HostTargetProduct::try_new(HostTargetProductConstructorParams {
///     form_descriptor: descriptor,
///     view,
/// })?;
/// let decoded = product.decode_receipt(HostTargetReceiptParams {
///     accepted_form: descriptor,
/// })?;
///
/// // Assert
/// assert_eq!(product.form_descriptor(), descriptor);
/// assert_eq!(decoded, view);
/// Ok::<(), PlatformPathsPortProductError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTargetProduct {
    pub(super) form_descriptor: HostTargetFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded typed view for [`StoreRootDirectoryProduct`] across all six `ST-02` repointable store roots (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootDirectoryView {
    /// Which of the six `ST-02` repointable store roots this view describes.
    pub store_root_kind: StoreRootKind,
    /// Holder principal identifier form inherited from the `HolderPrincipal` input slot (`SI-05`).
    pub holder_principal_form: PrincipalIdFormDescriptor,
    /// Absolute path syntax inherited from the `HostTarget` input slot (`SI-03`).
    pub path_syntax: PathSyntaxKind,
    /// Principal-exclusive permission scope inherited from the `HostTarget` input slot (`SI-05`).
    pub permission_scope: PrincipalPermissionScope,
    /// Validated path-byte ceiling for `directory_path` (`ST-02`).
    pub path_byte_limit: StoreRootPathByteLimit,
    /// Canonical validated absolute directory path within `1..=path_byte_limit.as_u16()` UTF-8 bytes.
    pub directory_path: String,
}

/// Form-encoder constructor parameters for [`StoreRootDirectoryProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootDirectoryProductConstructorParams {
    /// Declared [`StoreRootFormDescriptor`] that `view` must match.
    pub form_descriptor: StoreRootFormDescriptor,
    /// Validated per-root directory view to encode into a private `V1` frame.
    pub view: StoreRootDirectoryView,
}

/// Receipt-decoder conformance parameters for [`StoreRootDirectoryProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootReceiptParams {
    /// Expected [`StoreRootFormDescriptor`] accepted by the receiving boundary.
    pub accepted_form: StoreRootFormDescriptor,
    /// Expected holder [`PrincipalIdFormDescriptor`] inherited across the discovery call.
    pub expected_holder_principal_form: PrincipalIdFormDescriptor,
}

/// Owned per-root `ST-02` directory boundary product pairing [`StoreRootFormDescriptor`] with a private `V1` canonical encoding (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-STORE-ROOT-VIEW-PROJECTION, BRANCH-STORE-ROOT-ENCODE-VALID, BRANCH-STORE-ROOT-DECODE-VALID
/// // Contract: StoreRootDirectoryProduct::try_new validates canonical absolute path syntax and byte bounds and round-trips through decode_receipt.
/// // Arrange: a valid POSIX Config StoreRootDirectoryView bound to EvmBytes20.
/// // Act: encode via StoreRootDirectoryProduct::try_new and decode via decode_receipt.
/// // Assert: store_root_kind() equals Config and decode_receipt returns the exact original StoreRootDirectoryView.
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PrincipalPermissionScope, StoreRootKind, StoreRootPathByteLimit,
/// };
/// use platform_paths_port::port::{
///     PlatformPathsPortProductError, StoreRootDirectoryProduct,
///     StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView, StoreRootReceiptParams,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let view = StoreRootDirectoryView {
///     store_root_kind: StoreRootKind::Config,
///     holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///     path_byte_limit: StoreRootPathByteLimit::max_limit(),
///     directory_path: "/var/lib/chaintorrent/config".to_owned(),
/// };
/// let descriptor = view.form_descriptor();
///
/// // Act
/// let product = StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
///     form_descriptor: descriptor,
///     view: view.clone(),
/// })?;
/// let decoded = product.decode_receipt(StoreRootReceiptParams {
///     accepted_form: descriptor,
///     expected_holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
/// })?;
///
/// // Assert
/// assert_eq!(product.store_root_kind(), StoreRootKind::Config);
/// assert_eq!(decoded, view);
/// Ok::<(), PlatformPathsPortProductError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreRootDirectoryProduct {
    pub(super) form_descriptor: StoreRootFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Constructor parameters for [`DiscoveredPlatformPathsView::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsViewConstructorParams {
    /// Expected six-root [`PlatformPathsOutputForms`] bundle.
    pub output_forms: PlatformPathsOutputForms,
    /// Candidate map of all six `ST-02` [`StoreRootKind`] slots to [`StoreRootDirectoryView`] values.
    pub store_roots: BTreeMap<StoreRootKind, StoreRootDirectoryView>,
}

/// Validated decoded six-root `ST-02` directory discovery view enforcing uniform form inheritance and pairwise non-coincidence (`SI-03`, `SI-05`, `ST-02`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsView {
    pub(super) output_forms: PlatformPathsOutputForms,
    pub(super) config: StoreRootDirectoryView,
    pub(super) plaintext_cas: StoreRootDirectoryView,
    pub(super) ciphertext_store: StoreRootDirectoryView,
    pub(super) job_store: StoreRootDirectoryView,
    pub(super) logs_and_metrics: StoreRootDirectoryView,
    pub(super) temporary: StoreRootDirectoryView,
    pub(super) store_roots: BTreeMap<StoreRootKind, StoreRootDirectoryView>,
}

/// Constructor parameters for [`DiscoveredPlatformPaths::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsConstructorParams {
    /// Validated six-root [`PlatformPathsOutputForms`] bundle.
    pub output_forms: PlatformPathsOutputForms,
    /// Candidate map of all six `ST-02` [`StoreRootKind`] slots to [`StoreRootDirectoryProduct`] wrappers.
    pub store_roots: BTreeMap<StoreRootKind, StoreRootDirectoryProduct>,
}

/// Receipt-decoder conformance parameters for [`DiscoveredPlatformPaths::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPathsReceiptParams {
    /// Expected six-root [`PlatformPathsOutputForms`] computed by pre-decode acceptance.
    pub expected_output_forms: PlatformPathsOutputForms,
}

/// Owned validated six-root `ST-02` output bundle returned directly by [`super::IPlatformPathsPort::discover`] (`SI-03`, `SI-05`, `ST-02`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, ST-02, BRANCH-DISCOVERED-PATHS-VALID-AND-INSPECT, BRANCH-DISCOVERED-PATHS-DECODE-VALID
/// // Contract: DiscoveredPlatformPaths::try_new validates all six distinct non-coincident ST-02 store roots and decodes cleanly via decode_receipt.
/// // Arrange: uniform POSIX PlatformPathsOutputForms and six distinct StoreRootDirectoryProduct entries covering StoreRootKind::ALL.
/// // Act: construct DiscoveredPlatformPaths via try_new and decode via decode_receipt.
/// // Assert: store_roots().len() equals ST02_STORE_ROOT_COUNT and every StoreRootKind::ALL lookup returns the matching store root.
/// use std::collections::BTreeMap;
/// use platform_paths_port::declaration::{
///     PathSyntaxKind, PlatformPathsOutputForms, PrincipalPermissionScope, ST02_STORE_ROOT_COUNT,
///     StoreRootKind, StoreRootPathByteLimit, StoreRootSlotSpec, UniformOutputFormsParams,
///     ValidatedStoreRootSlotSpecParams,
/// };
/// use platform_paths_port::port::{
///     DiscoveredPlatformPaths, DiscoveredPlatformPathsConstructorParams,
///     DiscoveredPlatformPathsReceiptParams, PlatformPathsPortProductError,
///     StoreRootDirectoryProduct, StoreRootDirectoryProductConstructorParams, StoreRootDirectoryView,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let slot_spec = StoreRootSlotSpec::from_validated(ValidatedStoreRootSlotSpecParams {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///     path_byte_limit: StoreRootPathByteLimit::max_limit(),
/// });
/// let output_forms = PlatformPathsOutputForms::from_uniform_slot_spec(UniformOutputFormsParams {
///     holder_principal: PrincipalIdFormDescriptor::EvmBytes20,
///     slot_spec,
/// });
/// let mut store_roots = BTreeMap::new();
/// for kind in StoreRootKind::ALL {
///     let view = StoreRootDirectoryView {
///         store_root_kind: kind,
///         holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         path_syntax: PathSyntaxKind::PosixAbsolute,
///         permission_scope: PrincipalPermissionScope::HolderUserExclusive,
///         path_byte_limit: StoreRootPathByteLimit::max_limit(),
///         directory_path: format!("/var/lib/ct/{}", kind.name()),
///     };
///     let product = StoreRootDirectoryProduct::try_new(StoreRootDirectoryProductConstructorParams {
///         form_descriptor: output_forms.store_root(kind),
///         view,
///     })?;
///     store_roots.insert(kind, product);
/// }
///
/// // Act
/// let bundle = DiscoveredPlatformPaths::try_new(DiscoveredPlatformPathsConstructorParams {
///     output_forms: output_forms.clone(),
///     store_roots,
/// })?;
/// let decoded = bundle.decode_receipt(DiscoveredPlatformPathsReceiptParams {
///     expected_output_forms: output_forms,
/// })?;
///
/// // Assert
/// assert_eq!(bundle.store_roots().len(), ST02_STORE_ROOT_COUNT);
/// assert_eq!(decoded.store_root(StoreRootKind::Temporary).store_root_kind, StoreRootKind::Temporary);
/// Ok::<(), PlatformPathsPortProductError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveredPlatformPaths {
    pub(super) output_forms: PlatformPathsOutputForms,
    pub(super) config: StoreRootDirectoryProduct,
    pub(super) plaintext_cas: StoreRootDirectoryProduct,
    pub(super) ciphertext_store: StoreRootDirectoryProduct,
    pub(super) job_store: StoreRootDirectoryProduct,
    pub(super) logs_and_metrics: StoreRootDirectoryProduct,
    pub(super) temporary: StoreRootDirectoryProduct,
    pub(super) store_roots: BTreeMap<StoreRootKind, StoreRootDirectoryProduct>,
}
