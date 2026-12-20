//! Discovery input bundle, invocation envelope, port params/payload, product validation error, call future aliases, and dynamically dispatchable [`IPlatformPathsPort`] trait for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKey, IdempotencyPrimitiveError,
    InputFingerprint,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperError};
use protocol_products::deployment_identity::{
    DeploymentIdentityError, PrincipalId, PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    HostTargetFormDescriptor, PathSyntaxKind, PlatformPathsDeclarationError,
    PlatformPathsIdentifier, PlatformPathsInputForms, PlatformPathsPlanParameters,
    StoreRootFormDescriptor, StoreRootKind,
};
use crate::error::PlatformPathsError;

use super::interface_products::{
    DiscoveredPlatformPaths, HostTargetProduct, HostTargetView, PlatformPathsPortDomain,
};

/// Two-arm receipt-decoder return type for [`PlatformPathsDiscoveryInput::decode_receipt`].
pub type PlatformPathsDiscoveryInputDecodeReceiptReturn =
    Result<PlatformPathsDiscoveryInputView, PlatformPathsPortProductError>;

/// Two-arm execution-scope admission return type for [`PlatformPathsPortPayload::validate_execution_scope`].
pub type PlatformPathsExecutionScopeCheckReturn =
    Result<ExecutionIdempotencyScopeKind, PlatformPathsPortProductError>;

/// Two-arm composite input-fingerprint return type for [`PlatformPathsDiscoveryInput::compute_input_fingerprint`].
pub type PlatformPathsInputFingerprintReturn =
    Result<InputFingerprint, PlatformPathsPortProductError>;

/// Direct two-arm port and family call return type with zero per-function return wrapper (`SI-03`, `SI-05`, `ST-02`).
pub type PlatformPathsCallReturn = Result<DiscoveredPlatformPaths, PlatformPathsError>;

/// Heap-allocated `Send` future returned by [`IPlatformPathsPort::discover`] and `call_platform_paths`.
pub type PlatformPathsCallFuture<'a> =
    Pin<Box<dyn Future<Output = PlatformPathsCallReturn> + Send + 'a>>;

/// Decoded typed view for [`PlatformPathsDiscoveryInput`] (`SI-03`, `SI-05`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PlatformPathsDiscoveryInputView {
    /// Decoded holder principal identity (`SI-05`).
    pub holder_principal: PrincipalIdView,
    /// Decoded host target architecture, path syntax, and permission scope (`SI-03`, `SI-05`).
    pub host_target: HostTargetView,
}

/// Parameters deriving a composite [`InputFingerprint`] over [`PlatformPathsDiscoveryInput`] via `KMAC256`.
#[derive(Clone, Copy, Debug)]
pub struct PlatformPathsInputFingerprintParams<'a> {
    /// Zeroize-on-drop secret wrapper delegating `KMAC256` computation without exposing raw secret bytes.
    pub secret: &'a SecretWrapper,
    /// `KMAC256` PRF key slice delegated to product digest and composite fingerprint operations.
    pub digest_key: &'a [u8],
    /// Public caller transcript context bounded to `0..=MAX_PORT_DIGEST_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Receipt-decoder conformance parameters for [`PlatformPathsDiscoveryInput::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsDiscoveryInputReceiptParams {
    /// Expected input-slot form bundle accepted by the receiving boundary.
    pub accepted_forms: PlatformPathsInputForms,
}

/// Owned holder-scoped discovery input bundle pairing `holder_principal` (`SI-05`) and `host_target` (`SI-03`, `SI-05`).
///
/// # Examples
///
/// ```
/// // Covers: SI-03, SI-05, BRANCH-DISCOVERY-INPUT-FORMS-AND-EMPTY-SINGLE-USE-CUSTODY, BRANCH-DISCOVERY-INPUT-DECODE-VALID
/// // Contract: PlatformPathsDiscoveryInput projects PlatformPathsInputForms, exposes empty single-use custody, and decodes cleanly when both slots match accepted_forms.
/// // Arrange: an EvmBytes20 PrincipalId and a POSIX x86_64 HolderUserExclusive HostTargetProduct.
/// // Act: inspect input_forms(), single_use_forms(), empty_single_use_recovery(), and call decode_receipt.
/// // Assert: input_forms matches both wrappers, single-use custody is empty, and decode_receipt returns Ok.
/// use platform_paths_port::declaration::{
///     HostArchitectureIdentifier, PathSyntaxKind, PrincipalPermissionScope,
/// };
/// use platform_paths_port::port::{
///     HostTargetProduct, HostTargetProductConstructorParams, HostTargetView,
///     PlatformPathsDiscoveryInput, PlatformPathsDiscoveryInputReceiptParams,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let host_view = HostTargetView {
///     path_syntax: PathSyntaxKind::PosixAbsolute,
///     architecture: HostArchitectureIdentifier::X86_64,
///     permission_scope: PrincipalPermissionScope::HolderUserExclusive,
/// };
/// let host_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
///     form_descriptor: host_view.form_descriptor(),
///     view: host_view,
/// })?;
/// let input = PlatformPathsDiscoveryInput {
///     holder_principal,
///     host_target,
/// };
///
/// // Act
/// let forms = input.input_forms();
/// let decoded = input.decode_receipt(PlatformPathsDiscoveryInputReceiptParams {
///     accepted_forms: forms,
/// })?;
///
/// // Assert
/// assert!(input.single_use_forms().is_empty());
/// assert!(PlatformPathsDiscoveryInput::empty_single_use_recovery().is_empty());
/// assert_eq!(decoded.host_target, host_view);
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsDiscoveryInput {
    /// Holder principal identity boundary product (`SI-05`).
    pub holder_principal: PrincipalId,
    /// Host target boundary product (`SI-03`, `SI-05`).
    pub host_target: HostTargetProduct,
}

/// Closed invocation envelope admitting `Fresh` read-only discovery alone (making key-only store-custody resume unrepresentable).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformPathsInvocationEnvelope {
    /// Fresh non-irreversible read-only discovery input.
    Fresh(PlatformPathsDiscoveryInput),
}

/// Trusted configuration `params` slot passed to [`IPlatformPathsPort::discover`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortParams {
    /// Stage plan parameters fixing target path syntax, host architecture, permission scope, and path-byte ceiling.
    pub plan_parameters: PlatformPathsPlanParameters,
}

/// Per-call `payload` slot passed to [`IPlatformPathsPort::discover`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformPathsPortPayload {
    /// Narrowed non-`SagaRun` stage execution idempotency key.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Closed invocation envelope carrying [`PlatformPathsDiscoveryInput`].
    pub envelope: PlatformPathsInvocationEnvelope,
}

/// Context parameters for converting [`PlatformPathsPortProductError`] into a family [`PlatformPathsError`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProductErrorToFamilyErrorParams {
    /// Optional stage execution idempotency key associated with the failed call.
    pub execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional selected OS platform-paths family member identifier.
    pub member: Option<PlatformPathsIdentifier>,
    /// Optional non-secret holder principal form descriptor.
    pub principal_form: Option<PrincipalIdFormDescriptor>,
}

/// Secret-free, uniquely owned product and receipt validation error across [`super`] (`Send + Sync + 'static`, zero `Arc`/`Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlatformPathsPortProductError {
    /// Propagated declaration admission error from [`crate::declaration`].
    Declaration(PlatformPathsDeclarationError),
    /// Propagated principal-identity product error from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Propagated secret-wrapper keyed-digest error from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Propagated composite input-fingerprint error from [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Boundary text matched no canonical spelling in `domain`.
    UnrecognizedIdentifierName {
        /// Port identifier domain whose text admission refused the spelling.
        domain: PlatformPathsPortDomain,
    },
    /// Boundary wire code (`0_u8` or above the domain maximum) matched no member in `domain`.
    OutOfRangeWireCode {
        /// Port identifier domain whose wire-code admission refused the byte.
        domain: PlatformPathsPortDomain,
        /// Rejected out-of-range wire code byte.
        wire_code: u8,
    },
    /// Private product encoding buffer was empty and lacked the leading version tag byte.
    EmptyProductEncoding,
    /// Private product encoding exceeded its declared pre-decode byte ceiling.
    ProductEncodingExceedsMaximum {
        /// Actual encoded byte length encountered.
        actual_bytes: usize,
        /// Declared maximum byte ceiling (`MAX_STORE_ROOT_V1_ENCODED_BYTES`).
        max_bytes: usize,
    },
    /// Leading product encoding-version wire tag was unrecognized or unsupported.
    UnsupportedProductEncodingVersion {
        /// Rejected leading encoding-version wire byte.
        wire_code: u8,
    },
    /// Caller transcript `context` exceeded [`super::MAX_PORT_DIGEST_CONTEXT_BYTES`].
    DigestContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_bytes: usize,
        /// Declared maximum caller context byte ceiling.
        max_bytes: usize,
    },
    /// Checked transcript sizing overflowed `u32` or `usize` bounds.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Combined private payload byte length.
        payload_bytes: usize,
    },
    /// Outer [`HostTargetFormDescriptor`] disagreed with the declared or accepted host-target form.
    HostTargetFormMismatch {
        /// Expected [`HostTargetFormDescriptor`].
        expected_form: HostTargetFormDescriptor,
        /// Actual [`HostTargetFormDescriptor`] carried by the view or product wrapper.
        actual_form: HostTargetFormDescriptor,
    },
    /// `V1` [`HostTargetProduct`] frame length differed from [`super::HOST_TARGET_V1_ENCODED_BYTES`].
    InvalidHostTargetEncodingLength {
        /// Actual encoded frame byte length.
        actual_bytes: usize,
        /// Expected exact `V1` frame byte length (`4`).
        expected_bytes: usize,
    },
    /// Decoded `V1` [`HostTargetProduct`] payload contradicted the outer accepted [`HostTargetFormDescriptor`].
    EncodedHostTargetDescriptorMismatch {
        /// Accepted outer [`HostTargetFormDescriptor`].
        expected_form: HostTargetFormDescriptor,
        /// Descriptor reconstructed from the private encoded bytes.
        decoded_form: HostTargetFormDescriptor,
    },
    /// Outer [`StoreRootFormDescriptor`] disagreed with the declared or accepted store-root form.
    StoreRootFormMismatch {
        /// Expected [`StoreRootFormDescriptor`].
        expected_form: StoreRootFormDescriptor,
        /// Actual [`StoreRootFormDescriptor`] carried by the view or product wrapper.
        actual_form: StoreRootFormDescriptor,
    },
    /// `V1` [`super::StoreRootDirectoryProduct`] buffer was shorter than [`super::STORE_ROOT_V1_HEADER_BYTES`].
    TruncatedStoreRootHeader {
        /// Actual encoded buffer length.
        actual_bytes: usize,
        /// Minimum required `V1` header byte length (`9`).
        min_header_bytes: usize,
    },
    /// Declared `V1` path byte length in the store-root header disagreed with the trailing payload slice length.
    StoreRootPayloadLengthMismatch {
        /// Big-endian `u16` path byte length declared in the `V1` header.
        declared_path_bytes: u16,
        /// Actual byte length following the `9`-byte header.
        actual_payload_bytes: usize,
    },
    /// Trailing store-root directory path payload contained invalid UTF-8 bytes.
    InvalidStoreRootUtf8 {
        /// `ST-02` store-root kind decoded from the `V1` header.
        store_root_kind: StoreRootKind,
    },
    /// Store-root directory path was empty (`""`).
    EmptyStoreRootPath {
        /// `ST-02` store-root kind whose path was empty.
        store_root_kind: StoreRootKind,
    },
    /// Store-root directory path exceeded its declared `StoreRootPathByteLimit` ceiling.
    StoreRootPathExceedsByteLimit {
        /// `ST-02` store-root kind whose path exceeded its byte ceiling.
        store_root_kind: StoreRootKind,
        /// Actual UTF-8 byte length of the path.
        actual_bytes: usize,
        /// Admitted maximum byte ceiling from the slot descriptor.
        max_path_bytes: u16,
    },
    /// Store-root directory path violated canonical absolute-directory rules for `expected_syntax`.
    InvalidStoreRootPathSyntax {
        /// `ST-02` store-root kind whose path failed syntax validation.
        store_root_kind: StoreRootKind,
        /// Expected [`PathSyntaxKind`] (`PosixAbsolute` or `WindowsAbsolute`).
        expected_syntax: PathSyntaxKind,
    },
    /// Decoded store-root holder principal form disagreed with `expected_principal_form`.
    EncodedStoreRootPrincipalFormMismatch {
        /// `ST-02` store-root kind whose encoded principal form mismatched.
        store_root_kind: StoreRootKind,
        /// Expected holder [`PrincipalIdFormDescriptor`] inherited from the call.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Decoded holder [`PrincipalIdFormDescriptor`] carried in the private frame.
        decoded_principal_form: PrincipalIdFormDescriptor,
    },
    /// Decoded `V1` store-root payload descriptor contradicted the outer accepted [`StoreRootFormDescriptor`].
    EncodedStoreRootDescriptorMismatch {
        /// Accepted outer [`StoreRootFormDescriptor`].
        expected_form: StoreRootFormDescriptor,
        /// Descriptor reconstructed from the private encoded bytes.
        decoded_form: StoreRootFormDescriptor,
    },
    /// Six-root discovery bundle omitted a required `ST-02` [`StoreRootKind`].
    MissingDiscoveredStoreRoot {
        /// First canonical `ST-02` store-root kind absent from the bundle.
        missing_root: StoreRootKind,
    },
    /// Outer [`crate::declaration::PlatformPathsOutputForms`] on [`DiscoveredPlatformPaths`] disagreed with expected output forms.
    DiscoveredOutputFormsMismatch,
    /// Two `ST-02` store roots in the same bundle had identical or nested directory paths (`ST-02`).
    CoincidingStoreRootDirectories {
        /// Lower-ordered coinciding `ST-02` store-root kind.
        left_root: StoreRootKind,
        /// Higher-ordered coinciding `ST-02` store-root kind.
        right_root: StoreRootKind,
    },
    /// Outer `holder_principal` input slot form disagreed with `accepted_forms.holder_principal`.
    HolderPrincipalSlotFormMismatch {
        /// Expected holder [`PrincipalIdFormDescriptor`].
        expected_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] carried by the `holder_principal` product wrapper.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Stage execution scope carried on [`PlatformPathsPortPayload`] was not admitted by the member declaration.
    UnadmittedExecutionScope {
        /// Unadmitted non-`SagaRun` [`ExecutionIdempotencyScopeKind`].
        scope_kind: ExecutionIdempotencyScopeKind,
    },
}

/// Cohesive dynamically dispatchable OS platform-paths discovery port discovering all six `ST-02` store roots without leaking concrete or adapter types (`SI-03`, `SI-05`, `ST-02`).
pub trait IPlatformPathsPort: Send + Sync {
    /// Discovers holder-scoped OS default directories across all six `ST-02` repointable store roots under bounded non-blocking execution.
    fn discover<'a>(
        &'a self,
        params: PlatformPathsPortParams,
        payload: PlatformPathsPortPayload,
    ) -> PlatformPathsCallFuture<'a>;
}
