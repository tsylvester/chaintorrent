//! Public port stage parameters, commitment posture, boundary input/output sums, verified views, move-only invocation payload, and dynamically dispatchable [`IPackageHostPort`] trait for [`super`].

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::deployment_identity::{DeploymentId, DeploymentIdFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use crate::declaration::{
    AliasResolutionRecordView, AssembledPackumentView, ClientEvidenceAliasProduct,
    LoopbackOutboundResponseView, LoopbackRegistryProduct, PackageHostInputFormBundle,
    PackageHostInputSlot, PackageHostOutputFormBundle, PackageHostStagePlanParams,
    PackageNamespaceIdentifier, PortablePackumentProduct,
};
use crate::error::PackageHostError;

/// Fixed fold-admitted call parameters for [`IPackageHostPort::invoke`] (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-PARAMS-OPERATION-LOOPBACK-SLOTS-AND-FORMS, BRANCH-POSTURE-ADMIT-CT-MERKLE-512-AND-BYTES64
/// // Contract: PackageHostPortParams projects expected input/output slots and validates Option C1 CtMerkle512_4kV1 and CanonicalBytes64 posture.
/// // Arrange: PackageHostPortParams carrying ServeLoopbackRequest, CtMerkle512_4kV1, and CanonicalBytes64.
/// // Act: inspect expected_input_slot, expected_output_slot, and validate_commitment_and_deployment_posture.
/// // Assert: slots map to LoopbackInboundRequest / LoopbackOutboundResponse and posture validation succeeds.
/// use package_host_port::declaration::{
///     AliasEvidencePolicy, DistTagsTrustClass, MetadataStorePolicy, PackageHostAuthorityScope,
///     PackageHostInputSlot, PackageHostOperationKind, PackageHostOutputSlot,
///     PackageHostStagePlanParams, PackageNamespaceIdentifier, PreParseRequestCeiling,
///     PreParseRequestCeilingConstructorParams, UpstreamRegistryAvailability,
/// };
/// use package_host_port::port::{PackageHostPortParams, ValidatedPackageHostCommitmentPosture};
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 512,
/// })?;
/// let params = PackageHostPortParams {
///     plan_params: PackageHostStagePlanParams {
///         operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         pre_parse_ceiling: ceiling,
///         evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         upstream_availability: UpstreamRegistryAvailability::Available,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     },
/// };
///
/// // Act
/// let in_slot = params.expected_input_slot();
/// let out_slot = params.expected_output_slot();
/// let posture = params.validate_commitment_and_deployment_posture()?;
///
/// // Assert
/// assert_eq!(in_slot, PackageHostInputSlot::LoopbackInboundRequest);
/// assert_eq!(out_slot, PackageHostOutputSlot::LoopbackOutboundResponse);
/// assert_eq!(
///     posture,
///     ValidatedPackageHostCommitmentPosture {
///         namespace: PackageNamespaceIdentifier::Npm,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     }
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostPortParams {
    /// Fold-admitted stage plan parameters fixing operation, namespace, read-only authority scope, ceilings, policies, commitment scheme, and deployment-ID form.
    pub plan_params: PackageHostStagePlanParams,
}

/// Validated Option C1 public plaintext commitment and canonical `DeploymentId` posture record (`PR-02`, `PR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPackageHostCommitmentPosture {
    /// Target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Verified Option C1 plaintext commitment scheme (`CommitmentSchemeId::CtMerkle512_4kV1`).
    pub commitment_scheme: CommitmentSchemeId,
    /// Verified canonical `DeploymentId` form descriptor (`DeploymentIdFormDescriptor::CanonicalBytes64`).
    pub deployment_id_form: DeploymentIdFormDescriptor,
}

/// Two-arm return type for [`PackageHostPortParams::validate_commitment_and_deployment_posture`].
pub type PackageHostPostureCheckReturn =
    Result<ValidatedPackageHostCommitmentPosture, PackageHostError>;

/// Secret-safe fingerprinting parameters forwarded by [`PackageHostInput::fingerprint`] and [`PackageHostOutput::fingerprint`] (`XA-02`).
#[derive(Clone, Copy, Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PackageHostPortFingerprintParams<'a> {
    /// Optional secret wrapper bound into the composite fingerprint without exposing raw secret bytes.
    pub secret: Option<&'a SecretWrapper>,
    /// Keying material bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Caller context transcript bounded to `0..=MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm return type for [`PackageHostInput::fingerprint`] and [`PackageHostOutput::fingerprint`].
pub type PackageHostPortFingerprintReturn = Result<InputFingerprint, PackageHostError>;

/// Closed boundary input sum carried into [`IPackageHostPort::invoke`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostInput {
    /// Inbound loopback npm registry request product (`PR-01`).
    ServeLoopbackRequest {
        /// Inbound loopback HTTP request boundary product.
        loopback_request: LoopbackRegistryProduct,
    },
    /// Inbound fail-closed client-evidence alias lookup product (`PR-02`).
    ResolveClientEvidenceAlias {
        /// Client-evidence alias lookup query boundary product.
        alias_lookup: ClientEvidenceAliasProduct,
    },
    /// Inbound zero-metadata-store portable packument synthesis input product (`PR-09`).
    SynthesizePortablePackument {
        /// Portable packument synthesis input boundary product.
        packument_input: PortablePackumentProduct,
    },
}

/// Two-arm return type for [`PackageHostInput::project_input_form_bundle`].
pub type PackageHostInputFormProjectionReturn =
    Result<PackageHostInputFormBundle, PackageHostError>;

/// Closed boundary output sum returned from [`IPackageHostPort::invoke`] (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackageHostOutput {
    /// Outbound loopback npm registry response product (`PR-01`).
    LoopbackRequestServed {
        /// Outbound loopback HTTP response boundary product.
        loopback_response: LoopbackRegistryProduct,
    },
    /// Outbound fail-closed client-evidence alias resolution record product (`PR-02`).
    ClientEvidenceAliasResolved {
        /// Client-evidence alias resolution record boundary product.
        alias_resolution: ClientEvidenceAliasProduct,
    },
    /// Outbound zero-metadata-store assembled portable packument product (`PR-09`).
    PortablePackumentSynthesized {
        /// Assembled portable packument boundary product.
        assembled_packument: PortablePackumentProduct,
    },
}

/// Verified Option C1 `CtMerkle512Root` and canonical `DeploymentId` asset-binding pair projected from a decoded output (`PR-01`, `PR-02`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedPackageHostAssetBinding {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Canonical `64`-byte deployment identifier bound to `asset_root`.
    pub deployment_id: DeploymentId,
}

/// Closed verified typed output view decoded by [`PackageHostOutput::decode_verified_output`] (`PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifiedPackageHostOutputView {
    /// Verified loopback npm registry outbound response view.
    LoopbackResponse(LoopbackOutboundResponseView),
    /// Verified client-evidence alias resolution record view.
    AliasResolution(AliasResolutionRecordView),
    /// Verified zero-metadata-store assembled portable packument view.
    AssembledPackument(AssembledPackumentView),
}

/// Two-arm return type for [`PackageHostOutput::decode_verified_output`].
pub type VerifiedPackageHostOutputReturn = Result<VerifiedPackageHostOutputView, PackageHostError>;

/// Move-only invocation payload consumed by [`IPackageHostPort::invoke`] (`!Clone`, `!Copy`, `Send + Sync + 'static`; `XA-01`, `XA-02`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct PackageHostPortPayload {
    /// Stage idempotency key narrowed to an execution scope before dispatch.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh read-only package-host input product sum.
    pub input: PackageHostInput,
    /// Explicit single-use intake map inspected solely so any misrouted single-use wrapper is refused fail-closed and returned intact by move inside [`PackageHostError`].
    pub single_use_inputs: BTreeMap<PackageHostInputSlot, SingleUseWrapper>,
}

/// Pre-dispatch admitted invocation record produced by [`PackageHostPortPayload::admit_for_invocation`] (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmittedPackageHostInvocation {
    /// Narrowed execution-scoped idempotency key.
    pub execution_key: ExecutionStageIdempotencyKey,
    /// Projected inbound form bundle carrying the received product's actual inbound descriptor on the active slot.
    pub input_forms: PackageHostInputFormBundle,
    /// Expected outbound form bundle derived from [`PackageHostPortParams::expected_output_forms`].
    pub expected_output_forms: PackageHostOutputFormBundle,
    /// Admitted package-host boundary input moved forward for member dispatch.
    pub input: PackageHostInput,
}

/// Two-arm return type for [`PackageHostPortPayload::admit_for_invocation`].
pub type AdmittedPackageHostInvocationReturn =
    Result<AdmittedPackageHostInvocation, PackageHostError>;

/// Direct two-arm port return pairing [`PackageHostOutput`] with [`PackageHostError`] without a per-function return wrapper.
pub type PackageHostPortReturn = Result<PackageHostOutput, PackageHostError>;

/// Heap-allocated, `'a`-lifetime-bound, `Send` boxed future returned by [`IPackageHostPort::invoke`] across multi-threaded async runtimes.
pub type PackageHostCallFuture<'a> =
    Pin<Box<dyn Future<Output = PackageHostPortReturn> + Send + 'a>>;

/// Cohesive `dyn`-compatible `Send + Sync` package-host family port serving read-only loopback npm registry requests, fail-closed `PR-02` client-evidence alias lookup, and zero-metadata-store `PR-09` portable packument synthesis (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ADMIT-INVOCATION-SUCCESS, BRANCH-OUTPUT-DECODE-VERIFIED-VIEW, BRANCH-VERIFIED-OUTPUT-ASSET-BINDING-ABSENT
/// // Contract: Box<dyn IPackageHostPort> admits a move-only PackageHostPortPayload, dispatches a Send future returning PackageHostOutput, and decodes a verified ReadinessAck view.
/// // Arrange: ServeLoopbackRequest params, GET /-/ping inbound product, StageExecution idempotency key, and a dyn IPackageHostPort implementation.
/// // Act: invoke the port through Box<dyn IPackageHostPort>, poll the returned PackageHostCallFuture, and decode the output via decode_verified_output.
/// // Assert: future resolves to Ok(LoopbackRequestServed), decoded view is ReadinessAck, and verified_asset_binding is None.
/// use std::collections::BTreeMap;
/// use std::pin::Pin;
/// use std::task::{Context, Poll, Waker};
///
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use package_host_port::declaration::{
///     AliasEvidencePolicy, DistTagsTrustClass, LoopbackOutboundResponseView,
///     LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryView,
///     MetadataStorePolicy, PackageHostAuthorityScope, PackageHostOperationKind,
///     PackageHostStagePlanParams, PackageNamespaceIdentifier, PreParseRequestCeiling,
///     PreParseRequestCeilingConstructorParams, RawLoopbackRequestParams,
///     UpstreamRegistryAvailability,
/// };
/// use package_host_port::port::{
///     IPackageHostPort, PackageHostCallFuture, PackageHostInput, PackageHostOutput,
///     PackageHostPortParams, PackageHostPortPayload, VerifiedPackageHostOutputView,
/// };
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::merkle_commitment::CommitmentSchemeId;
///
/// struct PingLoopbackPort;
///
/// impl IPackageHostPort for PingLoopbackPort {
///     fn invoke<'a>(
///         &'a self,
///         params: PackageHostPortParams,
///         payload: PackageHostPortPayload,
///     ) -> PackageHostCallFuture<'a> {
///         let res = payload.admit_for_invocation(params).and_then(|admitted| {
///             let product = LoopbackRegistryProduct::try_new(
///                 LoopbackRegistryProductConstructorParams {
///                     form_descriptor: admitted.expected_output_forms.loopback_response,
///                     view: LoopbackRegistryView::OutboundResponse(
///                         LoopbackOutboundResponseView::ReadinessAck {
///                             namespace: params.plan_params.namespace,
///                             authority_scope: params.plan_params.authority_scope,
///                         },
///                     ),
///                 },
///             );
///             match product {
///                 Ok(loopback_response) => Ok(PackageHostOutput::LoopbackRequestServed {
///                     loopback_response,
///                 }),
///                 Err(err) => Err(package_host_port::error::PackageHostError::from_pre_effect_refusal(
///                     package_host_port::error::PreEffectRefusalErrorParams {
///                         detail: package_host_port::error::PreEffectPackageHostRefusalDetail::Declaration(err),
///                         unconsumed_single_use_inputs: BTreeMap::new(),
///                     },
///                 )),
///             }
///         });
///         Box::pin(async move { res })
///     }
/// }
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 512,
/// })?;
/// let params = PackageHostPortParams {
///     plan_params: PackageHostStagePlanParams {
///         operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
///         namespace: PackageNamespaceIdentifier::Npm,
///         authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         pre_parse_ceiling: ceiling,
///         evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
///         metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
///         dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
///         upstream_availability: UpstreamRegistryAvailability::Available,
///         commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     },
/// };
/// let request = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
///     form_descriptor: params.expected_input_forms().loopback_request,
///     raw_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let payload = PackageHostPortPayload {
///     idempotency_key: key,
///     input: PackageHostInput::ServeLoopbackRequest {
///         loopback_request: request,
///     },
///     single_use_inputs: BTreeMap::new(),
/// };
/// let port: Box<dyn IPackageHostPort> = Box::new(PingLoopbackPort);
///
/// // Act
/// let mut future = port.invoke(params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let output = match Pin::as_mut(&mut future).poll(&mut cx) {
///     Poll::Ready(res) => res?,
///     Poll::Pending => panic!("ready future unexpectedly returned Pending"),
/// };
/// let verified = output.decode_verified_output(params)?;
///
/// // Assert
/// assert_eq!(
///     verified,
///     VerifiedPackageHostOutputView::LoopbackResponse(
///         LoopbackOutboundResponseView::ReadinessAck {
///             namespace: PackageNamespaceIdentifier::Npm,
///             authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///         }
///     )
/// );
/// assert_eq!(verified.verified_asset_binding(), None);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait IPackageHostPort: Send + Sync {
    /// Invokes the read-only package-host port under fold-admitted `params` and move-only `payload`, returning a `Send` future resolving directly to [`PackageHostPortReturn`].
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a>;
}
