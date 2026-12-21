//! Collection-bound constants, dynamically dispatchable [`ICustodyPort`] trait, invocation envelope, form-projection params, and re-exported boundary types for [`super`].

use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    CustodyBlobHeader, CustodyInputFormDescriptor, CustodyOutputFormDescriptor,
    CustodyStagePlanParams, RecipientEnvelopeAlgebra,
};
use crate::error::{CustodyError, CustodyRefusalDetail};

pub use super::interface_records::{
    CustodiedIssuanceSecretMaterial, CustodiedMaterialView, CustodyReadQuery,
    HeldEnvelopeUpgradeTarget, ProvisionedRecipientEnvelopeKey, RecoveredEntitlementEnvelope,
};
pub use super::interface_requests::{
    CustodyFamilyInput, FinalizeVerifiedUpgradeRequest, PersistEntitlementEnvelopeRequest,
    ProvisionDeviceAndEnvelopeSecretsRequest, ProvisionRootAuthorityRequest,
    PurgeRevokedDeviceCustodyRequest, ReadCustodiedMaterialRequest,
    RecoverRootFromHolderSeedRequest, StoreErasedRzIssuanceSecretRequest,
    VerifyAndStageInPlaceUpgradeRequest,
};
pub use super::interface_responses::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponse, PersistEntitlementEnvelopeResponse,
    ProvisionDeviceAndEnvelopeSecretsResponse, ProvisionRootAuthorityResponse,
    PurgeRevokedDeviceCustodyResponse, ReadCustodiedMaterialResponse,
    RecoverRootFromHolderSeedResponse, StoreErasedRzIssuanceSecretResponse,
    VerifyAndStageInPlaceUpgradeResponse,
};

/// Maximum optional additional recipient envelope secrets paired with one required primary secret (`1 + 4 = 5`, matching [`RecipientEnvelopeAlgebra::ALL`] cardinality).
pub const MAX_CUSTODY_ADDITIONAL_ENVELOPE_SECRETS: usize = 4_usize;

/// Maximum per-call [`crate::declaration::CustodyBlobHeader`] entries across upgrade staging, upgrade finalization, and revoked-device purge (`256`).
pub const MAX_CUSTODY_OPERATION_BLOB_HEADERS: usize = 256_usize;

/// Maximum per-call `held_envelopes_to_verify` targets during `IW-04` in-place upgrade decryption checks (`256`).
pub const MAX_CUSTODY_UPGRADE_HELD_ENVELOPES: usize = 256_usize;

/// Maximum per-call `chain_recovered_envelopes` entries restored from archive chain history during `IW-05` fresh-profile `Root` recovery (`256`).
pub const MAX_CUSTODY_RECOVERY_ENVELOPES: usize = 256_usize;

/// Direct two-arm port invocation outcome returning [`CustodyFamilyOutput`] or concrete-independent [`CustodyError`].
pub type CustodyPortReturn = Result<CustodyFamilyOutput, CustodyError>;

/// Heap-allocated sendable future returned by [`ICustodyPort::invoke`].
pub type CustodyCallFuture<'a> = Pin<Box<dyn Future<Output = CustodyPortReturn> + Send + 'a>>;

/// Two-arm input-form projection outcome returned by [`CustodyFamilyInput::project_input_form`], boxing [`CustodyRefusalDetail`] below Clippy's `result_large_err` threshold.
pub type CustodyInputFormProjectionReturn =
    Result<CustodyInputFormDescriptor, Box<CustodyRefusalDetail>>;

/// Two-arm output-form projection outcome returned by [`CustodyFamilyOutput::project_output_form`], boxing [`CustodyRefusalDetail`] below Clippy's `result_large_err` threshold.
pub type CustodyOutputFormProjectionReturn =
    Result<CustodyOutputFormDescriptor, Box<CustodyRefusalDetail>>;

pub(super) type RefusalCheckReturn = Result<(), Box<CustodyRefusalDetail>>;

pub(super) type NarrowedAlgebraReturn = Result<RecipientEnvelopeAlgebra, Box<CustodyRefusalDetail>>;

pub(super) type AdmittedSuiteReturn = Result<CredentialForm, Box<CustodyRefusalDetail>>;

pub(super) struct RootAuthorityHeaders<'a> {
    pub(super) holder_seed_header: &'a CustodyBlobHeader,
    pub(super) identity_signing_header: &'a CustodyBlobHeader,
    pub(super) pq_anchor_header: &'a CustodyBlobHeader,
    pub(super) publisher_seed_header: Option<&'a CustodyBlobHeader>,
}

/// Cohesive, dynamically dispatchable (`Send + Sync`) custody port trait for `root`-confined `holder_seed` custody, single-use `R_Z`-erased issuance secrets, `IW-04` held-envelope upgrade verification, and `IW-05` fresh-profile `Root` recovery.
///
/// # Examples
///
/// ```
/// // Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-INVOCATION-ENVELOPE-FRESH-OR-RESUME, BRANCH-RECOVER-UNCONSUMED-EMPTY
/// // Contract: Arc<dyn ICustodyPort> is Send + Sync object-safe and dispatches boxed Send futures returning CustodyPortReturn across the port boundary.
/// // Arrange: a thread-safe ICustodyPort implementer behind Arc<dyn ICustodyPort>, Reader ReadCustodiedMaterial CustodyPortParams, and a ResumeByKey CustodyPortPayload.
/// // Act: invoke the port through Arc<dyn ICustodyPort> and poll the returned Send future to completion.
/// // Assert: dyn ICustodyPort satisfies Send + Sync, ResumeByKey reports (true, None), and the future resolves to the expected CustodyError pre-custody refusal with empty unconsumed inputs.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyOperationKind,
///     CustodyStagePlanParams, CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode,
///     DeviceRole, RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
/// };
/// use custody_port::error::{
///     CustodyDisposition, CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec,
///     CustodyRefusalDetail, PreCustodyDisposition, PreCustodyRefusalDetail,
/// };
/// use custody_port::port::{
///     CustodyCallFuture, CustodyInvocationEnvelope, CustodyPortParams, CustodyPortPayload,
///     ICustodyPort,
/// };
///
/// struct ResumeMissingPort;
///
/// impl ICustodyPort for ResumeMissingPort {
///     fn invoke<'a>(
///         &'a self,
///         params: CustodyPortParams,
///         payload: CustodyPortPayload,
///     ) -> CustodyCallFuture<'a> {
///         Box::pin(async move {
///             let key = payload.idempotency_key;
///             let unconsumed_inputs = payload.into_unconsumed_inputs();
///             Err(CustodyError::new(CustodyErrorInfallibleParams {
///                 member_identifier: Some(CustodyIdentifier::Keyring),
///                 operation_kind: Some(params.plan_params.operation_kind()),
///                 spec: CustodyErrorSpec::PreCustodyRefusal {
///                     disposition: PreCustodyDisposition::ValueRefusal,
///                     detail: PreCustodyRefusalDetail::MissingInFlightResumeRecord { key },
///                     unconsumed_inputs,
///                 },
///             }))
///         })
///     }
/// }
///
/// fn assert_send_sync<T: Send + Sync + ?Sized>() {}
///
/// // Arrange
/// let port: Arc<dyn ICustodyPort> = Arc::new(ResumeMissingPort);
/// let plan_params = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
///         device_role: DeviceRole::Reader,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x12_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x34_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let envelope = CustodyInvocationEnvelope::ResumeByKey;
/// let is_resume = envelope.is_resume_by_key();
/// let envelope_op = envelope.operation_kind();
/// let payload = CustodyPortPayload {
///     idempotency_key,
///     envelope,
/// };
///
/// // Act
/// let mut future = port.invoke(CustodyPortParams { plan_params }, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let outcome = match future.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => return Err("ready future unexpectedly pending".into()),
/// };
///
/// // Assert
/// assert_send_sync::<dyn ICustodyPort>();
/// assert!(is_resume);
/// assert_eq!(envelope_op, None);
/// let err = match outcome {
///     Ok(_) => return Err("expected missing in-flight resume refusal".into()),
///     Err(err) => err,
/// };
/// assert_eq!(err.disposition(), CustodyDisposition::ValueRefusal);
/// assert_eq!(err.member_identifier(), Some(CustodyIdentifier::Keyring));
/// assert_eq!(err.operation_kind(), Some(CustodyOperationKind::ReadCustodiedMaterial));
/// assert_eq!(
///     err.refusal_detail(),
///     Some(&CustodyRefusalDetail::MissingInFlightResumeRecord {
///         key: idempotency_key,
///     })
/// );
/// assert!(err.into_unconsumed_inputs().is_empty());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub trait ICustodyPort: Send + Sync {
    /// Executes one admitted custody operation governed by `params.plan_params`.
    fn invoke<'a>(
        &'a self,
        params: CustodyPortParams,
        payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a>;
}

/// Admitted stage plan parameters passed to [`ICustodyPort::invoke`] (`IW-02`, `IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02, BRANCH-PORT-PARAMS-ORDER
/// // Contract: CustodyPortParams, CustodyInputFormProjectionParams, and CustodyOutputFormProjectionParams inherit CustodyStagePlanParams canonical Ord ordering in BTreeSet.
/// // Arrange: Root and Reader ReadOnly CustodyStagePlanParams wrapped into CustodyPortParams.
/// // Act: insert both into a BTreeSet and collect ordered iteration.
/// // Assert: BTreeSet iteration matches CustodyStagePlanParams total order identically.
/// use std::collections::BTreeSet;
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyKdfProfile, CustodyStagePlanParams,
///     CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
///     RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
/// };
/// use custody_port::port::CustodyPortParams;
///
/// // Arrange
/// let root_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
///         device_role: DeviceRole::Root,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let reader_plan = CustodyStagePlanParams::new(CustodyStagePlanParamsInfallibleParams {
///     operation_plan: RoleAndFinalityScopedOperationPlan::ReadOnly {
///         device_role: DeviceRole::Reader,
///     },
///     expected_blob_version: CustodyBlobVersion::V1,
///     wrapping_key_protection: WrappingKeyProtectionKind::OsNativeKeystore,
///     kdf_profile: CustodyKdfProfile::Kmac256Sp800_185,
///     user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
///     admits_crash_repetition: false,
/// });
/// let root_params = CustodyPortParams { plan_params: root_plan };
/// let reader_params = CustodyPortParams { plan_params: reader_plan };
///
/// // Act
/// let ordered: Vec<CustodyPortParams> =
///     BTreeSet::from([reader_params, root_params]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered, vec![root_params, reader_params]);
/// assert!(root_params < reader_params);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyPortParams {
    /// Validated custody stage plan parameters governing role confinement, blob version, protection, presence, and finality wiring.
    pub plan_params: CustodyStagePlanParams,
}

/// Move-only (`!Clone`, `!Copy`) invocation envelope distinguishing a fresh operation request from a key-only resume (`IW-02`, `IW-04`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyInvocationEnvelope {
    /// Fresh invocation carrying the boxed move-only [`CustodyFamilyInput`] request.
    Fresh(Box<CustodyFamilyInput>),
    /// Key-only resume or lapsed-lease reconciliation invocation carrying zero fresh single-use inputs.
    ResumeByKey,
}

/// Move-only (`!Clone`, `!Copy`) invocation payload pairing [`StageIdempotencyKey`] with [`CustodyInvocationEnvelope`] (`IW-02`, `CR-07`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyPortPayload {
    /// Stage idempotency key governing deduplication, lease fencing, and resume lookup.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh boxed operation input or key-only resume envelope.
    pub envelope: CustodyInvocationEnvelope,
}

/// Plan parameters passed to [`CustodyFamilyInput::project_input_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyInputFormProjectionParams {
    /// Validated custody stage plan parameters governing expected role, operation kind, blob version, protection, and KDF profile.
    pub plan_params: CustodyStagePlanParams,
}

/// Plan parameters passed to [`CustodyFamilyOutput::project_output_form`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyOutputFormProjectionParams {
    /// Validated custody stage plan parameters governing expected role, operation kind, and blob version.
    pub plan_params: CustodyStagePlanParams,
}
