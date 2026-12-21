//! Production family-call wiring, parameter, payload, and signature types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::declaration::{CustodyIdentifier, CustodyMemberDeclaration, CustodyStagePlanParams};
use crate::port::{CustodyCallFuture, CustodyInvocationEnvelope, CustodyPortReturn, ICustodyPort};

/// Registered custody member pairing its static [`CustodyMemberDeclaration`] with its dynamically dispatchable [`ICustodyPort`] handle (`IW-02`, `IW-04`, `IW-05`).
///
/// Omits `Default` in production code so callers must wire an explicit member declaration and port handle.
#[derive(Clone)]
pub struct CustodyCallMember {
    /// Static capability declaration enforced ahead of port invocation.
    pub declaration: CustodyMemberDeclaration,
    /// Dynamically dispatchable custody port handle.
    pub port: Arc<dyn ICustodyPort>,
}

/// Collaborator dependency registry mapping closed [`CustodyIdentifier`] keys to registered [`CustodyCallMember`] handles (`IW-02`, `IW-04`, `IW-05`).
///
/// Uses `BTreeMap` for deterministic canonical ordering and omits `Default` in production code.
#[derive(Clone)]
pub struct CustodyCallDeps {
    /// Registered custody port members indexed by [`CustodyIdentifier`].
    pub members: BTreeMap<CustodyIdentifier, CustodyCallMember>,
}

/// Fixed per-call member selection and stage plan parameters passed to [`super::call_custody`] (`IW-02`, `IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v2, BRANCH-CALL-PARAMS-ORDER
/// // Contract: CustodyCallParams inherits deterministic canonical Ord ordering by identifier then plan_params in BTreeSet.
/// // Arrange: Root and Reader ReadCustodiedMaterial CustodyCallParams instances for CustodyIdentifier::Keyring.
/// // Act: insert both into a BTreeSet and collect ordered iteration.
/// // Assert: BTreeSet iteration orders Root ahead of Reader deterministically.
/// use std::collections::BTreeSet;
/// use custody_port::call::CustodyCallParams;
/// use custody_port::declaration::{
///     CustodyBlobVersion, CustodyIdentifier, CustodyKdfProfile, CustodyStagePlanParams,
///     CustodyStagePlanParamsInfallibleParams, CustodyUserPresenceMode, DeviceRole,
///     RoleAndFinalityScopedOperationPlan, WrappingKeyProtectionKind,
/// };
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
/// let root_params = CustodyCallParams {
///     identifier: CustodyIdentifier::Keyring,
///     plan_params: root_plan,
/// };
/// let reader_params = CustodyCallParams {
///     identifier: CustodyIdentifier::Keyring,
///     plan_params: reader_plan,
/// };
///
/// // Act
/// let ordered: Vec<CustodyCallParams> =
///     BTreeSet::from([reader_params, root_params]).into_iter().collect();
///
/// // Assert
/// assert_eq!(ordered, vec![root_params, reader_params]);
/// assert!(root_params < reader_params);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyCallParams {
    /// Selected custody member identifier looked up in [`CustodyCallDeps::members`].
    pub identifier: CustodyIdentifier,
    /// Validated stage plan parameters governing role confinement, blob version, protection, KDF, presence, and finality wiring.
    pub plan_params: CustodyStagePlanParams,
}

/// Move-only (`!Clone`, `!Copy`) per-call invocation payload pairing [`StageIdempotencyKey`] with [`CustodyInvocationEnvelope`] (`IW-02`, `IW-04`, `CR-07`).
///
/// # Examples
///
/// ```
/// // Covers: IW-02@v2, IW-04@v2, CR-07@v2, BRANCH-CALL-PAYLOAD-PROJECTIONS-AND-CONVERSIONS, BRANCH-CALL-DIAGNOSTIC-DEBUG-SECRET-FREE
/// // Contract: CustodyCallPayload delegates resume/operation projections, formats secret-free Debug diagnostics, and recovers all unconsumed wrappers by move via into_unconsumed_inputs.
/// // Arrange: a Fresh ProvisionRootAuthority CustodyCallPayload carrying a HolderSeed SecretWrapper with marker bytes.
/// // Act: inspect is_resume_by_key(), operation_kind(), format Debug, and consume via into_unconsumed_inputs().
/// // Assert: reports non-resume ProvisionRootAuthority, Debug omits raw secret bytes, and into_unconsumed_inputs returns the HolderSeed SecretWrapper intact.
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use custody_port::call::CustodyCallPayload;
/// use custody_port::declaration::CustodyOperationKind;
/// use custody_port::port::{
///     CustodyFamilyInput, CustodyInvocationEnvelope, ProvisionRootAuthorityRequest,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::key_commitment::{
///     HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
/// };
///
/// // Arrange
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let holder_seed = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::HolderSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"SECRET_CALL_PAYLOAD_DO_NOT_LEAK!".to_vec(),
/// })?;
/// let payload = CustodyCallPayload {
///     idempotency_key,
///     envelope: CustodyInvocationEnvelope::Fresh(Box::new(
///         CustodyFamilyInput::ProvisionRootAuthority(Box::new(ProvisionRootAuthorityRequest {
///             holder_seed,
///             identity_signing_secret: None,
///             pq_anchor_secret: None,
///             publisher_derivation_seed: None,
///             principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
///             signing_scheme: SignatureSchemeId::MlDsa87,
///             handshake_commitment_form:
///                 HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
///             pq_anchor_commitment_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
///         })),
///     )),
/// };
///
/// // Act
/// let is_resume = payload.is_resume_by_key();
/// let op = payload.operation_kind();
/// let rendered_debug = format!("{payload:?}");
/// let recovered = payload.into_unconsumed_inputs();
///
/// // Assert
/// assert!(!is_resume);
/// assert_eq!(op, Some(CustodyOperationKind::ProvisionRootAuthority));
/// assert!(!rendered_debug.contains("SECRET_CALL_PAYLOAD_DO_NOT_LEAK"));
/// assert_eq!(recovered.secrets().len(), 1);
/// assert_eq!(
///     recovered.secrets()[0].expose_secret_bytes(),
///     b"SECRET_CALL_PAYLOAD_DO_NOT_LEAK!"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyCallPayload {
    /// Stage idempotency key checked for execution-scope parity ahead of receipt projection and port invocation.
    pub idempotency_key: StageIdempotencyKey,
    /// Fresh boxed operation input or key-only resume envelope.
    pub envelope: CustodyInvocationEnvelope,
}

/// Direct two-arm family call outcome returning [`crate::port::CustodyFamilyOutput`] or [`crate::error::CustodyError`].
pub type CustodyCallReturn = CustodyPortReturn;

/// Four-slot standalone family call function-pointer type implemented by [`super::call_custody`].
pub type CustodyCallFn =
    for<'a> fn(&'a CustodyCallDeps, CustodyCallParams, CustodyCallPayload) -> CustodyCallFuture<'a>;
