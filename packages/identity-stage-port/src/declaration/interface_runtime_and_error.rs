//! Move-only runtime invocation and single-use recovery envelopes and committed boundary output types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::compatibility_suite::CompatibilityStatementProduct;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, DeploymentId, ParameterSetDigest, PrincipalId,
    SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopePublicKeyProduct, EnvelopeSecretKeyProduct, PopStatementProduct,
    WrapCoinsProduct,
};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::{
    DidDocumentAnchor, HandshakeKeyCommitment, PqKeyCommitment,
};

use super::interface::{
    IdentityDevicePermission, IdentityDeviceRole, IdentityLocalPurgeTarget,
    IdentityStageDeclarationError, IdentityStageOutputFormBundle,
};

/// Move-only fresh runtime input for [`IdentityStageFreshInput::BindIdentity`].
pub struct BindIdentityFreshInput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Single-use signed `BindHandshakeKey` intent product.
    pub signed_intent: SignedIntentProduct,
    /// Bound handshake key commitment.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Initial or active `ML-DSA-87` post-quantum anchor key commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Associated DID document anchor product.
    pub did_document_anchor: DidDocumentAnchor,
}

/// Move-only fresh runtime input for [`IdentityStageFreshInput::RegisterEnvelopeKeys`].
pub struct RegisterEnvelopeKeysFreshInput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Single-use signed `RegisterEnvelopeKeys` intent product.
    pub signed_intent: SignedIntentProduct,
    /// Recipient-delivery envelope public-key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Registration proof-of-possession statement product.
    pub pop_statement: PopStatementProduct,
    /// Compatibility statement product constraining the registered suite.
    pub compatibility_statement: CompatibilityStatementProduct,
}

/// Move-only fresh runtime input for [`IdentityStageFreshInput::RotatePqKeyCommitment`].
pub struct RotatePqKeyCommitmentFreshInput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Single-use signed `RotatePqKeyCommitment` intent product.
    pub signed_intent: SignedIntentProduct,
    /// Existing `ML-DSA-87` anchor signing the rotation.
    pub current_pq_key_commitment: PqKeyCommitment,
    /// Replacement rotation-guarded `ML-DSA-87` anchor commitment.
    pub next_pq_key_commitment: PqKeyCommitment,
}

/// Move-only constructor parameters for [`CoordinateQ17gPairingFreshInput::try_new`].
pub struct CoordinateQ17gPairingFreshInputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Reader's pairwise ephemeral KEM public-key product.
    pub pairwise_public_key: EnvelopePublicKeyProduct,
    /// Pairwise `ML-DSA-87` device-binding PoP product.
    pub pairwise_pop: PopStatementProduct,
    /// Recipient-delivery envelope secret key synced to the reader (`CustodyProtected`).
    pub recipient_envelope_secret: EnvelopeSecretKeyProduct,
    /// Single-use pairwise hedged wrap-coins product.
    pub pairwise_wrap_coins: WrapCoinsProduct,
    /// Single-use `PresenceConfirmationNonce` token authorizing the pairing sync.
    pub presence_confirmation: SingleUseWrapper,
}

/// Two-arm constructor return alias for [`CoordinateQ17gPairingFreshInput::try_new`].
pub type CoordinateQ17gPairingFreshInputTryNewReturn =
    Result<CoordinateQ17gPairingFreshInput, IdentityStageDeclarationError>;

/// Move-only validated fresh runtime input for [`IdentityStageFreshInput::CoordinateQ17gPairing`] (`IW-05`, `X33`).
pub struct CoordinateQ17gPairingFreshInput {
    pub(super) principal: PrincipalId,
    pub(super) pairwise_public_key: EnvelopePublicKeyProduct,
    pub(super) pairwise_pop: PopStatementProduct,
    pub(super) recipient_envelope_secret: EnvelopeSecretKeyProduct,
    pub(super) pairwise_wrap_coins: WrapCoinsProduct,
    pub(super) presence_confirmation: SingleUseWrapper,
}

/// Move-only fresh runtime input shared across `AdmitDevice`, `RescopeDevice`, and `RevokeDevice`.
pub struct DeviceMutationFreshInput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Single-use signed device-mutation intent product.
    pub signed_intent: SignedIntentProduct,
    /// Target device signer key commitment.
    pub device_key_commitment: HandshakeKeyCommitment,
}

/// Constructor parameters for [`PurgeRevokedDeviceFreshInput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgeRevokedDeviceFreshInputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Revoked device signer key commitment.
    pub device_key_commitment: HandshakeKeyCommitment,
    /// Verified settlement finality tier of the revocation state view.
    pub revocation_tier: SettlementTierIdentifier,
    /// Age of the revocation state view in seconds (`<= MAX_REVOCATION_VIEW_AGE_SECONDS`).
    pub revocation_view_age_seconds: u32,
}

/// Two-arm constructor return alias for [`PurgeRevokedDeviceFreshInput::try_new`].
pub type PurgeRevokedDeviceFreshInputTryNewReturn =
    Result<PurgeRevokedDeviceFreshInput, IdentityStageDeclarationError>;

/// Validated fresh runtime input for [`IdentityStageFreshInput::PurgeRevokedDeviceLocalState`] (`EC-04`).
pub struct PurgeRevokedDeviceFreshInput {
    pub(super) principal: PrincipalId,
    pub(super) device_key_commitment: HandshakeKeyCommitment,
    pub(super) revocation_tier: SettlementTierIdentifier,
    pub(super) revocation_view_age_seconds: u32,
}

/// Move-only constructor parameters for [`UpgradeCustodyInPlaceFreshInput::try_new`].
pub struct UpgradeCustodyInPlaceFreshInputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Previous custody adapter schema version (`>= MIN_CUSTODY_ADAPTER_VERSION`).
    pub previous_adapter_version: u32,
    /// Non-zero `64`-byte wrapping key identifier (`IW-02`).
    pub wrapping_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Non-zero `64`-byte key-derivation parameter digest (`IW-02`).
    pub derivation_params_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    /// `CustodyProtected` secret wrapper migrated in place (`IW-04`).
    pub custody_secret: SecretWrapper,
}

/// Two-arm constructor return alias for [`UpgradeCustodyInPlaceFreshInput::try_new`].
pub type UpgradeCustodyInPlaceFreshInputTryNewReturn =
    Result<UpgradeCustodyInPlaceFreshInput, IdentityStageDeclarationError>;

/// Move-only validated fresh runtime input for [`IdentityStageFreshInput::UpgradeCustodyInPlace`] (`IW-02`, `IW-04`).
pub struct UpgradeCustodyInPlaceFreshInput {
    pub(super) principal: PrincipalId,
    pub(super) previous_adapter_version: u32,
    pub(super) wrapping_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) derivation_params_digest: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) custody_secret: SecretWrapper,
}

/// Fresh runtime input for [`IdentityStageFreshInput::RecoverIdentity`].
pub struct RecoverIdentityFreshInput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// `ML-DSA-87` post-quantum anchor key commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Recipient-delivery envelope public-key product.
    pub recipient_envelope_public_key: EnvelopePublicKeyProduct,
}

/// Move-only constructor parameters for [`RotateAuthorityFreshInput::try_new`].
pub struct RotateAuthorityFreshInputConstructorParams {
    /// Current explicit-publisher authority principal (must differ from `successor_authority`).
    pub current_authority: PrincipalId,
    /// Successor explicit-publisher authority principal (must differ from `current_authority`).
    pub successor_authority: PrincipalId,
    /// Single-use signed `TransferAuthority` intent product.
    pub signed_intent: SignedIntentProduct,
    /// Successor `ML-DSA-87` post-quantum anchor key commitment.
    pub successor_pq_key_commitment: PqKeyCommitment,
    /// Preserved parameter-set digest (`IW-06`).
    pub preserved_parameter_set: ParameterSetDigest,
    /// Preserved compatibility-suite identifier (`IW-06`).
    pub preserved_suite: CompatibilitySuiteId,
    /// Preserved deployment identifier (`IW-06`).
    pub preserved_deployment: DeploymentId,
}

/// Two-arm constructor return alias for [`RotateAuthorityFreshInput::try_new`].
pub type RotateAuthorityFreshInputTryNewReturn =
    Result<RotateAuthorityFreshInput, IdentityStageDeclarationError>;

/// Move-only validated fresh runtime input for [`IdentityStageFreshInput::RotateAuthority`] (`IW-06`).
pub struct RotateAuthorityFreshInput {
    pub(super) current_authority: PrincipalId,
    pub(super) successor_authority: PrincipalId,
    pub(super) signed_intent: SignedIntentProduct,
    pub(super) successor_pq_key_commitment: PqKeyCommitment,
    pub(super) preserved_parameter_set: ParameterSetDigest,
    pub(super) preserved_suite: CompatibilitySuiteId,
    pub(super) preserved_deployment: DeploymentId,
}

/// Closed 11-arm move-only runtime fresh input sum carrying form-descriptor-only `Debug`/`Display` and single-use pre-effect recovery.
pub enum IdentityStageFreshInput {
    /// Fresh input for [`super::IdentityStageOperationKind::BindIdentity`].
    BindIdentity(BindIdentityFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RegisterEnvelopeKeys`].
    RegisterEnvelopeKeys(RegisterEnvelopeKeysFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RotatePqKeyCommitment`].
    RotatePqKeyCommitment(RotatePqKeyCommitmentFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::CoordinateQ17gPairing`].
    CoordinateQ17gPairing(CoordinateQ17gPairingFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::AdmitDevice`].
    AdmitDevice(DeviceMutationFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RescopeDevice`].
    RescopeDevice(DeviceMutationFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RevokeDevice`].
    RevokeDevice(DeviceMutationFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::PurgeRevokedDeviceLocalState`].
    PurgeRevokedDeviceLocalState(PurgeRevokedDeviceFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::UpgradeCustodyInPlace`].
    UpgradeCustodyInPlace(UpgradeCustodyInPlaceFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RecoverIdentity`].
    RecoverIdentity(RecoverIdentityFreshInput),
    /// Fresh input for [`super::IdentityStageOperationKind::RotateAuthority`].
    RotateAuthority(RotateAuthorityFreshInput),
}

/// Move-only pre-effect single-use recovery carrier preserving unconsumed intents or pairwise pairing tokens without reference sharing.
pub enum IdentityStageUnconsumedInputs {
    /// Operation carried zero single-use inputs (or all secrets were dropped/zeroized).
    None,
    /// Unconsumed single-use signed account intent returned intact on pre-effect refusal.
    SignedIntent(Box<SignedIntentProduct>),
    /// Unconsumed `Q17g` pairwise wrap coins and presence confirmation returned intact on pre-effect refusal.
    PairwisePairing {
        /// Unconsumed single-use pairwise hedged wrap-coins product.
        pairwise_wrap_coins: Box<WrapCoinsProduct>,
        /// Unconsumed single-use `PresenceConfirmationNonce` token.
        presence_confirmation: SingleUseWrapper,
    },
}

/// Move-only runtime invocation envelope distinguishing fresh execution from key-based resumption.
pub enum IdentityStageInvocationEnvelope {
    /// Fresh execution carrying boxed move-only [`IdentityStageFreshInput`].
    Fresh(Box<IdentityStageFreshInput>),
    /// Resumption of an existing durable execution strictly by its [`ExecutionStageIdempotencyKey`].
    ResumeByKey,
}

/// Move-only runtime stage payload pairing a narrowed execution-stage idempotency key with its invocation envelope.
pub struct IdentityStagePayload {
    /// Narrowed non-`SagaRun` execution-stage idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: IdentityStageInvocationEnvelope,
}

/// Committed secret-free boundary output for [`IdentityStageOutput::BoundIdentity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundIdentityOutput {
    /// Bound account principal identifier.
    pub principal: PrincipalId,
    /// Committed handshake key commitment.
    pub handshake_key_commitment: HandshakeKeyCommitment,
    /// Committed `ML-DSA-87` post-quantum anchor key commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Committed DID document anchor product.
    pub did_document_anchor: DidDocumentAnchor,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Committed secret-free boundary output for [`IdentityStageOutput::RegisteredEnvelopeKeys`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredEnvelopeKeysOutput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Registered recipient-delivery envelope public-key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Committed secret-free boundary output for [`IdentityStageOutput::RotatedPqKeyCommitment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedPqKeyCommitmentOutput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Newly active rotation-guarded `ML-DSA-87` anchor commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Constructor parameters for [`PairedReaderEnvelopeSyncOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedReaderEnvelopeSyncOutputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Pairwise `Q17g` sync envelope product (`MlKem1024PairwiseSecretSync` or `MlKem1024P384PairwiseSecretSync`).
    pub pairwise_envelope: EnvelopeProduct,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Two-arm constructor return alias for [`PairedReaderEnvelopeSyncOutput::try_new`].
pub type PairedReaderEnvelopeSyncOutputTryNewReturn =
    Result<PairedReaderEnvelopeSyncOutput, IdentityStageDeclarationError>;

/// Validated secret-free boundary output for [`IdentityStageOutput::PairedReaderEnvelopeSync`] (`IW-05`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairedReaderEnvelopeSyncOutput {
    pub(super) principal: PrincipalId,
    pub(super) pairwise_envelope: EnvelopeProduct,
    pub(super) output_form_bundle: IdentityStageOutputFormBundle,
}

/// Committed secret-free boundary output shared by [`IdentityStageOutput::AdmittedDevice`] and [`IdentityStageOutput::RescopedDevice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRegistryMutationOutput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Admitted or rescoped device signer key commitment.
    pub device_key_commitment: HandshakeKeyCommitment,
    /// Assigned device role.
    pub target_device_role: IdentityDeviceRole,
    /// Active granted permission set on the device.
    pub active_permissions: BTreeSet<IdentityDevicePermission>,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Committed secret-free boundary output for [`IdentityStageOutput::RevokedDevice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedDeviceOutput {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Revoked device signer key commitment.
    pub device_key_commitment: HandshakeKeyCommitment,
    /// Settlement finality tier observing the revocation.
    pub revocation_tier: SettlementTierIdentifier,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Constructor parameters for [`PurgedRevokedDeviceOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgedRevokedDeviceOutputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Revoked device signer key commitment.
    pub device_key_commitment: HandshakeKeyCommitment,
    /// Local-state targets confirmed purged (must include `PersistedEnvelopes` and `RecipientEnvelopeSecrets`).
    pub purged_targets: BTreeSet<IdentityLocalPurgeTarget>,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Two-arm constructor return alias for [`PurgedRevokedDeviceOutput::try_new`].
pub type PurgedRevokedDeviceOutputTryNewReturn =
    Result<PurgedRevokedDeviceOutput, IdentityStageDeclarationError>;

/// Validated secret-free boundary output for [`IdentityStageOutput::PurgedRevokedDevice`] (`EC-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PurgedRevokedDeviceOutput {
    pub(super) principal: PrincipalId,
    pub(super) device_key_commitment: HandshakeKeyCommitment,
    pub(super) purged_targets: BTreeSet<IdentityLocalPurgeTarget>,
    pub(super) output_form_bundle: IdentityStageOutputFormBundle,
}

/// Constructor parameters for [`UpgradedCustodyOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradedCustodyOutputConstructorParams {
    /// Account principal identifier.
    pub principal: PrincipalId,
    /// Retired previous custody adapter version (`>= MIN_CUSTODY_ADAPTER_VERSION`).
    pub retired_previous_adapter_version: u32,
    /// Newly active custody adapter version (`> retired_previous_adapter_version`).
    pub active_adapter_version: u32,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Two-arm constructor return alias for [`UpgradedCustodyOutput::try_new`].
pub type UpgradedCustodyOutputTryNewReturn =
    Result<UpgradedCustodyOutput, IdentityStageDeclarationError>;

/// Validated secret-free boundary output for [`IdentityStageOutput::UpgradedCustody`] (`IW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradedCustodyOutput {
    pub(super) principal: PrincipalId,
    pub(super) retired_previous_adapter_version: u32,
    pub(super) active_adapter_version: u32,
    pub(super) output_form_bundle: IdentityStageOutputFormBundle,
}

/// Committed secret-free boundary output for [`IdentityStageOutput::RecoveredIdentity`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredIdentityOutput {
    /// Recovered account principal identifier.
    pub principal: PrincipalId,
    /// Active `ML-DSA-87` post-quantum anchor key commitment.
    pub pq_key_commitment: PqKeyCommitment,
    /// Active recipient-delivery envelope public-key product.
    pub envelope_public_key: EnvelopePublicKeyProduct,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Constructor parameters for [`RotatedAuthorityOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedAuthorityOutputConstructorParams {
    /// Previous explicit-publisher authority principal (must differ from `successor_authority`).
    pub previous_authority: PrincipalId,
    /// Successor explicit-publisher authority principal (must differ from `previous_authority`).
    pub successor_authority: PrincipalId,
    /// Successor `ML-DSA-87` post-quantum anchor key commitment.
    pub successor_pq_key_commitment: PqKeyCommitment,
    /// Preserved parameter-set digest (`IW-06`).
    pub preserved_parameter_set: ParameterSetDigest,
    /// Preserved compatibility-suite identifier (`IW-06`).
    pub preserved_suite: CompatibilitySuiteId,
    /// Preserved deployment identifier (`IW-06`).
    pub preserved_deployment: DeploymentId,
    /// Validated output form bundle carrying DAG provenance.
    pub output_form_bundle: IdentityStageOutputFormBundle,
}

/// Two-arm constructor return alias for [`RotatedAuthorityOutput::try_new`].
pub type RotatedAuthorityOutputTryNewReturn =
    Result<RotatedAuthorityOutput, IdentityStageDeclarationError>;

/// Validated secret-free boundary output for [`IdentityStageOutput::RotatedAuthority`] (`IW-06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedAuthorityOutput {
    pub(super) previous_authority: PrincipalId,
    pub(super) successor_authority: PrincipalId,
    pub(super) successor_pq_key_commitment: PqKeyCommitment,
    pub(super) preserved_parameter_set: ParameterSetDigest,
    pub(super) preserved_suite: CompatibilitySuiteId,
    pub(super) preserved_deployment: DeploymentId,
    pub(super) output_form_bundle: IdentityStageOutputFormBundle,
}

/// Closed 11-arm secret-free committed boundary output sum returned by `identity-stage-port` operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStageOutput {
    /// Committed output of [`super::IdentityStageOperationKind::BindIdentity`].
    BoundIdentity(BoundIdentityOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RegisterEnvelopeKeys`].
    RegisteredEnvelopeKeys(RegisteredEnvelopeKeysOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RotatePqKeyCommitment`].
    RotatedPqKeyCommitment(RotatedPqKeyCommitmentOutput),
    /// Committed output of [`super::IdentityStageOperationKind::CoordinateQ17gPairing`].
    PairedReaderEnvelopeSync(PairedReaderEnvelopeSyncOutput),
    /// Committed output of [`super::IdentityStageOperationKind::AdmitDevice`].
    AdmittedDevice(DeviceRegistryMutationOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RescopeDevice`].
    RescopedDevice(DeviceRegistryMutationOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RevokeDevice`].
    RevokedDevice(RevokedDeviceOutput),
    /// Committed output of [`super::IdentityStageOperationKind::PurgeRevokedDeviceLocalState`].
    PurgedRevokedDevice(PurgedRevokedDeviceOutput),
    /// Committed output of [`super::IdentityStageOperationKind::UpgradeCustodyInPlace`].
    UpgradedCustody(UpgradedCustodyOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RecoverIdentity`].
    RecoveredIdentity(RecoveredIdentityOutput),
    /// Committed output of [`super::IdentityStageOperationKind::RotateAuthority`].
    RotatedAuthority(RotatedAuthorityOutput),
}
