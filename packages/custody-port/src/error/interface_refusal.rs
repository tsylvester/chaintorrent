//! Closed family-level refusal details, narrowed refusal subsets, upgrade identity comparison, and opaque member-source cause sum for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, ObservedSettlementOutcome, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
};
use protocol_products::deployment_identity::{
    EntitlementId, IntervalIndex, ParameterSetDigest, PrincipalId,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyProduct,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, PqKeyCommitment, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyDerivationBranch, CustodyIdentifier,
    CustodyInputSlot, CustodyOperationKind, CustodyOutputSlot, CustodyRecordKind,
    CustodyRecoveryMode, DeviceRole, RecipientEnvelopeAlgebra,
};

use super::interface_identifiers::{
    CustodyFailedCapability, CustodyRecoveryAction, CustodyRefusedSlot, OpaqueMemberError,
};

/// Closed comparison isolating an `IW-02`/`IW-04`/`IW-05` in-place upgrade re-derivation mismatch without leaking secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpgradeIdentityComparison {
    /// Re-derived principal identifier differed from the expected principal.
    Principal {
        /// Expected [`PrincipalId`] prior to upgrade.
        expected_principal: PrincipalId,
        /// Re-derived [`PrincipalId`] produced by the upgraded material.
        derived_principal: PrincipalId,
    },
    /// Re-derived handshake key commitment differed from the expected commitment.
    HandshakeCommitment {
        /// Expected [`HandshakeKeyCommitment`] prior to upgrade.
        expected_commitment: HandshakeKeyCommitment,
        /// Re-derived [`HandshakeKeyCommitment`] produced by the upgraded material.
        derived_commitment: HandshakeKeyCommitment,
    },
    /// Re-derived `ML-DSA-87` post-quantum anchor commitment differed from the expected commitment.
    PqAnchorCommitment {
        /// Expected [`PqKeyCommitment`] prior to upgrade.
        expected_commitment: PqKeyCommitment,
        /// Re-derived [`PqKeyCommitment`] produced by the upgraded material.
        derived_commitment: PqKeyCommitment,
    },
    /// Re-derived recipient envelope public key differed from the expected public key.
    RecipientEnvelopePublicKey {
        /// Narrowed [`RecipientEnvelopeAlgebra`] whose public key mismatched.
        recipient_algebra: RecipientEnvelopeAlgebra,
        /// Expected [`EnvelopePublicKeyProduct`] prior to upgrade.
        expected_public_key: EnvelopePublicKeyProduct,
        /// Re-derived [`EnvelopePublicKeyProduct`] produced by the upgraded material.
        derived_public_key: EnvelopePublicKeyProduct,
    },
}

/// Closed concrete-independent family-level refusal detail carried on [`CustodyCause::RefusalDetail`] (`IW-02`, `IW-04`, `IW-05`, `CR-07`, `XA-04`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyRefusalDetail {
    /// Pre-decode receipt-form refusal on a specific input or output slot.
    ReceiptFormRefusal {
        /// Refused input or output slot.
        refused_slot: CustodyRefusedSlot,
        /// Custody operation whose slot failed receipt acceptance.
        operation_kind: CustodyOperationKind,
    },
    /// Requested [`CustodyIdentifier`] is not registered in the caller's member map.
    UnselectedIdentifier {
        /// Unselected custody adapter member identifier.
        identifier: CustodyIdentifier,
    },
    /// Carried [`CustodyDeclarationError`] surfaced unchanged.
    Declaration(CustodyDeclarationError),
    /// Data-only settled failure outcome replayed from durable idempotency records.
    ReplayedFailure {
        /// Stage idempotency key under which the failure settled.
        key: StageIdempotencyKey,
        /// Narrowed data-only [`ObservedSettlementOutcome`] carrying zero stored errors.
        outcome: ObservedSettlementOutcome,
    },
    /// Concurrent active lease held on `key` under `active_fencing_token`.
    LiveLeaseConflict {
        /// Conflicting stage idempotency key.
        key: StageIdempotencyKey,
        /// Currently active monotonic [`FencingToken`].
        active_fencing_token: FencingToken,
    },
    /// Retry payload fingerprint differed from the recorded idempotency key fingerprint.
    KeyPayloadMismatch {
        /// Boxed stage idempotency key keeping enum size below Clippy's `large_enum_variant` ceiling.
        key: Box<StageIdempotencyKey>,
        /// Fingerprint recorded when the key was first admitted.
        recorded_fingerprint: InputFingerprint,
        /// Fingerprint presented on the mismatched retry.
        presented_fingerprint: InputFingerprint,
    },
    /// Recorded single-use output under `key` was already claimed once and erased.
    AlreadyClaimedSingleUseOutput {
        /// Stage idempotency key whose single-use output was already claimed.
        key: StageIdempotencyKey,
        /// Output slot whose single-use artifact was already claimed.
        output_slot: CustodyOutputSlot,
        /// Closed single-use form descriptor of the claimed artifact.
        single_use_form: SingleUseFormDescriptor,
    },
    /// Presented stage idempotency key failed execution-scope admission.
    InvalidExecutionIdempotencyKey {
        /// Invalid stage idempotency key.
        key: StageIdempotencyKey,
    },
    /// `ResumeByKey` lookup found no matching in-flight custody record.
    MissingInFlightResumeRecord {
        /// Stage idempotency key missing an in-flight record.
        key: StageIdempotencyKey,
    },
    /// `MemoryOnly` secret material was refused from persistent custody (`CR-07`).
    MemoryOnlySecretPersistenceForbidden {
        /// Input slot that received the `MemoryOnly` secret.
        input_slot: CustodyInputSlot,
        /// Closed [`SecretFormDescriptor`] of the refused secret.
        secret_form: SecretFormDescriptor,
    },
    /// Operation, record kind, or derivation branch violated device-role confinement (`IW-04`, `IW-05`).
    RoleConfinementViolation {
        /// Actual [`DeviceRole`] on which the confined action was attempted.
        actual_role: DeviceRole,
        /// Custody operation attempted under `actual_role`.
        operation_kind: CustodyOperationKind,
        /// Optional confined [`CustodyRecordKind`] targeted by the operation.
        record_kind: Option<CustodyRecordKind>,
        /// Optional confined [`CustodyDerivationBranch`] targeted by the operation.
        derivation_branch: Option<CustodyDerivationBranch>,
    },
    /// Ephemeral `Q17g` pairwise pairing algebra was refused from persistent custody (`IW-04`, `IW-05`, `CR-07`).
    PairwisePairingMaterialForbidden {
        /// Refused ephemeral [`EnvelopeAlgebraIdentifier`].
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Single-use `R_Z`-erased issuance secret parameter-set digest mismatched the expected suite digest (`IW-04`).
    IssuanceParameterSetDigestMismatch {
        /// Credential suite governed by the issuance secret.
        credential_form: CredentialForm,
        /// Closed [`IssuanceSecretFormDescriptor`] of the presented issuance secret.
        issuance_form: IssuanceSecretFormDescriptor,
        /// Expected [`ParameterSetDigest`] for the suite.
        expected_digest: ParameterSetDigest,
        /// Actual [`ParameterSetDigest`] bound inside the issuance secret.
        actual_digest: ParameterSetDigest,
    },
    /// In-place upgrade re-derivation check observed an identity or key binding mismatch (`IW-02`, `IW-04`, `IW-05`).
    UpgradeIdentityBindingMismatch {
        /// Source custody blob version prior to upgrade.
        source_blob_version: CustodyBlobVersion,
        /// Target custody blob version staged for upgrade.
        target_blob_version: CustodyBlobVersion,
        /// Specific mismatched identity or public-key binding.
        mismatch: UpgradeIdentityComparison,
    },
    /// `IW-04` held-envelope transient decryption verification failed prior to retiring old blobs.
    HeldEnvelopeUpgradeVerificationFailed {
        /// Source custody blob version prior to upgrade.
        source_blob_version: CustodyBlobVersion,
        /// Target custody blob version staged for upgrade.
        target_blob_version: CustodyBlobVersion,
        /// Identifier of the held entitlement whose envelope failed verification.
        entitlement_id: EntitlementId,
        /// Interval index of the held entitlement envelope.
        interval_index: IntervalIndex,
        /// Credential suite of the held entitlement envelope.
        credential_form: CredentialForm,
        /// Closed envelope product form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Closed transient memory-only credential product form descriptor.
        transient_credential_form: CredentialProductFormDescriptor,
    },
    /// `IW-05` fresh-profile `Root` recovery principal binding mismatched on-chain expectations.
    RootRecoveryBindingMismatch {
        /// Recovery mode governing the fresh-profile recovery attempt.
        recovery_mode: CustodyRecoveryMode,
        /// Expected on-chain [`PrincipalId`].
        expected_principal: PrincipalId,
        /// Re-derived [`PrincipalId`] recovered from `holder_seed`.
        recovered_principal: PrincipalId,
        /// Signing scheme verified during recovery.
        signing_scheme: SignatureSchemeId,
        /// Closed Day-1 `ML-DSA-87` PQ anchor commitment form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Expected custodied entitlement envelope was absent from local custody storage.
    MissingCustodiedEntitlementEnvelope {
        /// [`DeviceRole`] whose custody storage lacked the entitlement envelope.
        device_role: DeviceRole,
        /// Missing [`EntitlementId`].
        entitlement_id: EntitlementId,
        /// Optional expected [`IntervalIndex`].
        expected_interval: Option<IntervalIndex>,
    },
}

/// Narrowed closed subset holding the `15` live refusal variants of [`CustodyRefusalDetail`] eligible to pair with unconsumed wrappers on [`super::PreCustodyDisposition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreCustodyRefusalDetail {
    /// Pre-decode receipt-form refusal on a specific input or output slot.
    ReceiptFormRefusal {
        /// Refused input or output slot.
        refused_slot: CustodyRefusedSlot,
        /// Custody operation whose slot failed receipt acceptance.
        operation_kind: CustodyOperationKind,
    },
    /// Requested [`CustodyIdentifier`] is not registered in the caller's member map.
    UnselectedIdentifier {
        /// Unselected custody adapter member identifier.
        identifier: CustodyIdentifier,
    },
    /// Carried [`CustodyDeclarationError`] surfaced unchanged.
    Declaration(CustodyDeclarationError),
    /// Concurrent active lease held on `key` under `active_fencing_token`.
    LiveLeaseConflict {
        /// Conflicting stage idempotency key.
        key: StageIdempotencyKey,
        /// Currently active monotonic [`FencingToken`].
        active_fencing_token: FencingToken,
    },
    /// Retry payload fingerprint differed from the recorded idempotency key fingerprint.
    KeyPayloadMismatch {
        /// Boxed stage idempotency key keeping enum size below Clippy's `large_enum_variant` ceiling.
        key: Box<StageIdempotencyKey>,
        /// Fingerprint recorded when the key was first admitted.
        recorded_fingerprint: InputFingerprint,
        /// Fingerprint presented on the mismatched retry.
        presented_fingerprint: InputFingerprint,
    },
    /// Presented stage idempotency key failed execution-scope admission.
    InvalidExecutionIdempotencyKey {
        /// Invalid stage idempotency key.
        key: StageIdempotencyKey,
    },
    /// `ResumeByKey` lookup found no matching in-flight custody record.
    MissingInFlightResumeRecord {
        /// Stage idempotency key missing an in-flight record.
        key: StageIdempotencyKey,
    },
    /// `MemoryOnly` secret material was refused from persistent custody (`CR-07`).
    MemoryOnlySecretPersistenceForbidden {
        /// Input slot that received the `MemoryOnly` secret.
        input_slot: CustodyInputSlot,
        /// Closed [`SecretFormDescriptor`] of the refused secret.
        secret_form: SecretFormDescriptor,
    },
    /// Operation, record kind, or derivation branch violated device-role confinement (`IW-04`, `IW-05`).
    RoleConfinementViolation {
        /// Actual [`DeviceRole`] on which the confined action was attempted.
        actual_role: DeviceRole,
        /// Custody operation attempted under `actual_role`.
        operation_kind: CustodyOperationKind,
        /// Optional confined [`CustodyRecordKind`] targeted by the operation.
        record_kind: Option<CustodyRecordKind>,
        /// Optional confined [`CustodyDerivationBranch`] targeted by the operation.
        derivation_branch: Option<CustodyDerivationBranch>,
    },
    /// Ephemeral `Q17g` pairwise pairing algebra was refused from persistent custody (`IW-04`, `IW-05`, `CR-07`).
    PairwisePairingMaterialForbidden {
        /// Refused ephemeral [`EnvelopeAlgebraIdentifier`].
        algebra: EnvelopeAlgebraIdentifier,
    },
    /// Single-use `R_Z`-erased issuance secret parameter-set digest mismatched the expected suite digest (`IW-04`).
    IssuanceParameterSetDigestMismatch {
        /// Credential suite governed by the issuance secret.
        credential_form: CredentialForm,
        /// Closed [`IssuanceSecretFormDescriptor`] of the presented issuance secret.
        issuance_form: IssuanceSecretFormDescriptor,
        /// Expected [`ParameterSetDigest`] for the suite.
        expected_digest: ParameterSetDigest,
        /// Actual [`ParameterSetDigest`] bound inside the issuance secret.
        actual_digest: ParameterSetDigest,
    },
    /// In-place upgrade re-derivation check observed an identity or key binding mismatch (`IW-02`, `IW-04`, `IW-05`).
    UpgradeIdentityBindingMismatch {
        /// Source custody blob version prior to upgrade.
        source_blob_version: CustodyBlobVersion,
        /// Target custody blob version staged for upgrade.
        target_blob_version: CustodyBlobVersion,
        /// Specific mismatched identity or public-key binding.
        mismatch: UpgradeIdentityComparison,
    },
    /// `IW-04` held-envelope transient decryption verification failed prior to retiring old blobs.
    HeldEnvelopeUpgradeVerificationFailed {
        /// Source custody blob version prior to upgrade.
        source_blob_version: CustodyBlobVersion,
        /// Target custody blob version staged for upgrade.
        target_blob_version: CustodyBlobVersion,
        /// Identifier of the held entitlement whose envelope failed verification.
        entitlement_id: EntitlementId,
        /// Interval index of the held entitlement envelope.
        interval_index: IntervalIndex,
        /// Credential suite of the held entitlement envelope.
        credential_form: CredentialForm,
        /// Closed envelope product form descriptor.
        envelope_form: EnvelopeProductFormDescriptor,
        /// Closed transient memory-only credential product form descriptor.
        transient_credential_form: CredentialProductFormDescriptor,
    },
    /// `IW-05` fresh-profile `Root` recovery principal binding mismatched on-chain expectations.
    RootRecoveryBindingMismatch {
        /// Recovery mode governing the fresh-profile recovery attempt.
        recovery_mode: CustodyRecoveryMode,
        /// Expected on-chain [`PrincipalId`].
        expected_principal: PrincipalId,
        /// Re-derived [`PrincipalId`] recovered from `holder_seed`.
        recovered_principal: PrincipalId,
        /// Signing scheme verified during recovery.
        signing_scheme: SignatureSchemeId,
        /// Closed Day-1 `ML-DSA-87` PQ anchor commitment form descriptor.
        pq_anchor_form: PqKeyCommitmentFormDescriptor,
    },
    /// Expected custodied entitlement envelope was absent from local custody storage.
    MissingCustodiedEntitlementEnvelope {
        /// [`DeviceRole`] whose custody storage lacked the entitlement envelope.
        device_role: DeviceRole,
        /// Missing [`EntitlementId`].
        entitlement_id: EntitlementId,
        /// Optional expected [`IntervalIndex`].
        expected_interval: Option<IntervalIndex>,
    },
}

/// Narrowed closed subset holding the `2` replay and claim-once refusal variants of [`CustodyRefusalDetail`] that structurally yield zero unconsumed wrappers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayOrClaimRefusalDetail {
    /// Data-only settled failure outcome replayed from durable idempotency records.
    ReplayedFailure {
        /// Stage idempotency key under which the failure settled.
        key: StageIdempotencyKey,
        /// Narrowed data-only [`ObservedSettlementOutcome`] carrying zero stored errors.
        outcome: ObservedSettlementOutcome,
    },
    /// Recorded single-use output under `key` was already claimed once and erased.
    AlreadyClaimedSingleUseOutput {
        /// Stage idempotency key whose single-use output was already claimed.
        key: StageIdempotencyKey,
        /// Output slot whose single-use artifact was already claimed.
        output_slot: CustodyOutputSlot,
        /// Closed single-use form descriptor of the claimed artifact.
        single_use_form: SingleUseFormDescriptor,
    },
}

/// Closed consuming sum partitioning [`CustodyRefusalDetail`] into live pre-custody refusals vs replay/claim-once refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyRefusalDetailNarrowing {
    /// Live refusal eligible to pair with unconsumed wrappers on [`super::PreCustodyDisposition`].
    PreCustody(PreCustodyRefusalDetail),
    /// Settled replay or already-claimed single-use refusal carrying zero unconsumed wrappers.
    ReplayOrClaim(ReplayOrClaimRefusalDetail),
}

/// Closed two-arm failure cause pairing either a uniquely owned opaque member error source or a closed [`CustodyRefusalDetail`].
#[derive(Debug)]
pub enum CustodyCause {
    /// Adapter or concrete member error carried unchanged behind [`OpaqueMemberError`].
    MemberSource {
        /// Closed custody capability that failed.
        failed_capability: CustodyFailedCapability,
        /// Safe bypass-free recovery action for callers and operators.
        recovery_action: CustodyRecoveryAction,
        /// Uniquely owned opaque member error source (`Send + Sync + 'static`).
        source: OpaqueMemberError,
    },
    /// Closed family-level refusal detail with zero live member error.
    RefusalDetail(CustodyRefusalDetail),
}
