//! Per-form incident-alert typed views, [`OperatorEscalationAlertView`], [`OperatorEscalationAlertProduct`], [`OperatorEscalationReceiptView`], and [`OperatorEscalationReceiptProduct`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;

use super::interface::{
    DegradedDependencyKind, EscalatedCapabilityKind, EscalatedDurableJobState,
    EscalationCompatibilityStatus, EscalationRecordDisposition, OperatorRecoveryAction,
};
use super::interface_error::OperatorEscalationDeclarationError;
use super::interface_forms_and_products::{
    CompensationStepSummary, EscalationDiagnosticContext, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationReceiptFormDescriptor, ProtocolEscalationAnchor,
};

/// Decoded typed view for [`OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostUnresolvableLeaseAlertView {
    /// Core secret-free escalation diagnostic context.
    pub diagnostic: EscalationDiagnosticContext,
}

/// Decoded typed view for [`OperatorEscalationAlertFormDescriptor::EvmProtocolUnresolvableLease`] and [`OperatorEscalationAlertFormDescriptor::ChainPqProtocolUnresolvableLease`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolUnresolvableLeaseAlertView {
    /// Core secret-free escalation diagnostic context.
    pub diagnostic: EscalationDiagnosticContext,
    /// Profile-validated protocol identity, deployment, entitlement, and witness anchor.
    pub protocol_anchor: ProtocolEscalationAnchor,
}

/// Decoded typed view for [`OperatorEscalationAlertFormDescriptor::HostProcessCompensationAlert`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostCompensationAlertView {
    /// Core secret-free escalation diagnostic context.
    pub diagnostic: EscalationDiagnosticContext,
    /// Non-empty bounded compensation step trail (`1..=MAX_COMPENSATION_TRAIL_STEPS`).
    pub compensation_steps: Vec<CompensationStepSummary>,
}

/// Decoded typed view for [`OperatorEscalationAlertFormDescriptor::EvmProtocolCompensationAlert`] and [`OperatorEscalationAlertFormDescriptor::ChainPqProtocolCompensationAlert`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProtocolCompensationAlertView {
    /// Core secret-free escalation diagnostic context.
    pub diagnostic: EscalationDiagnosticContext,
    /// Profile-validated protocol identity, deployment, entitlement, and witness anchor.
    pub protocol_anchor: ProtocolEscalationAnchor,
    /// Non-empty bounded compensation step trail (`1..=MAX_COMPENSATION_TRAIL_STEPS`).
    pub compensation_steps: Vec<CompensationStepSummary>,
}

/// Closed form-specific decoded view for [`OperatorEscalationAlertProduct`] exposing exclusively the properties declared by its form descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OperatorEscalationAlertView {
    /// Host-process unresolvable-lease alert view (`HostProcessUnresolvableLease`).
    HostProcessUnresolvableLease(HostUnresolvableLeaseAlertView),
    /// `Base` EVM protocol unresolvable-lease alert view (`EvmProtocolUnresolvableLease`).
    EvmProtocolUnresolvableLease(ProtocolUnresolvableLeaseAlertView),
    /// `Chain_PQ` protocol unresolvable-lease alert view (`ChainPqProtocolUnresolvableLease`).
    ChainPqProtocolUnresolvableLease(ProtocolUnresolvableLeaseAlertView),
    /// Host-process compensation-failure alert view (`HostProcessCompensationAlert`).
    HostProcessCompensationAlert(HostCompensationAlertView),
    /// `Base` EVM protocol compensation-failure alert view (`EvmProtocolCompensationAlert`).
    EvmProtocolCompensationAlert(ProtocolCompensationAlertView),
    /// `Chain_PQ` protocol compensation-failure alert view (`ChainPqProtocolCompensationAlert`).
    ChainPqProtocolCompensationAlert(ProtocolCompensationAlertView),
}

/// Form-encoder input parameters for [`OperatorEscalationAlertProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationAlertProductConstructorParams {
    /// Target closed [`OperatorEscalationAlertFormDescriptor`].
    pub form_descriptor: OperatorEscalationAlertFormDescriptor,
    /// Form-matched secret-free [`OperatorEscalationAlertView`].
    pub view: OperatorEscalationAlertView,
}

/// Receipt-decoder conformance parameters for [`OperatorEscalationAlertProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationAlertProductReceiptParams {
    /// Expected [`OperatorEscalationAlertFormDescriptor`] accepted by the consumer.
    pub accepted_form: OperatorEscalationAlertFormDescriptor,
}

/// Two-arm form-encoder return type for [`OperatorEscalationAlertProduct::try_new`].
pub type OperatorEscalationAlertProductTryNewReturn =
    Result<OperatorEscalationAlertProduct, OperatorEscalationDeclarationError>;

/// Two-arm receipt-decoder return type for [`OperatorEscalationAlertProduct::decode_receipt`].
pub type OperatorEscalationAlertProductDecodeReceiptReturn =
    Result<OperatorEscalationAlertView, OperatorEscalationDeclarationError>;

/// Two-arm `64`-byte `KMAC256` keyed-digest outcome returned by [`OperatorEscalationAlertProduct::keyed_digest`] and [`OperatorEscalationReceiptProduct::keyed_digest`].
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, BRANCH-PRODUCT-KEYED-DIGEST-VALID
/// // Contract: OperatorEscalationAlertProduct::keyed_digest and OperatorEscalationReceiptProduct::keyed_digest produce distinct domain-separated 64-byte KMAC256 digests.
/// // Arrange: valid SecretWrapper, ProductKeyedDigestParams, and production-constructed host alert and acknowledgement receipt products.
/// // Act: compute keyed_digest on both products with identical context and key.
/// // Assert: both digests are 64 bytes and differ due to distinct ALERT_PRODUCT_DIGEST_TAG (1) vs RECEIPT_PRODUCT_DIGEST_TAG (2).
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, SecretFormDescriptor, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, CustodiedMaterialSummary, DegradedDependencyKind,
///     EscalatedCapabilityKind, EscalatedDurableJobState, EscalationCompatibilityStatus,
///     EscalationDiagnosticContext, EscalationRecordDisposition, HostUnresolvableLeaseAlertView,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
///     OperatorEscalationAlertProductConstructorParams, OperatorEscalationAlertView,
///     OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
///     OperatorEscalationReceiptProductConstructorParams, OperatorEscalationReceiptView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
/// use protocol_products::deployment_identity::ProductKeyedDigestParams;
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x7A_u8; 32],
/// })?;
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
/// let fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let alert = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///         view: OperatorEscalationAlertView::HostProcessUnresolvableLease(
///             HostUnresolvableLeaseAlertView {
///                 diagnostic: EscalationDiagnosticContext {
///                     idempotency_key: key,
///                     fencing_token: token,
///                     input_fingerprint: fingerprint,
///                     escalated_at_unix_millis: 1_700_000_005_000,
///                     attempt_count: 1,
///                     observed_settlement_fact: None,
///                     failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///                     degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///                     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///                     durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///                     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///                     custodied_material: CustodiedMaterialSummary {
///                         custodied_secret_form: None,
///                         custodied_single_use_form: None,
///                         content_commitment: None,
///                     },
///                 },
///             },
///         ),
///     },
/// )?;
/// let receipt = OperatorEscalationReceiptProduct::try_new(
///     OperatorEscalationReceiptProductConstructorParams {
///         form_descriptor: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
///         view: OperatorEscalationReceiptView {
///             idempotency_key: key,
///             fencing_token: token,
///             alert_fingerprint: fingerprint,
///             failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///             degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///             compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///             durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///             recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///             record_disposition: EscalationRecordDisposition::NewlyRecorded,
///             recorded_at_unix_millis: 1_700_000_006_000,
///         },
///     },
/// )?;
/// let digest_params = ProductKeyedDigestParams {
///     secret: &secret,
///     digest_key: b"operator-escalation-prf-key",
///     context: b"escalation-stage-0",
/// };
///
/// // Act
/// let alert_digest = alert.keyed_digest(digest_params)?;
/// let receipt_digest = receipt.keyed_digest(digest_params)?;
///
/// // Assert
/// assert_eq!(alert_digest.bytes.len(), KEYED_DIGEST_BYTE_LENGTH);
/// assert_ne!(alert_digest, receipt_digest);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub type OperatorEscalationKeyedDigestReturn =
    Result<KeyedDigest, OperatorEscalationDeclarationError>;

/// Owned secret-free incident-alert boundary product pairing [`OperatorEscalationAlertFormDescriptor`] with a private `V1`-prefixed canonical byte encoding (`1..=MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-ALERT-TRY-NEW-VALID, BRANCH-ALERT-INSPECT-FORM-DESCRIPTOR, BRANCH-ALERT-DECODE-RECEIPT-VALID, BRANCH-ALERT-VIEW-FORM-AND-DIAGNOSTIC
/// // Contract: OperatorEscalationAlertProduct::try_new validates and frames a secret-free host unresolvable-lease alert and round-trips its exact view through decode_receipt.
/// // Arrange: valid StageIdempotencyKey, FencingToken, InputFingerprint, and HostUnresolvableLeaseAlertView.
/// // Act: encode OperatorEscalationAlertProduct::try_new, inspect form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals HostProcessUnresolvableLease and decoded view equals the original view.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, CustodiedMaterialSummary, DegradedDependencyKind,
///     EscalatedCapabilityKind, EscalatedDurableJobState, EscalationCompatibilityStatus,
///     EscalationDiagnosticContext, HostUnresolvableLeaseAlertView,
///     OperatorEscalationAlertFormDescriptor, OperatorEscalationAlertProduct,
///     OperatorEscalationAlertProductConstructorParams,
///     OperatorEscalationAlertProductReceiptParams, OperatorEscalationAlertView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 1 })?;
/// let fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x33_u8; 64] },
/// })?;
/// let view = OperatorEscalationAlertView::HostProcessUnresolvableLease(
///     HostUnresolvableLeaseAlertView {
///         diagnostic: EscalationDiagnosticContext {
///             idempotency_key: key,
///             fencing_token: token,
///             input_fingerprint: fingerprint,
///             escalated_at_unix_millis: 1_700_000_005_000,
///             attempt_count: 3,
///             observed_settlement_fact: None,
///             failed_capability: EscalatedCapabilityKind::FilesystemCommit,
///             degraded_dependency: DegradedDependencyKind::LocalFilesystem,
///             compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///             durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///             recovery_action: OperatorRecoveryAction::InspectStoreRootPermissions,
///             custodied_material: CustodiedMaterialSummary {
///                 custodied_secret_form: None,
///                 custodied_single_use_form: None,
///                 content_commitment: None,
///             },
///         },
///     },
/// );
///
/// // Act
/// let product = OperatorEscalationAlertProduct::try_new(
///     OperatorEscalationAlertProductConstructorParams {
///         form_descriptor: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
///         view: view.clone(),
///     },
/// )?;
/// let decoded = product.decode_receipt(OperatorEscalationAlertProductReceiptParams {
///     accepted_form: OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
/// })?;
///
/// // Assert
/// assert_eq!(
///     product.form_descriptor(),
///     OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease
/// );
/// assert_eq!(decoded.form_descriptor(), product.form_descriptor());
/// assert_eq!(decoded.diagnostic().attempt_count, 3);
/// assert_eq!(decoded, view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationAlertProduct {
    pub(super) form_descriptor: OperatorEscalationAlertFormDescriptor,
    pub(super) encoding: Vec<u8>,
}

/// Decoded secret-free typed view for [`OperatorEscalationReceiptProduct`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptView {
    /// Escalated stage, run, inner-call, finalizer, or compensation [`StageIdempotencyKey`].
    pub idempotency_key: StageIdempotencyKey,
    /// Active [`FencingToken`] recorded with the escalation incident.
    pub fencing_token: FencingToken,
    /// Keyed `64`-byte [`InputFingerprint`] of the recorded incident alert.
    pub alert_fingerprint: InputFingerprint,
    /// Closed irreversible capability or stage classification recorded on the incident.
    pub failed_capability: EscalatedCapabilityKind,
    /// Closed degraded external dependency classification recorded on the incident.
    pub degraded_dependency: DegradedDependencyKind,
    /// Closed compatibility status recorded on the incident.
    pub compatibility_status: EscalationCompatibilityStatus,
    /// Closed durable job state compatible with the receipt form's [`super::OperatorEscalationIncidentKind`].
    pub durable_job_state: EscalatedDurableJobState,
    /// Closed non-bypass operator recovery action recorded on the incident.
    pub recovery_action: OperatorRecoveryAction,
    /// Closed acknowledgement disposition (`NewlyRecorded` or `DeduplicatedReplay`).
    pub record_disposition: EscalationRecordDisposition,
    /// Unix timestamp in milliseconds when the escalation incident was recorded (`>= idempotency_key.issued_at_unix_millis()`).
    pub recorded_at_unix_millis: u64,
}

/// Form-encoder input parameters for [`OperatorEscalationReceiptProduct::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptProductConstructorParams {
    /// Target closed [`OperatorEscalationReceiptFormDescriptor`].
    pub form_descriptor: OperatorEscalationReceiptFormDescriptor,
    /// Secret-free acknowledgement [`OperatorEscalationReceiptView`].
    pub view: OperatorEscalationReceiptView,
}

/// Receipt-decoder conformance parameters for [`OperatorEscalationReceiptProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptProductReceiptParams {
    /// Expected [`OperatorEscalationReceiptFormDescriptor`] accepted by the consumer.
    pub accepted_form: OperatorEscalationReceiptFormDescriptor,
}

/// Two-arm form-encoder return type for [`OperatorEscalationReceiptProduct::try_new`].
pub type OperatorEscalationReceiptProductTryNewReturn =
    Result<OperatorEscalationReceiptProduct, OperatorEscalationDeclarationError>;

/// Two-arm receipt-decoder return type for [`OperatorEscalationReceiptProduct::decode_receipt`].
pub type OperatorEscalationReceiptProductDecodeReceiptReturn =
    Result<OperatorEscalationReceiptView, OperatorEscalationDeclarationError>;

/// Owned secret-free acknowledgement-receipt boundary product pairing [`OperatorEscalationReceiptFormDescriptor`] with a private fixed `193`-byte `V1` canonical encoding.
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v3, RO-05@v2, BRANCH-RECEIPT-TRY-NEW-VALID, BRANCH-RECEIPT-INSPECT-FORM-DESCRIPTOR, BRANCH-RECEIPT-DECODE-RECEIPT-VALID
/// // Contract: OperatorEscalationReceiptProduct::try_new frames a 193-byte V1 acknowledgement receipt and round-trips OperatorEscalationReceiptView through decode_receipt.
/// // Arrange: valid StageIdempotencyKey, FencingToken, InputFingerprint, and OperatorEscalationReceiptView.
/// // Act: encode OperatorEscalationReceiptProduct::try_new, inspect form_descriptor(), and decode via decode_receipt.
/// // Assert: form_descriptor equals HostUnresolvableLeaseRecorded and decoded view equals the input view.
/// use boundary_wrappers::idempotency_primitives::{
///     FencingToken, FencingTokenConstructorParams, IdempotencyScopeKind, InputFingerprint,
///     InputFingerprintConstructorParams, StageIdempotencyKey,
///     StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::KeyedDigest;
/// use operator_escalation_port::declaration::{
///     CORRELATION_ID_BYTE_LENGTH, DegradedDependencyKind, EscalatedCapabilityKind,
///     EscalatedDurableJobState, EscalationCompatibilityStatus, EscalationRecordDisposition,
///     OperatorEscalationReceiptFormDescriptor, OperatorEscalationReceiptProduct,
///     OperatorEscalationReceiptProductConstructorParams,
///     OperatorEscalationReceiptProductReceiptParams, OperatorEscalationReceiptView,
///     OperatorRecoveryAction, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
/// };
///
/// // Arrange
/// let key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x44_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x55_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_000_000,
/// })?;
/// let token = FencingToken::try_new(FencingTokenConstructorParams { sequence: 2 })?;
/// let alert_fingerprint = InputFingerprint::try_new(InputFingerprintConstructorParams {
///     digest: KeyedDigest { bytes: [0x66_u8; 64] },
/// })?;
/// let view = OperatorEscalationReceiptView {
///     idempotency_key: key,
///     fencing_token: token,
///     alert_fingerprint,
///     failed_capability: EscalatedCapabilityKind::ServiceLifecycle,
///     degraded_dependency: DegradedDependencyKind::OsServiceManager,
///     compatibility_status: EscalationCompatibilityStatus::SuiteAdmitted,
///     durable_job_state: EscalatedDurableJobState::LapsedInFlightUnresolvable,
///     recovery_action: OperatorRecoveryAction::RunGuidedRepair,
///     record_disposition: EscalationRecordDisposition::NewlyRecorded,
///     recorded_at_unix_millis: 1_700_000_010_000,
/// };
///
/// // Act
/// let receipt = OperatorEscalationReceiptProduct::try_new(
///     OperatorEscalationReceiptProductConstructorParams {
///         form_descriptor: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
///         view,
///     },
/// )?;
/// let decoded = receipt.decode_receipt(OperatorEscalationReceiptProductReceiptParams {
///     accepted_form: OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded,
/// })?;
///
/// // Assert
/// assert_eq!(
///     receipt.form_descriptor(),
///     OperatorEscalationReceiptFormDescriptor::HostUnresolvableLeaseRecorded
/// );
/// assert_eq!(decoded, view);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OperatorEscalationReceiptProduct {
    pub(super) form_descriptor: OperatorEscalationReceiptFormDescriptor,
    pub(super) encoding: Vec<u8>,
}
