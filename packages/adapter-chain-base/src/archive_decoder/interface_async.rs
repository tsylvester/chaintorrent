//! Pure decode/verify parameter and return aliases, four-slot asynchronous archive recovery and `ML-DSA-87` rotation verification surface, and `test-support` strategy/regression types for [`super`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use envelope_port::acceptance::EnvelopeAcceptanceDeps;
use envelope_port::call::{EnvelopeCallDeps, EnvelopeCallPayload};
use envelope_port::declaration::{EnvelopeMemberDeclaration, EnvelopeStagePlanParams};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::delivery_statements::DeliveryStatementFormDescriptor;
use protocol_products::deployment_identity::{EVM_PRINCIPAL_ID_BYTES, SettlementTierIdentifier};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use signature_port::acceptance::SignatureAcceptanceDeps;
use signature_port::call::{SignatureCallDeps, SignatureCallPayload};
use signature_port::declaration::{DeclaredComponentExclusions, SignatureMemberDeclaration};

use crate::error::BaseChainErrorDetail;
use crate::rpc_transport::{BaseRpcTransportDeps, BaseRpcTransportParams, BaseRpcTransportPayload};

use super::interface::{
    BaseArchiveEnvelopeSourceKind, BaseArchiveRawTransactionFrame, DecodedPqRotationCalldata,
    RecoveredArchiveEnvelope, VerifiedBaseFreezeExport, VerifiedPqRotationRecord,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface::{
    BaseArchiveEventKind, BaseArchiveRawEventLog, BaseFreezeExportRecordKind,
    BaseFreezeExportSnapshotInput,
};

/// Parameters consumed by [`super::decode_archive_envelope_from_calldata`] (`CD-04`, `CR-04@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeArchiveEnvelopeCalldataParams {
    /// Expected `20`-byte `DeliveryVerifier` contract address (`!= [0_u8; 20]`).
    pub expected_delivery_verifier_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Expected Stage-1 `Base` pairing-algebra recipient `EnvelopeProductFormDescriptor`.
    pub expected_envelope_form: EnvelopeProductFormDescriptor,
    /// Optional expected `DeliveryStatementFormDescriptor` for statement cross-checking.
    pub expected_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Observed settlement finality tier of the historical block.
    pub settlement_tier: SettlementTierIdentifier,
    /// Pre-parse calldata byte ceiling (`EVM_FUNCTION_SELECTOR_BYTES..=MAX_ARCHIVE_CALLDATA_BYTES`).
    pub max_calldata_bytes: usize,
}

/// Parameters consumed by [`super::decode_archive_envelope_from_log`] (`CD-04`, `CR-04@v3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeArchiveEnvelopeLogParams {
    /// Expected `20`-byte `DeliveryVerifier` emitter address (`!= [0_u8; 20]`).
    pub expected_emitter_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Expected Stage-1 `Base` pairing-algebra recipient `EnvelopeProductFormDescriptor`.
    pub expected_envelope_form: EnvelopeProductFormDescriptor,
    /// Observed settlement finality tier of the historical block.
    pub settlement_tier: SettlementTierIdentifier,
    /// Pre-parse event-log `data` byte ceiling (`1..=MAX_ARCHIVE_EVENT_DATA_BYTES`).
    pub max_event_data_bytes: usize,
}

/// Direct two-arm return type of [`super::decode_archive_envelope_from_calldata`] and [`super::decode_archive_envelope_from_log`].
pub type DecodeArchiveEnvelopeReturn = Result<RecoveredArchiveEnvelope, Box<BaseChainErrorDetail>>;

/// Parameters consumed by [`super::decode_pq_rotation_calldata`] (`LC-01`, `X33@v2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodePqRotationCalldataParams {
    /// Expected `20`-byte `Binding`/`IdentityAccount` contract address (`!= [0_u8; 20]`).
    pub expected_binding_contract_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Pre-parse calldata byte ceiling (`EVM_FUNCTION_SELECTOR_BYTES..=MAX_ARCHIVE_CALLDATA_BYTES`).
    pub max_calldata_bytes: usize,
}

/// Direct two-arm return type of [`super::decode_pq_rotation_calldata`].
pub type DecodePqRotationCalldataReturn =
    Result<DecodedPqRotationCalldata, Box<BaseChainErrorDetail>>;

/// Parameters consumed by [`super::verify_hard_b_freeze_export`] (`LC-01`, `CD-04`, `XA-01@v2`).
#[derive(Clone, Copy, Debug)]
pub struct VerifyHardBFreezeExportParams<'a> {
    /// Inclusive maximum total record count (`1..=MAX_B_FREEZE_EXPORT_RECORDS`).
    pub max_total_records: usize,
    /// Optional custody-protected `SecretWrapper` for computing a `KMAC256` export integrity digest.
    pub integrity_digest_secret: Option<&'a SecretWrapper>,
    /// Optional `KMAC256` PRF key paired with `integrity_digest_secret`.
    pub integrity_digest_key: Option<&'a [u8]>,
    /// Caller-supplied domain context bytes for optional `KMAC256` integrity digest computation.
    pub integrity_digest_context: &'a [u8],
}

/// Direct two-arm return type of [`super::verify_hard_b_freeze_export`].
pub type VerifyHardBFreezeExportReturn =
    Result<VerifiedBaseFreezeExport, Box<BaseChainErrorDetail>>;

/// Collaborator bag consumed by [`super::recover_archive_envelope`] (`CD-04`, `CR-04@v3`).
pub struct BaseArchiveEnvelopeRecoveryDeps {
    /// Internal Stage-1 `Base` JSON-RPC transport collaborators.
    pub rpc_deps: BaseRpcTransportDeps,
    /// Fieldless `envelope-port` acceptance collaborator handle.
    pub envelope_acceptance_deps: EnvelopeAcceptanceDeps,
    /// Optional constructed `envelope-port` family call collaborators.
    pub envelope_call_deps: Option<EnvelopeCallDeps>,
}

impl fmt::Debug for BaseArchiveEnvelopeRecoveryDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BaseArchiveEnvelopeRecoveryDeps")
            .field("rpc_deps", &self.rpc_deps)
            .field("envelope_acceptance_deps", &self.envelope_acceptance_deps)
            .field("envelope_call_deps", &self.envelope_call_deps)
            .finish()
    }
}

/// Configuration and expectation parameters consumed by [`super::recover_archive_envelope`] (`CD-04`, `CR-04@v3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseArchiveEnvelopeRecoveryParams {
    /// Whether to recover `E_n` from historical transaction calldata or emitted event logs.
    pub source_kind: BaseArchiveEnvelopeSourceKind,
    /// Transport parameters forwarded to [`crate::rpc_transport::execute_base_json_rpc`].
    pub rpc_params: BaseRpcTransportParams,
    /// Expected `20`-byte `DeliveryVerifier` contract/emitter address.
    pub expected_contract_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Expected Stage-1 `Base` pairing-algebra recipient `EnvelopeProductFormDescriptor`.
    pub expected_envelope_form: EnvelopeProductFormDescriptor,
    /// Optional expected `DeliveryStatementFormDescriptor` (applicable on `TransactionCalldata`).
    pub expected_statement_form: Option<DeliveryStatementFormDescriptor>,
    /// Observed settlement finality tier of the historical query.
    pub settlement_tier: SettlementTierIdentifier,
    /// Optional static `envelope-port` member declaration for pre-dispatch acceptance checking.
    pub envelope_member_declaration: Option<EnvelopeMemberDeclaration>,
    /// Optional `envelope-port` stage plan parameters paired with `envelope_member_declaration`.
    pub envelope_plan_params: Option<EnvelopeStagePlanParams>,
    /// Pre-parse byte ceiling on extracted hex calldata or log `data` payload.
    pub max_payload_bytes: usize,
}

/// Move-only (`!Clone`, `!Copy`) per-invocation payload consumed by [`super::recover_archive_envelope`] (`CD-04`, `XA-01@v2`).
pub struct BaseArchiveEnvelopeRecoveryPayload {
    /// Outbound JSON-RPC request and clock-correlation payload forwarded to `execute_base_json_rpc`.
    pub rpc_payload: BaseRpcTransportPayload,
    /// Optional `EnvelopeCallPayload` template carrying `idempotency_key` and invocation input.
    pub envelope_call_template: Option<EnvelopeCallPayload>,
    /// Optional move-only single-use custody guard preserved unconsumed on pre-effect failures.
    pub single_use_custody_guard: Option<SingleUseWrapper>,
}

impl fmt::Debug for BaseArchiveEnvelopeRecoveryPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BaseArchiveEnvelopeRecoveryPayload")
            .field("rpc_method", &self.rpc_payload.request.method())
            .field(
                "has_envelope_call_template",
                &self.envelope_call_template.is_some(),
            )
            .field(
                "single_use_custody_guard_form",
                &self
                    .single_use_custody_guard
                    .as_ref()
                    .map(SingleUseWrapper::form_descriptor),
            )
            .finish()
    }
}

/// Direct two-arm return type of [`super::recover_archive_envelope`].
pub type RecoverArchiveEnvelopeReturn = Result<RecoveredArchiveEnvelope, Box<BaseChainErrorDetail>>;

/// Heap-allocated, pinned, sendable future resolving to [`RecoverArchiveEnvelopeReturn`] for `'a`.
pub type RecoverArchiveEnvelopeFuture<'a> =
    Pin<Box<dyn Future<Output = RecoverArchiveEnvelopeReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature matching [`super::recover_archive_envelope`].
pub type RecoverArchiveEnvelopeFn = for<'a> fn(
    &'a BaseArchiveEnvelopeRecoveryDeps,
    BaseArchiveEnvelopeRecoveryParams,
    BaseArchiveEnvelopeRecoveryPayload,
) -> RecoverArchiveEnvelopeFuture<'a>;

/// Collaborator bag consumed by [`super::verify_pq_rotation_calldata`] (`LC-01`, `CR-03@v4`, `X33@v2`).
pub struct BasePqRotationVerifyDeps {
    /// Optional JSON-RPC transport collaborators when fetching rotation calldata from archive RPC.
    pub rpc_deps: Option<BaseRpcTransportDeps>,
    /// Fieldless `signature-port` acceptance collaborator handle.
    pub signature_acceptance_deps: SignatureAcceptanceDeps,
    /// Constructed `signature-port` family call collaborators.
    pub signature_call_deps: SignatureCallDeps,
}

impl fmt::Debug for BasePqRotationVerifyDeps {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BasePqRotationVerifyDeps")
            .field("has_rpc_deps", &self.rpc_deps.is_some())
            .field("signature_acceptance_deps", &self.signature_acceptance_deps)
            .field("signature_call_deps", &self.signature_call_deps)
            .finish()
    }
}

/// Configuration and declaration parameters consumed by [`super::verify_pq_rotation_calldata`] (`LC-01`, `CR-03@v4`, `X33@v2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasePqRotationVerifyParams {
    /// Expected `20`-byte `Binding`/`IdentityAccount` contract address.
    pub expected_binding_contract_address: [u8; EVM_PRINCIPAL_ID_BYTES],
    /// Pre-parse calldata byte ceiling (`EVM_FUNCTION_SELECTOR_BYTES..=MAX_ARCHIVE_CALLDATA_BYTES`).
    pub max_calldata_bytes: usize,
    /// Optional JSON-RPC transport parameters when fetching rotation calldata from archive RPC.
    pub rpc_params: Option<BaseRpcTransportParams>,
    /// Selected `signature-port` member declaration (must be `MlDsa87` with PQ rotation authority).
    pub signature_member_declaration: SignatureMemberDeclaration,
    /// Validated `RFC 10073` component-exclusion set forwarded into `SignatureStagePlanParams`.
    pub disallowed_component_exclusions: DeclaredComponentExclusions,
}

/// Move-only (`!Clone`, `!Copy`) per-invocation payload consumed by [`super::verify_pq_rotation_calldata`] (`LC-01`, `CR-03@v4`, `X33@v2`).
pub struct BasePqRotationVerifyPayload {
    /// Optional inline transaction frame bypassing archive RPC fetch.
    pub inline_frame: Option<BaseArchiveRawTransactionFrame>,
    /// Optional JSON-RPC request payload when `inline_frame` is `None`.
    pub rpc_payload: Option<BaseRpcTransportPayload>,
    /// Template `SignatureCallPayload` supplying the `ExecutionStageIdempotencyKey` correlation context.
    pub signature_call_template: SignatureCallPayload,
}

impl fmt::Debug for BasePqRotationVerifyPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BasePqRotationVerifyPayload")
            .field("has_inline_frame", &self.inline_frame.is_some())
            .field(
                "rpc_method",
                &self.rpc_payload.as_ref().map(|p| p.request.method()),
            )
            .field(
                "signature_idempotency_scope",
                &self.signature_call_template.idempotency_key.scope_kind(),
            )
            .finish()
    }
}

/// Direct two-arm return type of [`super::verify_pq_rotation_calldata`].
pub type VerifyPqRotationReturn = Result<VerifiedPqRotationRecord, Box<BaseChainErrorDetail>>;

/// Heap-allocated, pinned, sendable future resolving to [`VerifyPqRotationReturn`] for `'a`.
pub type VerifyPqRotationFuture<'a> =
    Pin<Box<dyn Future<Output = VerifyPqRotationReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature matching [`super::verify_pq_rotation_calldata`].
pub type VerifyPqRotationFn = for<'a> fn(
    &'a BasePqRotationVerifyDeps,
    BasePqRotationVerifyParams,
    BasePqRotationVerifyPayload,
) -> VerifyPqRotationFuture<'a>;

/// Named `proptest` strategy alias generating raw historical `Base` archive transaction frames.
#[cfg(any(test, feature = "test-support"))]
pub type BaseArchiveCalldataFrameStrategy = BoxedStrategy<BaseArchiveRawTransactionFrame>;

/// Named `proptest` strategy alias generating raw historical `Base` archive event logs.
#[cfg(any(test, feature = "test-support"))]
pub type BaseArchiveEventLogStrategy = BoxedStrategy<BaseArchiveRawEventLog>;

/// Named `proptest` strategy alias generating `HARD`-finalized `B_freeze` state export snapshots.
#[cfg(any(test, feature = "test-support"))]
pub type BaseFreezeExportSnapshotStrategy = BoxedStrategy<BaseFreezeExportSnapshotInput>;

/// Persisted fuzz regression fixture replayed by unit tests and `fuzz/fuzz_targets/archive_decoder.rs` (`XA-01@v2`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseArchiveDecoderFuzzRegressionCase {
    /// Optional archive envelope source kind targeted by `raw_input`.
    pub source_kind: Option<BaseArchiveEnvelopeSourceKind>,
    /// Optional archive event kind targeted by `raw_input`.
    pub event_kind: Option<BaseArchiveEventKind>,
    /// Optional `B_freeze` export record kind targeted by `raw_input`.
    pub freeze_record_kind: Option<BaseFreezeExportRecordKind>,
    /// Reduced untrusted raw byte input that must be safely handled without panicking.
    pub raw_input: Vec<u8>,
}
