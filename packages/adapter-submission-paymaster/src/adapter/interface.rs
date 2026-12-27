//! Public collaborator bundle, construction parameters, adapter handle, untrusted wire-response framing types, decoder signature, and `test-support` strategy/regression types for [`super`].

use std::collections::BTreeMap;
#[cfg(test)]
use std::sync::Arc;
use std::sync::Mutex;

use boundary_wrappers::idempotency_primitives::ObservedServiceSettlement;
use chain_forms_port::call::ChainFormsCallDeps;
use chain_forms_port::declaration::ChainFormsIdentifier;
use chain_port::call::{ChainCallDeps, ChainEndpointOrdinal};
use chain_port::ledger_views::ChainIdentifier;
use clock_port::call::CallClockDeps;
use clock_port::declaration::{ClockAuthorityScope, ClockIdentifier};
use idempotency_store_port::call::IdempotencyStoreCallDeps;
use idempotency_store_port::declaration::{IdempotencyStoreIdentifier, IdempotencyStorePlanParams};
#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::SignatureSchemeId;
use rustls_pki_types::ServerName;
use signature_port::call::SignatureCallDeps;
use signature_port::declaration::{SignatureIdentifier, VerifyingKeyProduct};
use submission_port::declaration::{
    SubmissionFinalityMode, SubmissionMemberDeclaration, SubmissionOperationKind,
};
use tokio_rustls::TlsConnector;

use crate::error::PaymasterSubmissionError;
#[cfg(test)]
use crate::error::PaymasterWireFaultKind;
use crate::settings::PaymasterSubmissionSettings;

use super::ledger::PaymasterLiabilityAndNonceLedger;

/// Collaborator dependency bundle holding only the five declared inner-call family tables wired by the composition root (`RO-01@v3`, `XA-03@v3`, `CR-03@v4`, `CR-09@v4`).
pub struct PaymasterSubmissionAdapterDeps {
    /// Declared `clock-port` family-call dependency table.
    pub clock: CallClockDeps,
    /// Declared `idempotency-store-port` family-call dependency table.
    pub idempotency_store: IdempotencyStoreCallDeps,
    /// Declared `signature-port` family-call dependency table.
    pub signature: SignatureCallDeps,
    /// Declared `chain-forms-port` family-call dependency table.
    pub chain_forms: ChainFormsCallDeps,
    /// Declared `chain-port` family-call dependency table.
    pub chain: ChainCallDeps,
}

/// Validated construction parameters for [`PaymasterSubmissionAdapter::try_new`] binding pre-fold settings, finality mode, and inner-family member identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymasterSubmissionAdapterParams {
    /// Validated pre-fold configuration from [`crate::settings`].
    pub settings: PaymasterSubmissionSettings,
    /// Submission finality mode (`Compensable` or `Resumable`; `Terminal` refused).
    pub finality_mode: SubmissionFinalityMode,
    /// Bound `clock-port` member identifier.
    pub clock_identifier: ClockIdentifier,
    /// Holder-scoped `clock-port` authority scope.
    pub clock_authority_scope: ClockAuthorityScope,
    /// Bound `idempotency-store-port` member identifier.
    pub idempotency_store_identifier: IdempotencyStoreIdentifier,
    /// Holder-scoped `idempotency-store-port` plan parameters.
    pub idempotency_store_plan_params: IdempotencyStorePlanParams,
    /// Mapping from admitted sponsor/intent [`SignatureSchemeId`]s to bound `signature-port` members.
    pub signature_identifiers: BTreeMap<SignatureSchemeId, SignatureIdentifier>,
    /// Mapping from admitted `CAIP-2` chain namespaces to bound `chain-forms-port` members.
    pub chain_forms_identifiers: BTreeMap<Caip2ChainNamespace, ChainFormsIdentifier>,
    /// Mapping from admitted `CAIP-2` chain namespaces to bound `chain-port` members.
    pub chain_identifiers: BTreeMap<Caip2ChainNamespace, ChainIdentifier>,
    /// Bound `chain-port` zero-based endpoint ordinal.
    pub chain_endpoint_ordinal: ChainEndpointOrdinal,
}

/// Two-arm constructor return type for [`PaymasterSubmissionAdapter::try_new`].
pub type PaymasterSubmissionAdapterConstructorReturn =
    Result<PaymasterSubmissionAdapter, PaymasterSubmissionError>;

#[cfg(test)]
pub(super) type TestTransportFn = Arc<
    dyn Fn(
            &[u8],
            SubmissionOperationKind,
            Caip2ChainNamespace,
        ) -> Result<Vec<u8>, PaymasterWireFaultKind>
        + Send
        + Sync,
>;

/// Sponsored explicit-`IntentNonce` `ISubmissionPort` process-boundary adapter across Stage-1 `Base` `ERC-4337` and Stage-2 `Chain_PQ` `LC07` (`RO-01@v3`, `RO-02@v2`, `LC-10`, `LC-13@v3`, `LC07@v3`, `XA-03@v3`, `XA-04`, `XA-11@v2`, `X33@v3`).
pub struct PaymasterSubmissionAdapter {
    pub(super) declaration: SubmissionMemberDeclaration,
    pub(super) settings: PaymasterSubmissionSettings,
    pub(super) deps: PaymasterSubmissionAdapterDeps,
    pub(super) clock_identifier: ClockIdentifier,
    pub(super) clock_authority_scope: ClockAuthorityScope,
    pub(super) idempotency_store_identifier: IdempotencyStoreIdentifier,
    pub(super) idempotency_store_plan_params: IdempotencyStorePlanParams,
    pub(super) signature_identifiers: BTreeMap<SignatureSchemeId, SignatureIdentifier>,
    pub(super) chain_forms_identifiers: BTreeMap<Caip2ChainNamespace, ChainFormsIdentifier>,
    pub(super) chain_identifiers: BTreeMap<Caip2ChainNamespace, ChainIdentifier>,
    pub(super) chain_endpoint_ordinal: ChainEndpointOrdinal,
    pub(super) tls_connector: TlsConnector,
    pub(super) server_name: ServerName<'static>,
    pub(super) ledger: Mutex<PaymasterLiabilityAndNonceLedger>,
    pub(super) verifying_keys: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], VerifyingKeyProduct>,
    #[cfg(test)]
    pub(super) test_transport: Option<TestTransportFn>,
}

/// Closed response classification decoded from untrusted paymaster/bundler wire envelopes (`RO-01@v3`, `LC-13@v3`).
///
/// # Examples
///
/// ```
/// // Covers: RO-01@v3, LC-13@v3, BRANCH-WIRE-RESPONSE-KIND-ORDER-AND-SPELLING
/// // Contract: PaymasterWireResponseKind::ALL is strictly ascending under Ord and every variant renders its canonical snake-case spelling via name() and Display.
/// // Arrange: PaymasterWireResponseKind::ALL and a BTreeSet collected in reverse order.
/// // Act: verify pairwise strict ordering, BTreeSet iteration order, and name/Display equality.
/// // Assert: ALL has 7 strictly ordered variants matching BTreeSet order and SubmitAccepted displays "submit_accepted".
/// use std::collections::BTreeSet;
/// use adapter_submission_paymaster::adapter::PaymasterWireResponseKind;
///
/// // Arrange
/// let all = PaymasterWireResponseKind::ALL;
/// let ordered: Vec<PaymasterWireResponseKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Act
/// let strictly_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let display_text = PaymasterWireResponseKind::SubmitAccepted.to_string();
///
/// // Assert
/// assert_eq!(all.len(), 7);
/// assert!(strictly_ascending);
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// assert_eq!(display_text, "submit_accepted");
/// assert_eq!(PaymasterWireResponseKind::SubmitAccepted.name(), "submit_accepted");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PaymasterWireResponseKind {
    /// Paymaster accepted a sponsored submission into provisional reservation (`"submit_accepted"`).
    SubmitAccepted,
    /// Paymaster or bundler confirmed an on-chain or provisional receipt (`"receipt_confirmed"`).
    ReceiptConfirmed,
    /// Submission is recognized in flight below the target confirmation tier (`"receipt_pending"`).
    ReceiptPending,
    /// Paymaster holds no record for the queried deduplication key (`"receipt_absent"`).
    ReceiptAbsent,
    /// Paymaster reported an objective negative service settlement fact (`"observed_refusal"`).
    ObservedRefusal,
    /// Provisional sponsorship reservation was compensated idempotently (`"provisional_compensated"`).
    ProvisionalCompensated,
    /// Provisional sponsorship reservation was finalized idempotently (`"provisional_finalized"`).
    ProvisionalFinalized,
}

/// Fixed boundary decoding parameters for [`super::decode_paymaster_wire_response`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterWireResponseParams {
    /// Submission operation whose wire response envelope is being decoded.
    pub operation: SubmissionOperationKind,
    /// Expected `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub expected_chain_namespace: Caip2ChainNamespace,
    /// Bounded pre-parse wire-response byte ceiling (`<= MAX_WIRE_RESPONSE_BYTES`).
    pub max_wire_response_bytes: usize,
}

/// Validated strictly data-only paymaster/bundler wire response carrying zero vendor HTTP or TLS handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymasterWireResponse {
    pub(super) kind: PaymasterWireResponseKind,
    pub(super) tx_or_operation_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    pub(super) settlement_tier: Option<SettlementTierIdentifier>,
    pub(super) sponsorship_units_consumed: Option<u64>,
    pub(super) observed_settlement: Option<ObservedServiceSettlement>,
}

/// Stateless collaborator slot for [`super::decode_paymaster_wire_response`] (pure boundary decoding).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodePaymasterWireResponseDeps {}

/// Two-arm boundary decode return type for [`super::decode_paymaster_wire_response`].
pub type PaymasterWireResponseDecodeReturn =
    Result<PaymasterWireResponse, PaymasterSubmissionError>;

/// Standalone four-slot boundary decoder function-pointer signature matching [`super::decode_paymaster_wire_response`].
pub type DecodePaymasterWireResponseFn = fn(
    &DecodePaymasterWireResponseDeps,
    PaymasterWireResponseParams,
    &[u8],
) -> PaymasterWireResponseDecodeReturn;

/// Named `proptest` boxed strategy alias for untrusted paymaster wire-response byte slices.
#[cfg(any(test, feature = "test-support"))]
pub type PaymasterWireResponseBytesStrategy = BoxedStrategy<Vec<u8>>;

/// Persisted fuzz-reduced regression fixture replayed by unit tests against [`super::decode_paymaster_wire_response`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymasterAdapterFuzzRegressionCase {
    /// Descriptive label identifying the minimized fuzz finding.
    pub label: &'static str,
    /// Operation, namespace, and byte ceiling parameters for decoding `raw_input`.
    pub params: PaymasterWireResponseParams,
    /// Reduced raw untrusted wire-response bytes.
    pub raw_input: Vec<u8>,
}
