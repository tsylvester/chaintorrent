//! Reusable `test-support` receipt-decode error wrapper and four-slot producer-contract and consumer-contract runner types for [`super`].

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use proptest::prelude::BoxedStrategy;
use protocol_products::compatibility_suite::CompatibilitySuiteError;
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementsError,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::KeyCommitmentError;
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::declaration::{
    ChainFormsDeclaration, ChainFormsDeclarationError, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainIntentSignerCommitmentForm,
    ChainStatementTranscriptFormDescriptor,
};
use crate::error::{ChainFormsDisposition, ChainFormsError};
use crate::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, IChainFormsPort,
    IntentSignerKeyCommitmentInput,
};

/// Uniquely owned secret-free wrapper over upstream receipt-decoder conformance errors surfaced intact via `std::error::Error::source` (`Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainFormsReceiptDecodeError {
    /// Receipt-decoder failure from [`crate::declaration`] (`ChainStatementTranscriptProduct` or `ChainIntentTranscriptProduct`).
    TranscriptDeclaration(ChainFormsDeclarationError),
    /// Receipt-decoder failure from [`protocol_products::deployment_identity`] (`PrincipalId`, `EntitlementId`, `DeploymentId`, `ContentTermsProduct`, or `PaymentAssetId`).
    DeploymentIdentity(DeploymentIdentityError),
    /// Receipt-decoder failure from [`protocol_products::merkle_commitment`] (`MerkleRoot` or `MerkleRootProduct`).
    MerkleRoot(MerkleCommitmentError),
    /// Receipt-decoder failure from [`protocol_products::key_commitment`] (`HandshakeKeyCommitment`, `PqKeyCommitment`, or `DidDocumentAnchor`).
    KeyAnchor(KeyCommitmentError),
    /// Receipt-decoder failure from [`protocol_products::credential_forms`].
    CredentialMaterial(CredentialFormsError),
    /// Receipt-decoder failure from [`protocol_products::envelope_and_pop_forms`] (`PopStatementProduct` or `EnvelopePublicKeyProduct`).
    RecipientEnvelope(EnvelopeFormsError),
    /// Receipt-decoder failure from [`protocol_products::delivery_statements`] (`DeliveryStatementProduct`).
    DeliveryStatement(DeliveryStatementsError),
    /// Receipt-decoder failure from [`protocol_products::intent_and_voucher_forms`] (`SignedIntentProduct` or `ClaimVoucherProduct`).
    IntentOrVoucher(IntentAndVoucherFormsError),
    /// Receipt-decoder failure from [`protocol_products::compatibility_suite`] (`CompatibilityStatementProduct`, `ReleaseCompatibilitySetProduct`, or `DeploymentHashCardProduct`).
    CompatibilitySuite(CompatibilitySuiteError),
}

/// Closed identifier naming every operation check executed by [`super::run_chain_forms_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsProducerContractCheck {
    /// Account principal derivation producer conformance (`"producer_principal_derivation"`).
    PrincipalDerivation,
    /// Delivery-settlement and recipient-PoP statement transcript framing producer conformance (`"producer_statement_transcript_frame"`).
    StatementTranscriptFrame,
    /// Signature-free explicit-`IntentNonce` unsigned intent transcript framing producer conformance (`"producer_unsigned_intent_digest"`).
    UnsignedIntentDigest,
    /// Move-only single-use signed-intent assembly producer conformance (`"producer_signed_intent_assembly"`).
    SignedIntentAssembly,
    /// Non-consuming unsigned intent transcript extraction producer conformance (`"producer_intent_transcript_extraction"`).
    IntentTranscriptExtraction,
}

/// Persisted producer regression fixture replayed ahead of seeded `proptest` samples in [`super::run_chain_forms_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ChainFormsProducerRegressionCase {
    /// Target [`ChainFormsProducerContractCheck`] verified on `input`.
    pub check: ChainFormsProducerContractCheck,
    /// Operation parameters paired with `input`.
    pub operation_params: ChainFormsOperationParams,
    /// Stage idempotency key bound during replay.
    pub idempotency_key: StageIdempotencyKey,
    /// Move-only five-operation input replayed before seeded generation.
    pub input: ChainFormsInput,
}

/// Collaborator handle wrapping the concrete [`IChainFormsPort`] member under verification in [`super::run_chain_forms_producer_contract`].
#[derive(Clone)]
pub struct ChainFormsProducerContractDeps {
    /// Concrete [`IChainFormsPort`] handle under test.
    pub member: Arc<dyn IChainFormsPort>,
}

/// Declaration, `proptest` sample-count, and `32`-byte `ChaCha` seed parameters for [`super::run_chain_forms_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsProducerContractParams {
    /// Static [`ChainFormsDeclaration`] advertised by `deps.member`.
    pub declaration: ChainFormsDeclaration,
    /// Seeded `proptest` case count executed per accepted operation check (`>= 1`).
    pub proptest_cases: u32,
    /// Deterministic `32`-byte `ChaCha` seed driving multi-sample generation.
    pub seed: [u8; 32],
}

/// Ordered persisted regression replay payload supplied to [`super::run_chain_forms_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ChainFormsProducerContractPayload {
    /// Ordered persisted regression fixtures replayed before seeded `proptest` samples (checks may repeat across distinct fixtures).
    pub regression_cases: Vec<ChainFormsProducerRegressionCase>,
}

/// Verified outcome returned when [`super::run_chain_forms_producer_contract`] confirms every replayed and seeded producer invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsProducerContractSuccessReturn {
    /// Verified member [`ChainFormsIdentifier`].
    pub identifier: ChainFormsIdentifier,
    /// Total persisted and seeded producer cases verified via checked `usize::checked_add(1)`.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe error returned by [`super::run_chain_forms_producer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum ChainFormsProducerContractError {
    /// `params.declaration.validate()` rejected a tampered or non-canonical [`ChainFormsDeclaration`].
    InvalidMemberDeclaration {
        /// Member identifier declared on `params.declaration`.
        identifier: ChainFormsIdentifier,
        /// Underlying [`ChainFormsDeclarationError`] surfaced via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// `params.proptest_cases` was `0`.
    ZeroProptestCases {
        /// Member identifier declared on `params.declaration`.
        identifier: ChainFormsIdentifier,
    },
    /// `usize::checked_add(1)` overflowed while incrementing `cases_verified`.
    CaseCountOverflow {
        /// Last verified case count prior to overflow.
        cases_verified: usize,
    },
    /// An accepted persisted or seeded sample returned `Err(source)` from [`super::call_chain_forms`].
    AcceptedInputRefused {
        /// Active [`ChainFormsProducerContractCheck`].
        check: ChainFormsProducerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Intact [`ChainFormsError`] surfaced via `Error::source`.
        source: ChainFormsError,
    },
    /// Emitted output form descriptor, `CAIP-2` namespace, or word layout disagreed with [`crate::acceptance::accept_chain_forms`].
    EmittedDescriptorMismatch {
        /// Active [`ChainFormsProducerContractCheck`].
        check: ChainFormsProducerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
    },
    /// Emitted boundary product failed its owning package's `decode_receipt` conformance check.
    ReceiptConformanceFailed {
        /// Active [`ChainFormsProducerContractCheck`].
        check: ChainFormsProducerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Intact [`ChainFormsReceiptDecodeError`] surfaced via `Error::source`.
        source: ChainFormsReceiptDecodeError,
    },
    /// Borrow-inspected single-use attachments (`SingleUseWrapper`, `ClaimVoucherProduct`, or `SignedIntentProduct`) were lost or mutated on `Ok`.
    SingleUseAttachmentLostOrMutated {
        /// Active [`ChainFormsProducerContractCheck`].
        check: ChainFormsProducerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
    },
    /// Deterministic re-invocation mutated an output or re-signing mutated `X33` signature-free `unsigned_txid` / `encode_unsigned_frame()`.
    NonDeterministicOutputOrTxid {
        /// Active [`ChainFormsProducerContractCheck`].
        check: ChainFormsProducerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
    },
}

/// Two-arm return alias for [`super::run_chain_forms_producer_contract`].
pub type ChainFormsProducerContractReturn =
    Result<ChainFormsProducerContractSuccessReturn, ChainFormsProducerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_chain_forms_producer_contract`].
pub type ChainFormsProducerContractFn = fn(
    &ChainFormsProducerContractDeps,
    ChainFormsProducerContractParams,
    ChainFormsProducerContractPayload,
) -> ChainFormsProducerContractReturn;

/// Closed identifier naming every boundary and refusal check executed by [`super::run_chain_forms_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainFormsConsumerContractCheck {
    /// Accepted form combinations and exact lower/upper parameter bounds (`"consumer_accepted_forms_and_bounds"`).
    AcceptedFormsAndBounds,
    /// Unaccepted closed form-descriptor variants across width, word layout, `CAIP-2` namespace, `CR-09`, `Q17g`, `X33`, and public-slot custody (`"consumer_unaccepted_descriptor_variants"`).
    UnacceptedDescriptorVariants,
    /// Values just outside declared parameter and byte-length bounds (`"consumer_outside_declared_limits"`).
    OutsideDeclaredLimits,
    /// Shrinking `arb_malformed_*` encodings wrapped under accepted form descriptors (`"consumer_malformed_encoding_value_refusal"`).
    MalformedEncodingValueRefusal,
    /// Stateless `ResumeByKey` fail-closed `KeyPayloadMismatch` check (`"consumer_stateless_resume_key_mismatch"`).
    StatelessResumeKeyMismatch,
}

/// Persisted consumer regression fixture replayed ahead of seeded `proptest` samples in [`super::run_chain_forms_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ChainFormsConsumerRegressionCase {
    /// Target [`ChainFormsConsumerContractCheck`] asserted on `envelope`.
    pub check: ChainFormsConsumerContractCheck,
    /// Operation parameters paired with `envelope`.
    pub operation_params: ChainFormsOperationParams,
    /// Stage idempotency key bound during replay.
    pub idempotency_key: StageIdempotencyKey,
    /// Unified `Fresh` or `ResumeByKey` invocation envelope replayed before seeded generation.
    pub envelope: ChainFormsInvocationEnvelope,
    /// Expected number of unconsumed single-use inputs recovered on pre-effect refusal (`0..=2`).
    pub expected_single_use_count: usize,
}

/// Collaborator handle wrapping the concrete [`IChainFormsPort`] member under verification in [`super::run_chain_forms_consumer_contract`].
#[derive(Clone)]
pub struct ChainFormsConsumerContractDeps {
    /// Concrete [`IChainFormsPort`] handle under test.
    pub member: Arc<dyn IChainFormsPort>,
}

/// Declaration, `proptest` sample-count, and `32`-byte `ChaCha` seed parameters for [`super::run_chain_forms_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsConsumerContractParams {
    /// Static [`ChainFormsDeclaration`] advertised by `deps.member`.
    pub declaration: ChainFormsDeclaration,
    /// Seeded `proptest` case count executed per malformed/boundary check (`>= 1`).
    pub proptest_cases: u32,
    /// Deterministic `32`-byte `ChaCha` seed driving multi-sample generation.
    pub seed: [u8; 32],
}

/// Ordered persisted regression replay payload supplied to [`super::run_chain_forms_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ChainFormsConsumerContractPayload {
    /// Ordered persisted regression fixtures replayed before seeded `proptest` samples (checks may repeat across distinct fixtures).
    pub regression_cases: Vec<ChainFormsConsumerRegressionCase>,
}

/// Verified outcome returned when [`super::run_chain_forms_consumer_contract`] confirms every replayed and seeded consumer invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainFormsConsumerContractSuccessReturn {
    /// Verified member [`ChainFormsIdentifier`].
    pub identifier: ChainFormsIdentifier,
    /// Total persisted, boundary, and seeded consumer cases verified via checked `usize::checked_add(1)`.
    pub cases_verified: usize,
}

/// Uniquely owned thread-safe error returned by [`super::run_chain_forms_consumer_contract`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
#[derive(Debug, PartialEq, Eq)]
pub enum ChainFormsConsumerContractError {
    /// `params.declaration.validate()` rejected a tampered or non-canonical [`ChainFormsDeclaration`].
    InvalidMemberDeclaration {
        /// Member identifier declared on `params.declaration`.
        identifier: ChainFormsIdentifier,
        /// Underlying [`ChainFormsDeclarationError`] surfaced via `Error::source`.
        source: ChainFormsDeclarationError,
    },
    /// `params.proptest_cases` was `0`.
    ZeroProptestCases {
        /// Member identifier declared on `params.declaration`.
        identifier: ChainFormsIdentifier,
    },
    /// `usize::checked_add(1)` overflowed while incrementing `cases_verified`.
    CaseCountOverflow {
        /// Last verified case count prior to overflow.
        cases_verified: usize,
    },
    /// An accepted form combination at an exact declared lower or upper bound (or persisted `AcceptedFormsAndBounds` fixture) returned `Err(source)`.
    AcceptedBoundarySampleRefused {
        /// Active [`ChainFormsConsumerContractCheck`] (`AcceptedFormsAndBounds`).
        check: ChainFormsConsumerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Intact [`ChainFormsError`] surfaced via `Error::source`.
        source: ChainFormsError,
    },
    /// An unaccepted closed form-descriptor variant or sample just outside a declared bound unexpectedly returned `Ok(_)`.
    UnacceptedFormOrBoundAdmitted {
        /// Active [`ChainFormsConsumerContractCheck`] (`UnacceptedDescriptorVariants` or `OutsideDeclaredLimits`).
        check: ChainFormsConsumerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
    },
    /// A shrinking `arb_malformed_*` sample under an accepted form descriptor or a stateless `ResumeByKey` envelope unexpectedly returned `Ok(_)`.
    MalformedOrResumeSamplePassed {
        /// Active [`ChainFormsConsumerContractCheck`] (`MalformedEncodingValueRefusal` or `StatelessResumeKeyMismatch`).
        check: ChainFormsConsumerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
    },
    /// Returned `ChainFormsError` disagreed with the required [`ChainFormsDisposition`], refusal detail, or bound stage error context.
    UnexpectedErrorDispositionOrContext {
        /// Active [`ChainFormsConsumerContractCheck`].
        check: ChainFormsConsumerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Required [`ChainFormsDisposition`] (`ValueRefusal` or `PreEffectFailure`).
        expected_disposition: ChainFormsDisposition,
        /// Intact returned [`ChainFormsError`].
        actual_error: ChainFormsError,
    },
    /// Returned `ChainFormsError` failed to recover every supplied move-only single-use input unchanged under constant-time equality.
    UnconsumedSingleUseRecoveryMismatch {
        /// Active [`ChainFormsConsumerContractCheck`].
        check: ChainFormsConsumerContractCheck,
        /// Member [`ChainFormsIdentifier`] under verification.
        identifier: ChainFormsIdentifier,
        /// Dispatched [`ChainFormsOperationKind`].
        operation: ChainFormsOperationKind,
        /// Expected count of unconsumed single-use inputs.
        expected_inputs: usize,
        /// Intact returned [`ChainFormsError`].
        actual_error: ChainFormsError,
    },
}

/// Two-arm return alias for [`super::run_chain_forms_consumer_contract`].
pub type ChainFormsConsumerContractReturn =
    Result<ChainFormsConsumerContractSuccessReturn, ChainFormsConsumerContractError>;

/// Standalone four-slot function-pointer signature for [`super::run_chain_forms_consumer_contract`].
pub type ChainFormsConsumerContractFn = fn(
    &ChainFormsConsumerContractDeps,
    ChainFormsConsumerContractParams,
    ChainFormsConsumerContractPayload,
) -> ChainFormsConsumerContractReturn;

pub(super) type InternalProducerUnitReturn = Result<(), ChainFormsProducerContractError>;
pub(super) type InternalProducerCountReturn = Result<usize, ChainFormsProducerContractError>;
pub(super) type InternalConsumerUnitReturn = Result<(), ChainFormsConsumerContractError>;
pub(super) type InternalConsumerCountReturn = Result<usize, ChainFormsConsumerContractError>;
pub(super) type InternalSeedStrategy<T> = BoxedStrategy<T>;

pub(super) struct InternalSignerCommitmentFixture {
    pub(super) form: ChainIntentSignerCommitmentForm,
    pub(super) commitment: IntentSignerKeyCommitmentInput,
}

#[derive(Clone, Copy)]
pub(super) struct InternalAcceptedDeliveryForms {
    pub(super) statement_form: DeliveryStatementFormDescriptor,
    pub(super) transcript_form: ChainStatementTranscriptFormDescriptor,
}
