//! Reusable `test-support` producer and consumer contract-runner check identifiers, keypair fixtures, regression cases, parameters, payloads, violations, return types, futures, and function-pointer definitions for [`super`] (`CR-03`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use crate::acceptance::{
    SignatureAcceptedForms, SignatureCompositionRefusal, SignatureEmittedOutputForm,
};
use crate::declaration::{
    DigitalSignatureProduct, SignatureDeclarationError, SignatureIdentifier,
    SignatureMemberDeclaration, SignatureMessageProduct, SignatureOperationKind,
    SignatureStagePlanParams, SigningKeyConstructorParams, SigningKeyFormDescriptor,
    SigningKeyProduct, VerifyingKeyProduct,
};
use crate::error::{SignatureDisposition, SignatureError, SignatureRefusalDetail};

use super::interface::SignatureCallDeps;

pub(super) struct ValidatedKeypairEntry {
    pub(super) fixture: SignatureContractKeypairFixture,
    pub(super) signing_key_view: crate::declaration::SigningKeyView,
    pub(super) verifying_key_view: crate::declaration::VerifyingKeyView,
}

pub(super) type ValidatedKeypairMap = BTreeMap<SigningKeyFormDescriptor, ValidatedKeypairEntry>;
pub(super) type BoxedContractViolation = Box<SignatureContractViolation>;
pub(super) type InternalContractUnitReturn = Result<(), BoxedContractViolation>;
pub(super) type InternalContractCountReturn = Result<usize, BoxedContractViolation>;
pub(super) type InternalValidatedKeypairsReturn =
    Result<ValidatedKeypairMap, BoxedContractViolation>;
pub(super) type InternalDigitalSignatureContractReturn =
    Result<DigitalSignatureProduct, BoxedContractViolation>;
pub(super) type InternalKeypairEntryRefReturn<'a> =
    Result<&'a ValidatedKeypairEntry, BoxedContractViolation>;
pub(super) type InternalSingleUseContractReturn =
    Result<crate::declaration::SingleUseSigningMaterial, BoxedContractViolation>;
pub(super) type InternalSigningKeyContractReturn =
    Result<SigningKeyProduct, BoxedContractViolation>;
pub(super) type InternalProducerContractBoxedReturn =
    Result<SignatureProducerContractSuccessReturn, BoxedContractViolation>;
pub(super) type InternalConsumerContractBoxedReturn =
    Result<SignatureConsumerContractSuccessReturn, BoxedContractViolation>;
#[cfg(test)]
pub(super) type TestUnitReturn = Result<(), Box<dyn std::error::Error + Send + Sync>>;
#[cfg(test)]
pub(super) type TestPollReturn<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Default bounded per-form `proptest` sample count executed by [`super::run_signature_producer_contract`] and [`super::run_signature_consumer_contract`] (`16`).
pub const DEFAULT_SIGNATURE_CONTRACT_PROPTEST_CASES: u32 = 16;

/// Maximum bounded per-form `proptest` sample count admitted by [`super::run_signature_producer_contract`] and [`super::run_signature_consumer_contract`] (`1_024`).
pub const MAX_SIGNATURE_CONTRACT_PROPTEST_CASES: u32 = 1_024;

/// Closed check-phase identifier classifying every producer and consumer contract-runner obligation (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureContractCheckKind {
    /// Producer `Sign` output receipt-decoder and form-inheritance conformance (`"producer_sign_output_conformance"`).
    ProducerSignOutputConformance,
    /// Producer `Verify` receipt-decoder and explicit-nonce form-inheritance conformance (`"producer_verify_receipt_conformance"`).
    ProducerVerifyReceiptConformance,
    /// Consumer accepted forms, related multi-input tuples, and exact declared-bound checks (`"consumer_accepted_forms_and_bounds"`).
    ConsumerAcceptedFormsAndBounds,
    /// Consumer unaccepted closed form-descriptor, custody, protocol-binding, operation-mismatch, and unselected-identifier refusals (`"consumer_unaccepted_form_descriptors"`).
    ConsumerUnacceptedFormDescriptors,
    /// Consumer just-outside-bound `declared_context_bounds` and `S40` component-exclusion collision refusals (`"consumer_outside_declared_bounds"`).
    ConsumerOutsideDeclaredBounds,
    /// Consumer malformed wire encodings, tampered transcripts, bit-flipped signatures, and cross-slot key-commitment mismatch refusals (`"consumer_malformed_encodings_and_invalid_values"`).
    ConsumerMalformedEncodingsAndInvalidValues,
}

/// Cryptographic keypair fixture supplying both persistent [`SigningKeyProduct`] and fresh per-sample move-only [`crate::declaration::SingleUseSigningMaterial`] alongside its matching [`VerifyingKeyProduct`] (`CR-03`, `S40`).
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureContractKeypairFixture {
    /// Constructor parameters minting persistent [`SigningKeyProduct`] and fresh per-sample move-only [`crate::declaration::SingleUseSigningMaterial`].
    pub signing_key_params: SigningKeyConstructorParams,
    /// Matching public verifying-key boundary product agreeing on scheme, isolation, key commitment, and `S40` component commitments.
    pub verifying_key: VerifyingKeyProduct,
}

/// Closed persisted producer-contract regression sample (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureProducerRegressionSample {
    /// Producer `Sign` regression sample replaying a specific signing-key form, custody mode, and message transcript.
    Sign {
        /// Closed signing-key form descriptor selected from `keypair_fixtures`.
        signing_key_form: SigningKeyFormDescriptor,
        /// `true` to mint move-only `SingleUseSigningMaterial`; `false` to mint persistent `SigningKeyProduct`.
        use_single_use_custody: bool,
        /// Domain-contextualized unsigned message-transcript product.
        message: SignatureMessageProduct,
    },
    /// Producer `Verify` regression sample replaying a specific signing-key form and message transcript.
    Verify {
        /// Closed signing-key form descriptor whose fixture produces the candidate signature and public verifying key.
        signing_key_form: SigningKeyFormDescriptor,
        /// Domain-contextualized unsigned message-transcript product.
        message: SignatureMessageProduct,
    },
}

/// Persisted producer-contract regression case pairing [`SignatureStagePlanParams`] with [`SignatureProducerRegressionSample`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureProducerRegressionCase {
    /// Stage plan parameters under which `sample` is replayed.
    pub plan_params: SignatureStagePlanParams,
    /// Producer `Sign` or `Verify` regression sample.
    pub sample: SignatureProducerRegressionSample,
}

/// Closed persisted consumer-contract regression sample (`CR-03`, `S40`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureConsumerRegressionSample {
    /// Accepted `Sign` sample expected to pass acceptance, execution, and output conformance.
    AcceptedSign {
        /// Closed signing-key form descriptor selected from `keypair_fixtures`.
        signing_key_form: SigningKeyFormDescriptor,
        /// `true` to exercise move-only `SingleUseSigningMaterial`; `false` for persistent `SigningKeyProduct`.
        use_single_use_custody: bool,
        /// Valid unsigned message-transcript product within declared bounds.
        message: SignatureMessageProduct,
    },
    /// Accepted `Verify` sample expected to pass acceptance, execution, and receipt conformance.
    AcceptedVerify {
        /// Closed signing-key form descriptor whose fixture produces the candidate signature and public verifying key.
        signing_key_form: SigningKeyFormDescriptor,
        /// Valid unsigned message-transcript product within declared bounds.
        message: SignatureMessageProduct,
    },
    /// Out-of-bounds `Sign` sample (`declared_context_bounds` or `S40` excluded commitment) expected to fail with `ValueRefusal`.
    OutsideBoundsSign {
        /// Closed signing-key form descriptor selected from `keypair_fixtures`.
        signing_key_form: SigningKeyFormDescriptor,
        /// `true` to assert intact `SingleUseSigningMaterial` move recovery on refusal.
        use_single_use_custody: bool,
        /// Unsigned message-transcript product evaluated against `plan_params`.
        message: SignatureMessageProduct,
    },
    /// Out-of-bounds `Verify` sample (`declared_context_bounds` or `S40` excluded commitment) expected to fail with `ValueRefusal`.
    OutsideBoundsVerify {
        /// Closed signing-key form descriptor whose fixture produces the candidate signature and public verifying key.
        signing_key_form: SigningKeyFormDescriptor,
        /// Unsigned message-transcript product evaluated against `plan_params`.
        message: SignatureMessageProduct,
    },
    /// Malformed persistent `SigningKeyProduct` under an accepted descriptor expected to fail with `ValueRefusal`.
    MalformedSigningKey {
        /// Corrupt `SigningKeyProduct` carrying an accepted `SigningKeyFormDescriptor`.
        product: SigningKeyProduct,
        /// Valid unsigned message-transcript product.
        message: SignatureMessageProduct,
    },
    /// Malformed or commitment-mismatched `VerifyingKeyProduct` under an accepted descriptor expected to fail with `ValueRefusal`.
    MalformedVerifyingKey {
        /// Corrupt or commitment-mismatched `VerifyingKeyProduct`.
        product: VerifyingKeyProduct,
        /// Valid unsigned message-transcript product.
        message: SignatureMessageProduct,
        /// Candidate `DigitalSignatureProduct`.
        signature: DigitalSignatureProduct,
    },
    /// Malformed `SignatureMessageProduct` on `Sign` expected to fail with `ValueRefusal`.
    MalformedMessageOnSign {
        /// Closed signing-key form descriptor selected from `keypair_fixtures`.
        signing_key_form: SigningKeyFormDescriptor,
        /// `true` to assert intact `SingleUseSigningMaterial` move recovery on refusal.
        use_single_use_custody: bool,
        /// Corrupt `SignatureMessageProduct` under an accepted `SignatureMessageFormDescriptor`.
        message: SignatureMessageProduct,
    },
    /// Malformed or tampered `SignatureMessageProduct` on `Verify` expected to fail with `ValueRefusal`.
    MalformedMessageOnVerify {
        /// Closed signing-key form descriptor selecting the fixture's public verifying key.
        signing_key_form: SigningKeyFormDescriptor,
        /// Corrupt or tampered `SignatureMessageProduct`.
        message: SignatureMessageProduct,
        /// Valid `DigitalSignatureProduct` generated over an untampered transcript.
        signature: DigitalSignatureProduct,
    },
    /// Malformed or cryptographically invalid (bit-flipped) `DigitalSignatureProduct` on `Verify` expected to fail with `ValueRefusal`.
    MalformedOrInvalidSignature {
        /// Closed signing-key form descriptor selecting the fixture's public verifying key.
        signing_key_form: SigningKeyFormDescriptor,
        /// Valid unsigned message-transcript product.
        message: SignatureMessageProduct,
        /// Corrupt or bit-flipped `DigitalSignatureProduct`.
        signature: DigitalSignatureProduct,
    },
}

/// Persisted consumer-contract regression case pairing [`SignatureStagePlanParams`] with [`SignatureConsumerRegressionSample`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureConsumerRegressionCase {
    /// Stage plan parameters under which `sample` is replayed.
    pub plan_params: SignatureStagePlanParams,
    /// Consumer regression sample.
    pub sample: SignatureConsumerRegressionSample,
}

/// Closed shrunk-violation regression sum carried inside [`SignatureContractViolation`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignatureContractRegressionCase {
    /// Minimized or replayed producer-contract regression case.
    Producer(SignatureProducerRegressionCase),
    /// Minimized or replayed consumer-contract regression case.
    Consumer(SignatureConsumerRegressionCase),
}

/// Shared deterministic execution parameters for [`super::run_signature_producer_contract`] and [`super::run_signature_consumer_contract`] (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureContractRunnerParams {
    /// Static member declaration of the target `concrete-signature-*` member under test.
    pub declaration: SignatureMemberDeclaration,
    /// Positive bounded (`1..=MAX_SIGNATURE_CONTRACT_PROPTEST_CASES`) per-form `proptest` sample count.
    pub proptest_cases_per_form: u32,
    /// Deterministic `32`-byte `ChaCha` PRNG seed governing `ValueTree` sample generation and shrinking.
    pub deterministic_seed: [u8; 32],
}

/// Producer contract-runner payload carrying per-form keypair fixtures and ordered regression cases (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureProducerContractPayload {
    /// Cryptographic keypair fixtures keyed by every accepted [`SigningKeyFormDescriptor`] of the target declaration.
    pub keypair_fixtures: BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>,
    /// Ordered producer regression replay sequence executed in declared order ahead of seeded `proptest` draws (duplicate entries permitted when merging regression suites).
    pub regression_cases: Vec<SignatureProducerRegressionCase>,
}

/// Consumer contract-runner payload carrying per-form keypair fixtures and ordered regression cases (`CR-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureConsumerContractPayload {
    /// Cryptographic keypair fixtures keyed by every accepted [`SigningKeyFormDescriptor`] of the target declaration.
    pub keypair_fixtures: BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture>,
    /// Ordered consumer regression replay sequence executed in declared order ahead of seeded `proptest` draws (duplicate entries permitted when merging regression suites).
    pub regression_cases: Vec<SignatureConsumerRegressionCase>,
}

/// Uniquely owned, move-only, thread-safe producer or consumer contract-runner violation error (`CR-03`, `S40`, `X33`).
#[derive(Debug, PartialEq, Eq)]
pub enum SignatureContractViolation {
    /// `params.proptest_cases_per_form` was `0` or exceeded [`MAX_SIGNATURE_CONTRACT_PROPTEST_CASES`].
    InvalidProptestCasesPerForm {
        /// Requested per-form sample count.
        requested_cases: u32,
        /// Maximum admitted per-form sample count (`1_024`).
        max_cases: u32,
    },
    /// `params.declaration.member_identifier()` was absent from `deps.members`.
    UnregisteredTargetMember {
        /// Unregistered target member identifier.
        identifier: SignatureIdentifier,
    },
    /// `payload.keypair_fixtures` keys disagreed with `params.declaration.accepted_signing_key_forms()`.
    KeypairFixtureSetMismatch {
        /// Expected signing-key form set from `params.declaration`.
        expected_forms: BTreeSet<SigningKeyFormDescriptor>,
        /// Supplied signing-key form key set on `payload.keypair_fixtures`.
        supplied_forms: BTreeSet<SigningKeyFormDescriptor>,
    },
    /// A supplied [`SignatureContractKeypairFixture`] failed encoding/receipt decoding (`reason: Some`) or cross-product commitment agreement (`reason: None`).
    InvalidKeypairFixture {
        /// Signing-key form descriptor whose fixture failed validation.
        signing_key_form: SigningKeyFormDescriptor,
        /// Underlying declaration/product decoding error when present (`None` on cross-product commitment mismatch).
        reason: Option<SignatureDeclarationError>,
    },
    /// `accept_signature_forms` unexpectedly rejected an accepted form combination.
    UnexpectedAcceptanceRefusal {
        /// Contract check phase during which acceptance refused.
        check_kind: SignatureContractCheckKind,
        /// Underlying composition refusal surfaced unchanged.
        refusal: SignatureCompositionRefusal,
    },
    /// `accept_signature_forms` unexpectedly accepted an unaccepted descriptor, custody form, or protocol binding.
    ExpectedAcceptanceRefusalSucceeded {
        /// Contract check phase during which acceptance unexpectedly succeeded.
        check_kind: SignatureContractCheckKind,
        /// Unexpectedly accepted form record.
        accepted: SignatureAcceptedForms,
    },
    /// `call_signature` returned `Err(SignatureError)` on an accepted positive-path sample.
    UnexpectedCallFailure {
        /// Contract check phase during which the call failed.
        check_kind: SignatureContractCheckKind,
        /// Underlying family error carried unchanged in unique ownership.
        error: Box<SignatureError>,
        /// Minimized or replayed regression case reproducing the failure when applicable.
        shrunk_regression: Option<SignatureContractRegressionCase>,
    },
    /// Emitted output disagreed with the computed output form, failed `decode_receipt`, or violated form inheritance or byte bounds.
    EmittedOutputConformanceFailed {
        /// Contract check phase during which output conformance failed.
        check_kind: SignatureContractCheckKind,
        /// Expected output form computed by `accept_signature_forms`.
        expected_form: SignatureEmittedOutputForm,
        /// Actual output form emitted by `call_signature`.
        actual_form: SignatureEmittedOutputForm,
        /// Underlying receipt-decoder error when `decode_receipt` failed (`None` on descriptor or inheritance mismatch).
        reason: Option<SignatureDeclarationError>,
        /// Minimized or replayed regression case reproducing the violation when applicable.
        shrunk_regression: Option<SignatureContractRegressionCase>,
    },
    /// `call_signature` unexpectedly succeeded on an unaccepted, out-of-bounds, malformed, or tampered input.
    ExpectedRefusalSucceeded {
        /// Contract check phase expecting a refusal.
        check_kind: SignatureContractCheckKind,
        /// Operation that unexpectedly succeeded.
        operation: SignatureOperationKind,
        /// Output form emitted by the unexpected success.
        emitted_form: SignatureEmittedOutputForm,
        /// Minimized or replayed regression case reproducing the unexpected success when applicable.
        shrunk_regression: Option<SignatureContractRegressionCase>,
    },
    /// `call_signature` returned `Err(SignatureError)` whose disposition, refusal detail, or `SingleUseSigningMaterial` move recovery violated the refusal contract.
    RefusalContractMismatch {
        /// Contract check phase expecting a conforming refusal.
        check_kind: SignatureContractCheckKind,
        /// Expected failure disposition.
        expected_disposition: SignatureDisposition,
        /// Expected family-level refusal detail when specific (`None` when a member-source refusal is admitted).
        expected_refusal_detail: Option<SignatureRefusalDetail>,
        /// Whether unconsumed `SingleUseSigningMaterial` recovery was required.
        expected_single_use_recovery: bool,
        /// Whether intact `SingleUseSigningMaterial` was actually recovered from `actual_error`.
        single_use_recovered: bool,
        /// Actual family error carried unchanged in unique ownership.
        actual_error: Box<SignatureError>,
        /// Minimized or replayed regression case reproducing the mismatch when applicable.
        shrunk_regression: Option<SignatureContractRegressionCase>,
    },
}

/// Diagnostic verification summary returned by [`super::run_signature_producer_contract`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureProducerContractSuccessReturn {
    /// Target member identifier verified by the producer contract run.
    pub member_identifier: SignatureIdentifier,
    /// Saturated count of replayed producer regression cases verified.
    pub replayed_regressions: usize,
    /// Saturated count of `Sign` outputs passing receipt decoding and form-inheritance checks.
    pub verified_sign_outputs: usize,
    /// Saturated count of `Verify` receipts passing receipt decoding and explicit-nonce form-inheritance checks.
    pub verified_verification_receipts: usize,
}

/// Two-arm outcome returned by [`super::run_signature_producer_contract`] (`CR-03`).
pub type SignatureProducerContractReturn =
    Result<SignatureProducerContractSuccessReturn, SignatureContractViolation>;

/// Sendable heap-allocated future returned by [`super::run_signature_producer_contract`] (`CR-03`).
pub type SignatureProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SignatureProducerContractReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::run_signature_producer_contract`] (`CR-03`).
pub type RunSignatureProducerContractFn = for<'a> fn(
    &'a SignatureCallDeps,
    SignatureContractRunnerParams,
    SignatureProducerContractPayload,
) -> SignatureProducerContractFuture<'a>;

/// Diagnostic verification summary returned by [`super::run_signature_consumer_contract`] (`CR-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SignatureConsumerContractSuccessReturn {
    /// Target member identifier verified by the consumer contract run.
    pub member_identifier: SignatureIdentifier,
    /// Saturated count of replayed consumer regression cases verified.
    pub replayed_regressions: usize,
    /// Saturated count of accepted forms and related multi-input combinations verified.
    pub verified_accepted_cases: usize,
    /// Saturated count of closed unaccepted descriptor, custody, protocol-binding, operation, and unselected-identifier refusals verified.
    pub verified_unaccepted_descriptor_refusals: usize,
    /// Saturated count of exact-bound acceptances and just-outside-bound refusals (`declared_context_bounds` and `S40` exclusions) verified.
    pub verified_bound_checks: usize,
    /// Saturated count of malformed-encoding and tampered/invalid-value `ValueRefusal` cases verified.
    pub verified_malformed_and_invalid_refusals: usize,
}

/// Two-arm outcome returned by [`super::run_signature_consumer_contract`] (`CR-03`).
pub type SignatureConsumerContractReturn =
    Result<SignatureConsumerContractSuccessReturn, SignatureContractViolation>;

/// Sendable heap-allocated future returned by [`super::run_signature_consumer_contract`] (`CR-03`).
pub type SignatureConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = SignatureConsumerContractReturn> + Send + 'a>>;

/// Function-pointer signature for [`super::run_signature_consumer_contract`] (`CR-03`).
pub type RunSignatureConsumerContractFn = for<'a> fn(
    &'a SignatureCallDeps,
    SignatureContractRunnerParams,
    SignatureConsumerContractPayload,
) -> SignatureConsumerContractFuture<'a>;
