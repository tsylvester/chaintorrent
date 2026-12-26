//! Reusable `test-support` producer-contract and consumer-contract runner types, section identifiers, outcomes, errors, and four-slot function-pointer signatures for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::acceptance::{ClaimVerifierCompositionRefusal, ClaimVerifierKeyStatusExpectation};
use crate::declaration::{
    ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration,
    ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor, ClaimVerifierPayload,
    ClaimVerifierPlanParams,
};
use crate::error::{ClaimVerifierDisposition, ClaimVerifierError};

use super::interface::ClaimVerifierCallDeps;

/// Collaborator-dependency container for [`super::run_claim_verifier_producer_contract`].
#[derive(Clone)]
pub struct ClaimVerifierProducerContractDeps {
    /// Production [`ClaimVerifierCallDeps`] holding the [`crate::port::IClaimVerifierPort`] member(s) under test.
    pub call_deps: ClaimVerifierCallDeps,
}

/// Trusted configuration parameters for [`super::run_claim_verifier_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractParams {
    /// Validated [`ClaimVerifierMemberDeclaration`] owned by the member under test.
    pub declaration: ClaimVerifierMemberDeclaration,
    /// Exact closed set of signature schemes bound into the stage's signature adapter collaborator(s).
    pub bound_signature_schemes: BTreeSet<SignatureSchemeId>,
}

/// Move-only (`!Clone`, `!Copy`) producer-contract invocation case pairing stage plan parameters, key-status expectation, and a move-only [`ClaimVerifierPayload`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractCase {
    /// Stage plan parameters evaluated by composition acceptance and dispatched to [`super::call_claim_verifier`].
    pub plan_params: ClaimVerifierPlanParams,
    /// Pre-fold service-read or receipt-observed verifier key status expectation.
    pub key_status_expectation: ClaimVerifierKeyStatusExpectation,
    /// Move-only family call payload carrying context and operation body.
    pub payload: ClaimVerifierPayload,
}

/// Move-only (`!Clone`, `!Copy`) case payload submitted to [`super::run_claim_verifier_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierProducerContractPayload {
    /// Non-empty list of producer-contract cases verified against acceptance, dispatch, receipt decode, and metadata conformance.
    pub cases: Vec<ClaimVerifierProducerContractCase>,
}

/// Verified case-count outcome returned by [`super::run_claim_verifier_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierProducerContractSuccessReturn {
    /// Count of verified producer-contract cases.
    pub cases_verified: usize,
}

/// Uniquely owned move-only (`!Clone`, `!Copy`) secret-free error returned by [`super::run_claim_verifier_producer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimVerifierProducerContractError {
    /// Submitted `payload.cases` vector was empty.
    EmptyCases,
    /// Case `plan_params.member_id()` disagreed with `params.declaration.member_id()`.
    PlanMemberMismatch {
        /// Zero-based index of the misconfigured case.
        case_index: usize,
        /// Member identifier declared on `params.declaration`.
        expected_member: ClaimVerifierIdentifier,
        /// Member identifier carried by `case.plan_params`.
        actual_member: ClaimVerifierIdentifier,
    },
    /// Case failed pre-dispatch family acceptance via [`crate::acceptance::admit_claim_verifier_composition`].
    AcceptanceRefused {
        /// Zero-based index of the refused case.
        case_index: usize,
        /// Composition refusal returned by acceptance.
        refusal: ClaimVerifierCompositionRefusal,
    },
    /// Admitted case failed inside [`super::call_claim_verifier`], preserving [`ClaimVerifierError`] unchanged.
    ClaimVerifier {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Unmodified family error returned by [`super::call_claim_verifier`].
        error: ClaimVerifierError,
    },
    /// Emitted [`crate::declaration::ClaimVerifierOutput`] form descriptor disagreed with acceptance's computed output form.
    OutputFormMismatch {
        /// Zero-based index of the mismatched case.
        case_index: usize,
        /// Output form descriptor computed by [`crate::acceptance::admit_claim_verifier_composition`].
        expected_form: ClaimVerifierOutputFormDescriptor,
        /// Output form descriptor emitted by the member under test.
        actual_form: ClaimVerifierOutputFormDescriptor,
    },
    /// Emitted [`protocol_products::intent_and_voucher_forms::ClaimVoucherProduct`] failed `decode_receipt` or `encode_unsigned_voucher_preimage`.
    VoucherDecodeFailed {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Operation kind whose emitted voucher failed decoding or preimage framing.
        operation_kind: ClaimVerifierOperationKind,
        /// Receipt-decode or preimage-framing error returned by `protocol-products`.
        reason: IntentAndVoucherFormsError,
    },
    /// Issued voucher `proof_material_commit_receipt.form_descriptor` disagreed with input `raw_proof_material` form (`PC-06`).
    ProofMaterialCommitReceiptMismatch {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Input `raw_proof_material` single-use form descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Commit receipt single-use form descriptor carried on `IssuedClaimVoucherOutput`.
        actual_form: SingleUseFormDescriptor,
    },
    /// Decoded voucher fields disagreed with output metadata, input claimant/chain bindings, key metadata, key status/window admission, or TTL ceiling (`PC-03`, `PC-04`, `PC-07`, `X33`).
    VoucherMetadataMismatch {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Operation kind (`RequestVoucher` or `VerifyVoucher`) whose voucher metadata failed conformance.
        operation_kind: ClaimVerifierOperationKind,
    },
    /// Queried verifier key set included a record whose `verifier_key_id` disagreed with the input filter (`PC-07`).
    QueriedKeysFilterMismatch {
        /// Zero-based index of the failing case.
        case_index: usize,
    },
}

/// Direct two-arm return alias for [`super::run_claim_verifier_producer_contract`].
pub type ClaimVerifierProducerContractReturn =
    Result<ClaimVerifierProducerContractSuccessReturn, ClaimVerifierProducerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_claim_verifier_producer_contract`].
pub type ClaimVerifierProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimVerifierProducerContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::run_claim_verifier_producer_contract`].
pub type ClaimVerifierProducerContractFn = for<'a> fn(
    &'a ClaimVerifierProducerContractDeps,
    ClaimVerifierProducerContractParams,
    ClaimVerifierProducerContractPayload,
) -> ClaimVerifierProducerContractFuture<'a>;

/// Closed section identifier classifying the three sections verified by [`super::run_claim_verifier_consumer_contract`].
///
/// # Examples
///
/// ```
/// // Covers: PC-03, PC-06@v2, PC-07, XA-11, X33, BRANCH-CONTRACT-SECTION-ORDER-AND-SPELLING
/// // Contract: ClaimVerifierConsumerContractSection::ALL is strictly ascending under Ord and name() returns each variant's distinct snake-case spelling.
/// // Arrange: ClaimVerifierConsumerContractSection::ALL inserted in reversed order into a BTreeSet.
/// // Act: collect BTreeSet iteration order and map each variant via name().
/// // Assert: BTreeSet iteration matches ALL and names equal ["accepted", "refused_form", "value_refusal"].
/// use std::collections::BTreeSet;
/// use claim_verifier_port::call::ClaimVerifierConsumerContractSection;
///
/// // Arrange
/// let all = ClaimVerifierConsumerContractSection::ALL;
/// let ordered: Vec<ClaimVerifierConsumerContractSection> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Act
/// let names = all.map(ClaimVerifierConsumerContractSection::name);
///
/// // Assert
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// assert_eq!(names, ["accepted", "refused_form", "value_refusal"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierConsumerContractSection {
    /// Accepted-form cases delegated to the producer-contract runner (`"accepted"`).
    Accepted,
    /// Unaccepted or out-of-bounds form-descriptor refusal cases (`"refused_form"`).
    RefusedForm,
    /// Malformed-encoding or invalid-value refusal cases under accepted form descriptors (`"value_refusal"`).
    ValueRefusal,
}

/// Collaborator-dependency container for [`super::run_claim_verifier_consumer_contract`].
#[derive(Clone)]
pub struct ClaimVerifierConsumerContractDeps {
    /// Production [`ClaimVerifierCallDeps`] holding the [`crate::port::IClaimVerifierPort`] member(s) under test.
    pub call_deps: ClaimVerifierCallDeps,
}

/// Trusted configuration parameters for [`super::run_claim_verifier_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVerifierConsumerContractParams {
    /// Validated [`ClaimVerifierMemberDeclaration`] owned by the member under test.
    pub declaration: ClaimVerifierMemberDeclaration,
    /// Exact closed set of signature schemes bound into the stage's signature adapter collaborator(s).
    pub bound_signature_schemes: BTreeSet<SignatureSchemeId>,
}

/// Move-only (`!Clone`, `!Copy`) refused-form consumer-contract case exercising acceptance refusal and optional runtime `ValueRefusal` plus single-use recovery.
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierConsumerRefusedFormCase {
    /// Stage plan parameters evaluated by composition acceptance and optional runtime dispatch.
    pub plan_params: ClaimVerifierPlanParams,
    /// Closed input form descriptor expected to be refused by [`crate::acceptance::admit_claim_verifier_composition`].
    pub input_form: ClaimVerifierInputFormDescriptor,
    /// Pre-fold verifier key status expectation evaluated alongside `input_form`.
    pub key_status_expectation: ClaimVerifierKeyStatusExpectation,
    /// Optional runtime payload matching `input_form` used to prove runtime `ValueRefusal` and intact single-use move recovery (`PC-06`).
    pub runtime_payload: Option<ClaimVerifierPayload>,
}

/// Move-only (`!Clone`, `!Copy`) value-refusal consumer-contract case exercising malformed encodings, revoked keys (`PC-07`), or `VoucherNonce` replays (`X33`) under an accepted form descriptor.
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierConsumerValueRefusalCase {
    /// Stage plan parameters admitted by composition acceptance and dispatched to [`super::call_claim_verifier`].
    pub plan_params: ClaimVerifierPlanParams,
    /// Pre-fold verifier key status expectation admitted by composition acceptance.
    pub key_status_expectation: ClaimVerifierKeyStatusExpectation,
    /// Move-only payload carrying a malformed encoding or runtime-invalid value under an accepted outer form descriptor.
    pub payload: ClaimVerifierPayload,
}

/// Move-only (`!Clone`, `!Copy`) three-section case payload submitted to [`super::run_claim_verifier_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierConsumerContractPayload {
    /// Non-empty accepted-form cases delegated to [`super::run_claim_verifier_producer_contract`].
    pub accepted_cases: Vec<ClaimVerifierProducerContractCase>,
    /// Non-empty unaccepted or out-of-bounds form-descriptor refusal cases.
    pub refused_form_cases: Vec<ClaimVerifierConsumerRefusedFormCase>,
    /// Non-empty malformed-encoding and invalid-value refusal cases under accepted form descriptors.
    pub value_refusal_cases: Vec<ClaimVerifierConsumerValueRefusalCase>,
}

/// Verified three-section case-count outcome returned by [`super::run_claim_verifier_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierConsumerContractSuccessReturn {
    /// Count of verified accepted-form cases.
    pub accepted_cases_verified: usize,
    /// Count of verified refused-form cases.
    pub refused_form_cases_verified: usize,
    /// Count of verified value-refusal cases.
    pub value_refusal_cases_verified: usize,
}

/// Uniquely owned move-only (`!Clone`, `!Copy`) secret-free error returned by [`super::run_claim_verifier_consumer_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimVerifierConsumerContractError {
    /// One of the three required sections (`Accepted`, `RefusedForm`, `ValueRefusal`) was empty.
    EmptySection {
        /// Earliest empty section in [`ClaimVerifierConsumerContractSection::ALL`] order.
        section: ClaimVerifierConsumerContractSection,
    },
    /// Case `plan_params.member_id()` disagreed with `params.declaration.member_id()`.
    PlanMemberMismatch {
        /// Section containing the misconfigured case.
        section: ClaimVerifierConsumerContractSection,
        /// Zero-based index of the misconfigured case within `section`.
        case_index: usize,
        /// Member identifier declared on `params.declaration`.
        expected_member: ClaimVerifierIdentifier,
        /// Member identifier carried by `case.plan_params`.
        actual_member: ClaimVerifierIdentifier,
    },
    /// Delegated accepted-section producer contract verification failed.
    ProducerContractFailure(ClaimVerifierProducerContractError),
    /// A `refused_form_cases` entry was unexpectedly admitted by [`crate::acceptance::admit_claim_verifier_composition`].
    RefusedFormUnexpectedlyAdmitted {
        /// Zero-based index of the unexpectedly admitted case.
        case_index: usize,
        /// Output form descriptor erroneously admitted by acceptance.
        computed_output_form: ClaimVerifierOutputFormDescriptor,
    },
    /// A `refused_form_cases` entry supplied a `runtime_payload` whose input form disagreed with `case.input_form`.
    RefusedFormRuntimePayloadFormMismatch {
        /// Zero-based index of the mismatched case.
        case_index: usize,
        /// Declared `case.input_form`.
        expected_input_form: ClaimVerifierInputFormDescriptor,
        /// Input form projected from `runtime_payload`.
        actual_input_form: ClaimVerifierInputFormDescriptor,
    },
    /// A `refused_form_cases` runtime invocation unexpectedly succeeded instead of returning `ValueRefusal`.
    RefusedFormUnexpectedSuccess {
        /// Zero-based index of the unexpectedly succeeding case.
        case_index: usize,
        /// Output form descriptor emitted by the unexpectedly succeeding call.
        output_form: ClaimVerifierOutputFormDescriptor,
    },
    /// A `value_refusal_cases` entry was refused by [`crate::acceptance::admit_claim_verifier_composition`] instead of carrying an accepted outer form descriptor.
    ValueRefusalAcceptanceRefused {
        /// Zero-based index of the unaccepted value-refusal case.
        case_index: usize,
        /// Composition refusal returned by acceptance.
        refusal: ClaimVerifierCompositionRefusal,
    },
    /// A `value_refusal_cases` invocation unexpectedly succeeded instead of returning `ValueRefusal`.
    ValueRefusalUnexpectedSuccess {
        /// Zero-based index of the unexpectedly succeeding case.
        case_index: usize,
        /// Output form descriptor emitted by the unexpectedly succeeding call.
        output_form: ClaimVerifierOutputFormDescriptor,
    },
    /// A refused-form or value-refusal runtime invocation returned an error with an unexpected disposition.
    UnexpectedErrorDisposition {
        /// Section containing the failing case.
        section: ClaimVerifierConsumerContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Expected [`ClaimVerifierDisposition`] (`ValueRefusal`).
        expected_disposition: ClaimVerifierDisposition,
        /// Unmodified [`ClaimVerifierError`] carrying the unexpected disposition.
        error: ClaimVerifierError,
    },
    /// A refused-form or value-refusal error failed to recover the exact unconsumed single-use input matching its pre-call form descriptor and `KMAC256` `keyed_digest` (`PC-06`).
    UnconsumedInputNotRecovered {
        /// Section containing the failing case.
        section: ClaimVerifierConsumerContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Operation kind whose unconsumed single-use input was lost or altered.
        operation_kind: ClaimVerifierOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_claim_verifier_consumer_contract`].
pub type ClaimVerifierConsumerContractReturn =
    Result<ClaimVerifierConsumerContractSuccessReturn, ClaimVerifierConsumerContractError>;

/// Heap-allocated `Send` future returned by [`super::run_claim_verifier_consumer_contract`].
pub type ClaimVerifierConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimVerifierConsumerContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::run_claim_verifier_consumer_contract`].
pub type ClaimVerifierConsumerContractFn = for<'a> fn(
    &'a ClaimVerifierConsumerContractDeps,
    ClaimVerifierConsumerContractParams,
    ClaimVerifierConsumerContractPayload,
) -> ClaimVerifierConsumerContractFuture<'a>;
