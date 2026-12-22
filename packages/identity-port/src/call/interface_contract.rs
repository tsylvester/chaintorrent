//! Reusable `test-support` producer-contract and consumer-contract runner signatures, closed check/variant identifiers, reports, and uniquely owned [`IdentityContractError`] for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::acceptance::IdentityCompositionRefusal;
use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityCallPayload,
    IdentityDeclarationError, IdentityIdentifier, IdentityMemberDeclaration, IdentityOperationKind,
    IdentityOutputSlotForms, IdentityPlanParams, PublisherAuthorityBindingFormDescriptor,
};
use crate::error::{IdentityDisposition, IdentityError};

use super::interface::IdentityCallDeps;

/// Closed set of contract verification milestones recorded in producer and consumer contract reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityContractCheck {
    /// Every producer case passed pre-run composition admission via [`crate::acceptance::admit_identity_composition`].
    ProducerCaseAdmitted,
    /// Every producer output passed its owning boundary product's `decode_receipt` conformance check.
    ProducerOutputReceiptDecoded,
    /// Submitted producer cases covered every declared supported operation, accepted chain form, and accepted output form descriptor.
    ProducerDeclaredCoverageComplete,
    /// Every accepted consumer case succeeded and decoded cleanly.
    ConsumerAcceptedSucceeded,
    /// Every unaccepted operation, chain form, authority posture, and per-supported-operation form descriptor variant failed admission and `call_identity` with `ValueRefusal` and `ReceiptFormRefusal` or `SlotRelationRefusal`.
    ConsumerUnacceptedFormRefused,
    /// Every boundary-exact case in `bound_admitted_cases` passed admission, `call_identity`, and `decode_receipt`.
    ConsumerBoundAdmitted,
    /// Every outside-bound case passed outer-form admission and failed `call_identity` with `ValueRefusal` and empty single-use retention.
    ConsumerOutsideBoundRefused,
    /// Every malformed-encoding case passed outer-form admission and failed `call_identity` with `ValueRefusal` and empty single-use retention.
    ConsumerMalformedEncodingValueRefusal,
}

/// Narrowed closed bucket distinguishing accepted-outer-form consumer refusal categories without allowing an unaccepted-form tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityConsumerExpectedRefusalKind {
    /// Case positioned just outside a declared value or collection bound under an accepted outer form descriptor.
    OutsideDeclaredBound,
    /// Case carrying a malformed encoding or invalid value under an accepted outer form descriptor.
    MalformedEncoding,
}

/// Parameterized closed set identifying any per-supported-operation unaccepted slot-form descriptor variant relative to an [`IdentityMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityUnacceptedFormVariant {
    /// Unaccepted [`PublisherAuthorityBindingFormDescriptor`].
    PublisherBinding(PublisherAuthorityBindingFormDescriptor),
    /// Unaccepted [`PrincipalIdFormDescriptor`].
    Principal(PrincipalIdFormDescriptor),
    /// Unaccepted [`HandshakeKeyCommitmentFormDescriptor`].
    Handshake(HandshakeKeyCommitmentFormDescriptor),
    /// Unaccepted [`PqKeyCommitmentFormDescriptor`].
    PqAnchor(PqKeyCommitmentFormDescriptor),
    /// Unaccepted [`DidDocumentAnchorFormDescriptor`].
    DidAnchor(DidDocumentAnchorFormDescriptor),
    /// Unaccepted [`ReplayKeyingModeIdentifier`].
    ReplayKeyingMode(ReplayKeyingModeIdentifier),
    /// Unaccepted [`EnvelopePublicKeyFormDescriptor`].
    EnvelopePublicKey(EnvelopePublicKeyFormDescriptor),
    /// Unaccepted [`PopStatementFormDescriptor`].
    PopStatement(PopStatementFormDescriptor),
    /// Unaccepted [`EscrowIdentityCommitmentFormDescriptor`].
    Escrow(EscrowIdentityCommitmentFormDescriptor),
    /// Unaccepted [`UpstreamAttestationPresence`].
    UpstreamAttestation(UpstreamAttestationPresence),
}

/// Shared contract runner invocation case pairing stage plan parameters with a family-call payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityContractCase {
    /// Stage plan parameters evaluated by composition admission and passed to [`super::call_identity`].
    pub plan_params: IdentityPlanParams,
    /// Family-call payload carrying idempotency key and fresh [`crate::declaration::IdentityPortInput`].
    pub call_payload: IdentityCallPayload,
}

/// Collaborator-dependency container for [`super::run_identity_producer_contract`].
#[derive(Clone, Debug)]
pub struct IdentityProducerContractDeps {
    /// Production [`IdentityCallDeps`] holding the concrete [`crate::port::IIdentityPort`] under test.
    pub call_deps: IdentityCallDeps,
}

/// Trusted configuration parameters for [`super::run_identity_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityProducerContractParams<'a> {
    /// Borrowed static [`IdentityMemberDeclaration`] owned by the concrete under test.
    pub declaration: &'a IdentityMemberDeclaration,
}

/// Case payload submitted to [`super::run_identity_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityProducerContractPayload {
    /// Non-empty list of admitted producer contract cases covering every declared operation, chain form, and output form descriptor.
    pub cases: Vec<IdentityContractCase>,
}

/// Verified coverage and milestone report returned by [`super::run_identity_producer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityProducerContractReport {
    /// Concrete member identifier from the verified [`IdentityMemberDeclaration`].
    pub identifier: IdentityIdentifier,
    /// Count of verified producer cases.
    pub cases_verified: usize,
    /// Operations exercised across the verified producer cases.
    pub covered_operations: BTreeSet<IdentityOperationKind>,
    /// Settlement chain-forms profiles exercised across the verified producer cases.
    pub covered_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// Producer contract checks passed (`ProducerCaseAdmitted`, `ProducerOutputReceiptDecoded`, `ProducerDeclaredCoverageComplete`).
    pub checks_passed: BTreeSet<IdentityContractCheck>,
}

/// Direct two-arm return type for [`super::run_identity_producer_contract`].
pub type IdentityProducerContractReturn =
    Result<IdentityProducerContractReport, IdentityContractError>;

/// Heap-allocated `Send` future returned by [`super::run_identity_producer_contract`].
pub type IdentityProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityProducerContractReturn> + Send + 'a>>;

/// Standalone four-slot function pointer implemented by [`super::run_identity_producer_contract`].
pub type IdentityProducerContractFn = for<'a> fn(
    &'a IdentityProducerContractDeps,
    IdentityProducerContractParams<'a>,
    IdentityProducerContractPayload,
) -> IdentityProducerContractFuture<'a>;

/// Collaborator-dependency container for [`super::run_identity_consumer_contract`].
#[derive(Clone, Debug)]
pub struct IdentityConsumerContractDeps {
    /// Production [`IdentityCallDeps`] holding the concrete [`crate::port::IIdentityPort`] under test.
    pub call_deps: IdentityCallDeps,
}

/// Trusted configuration parameters for [`super::run_identity_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityConsumerContractParams<'a> {
    /// Borrowed static [`IdentityMemberDeclaration`] owned by the concrete under test.
    pub declaration: &'a IdentityMemberDeclaration,
}

/// Case payload submitted to [`super::run_identity_consumer_contract`] separating each verification bucket structurally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityConsumerContractPayload {
    /// Non-empty accepted cases verified via [`super::run_identity_producer_contract`].
    pub accepted_cases: Vec<IdentityContractCase>,
    /// Non-empty boundary-exact cases that must pass admission, [`super::call_identity`], and `decode_receipt`.
    pub bound_admitted_cases: Vec<IdentityContractCase>,
    /// Unaccepted operation, chain-form, authority-posture, and per-supported-operation form-descriptor cases.
    pub unaccepted_form_cases: Vec<IdentityContractCase>,
    /// Non-empty cases just outside declared bounds under accepted outer form descriptors that must fail with `ValueRefusal`.
    pub outside_bound_cases: Vec<IdentityContractCase>,
    /// Non-empty malformed-encoding cases under accepted outer form descriptors that must fail with `ValueRefusal`.
    pub malformed_encoding_cases: Vec<IdentityContractCase>,
}

/// Verified coverage and milestone report returned by [`super::run_identity_consumer_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityConsumerContractReport {
    /// Concrete member identifier from the verified [`IdentityMemberDeclaration`].
    pub identifier: IdentityIdentifier,
    /// Count of verified accepted cases.
    pub accepted_cases_verified: usize,
    /// Count of verified boundary-exact admitted cases.
    pub bound_admitted_cases_verified: usize,
    /// Count of verified unaccepted-form refusal cases.
    pub unaccepted_form_cases_verified: usize,
    /// Count of verified outside-bound refusal cases.
    pub outside_bound_cases_verified: usize,
    /// Count of verified malformed-encoding refusal cases.
    pub malformed_encoding_cases_verified: usize,
    /// Operations exercised across verified accepted cases.
    pub covered_operations: BTreeSet<IdentityOperationKind>,
    /// Settlement chain-forms profiles exercised across verified accepted cases.
    pub covered_chain_forms: BTreeSet<SuiteChainFormsIdentifier>,
    /// All eight [`IdentityContractCheck`] milestones passed by the consumer contract run.
    pub checks_passed: BTreeSet<IdentityContractCheck>,
}

/// Direct two-arm return type for [`super::run_identity_consumer_contract`].
pub type IdentityConsumerContractReturn =
    Result<IdentityConsumerContractReport, IdentityContractError>;

/// Heap-allocated `Send` future returned by [`super::run_identity_consumer_contract`].
pub type IdentityConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = IdentityConsumerContractReturn> + Send + 'a>>;

/// Standalone four-slot function pointer implemented by [`super::run_identity_consumer_contract`].
pub type IdentityConsumerContractFn = for<'a> fn(
    &'a IdentityConsumerContractDeps,
    IdentityConsumerContractParams<'a>,
    IdentityConsumerContractPayload,
) -> IdentityConsumerContractFuture<'a>;

/// Uniquely owned, move-only (`!Clone`, `!Copy`), secret-free failure returned by producer and consumer contract runners.
#[derive(Debug, PartialEq, Eq)]
pub enum IdentityContractError {
    /// Submitted producer or accepted consumer case list was empty.
    EmptyCaseList,
    /// Submitted `bound_admitted_cases` or `outside_bound_cases` list was empty.
    EmptyBoundCases,
    /// Submitted `malformed_encoding_cases` list was empty.
    EmptyMalformedEncodingCases,
    /// A producer or bound-admitted case was rejected by [`crate::acceptance::admit_identity_composition`].
    ProducerCaseNotAdmitted {
        /// Zero-based index of the rejected case.
        case_index: usize,
        /// Composition refusal returned by pre-run admission.
        refusal: IdentityCompositionRefusal,
    },
    /// An admitted producer or bound-admitted case failed inside [`super::call_identity`].
    ProducerCallFailed {
        /// Zero-based index of the failed case.
        case_index: usize,
        /// Boxed family error returned by [`super::call_identity`].
        error: Box<IdentityError>,
    },
    /// Output envelope operation disagreed with the admitted output slot-form operation.
    ProducerOutputOperationMismatch {
        /// Zero-based index of the mismatched case.
        case_index: usize,
        /// Operation expected by admitted output slot forms.
        expected_operation: IdentityOperationKind,
        /// Operation produced by the concrete output envelope.
        actual_operation: IdentityOperationKind,
    },
    /// Emitted boundary product failed its owning `decode_receipt` conformance check against the computed output form.
    ProducerOutputReceiptDecodeFailed {
        /// Zero-based index of the failing case.
        case_index: usize,
        /// Receipt-decoder failure returned by [`crate::declaration`].
        error: IdentityDeclarationError,
    },
    /// Declared supported operation was never covered by submitted producer cases.
    MissingSupportedOperationCoverage {
        /// Uncovered supported operation.
        operation: IdentityOperationKind,
    },
    /// Declared accepted chain-forms profile was never covered by submitted producer cases.
    MissingAcceptedChainCoverage {
        /// Uncovered accepted chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// Declared accepted publisher authority binding form descriptor was never covered while `BindPublisherAuthority` is supported.
    MissingAcceptedPublisherBindingFormCoverage {
        /// Uncovered publisher authority binding form descriptor.
        binding_form: PublisherAuthorityBindingFormDescriptor,
    },
    /// Declared accepted escrow commitment form descriptor was never covered while `CommitZeroMaintainerEscrow` is supported.
    MissingAcceptedEscrowFormCoverage {
        /// Uncovered escrow identity commitment form descriptor.
        escrow_form: EscrowIdentityCommitmentFormDescriptor,
    },
    /// Declared admitted `(chain_forms, did_anchor_form)` DID record form was never covered for `ConstructDidAnchor` or `VerifyDidAnchor`.
    MissingAcceptedDidRecordFormCoverage {
        /// DID operation (`ConstructDidAnchor` or `VerifyDidAnchor`) missing coverage.
        operation: IdentityOperationKind,
        /// Uncovered DID anchor record form descriptor.
        did_record_form: DidAnchorRecordFormDescriptor,
    },
    /// A case in `unaccepted_form_cases` was unexpectedly admitted by [`crate::acceptance::admit_identity_composition`].
    UnacceptedCaseUnexpectedlyAdmitted {
        /// Zero-based index of the unexpectedly admitted case.
        case_index: usize,
        /// Output slot forms returned by composition admission.
        output_forms: IdentityOutputSlotForms,
    },
    /// A case in `unaccepted_form_cases` unexpectedly succeeded through [`super::call_identity`].
    UnacceptedCaseUnexpectedlySucceeded {
        /// Zero-based index of the unexpectedly succeeding case.
        case_index: usize,
        /// Operation of the unexpectedly emitted output.
        output_operation: IdentityOperationKind,
    },
    /// A case in `unaccepted_form_cases` failed with a disposition other than [`IdentityDisposition::ValueRefusal`].
    UnacceptedCaseWrongDisposition {
        /// Zero-based index of the case.
        case_index: usize,
        /// Non-`ValueRefusal` disposition returned by [`super::call_identity`].
        actual_disposition: IdentityDisposition,
    },
    /// A case in `unaccepted_form_cases` failed with a refusal detail other than `ReceiptFormRefusal` or `SlotRelationRefusal` (or with an opaque member source).
    UnacceptedCaseWrongRefusalDetail {
        /// Zero-based index of the case.
        case_index: usize,
        /// Boxed family error carrying the unexpected refusal detail or opaque member source.
        error: Box<IdentityError>,
    },
    /// An unaccepted closed [`IdentityOperationKind`] variant was omitted from `unaccepted_form_cases`.
    MissingUnacceptedOperationCoverage {
        /// Uncovered unaccepted operation kind.
        operation: IdentityOperationKind,
    },
    /// An unaccepted closed [`SuiteChainFormsIdentifier`] variant was omitted from `unaccepted_form_cases`.
    MissingUnacceptedChainCoverage {
        /// Uncovered unaccepted chain-forms profile.
        chain_forms: SuiteChainFormsIdentifier,
    },
    /// An unaccepted closed [`DeploymentAuthorityPosture`] variant was omitted from `unaccepted_form_cases`.
    MissingUnacceptedPostureCoverage {
        /// Uncovered unaccepted deployment authority posture.
        posture: DeploymentAuthorityPosture,
    },
    /// A per-supported-operation unaccepted slot-form descriptor variant was omitted from `unaccepted_form_cases`.
    MissingUnacceptedFormCoverage {
        /// Uncovered unaccepted slot-form descriptor variant.
        variant: IdentityUnacceptedFormVariant,
    },
    /// A case in `outside_bound_cases` or `malformed_encoding_cases` failed pre-run admission, indicating its outer form descriptor was not accepted.
    BoundOrMalformedCaseNotAdmitted {
        /// Zero-based index of the case.
        case_index: usize,
        /// Refusal bucket (`OutsideDeclaredBound` vs `MalformedEncoding`).
        expected_refusal_kind: IdentityConsumerExpectedRefusalKind,
        /// Composition refusal returned by pre-run admission.
        refusal: IdentityCompositionRefusal,
    },
    /// A case in `outside_bound_cases` or `malformed_encoding_cases` unexpectedly succeeded through [`super::call_identity`].
    BoundOrMalformedCaseUnexpectedlySucceeded {
        /// Zero-based index of the case.
        case_index: usize,
        /// Refusal bucket (`OutsideDeclaredBound` vs `MalformedEncoding`).
        expected_refusal_kind: IdentityConsumerExpectedRefusalKind,
        /// Operation of the unexpectedly emitted output.
        output_operation: IdentityOperationKind,
    },
    /// A case in `outside_bound_cases` or `malformed_encoding_cases` failed with a disposition other than [`IdentityDisposition::ValueRefusal`].
    BoundOrMalformedCaseWrongDisposition {
        /// Zero-based index of the case.
        case_index: usize,
        /// Refusal bucket (`OutsideDeclaredBound` vs `MalformedEncoding`).
        expected_refusal_kind: IdentityConsumerExpectedRefusalKind,
        /// Non-`ValueRefusal` disposition returned by [`super::call_identity`].
        actual_disposition: IdentityDisposition,
    },
    /// A refused consumer case unexpectedly retained unconsumed `SingleUseWrapper` inputs on non-irreversible `identity-port`.
    UnexpectedSingleUseInputRetained {
        /// Zero-based index of the case.
        case_index: usize,
        /// Non-zero count of retained unconsumed single-use inputs.
        retained_count: usize,
    },
}
