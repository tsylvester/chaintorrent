//! `#[cfg(any(test, feature = "test-support"))]` producer-contract and consumer-contract interface types, closed diagnostic identifiers, named signature aliases, and [`DeliveryStageContractError`] for [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;

use crate::acceptance::{
    DeliveryStageCompositionRefusal, DeliveryStageInputForms, DeliveryStageOutputForms,
    DeliveryStagePlanParams,
};
use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageMemberDeclaration,
    DeliveryStageOperationKind,
};
use crate::error::{DeliveryStageDisposition, DeliveryStageError};
use crate::port::{DeliveryStagePortParams, DeliveryStagePortPayload};

use super::interface::DeliveryStageCallDeps;

/// Closed section identifier classifying contract-suite empty-section, parity, and failure diagnostics (`CD-01` to `CD-06`, `CD-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageContractSection {
    /// Producer / accepted-form contract section (`"accepted"`).
    Accepted,
    /// Declared boundary-exact admitted section (`"bound_admitted"`).
    BoundAdmitted,
    /// Unaccepted-form and `CD-08` entitlement-scope refusal section (`"refused_form"`).
    RefusedForm,
    /// Malformed-encoding and invalid-runtime-value refusal section (`"value_refusal"`).
    ValueRefusal,
}

/// Closed output-defect identifier classifying every receipt-decoder, commit-receipt, outcome-envelope, saga-hook, and diagnostic-hygiene violation (`CD-01` to `CD-06`, `CD-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageOutputDefect {
    /// Emitted [`crate::port::DeliveryStageOutput`] or [`crate::port::ClaimLineageOutput`] arm disagreed with the selected operation, lineage mode, or saga hook (`"output_arm_mismatch"`).
    OutputArmMismatch,
    /// Emitted [`protocol_products::envelope_and_pop_forms::EnvelopeProduct`] failed `decode_receipt` against the computed output form (`"envelope_receipt_invalid"`).
    EnvelopeReceiptInvalid,
    /// Emitted [`protocol_products::delivery_statements::DeliveryStatementProduct`] failed `decode_receipt` against the computed output form (`"statement_receipt_invalid"`).
    StatementReceiptInvalid,
    /// Emitted [`protocol_products::delivery_statements::DeliveryProofProduct`] failed relational `decode_receipt` paired with `expected_statement: Some(&delivery_statement)` (`"proof_receipt_invalid"`).
    ProofReceiptInvalid,
    /// Emitted [`protocol_products::deployment_identity::IntervalIndex`] failed `decode_receipt` against the computed output form (`"interval_receipt_invalid"`).
    IntervalReceiptInvalid,
    /// Emitted [`protocol_products::deployment_identity::PaymentAssetId`] presence or `decode_receipt` disagreed with the computed output form (`"payment_asset_mismatch"`).
    PaymentAssetMismatch,
    /// Observed [`protocol_products::deployment_identity::SettlementTierIdentifier`] failed `satisfies_minimum` (`"settlement_tier_below_minimum"`).
    SettlementTierBelowMinimum,
    /// Emitted [`protocol_products::key_commitment::PqKeyCommitment`] failed `decode_receipt(InitialMlDsa87Anchor)` (`"pq_anchor_receipt_invalid"`).
    PqAnchorReceiptInvalid,
    /// Emitted `single_use_commit_receipts` failed count, ascending slot order, single-use form, or commit-mode conformance (`"commit_receipts_mismatch"`).
    CommitReceiptsMismatch,
    /// Emitted [`crate::declaration::ArchiveRecoveryChannel`] disagreed with the selected `ArchiveEnvelopePickupForm` (`"archive_channel_mismatch"`).
    ArchiveChannelMismatch,
    /// Emitted claim-lineage sidecar [`protocol_products::merkle_commitment::MerkleRootProduct`] failed `decode_receipt` (`"sidecar_root_receipt_invalid"`).
    SidecarRootReceiptInvalid,
    /// Emitted handed-over [`protocol_products::credential_forms::IssuanceSecretProduct`] failed `decode_receipt` (`"handed_over_secret_receipt_invalid"`).
    HandedOverSecretReceiptInvalid,
    /// Emitted retired [`protocol_products::credential_forms::ParameterSetProduct`] failed `decode_receipt` (`"retired_parameter_set_receipt_invalid"`).
    RetiredParameterSetReceiptInvalid,
    /// Emitted [`boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope`] violated schema version, `OutputProducts` payload kind, or `EncryptedSingleUseClaimOnce` custody (`"outcome_envelope_non_conformant"`).
    OutcomeEnvelopeNonConformant,
    /// Emitted [`crate::port::DeliveryStageSagaHookReceipt`] carried the wrong `operation_kind` for `SagaFinalizer` or `SagaCompensation` (`"saga_hook_receipt_mismatch"`).
    SagaHookReceiptMismatch,
    /// Raw `HandedOverIssuanceSecret` bytes appeared in `format!("{output:?}")` (`"diagnostic_secret_leak"`).
    DiagnosticSecretLeak,
}

/// Shared collaborator handle handed to both producer-contract and consumer-contract runners (`CD-01` to `CD-06`, `CD-08`).
pub struct DeliveryStageContractDeps<'a> {
    /// Borrowed family-call collaborator map containing the member under test.
    pub call_deps: &'a DeliveryStageCallDeps,
}

/// Move-only producer or boundary-admitted contract case supporting `Fresh`, primary `ResumeByKey`, `SagaFinalizer`, and `SagaCompensation` envelopes (`CD-01` to `CD-06`, `CD-08`).
#[derive(Debug, PartialEq, Eq)]
pub struct DeliveryStageProducerCase {
    /// Plan-level acceptance parameters evaluated on `Fresh` cases and parity-checked against `port_params`.
    pub plan_params: DeliveryStagePlanParams,
    /// Fixed-plan runtime port parameters forwarded through `call_delivery_stage`.
    pub port_params: DeliveryStagePortParams,
    /// Move-only invocation payload handed to `call_delivery_stage`.
    pub payload: DeliveryStagePortPayload,
}

/// Borrowed static-declaration parameters handed to [`super::run_delivery_stage_producer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryStageProducerContractParams<'a> {
    /// Static member declaration whose `member_id()` and `accepted_forms()` govern the producer contract.
    pub declaration: &'a DeliveryStageMemberDeclaration,
}

/// Move-only producer-contract suite payload carrying one or more [`DeliveryStageProducerCase`] entries.
#[derive(Debug, PartialEq, Eq)]
pub struct DeliveryStageProducerContractPayload {
    /// Ordered producer contract cases covering every declared form on `Fresh` plus any `ResumeByKey` cases.
    pub cases: Vec<DeliveryStageProducerCase>,
}

/// Secret-free summary returned on [`super::run_delivery_stage_producer_contract`] success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageProducerContractSuccessReturn {
    /// Total number of producer cases verified (`fresh_cases_verified + resume_cases_verified`).
    pub cases_verified: usize,
    /// Number of `Fresh` cases verified across acceptance, invocation, and output receipt decode.
    pub fresh_cases_verified: usize,
    /// Number of `ResumeByKey` primary, `SagaFinalizer`, and `SagaCompensation` cases verified.
    pub resume_cases_verified: usize,
    /// Ordered set of declared [`DeliveryStageFormDescriptor`] values verified on admitted `Fresh` cases.
    pub verified_forms: BTreeSet<DeliveryStageFormDescriptor>,
    /// Ordered set of [`DeliveryStageOperationKind`] values verified across all cases.
    pub verified_operations: BTreeSet<DeliveryStageOperationKind>,
}

/// Direct two-arm return alias for [`super::run_delivery_stage_producer_contract`].
pub type DeliveryStageProducerContractReturn =
    Result<DeliveryStageProducerContractSuccessReturn, DeliveryStageContractError>;

/// Heap-allocated sendable future returned by [`super::run_delivery_stage_producer_contract`].
pub type DeliveryStageProducerContractFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryStageProducerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for [`super::run_delivery_stage_producer_contract`].
pub type DeliveryStageProducerContractFn = for<'a> fn(
    &'a DeliveryStageContractDeps<'a>,
    DeliveryStageProducerContractParams<'a>,
    DeliveryStageProducerContractPayload,
) -> DeliveryStageProducerContractFuture<'a>;

/// Move-only consumer-contract case proving unaccepted-form, just-outside-bound, or `CD-08` entitlement-scope grant refusal at acceptance and optionally at runtime.
#[derive(Debug, PartialEq, Eq)]
pub struct DeliveryStageConsumerRefusedFormCase {
    /// Plan-level parameters expected to be refused by `admit_delivery_stage_composition`.
    pub plan_params: DeliveryStagePlanParams,
    /// Input-slot form descriptors expected to be refused by `admit_delivery_stage_composition`.
    pub input_forms: DeliveryStageInputForms,
    /// Optional runtime port parameters paired with `runtime_payload` to verify runtime `ValueRefusal`.
    pub port_params: Option<DeliveryStagePortParams>,
    /// Optional move-only `Fresh` payload paired with `port_params` to verify runtime refusal and single-use recovery.
    pub runtime_payload: Option<DeliveryStagePortPayload>,
    /// Whether this case specifically requires `CD-08` entitlement-scope grant refusal at acceptance and runtime.
    pub expect_entitlement_scope_grant_refusal: bool,
}

/// Move-only consumer-contract case carrying `Fresh` malformed-encoding or invalid-runtime-value inputs under accepted form descriptors.
#[derive(Debug, PartialEq, Eq)]
pub struct DeliveryStageConsumerValueRefusalCase {
    /// Plan-level acceptance parameters expected to be admitted ahead of runtime refusal.
    pub plan_params: DeliveryStagePlanParams,
    /// Fixed-plan runtime port parameters forwarded through `call_delivery_stage`.
    pub port_params: DeliveryStagePortParams,
    /// Move-only `Fresh` payload carrying malformed encodings or invalid runtime values.
    pub payload: DeliveryStagePortPayload,
}

/// Borrowed static-declaration parameters handed to [`super::run_delivery_stage_consumer_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeliveryStageConsumerContractParams<'a> {
    /// Static member declaration governing accepted, boundary, refused-form, and value-refusal verification.
    pub declaration: &'a DeliveryStageMemberDeclaration,
}

/// Move-only four-section consumer-contract suite payload.
#[derive(Debug, PartialEq, Eq)]
pub struct DeliveryStageConsumerContractPayload {
    /// Non-empty accepted-form cases delegated to the producer-contract runner.
    pub accepted_cases: Vec<DeliveryStageProducerCase>,
    /// Non-empty declared-bound exact cases verified for admission, call success, and conformant output.
    pub bound_admitted_cases: Vec<DeliveryStageProducerCase>,
    /// Non-empty unaccepted-form, just-outside-bound, and `CD-08` entitlement-scope grant refusal cases.
    pub refused_form_cases: Vec<DeliveryStageConsumerRefusedFormCase>,
    /// Non-empty malformed-encoding and invalid-runtime-value refusal cases under accepted form descriptors.
    pub value_refusal_cases: Vec<DeliveryStageConsumerValueRefusalCase>,
}

/// Secret-free summary returned on [`super::run_delivery_stage_consumer_contract`] success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryStageConsumerContractSuccessReturn {
    /// Number of `accepted_cases` verified.
    pub accepted_cases_verified: usize,
    /// Number of `bound_admitted_cases` verified.
    pub bound_admitted_cases_verified: usize,
    /// Total number of `refused_form_cases` verified at acceptance (and runtime where supplied).
    pub refused_form_cases_verified: usize,
    /// Number of `refused_form_cases` also verified at runtime through `call_delivery_stage`.
    pub runtime_refused_form_cases_verified: usize,
    /// Number of `value_refusal_cases` verified at acceptance and runtime.
    pub value_refusal_cases_verified: usize,
    /// Number of runtime pre-effect single-use move recoveries verified via `KMAC256` keyed digests.
    pub single_use_recoveries_verified: usize,
    /// Ordered set of [`DeliveryStageFormDescriptor`] values verified across accepted and boundary cases.
    pub verified_forms: BTreeSet<DeliveryStageFormDescriptor>,
    /// Ordered set of [`DeliveryStageOperationKind`] values verified across accepted and boundary cases.
    pub verified_operations: BTreeSet<DeliveryStageOperationKind>,
}

/// Direct two-arm return alias for [`super::run_delivery_stage_consumer_contract`].
pub type DeliveryStageConsumerContractReturn =
    Result<DeliveryStageConsumerContractSuccessReturn, DeliveryStageContractError>;

/// Heap-allocated sendable future returned by [`super::run_delivery_stage_consumer_contract`].
pub type DeliveryStageConsumerContractFuture<'a> =
    Pin<Box<dyn Future<Output = DeliveryStageConsumerContractReturn> + Send + 'a>>;

/// Named function-pointer signature alias for [`super::run_delivery_stage_consumer_contract`].
pub type DeliveryStageConsumerContractFn = for<'a> fn(
    &'a DeliveryStageContractDeps<'a>,
    DeliveryStageConsumerContractParams<'a>,
    DeliveryStageConsumerContractPayload,
) -> DeliveryStageConsumerContractFuture<'a>;

/// Uniquely owned, move-only, secret-free diagnostic error returned by [`super::run_delivery_stage_producer_contract`] and [`super::run_delivery_stage_consumer_contract`] (`CD-01` to `CD-06`, `CD-08`).
#[derive(Debug, PartialEq, Eq)]
pub enum DeliveryStageContractError {
    /// Required contract section contained zero cases.
    EmptySection {
        /// Empty contract section identifier.
        section: DeliveryStageContractSection,
    },
    /// Declared member identifier is absent from `DeliveryStageCallDeps::members`.
    UnregisteredMember {
        /// Unregistered closed member identifier.
        identifier: DeliveryStageIdentifier,
    },
    /// Case `port_params`, `plan_params`, `finality_for_operation`, or `ResumeByKey` scope disagreed ahead of invocation.
    PortPlanParamsMismatch {
        /// Contract section containing the misconfigured case.
        section: DeliveryStageContractSection,
        /// Zero-based index of the offending case within `section`.
        case_index: usize,
    },
    /// Declared accepted form was not covered by any admitted `Fresh` case.
    MissingDeclaredFormCoverage {
        /// First uncovered [`DeliveryStageFormDescriptor`] in canonical ascending order.
        missing_form: DeliveryStageFormDescriptor,
    },
    /// Member declares `AssetScopeGrant`, yet zero runtime `CD-08` entitlement-scope grant refusal cases were supplied.
    MissingEntitlementScopeGrantRefusalCoverage,
    /// `Fresh` producer case failed `admit_delivery_stage_composition`.
    ProducerAcceptanceRefused {
        /// Zero-based index of the refused case in `accepted_cases`.
        case_index: usize,
        /// Boxed pre-run composition refusal.
        refusal: Box<DeliveryStageCompositionRefusal>,
    },
    /// Admitted producer case resolved to `Err(error)` from `call_delivery_stage`.
    ProducerCallFailed {
        /// Zero-based index of the failed case in `accepted_cases`.
        case_index: usize,
        /// Boxed family error preserving disposition, opaque member source, and moved single-use recovery.
        error: Box<DeliveryStageError>,
    },
    /// Admitted producer case emitted a non-conformant output.
    ProducerOutputDefect {
        /// Zero-based index of the defective case in `accepted_cases`.
        case_index: usize,
        /// Closed output defect classification.
        defect: DeliveryStageOutputDefect,
    },
    /// Boundary-exact case failed `admit_delivery_stage_composition`.
    BoundAdmittedAcceptanceRefused {
        /// Zero-based index of the refused case in `bound_admitted_cases`.
        case_index: usize,
        /// Boxed pre-run composition refusal.
        refusal: Box<DeliveryStageCompositionRefusal>,
    },
    /// Boundary-exact case resolved to `Err(error)` from `call_delivery_stage`.
    BoundAdmittedCallFailed {
        /// Zero-based index of the failed case in `bound_admitted_cases`.
        case_index: usize,
        /// Boxed family error preserving disposition, opaque member source, and moved single-use recovery.
        error: Box<DeliveryStageError>,
    },
    /// Boundary-exact case emitted a non-conformant output.
    BoundAdmittedOutputDefect {
        /// Zero-based index of the defective case in `bound_admitted_cases`.
        case_index: usize,
        /// Closed output defect classification.
        defect: DeliveryStageOutputDefect,
    },
    /// Refused-form case unexpectedly passed `admit_delivery_stage_composition`.
    RefusedFormUnexpectedlyAdmitted {
        /// Zero-based index of the unexpectedly admitted case in `refused_form_cases`.
        case_index: usize,
        /// Boxed admitted output forms returned by acceptance.
        output_forms: Box<DeliveryStageOutputForms>,
    },
    /// Refused-form case had mismatched `port_params`/`runtime_payload`, wrong `Fresh` input forms, or wrong `CD-08` acceptance refusal variant.
    RefusedFormPayloadMismatch {
        /// Zero-based index of the misconfigured case in `refused_form_cases`.
        case_index: usize,
    },
    /// Runtime refused-form probe unexpectedly resolved to `Ok(_)`.
    RefusedFormCallSucceeded {
        /// Zero-based index of the offending case in `refused_form_cases`.
        case_index: usize,
    },
    /// Malformed-encoding / invalid-value case failed `admit_delivery_stage_composition` under accepted form descriptors.
    ValueRefusalAcceptanceRefused {
        /// Zero-based index of the refused case in `value_refusal_cases`.
        case_index: usize,
        /// Boxed pre-run composition refusal.
        refusal: Box<DeliveryStageCompositionRefusal>,
    },
    /// Malformed-encoding / invalid-value runtime probe unexpectedly resolved to `Ok(_)`.
    ValueRefusalCallSucceeded {
        /// Zero-based index of the offending case in `value_refusal_cases`.
        case_index: usize,
    },
    /// Runtime refusal returned a disposition other than `expected_disposition`.
    UnexpectedErrorDisposition {
        /// Contract section (`RefusedForm` or `ValueRefusal`).
        section: DeliveryStageContractSection,
        /// Zero-based index of the offending case within `section`.
        case_index: usize,
        /// Expected concrete-independent disposition (`DeliveryStageDisposition::ValueRefusal`).
        expected_disposition: DeliveryStageDisposition,
        /// Boxed family error returned by `call_delivery_stage`.
        error: Box<DeliveryStageError>,
    },
    /// Runtime `CD-08` entitlement-scope grant refusal returned a refusal kind other than `Some(EntitlementScopeGrant)`.
    UnexpectedRefusalDetail {
        /// Contract section (`RefusedForm`).
        section: DeliveryStageContractSection,
        /// Zero-based index of the offending case within `section`.
        case_index: usize,
        /// Boxed family error returned by `call_delivery_stage`.
        error: Box<DeliveryStageError>,
    },
    /// Runtime refusal failed to return exact unconsumed single-use inputs matching pre-call forms and `KMAC256` keyed digests.
    SingleUseRecoveryMismatch {
        /// Contract section (`RefusedForm` or `ValueRefusal`).
        section: DeliveryStageContractSection,
        /// Zero-based index of the offending case within `section`.
        case_index: usize,
    },
    /// Runtime refusal `Debug` or `Display` formatting leaked raw secret bytes.
    ErrorDiagnosticSecretLeak {
        /// Contract section (`RefusedForm` or `ValueRefusal`).
        section: DeliveryStageContractSection,
        /// Zero-based index of the offending case within `section`.
        case_index: usize,
    },
}
