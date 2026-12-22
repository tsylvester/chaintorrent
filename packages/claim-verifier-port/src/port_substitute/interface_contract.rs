//! Public reusable port-contract runner types, section and lifecycle-outcome identifiers, error surface, and four-slot function-pointer signatures for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;

use protocol_products::intent_and_voucher_forms::IntentAndVoucherFormsError;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::{
    ClaimVerifierCallDeps, ClaimVerifierConsumerContractError,
    ClaimVerifierConsumerContractPayload, ClaimVerifierConsumerContractSuccessReturn,
};
use crate::declaration::{
    CalldataVerifierPublicKey, ClaimVerifierCallContext, ClaimVerifierDeclarationError,
    ClaimVerifierIdentifier, ClaimVerifierMemberDeclaration, ClaimVerifierOperationKind,
    ClaimVerifierPayload, ClaimVerifierPlanParams, VerifierKeyQueryInput, VerifierKeySet,
    VerifierKeyStatus,
};
use crate::error::ClaimVerifierError;

use super::interface::ClaimVerifierOuterEdgeRefusalKind;

/// Closed section identifier classifying every verification section of [`super::run_claim_verifier_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierPortContractSection {
    /// Delegated three-section consumer contract section (`"consumer_contract"`).
    ConsumerContract,
    /// Verifier key registry discovery section (`"key_query"`).
    KeyQuery,
    /// End-to-end issuance, verification, and exact + signature-malleated replay section (`"round_trip"`).
    RoundTrip,
    /// Key rotation and revocation lifecycle transition section (`"key_lifecycle"`).
    KeyLifecycle,
    /// Outer-edge `PreEffectFailure` refusal section (`"outer_edge_refusal"`).
    OuterEdgeRefusal,
}

/// Closed expected outcome classification for a key-lifecycle case in [`ClaimVerifierPortKeyLifecycleCase`] (`PC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierPortLifecycleOutcome {
    /// Invocation must succeed (`"admitted"`).
    Admitted,
    /// Invocation must fail closed with `ValueRefusal` and intact single-use move recovery (`"refused_value"`).
    RefusedValue,
}

/// Collaborator-dependency container for [`super::run_claim_verifier_port_contract`], accepting production [`ClaimVerifierCallDeps`] alongside per-refusal-kind outer-edge collaborators (`PC-03`, `PC-07`, `XA-11`, `X33`).
///
/// Custom [`std::fmt::Debug`] renders strictly member-key and refusal-kind metadata without
/// requiring `Debug` on [`crate::port::IClaimVerifierPort`] or exposing secret bytes.
#[derive(Clone)]
pub struct ClaimVerifierPortContractDeps {
    /// Healthy-service [`ClaimVerifierCallDeps`] exercised across consumer-contract, key-query, round-trip, and key-lifecycle sections.
    pub call_deps: ClaimVerifierCallDeps,
    /// Ordered map from each [`ClaimVerifierOuterEdgeRefusalKind`] to a [`ClaimVerifierCallDeps`] wired to an [`crate::port::IClaimVerifierPort`] configured in that refusal state.
    pub outer_edge_refusal_deps: BTreeMap<ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierCallDeps>,
}

/// Trusted configuration parameters for [`super::run_claim_verifier_port_contract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortContractParams {
    /// Validated [`ClaimVerifierMemberDeclaration`] owned by the member under test.
    pub declaration: ClaimVerifierMemberDeclaration,
    /// Exact closed set of signature schemes bound into the stage's signature adapter collaborator(s).
    pub bound_signature_schemes: BTreeSet<SignatureSchemeId>,
}

/// Verifier-key registry discovery case proving status (`Active`, `Rotated`, `Revoked`) and bound-scheme (`BoundSchemeAlternate`) visibility (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortKeyQueryCase {
    /// Stage plan parameters targeting `QueryKeys`.
    pub plan_params: ClaimVerifierPlanParams,
    /// Deterministic call context pairing idempotency key and timestamp.
    pub call_context: ClaimVerifierCallContext,
    /// Validated `QueryKeys` input envelope.
    pub query_input: VerifierKeyQueryInput,
    /// Verifier key lifecycle statuses that must appear in the returned [`VerifierKeySet`].
    pub expected_statuses: BTreeSet<VerifierKeyStatus>,
    /// Signature schemes that must appear in the returned [`VerifierKeySet`].
    pub expected_schemes: BTreeSet<SignatureSchemeId>,
}

/// Move-only (`!Clone`, `!Copy`) end-to-end issuance -> verification -> exact & signature-malleated replay case (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `X33`).
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortRoundTripCase {
    /// Stage plan parameters for `RequestVoucher`.
    pub request_plan_params: ClaimVerifierPlanParams,
    /// Move-only `VoucherRequest` payload carrying single-use raw proof material.
    pub request_payload: ClaimVerifierPayload,
    /// Stage plan parameters for `VerifyVoucher`.
    pub verify_plan_params: ClaimVerifierPlanParams,
    /// Deterministic call context used when invoking `VerifyVoucher` and its replays.
    pub verify_call_context: ClaimVerifierCallContext,
    /// Registered revocable verifier key set supplied to `VerifyVoucher`.
    pub registered_keys: VerifierKeySet,
    /// Post-quantum `ML-DSA-87` calldata verifier public key supplied to `VerifyVoucher`.
    pub pq_calldata_public_key: CalldataVerifierPublicKey,
    /// Optional classical dual calldata verifier public key (`Some` on `BaseDualSigned`, `None` on `PqPureMlDsa87`).
    pub classical_calldata_public_key: Option<CalldataVerifierPublicKey>,
}

/// Move-only (`!Clone`, `!Copy`) key-lifecycle verification case covering rotated-key admission/refusal and unconditional revoked-key refusal (`PC-06`, `PC-07`).
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortKeyLifecycleCase {
    /// Expected admission or `ValueRefusal` outcome.
    pub expected_outcome: ClaimVerifierPortLifecycleOutcome,
    /// Stage plan parameters dispatched to [`crate::call::call_claim_verifier`].
    pub plan_params: ClaimVerifierPlanParams,
    /// Move-only call payload exercised against the key lifecycle state.
    pub payload: ClaimVerifierPayload,
}

/// Move-only (`!Clone`, `!Copy`) outer-edge refusal case proving `PreEffectFailure`, opaque member source, `RestoreVerifierAndResubmit`, and single-use move recovery (`PC-06`, `XA-11`).
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortOuterEdgeRefusalCase {
    /// Outer-edge refusal kind selecting the collaborator in [`ClaimVerifierPortContractDeps::outer_edge_refusal_deps`].
    pub refusal_kind: ClaimVerifierOuterEdgeRefusalKind,
    /// Stage plan parameters dispatched to [`crate::call::call_claim_verifier`].
    pub plan_params: ClaimVerifierPlanParams,
    /// Move-only call payload carrying any single-use input whose intact recovery is verified.
    pub payload: ClaimVerifierPayload,
}

/// Move-only (`!Clone`, `!Copy`) five-section verification payload submitted to [`super::run_claim_verifier_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub struct ClaimVerifierPortContractPayload {
    /// Three-section consumer-contract payload delegated to [`crate::call::run_claim_verifier_consumer_contract`].
    pub consumer_contract_payload: ClaimVerifierConsumerContractPayload,
    /// Non-empty verifier-key discovery cases.
    pub key_query_cases: Vec<ClaimVerifierPortKeyQueryCase>,
    /// Non-empty issuance -> verification -> replay round-trip cases.
    pub round_trip_cases: Vec<ClaimVerifierPortRoundTripCase>,
    /// Non-empty key-rotation and key-revocation lifecycle cases.
    pub key_lifecycle_cases: Vec<ClaimVerifierPortKeyLifecycleCase>,
    /// Non-empty outer-edge refusal cases covering every variant of [`ClaimVerifierOuterEdgeRefusalKind::ALL`].
    pub outer_edge_refusal_cases: Vec<ClaimVerifierPortOuterEdgeRefusalCase>,
}

/// Verified section-count summary returned by [`super::run_claim_verifier_port_contract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierPortContractSuccessReturn {
    /// Verified counts returned by [`crate::call::run_claim_verifier_consumer_contract`].
    pub consumer_contract: ClaimVerifierConsumerContractSuccessReturn,
    /// Number of verified `key_query_cases`.
    pub key_query_cases_verified: usize,
    /// Number of verified `round_trip_cases`.
    pub round_trip_cases_verified: usize,
    /// Number of verified `key_lifecycle_cases`.
    pub key_lifecycle_cases_verified: usize,
    /// Number of verified `outer_edge_refusal_cases`.
    pub outer_edge_refusal_cases_verified: usize,
}

/// Uniquely owned move-only (`!Clone`, `!Copy`) secret-free error returned by [`super::run_claim_verifier_port_contract`].
#[derive(Debug, PartialEq, Eq)]
pub enum ClaimVerifierPortContractError {
    /// One of the required non-empty port-contract sections held zero cases.
    EmptySection {
        /// Earliest empty port-contract section in [`ClaimVerifierPortContractSection::ALL`] order.
        section: ClaimVerifierPortContractSection,
    },
    /// Outer-edge refusal cases omitted a variant of [`ClaimVerifierOuterEdgeRefusalKind::ALL`].
    MissingOuterEdgeRefusalCoverage {
        /// Uncovered outer-edge refusal kind.
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind,
    },
    /// `deps.outer_edge_refusal_deps` omitted a collaborator for a variant of [`ClaimVerifierOuterEdgeRefusalKind::ALL`].
    MissingOuterEdgeRefusalCollaborator {
        /// Refusal kind missing from `deps.outer_edge_refusal_deps`.
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind,
    },
    /// Case plan parameters targeted a member other than `params.declaration.member_id()`.
    PlanMemberMismatch {
        /// Port-contract section containing the mismatched case.
        section: ClaimVerifierPortContractSection,
        /// Zero-based index of the mismatched case within `section`.
        case_index: usize,
        /// Member identifier declared on `params.declaration`.
        expected_member: ClaimVerifierIdentifier,
        /// Member identifier carried by the case's plan parameters.
        actual_member: ClaimVerifierIdentifier,
    },
    /// Delegated [`crate::call::run_claim_verifier_consumer_contract`] returned an error.
    ConsumerContractFailure(ClaimVerifierConsumerContractError),
    /// Key-query invocation returned an error.
    KeyQueryFailed {
        /// Zero-based index of the failing key-query case.
        case_index: usize,
        /// Unmodified [`ClaimVerifierError`] returned by dispatch.
        error: ClaimVerifierError,
    },
    /// Key-query returned non-`QueriedKeys` output or omitted an expected key status or signature scheme.
    KeyQueryOutputMismatch {
        /// Zero-based index of the failing key-query case.
        case_index: usize,
    },
    /// Round-trip `RequestVoucher` invocation returned an error.
    RoundTripRequestFailed {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// Unmodified [`ClaimVerifierError`] returned by dispatch.
        error: ClaimVerifierError,
    },
    /// Round-trip initial `VerifyVoucher` invocation returned an error.
    RoundTripVerifyFailed {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// Unmodified [`ClaimVerifierError`] returned by dispatch.
        error: ClaimVerifierError,
    },
    /// Round-trip `RequestVoucher` or `VerifyVoucher` returned an unexpected output body variant.
    RoundTripUnexpectedOutput {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
    },
    /// Verified voucher disagreed with issued voucher's `deduplication_identity` or `claim_set_root`.
    RoundTripVoucherIdentityMismatch {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
    },
    /// Replaying a spent voucher (exact or signature-malleated) unexpectedly succeeded (`X33`).
    RoundTripReplayUnexpectedSuccess {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// `false` for exact replay, `true` for signature-malleated replay.
        malleated: bool,
    },
    /// Replaying a spent voucher returned an error without `ValueRefusal` and `RequestNewVoucher` (`X33`).
    RoundTripReplayUnexpectedError {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// `false` for exact replay, `true` for signature-malleated replay.
        malleated: bool,
        /// Unmodified [`ClaimVerifierError`] returned by the replay call.
        error: ClaimVerifierError,
    },
    /// Decoding or re-encoding a round-trip `ClaimVoucherProduct` failed while constructing a signature-malleated replay.
    RoundTripVoucherDecodeFailed {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// Receipt-decode or construction error returned by `protocol-products`.
        reason: IntentAndVoucherFormsError,
    },
    /// Constructing `ClaimVoucherVerificationInput` for a round-trip verification or replay call failed.
    RoundTripDeclarationFailed {
        /// Zero-based index of the failing round-trip case.
        case_index: usize,
        /// Validation error returned by `ClaimVoucherVerificationInput::try_new`.
        reason: ClaimVerifierDeclarationError,
    },
    /// Key-lifecycle case expecting `RefusedValue` unexpectedly succeeded (`PC-07`).
    KeyLifecycleUnexpectedSuccess {
        /// Zero-based index of the failing key-lifecycle case.
        case_index: usize,
    },
    /// Key-lifecycle case failed when expecting `Admitted`, or returned non-`ValueRefusal` when expecting `RefusedValue` (`PC-07`).
    KeyLifecycleUnexpectedError {
        /// Zero-based index of the failing key-lifecycle case.
        case_index: usize,
        /// Unmodified [`ClaimVerifierError`] returned by dispatch.
        error: ClaimVerifierError,
    },
    /// Outer-edge refusal case unexpectedly succeeded instead of returning `PreEffectFailure` (`XA-11`).
    OuterEdgeUnexpectedSuccess {
        /// Zero-based index of the failing outer-edge refusal case.
        case_index: usize,
        /// Outer-edge refusal kind under test.
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind,
    },
    /// Outer-edge refusal case returned an error violating `PreEffectFailure`, opaque `member_source`, or `RestoreVerifierAndResubmit` (`XA-11`).
    OuterEdgeUnexpectedError {
        /// Zero-based index of the failing outer-edge refusal case.
        case_index: usize,
        /// Outer-edge refusal kind under test.
        refusal_kind: ClaimVerifierOuterEdgeRefusalKind,
        /// Unmodified [`ClaimVerifierError`] returned by dispatch.
        error: ClaimVerifierError,
    },
    /// Refused invocation failed to return the exact unconsumed single-use input matching its pre-call form descriptor and `KMAC256` digest (`PC-06`).
    UnconsumedInputNotRecovered {
        /// Port-contract section where single-use move recovery failed.
        section: ClaimVerifierPortContractSection,
        /// Zero-based index of the failing case within `section`.
        case_index: usize,
        /// Operation kind whose single-use input was lost or altered.
        operation_kind: ClaimVerifierOperationKind,
    },
}

/// Direct two-arm return alias for [`super::run_claim_verifier_port_contract`].
pub type ClaimVerifierPortContractReturn =
    Result<ClaimVerifierPortContractSuccessReturn, ClaimVerifierPortContractError>;

/// Heap-allocated `Send` future returned by [`super::run_claim_verifier_port_contract`].
pub type ClaimVerifierPortContractFuture<'a> =
    Pin<Box<dyn Future<Output = ClaimVerifierPortContractReturn> + Send + 'a>>;

/// Standalone four-slot function-pointer signature implemented by [`super::run_claim_verifier_port_contract`].
pub type ClaimVerifierPortContractFn = for<'a> fn(
    &'a ClaimVerifierPortContractDeps,
    ClaimVerifierPortContractParams,
    ClaimVerifierPortContractPayload,
) -> ClaimVerifierPortContractFuture<'a>;
