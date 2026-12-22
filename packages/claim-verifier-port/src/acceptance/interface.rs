//! Public boundary types, closed key-role and key-status expectation descriptors, named signature aliases, and composition refusal error surface for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration, ClaimVerifierOperationKind,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierPlanParams, ClaimVerifierSlotRelation,
    VerifierKeyFormDescriptor, VerifierKeyStatus,
};

/// Fieldless collaborator slot for [`super::admit_claim_verifier_composition`], holding zero external handles because acceptance executes pure pre-run fold and pre-decode receipt compatibility validation with zero side effects (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierAcceptanceDeps {}

/// Stage plan parameters, member declaration, and bound signature-scheme collaborator set evaluated by [`super::admit_claim_verifier_composition`] (`IC-05`, `PC-07`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierAcceptanceParams {
    /// Validated `claim-verifier-port` member declaration governing accepted forms, bounds, slot relations, and required signature schemes.
    pub declaration: ClaimVerifierMemberDeclaration,
    /// Validated stage plan parameters selecting the operation, `CAIP-2` chain, `XA-11` TLS profile, proof classes, key forms, and bounds.
    pub plan_params: ClaimVerifierPlanParams,
    /// Exact closed set of signature schemes bound into the stage's signature adapter collaborator(s).
    pub bound_signature_schemes: BTreeSet<SignatureSchemeId>,
}

/// Closed key-role identifier typing revocable verifier-key status refusals without raw text (`PC-07`).
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-CLOSED-SET-ORDER, BRANCH-KEY-ROLE-SPELLING
/// // Contract: ClaimVerifierKeyRole::ALL is ordered in strictly ascending Ord order and maps each variant to its distinct snake-case spelling.
/// // Arrange: ClaimVerifierKeyRole::ALL.
/// // Act: compare variants via Ord, insert in reversed order into a BTreeSet, and project canonical spellings via name().
/// // Assert: PrimaryMlDsa87 < DualClassical, BTreeSet order matches ALL, and spellings equal "primary_ml_dsa_87" and "dual_classical".
/// use std::collections::BTreeSet;
/// use claim_verifier_port::acceptance::ClaimVerifierKeyRole;
///
/// // Arrange
/// let all = ClaimVerifierKeyRole::ALL;
///
/// // Act
/// let ordered: Vec<ClaimVerifierKeyRole> = all.iter().rev().copied().collect::<BTreeSet<_>>().into_iter().collect();
/// let names = all.map(ClaimVerifierKeyRole::name);
///
/// // Assert
/// assert!(ClaimVerifierKeyRole::PrimaryMlDsa87 < ClaimVerifierKeyRole::DualClassical);
/// assert_eq!(ordered.as_slice(), all.as_slice());
/// assert_eq!(names, ["primary_ml_dsa_87", "dual_classical"]);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierKeyRole {
    /// Mandatory primary post-quantum `ML-DSA-87` verifier key role (`"primary_ml_dsa_87"`).
    PrimaryMlDsa87,
    /// Classical dual-signing verifier key role on `Base` (`"dual_classical"`).
    DualClassical,
}

/// Closed pre-fold service-read or receipt-observed revocable verifier-key status expectation (`PC-07`).
///
/// Makes unpaired classical statuses unrepresentable while separating `QueryKeys` discovery (where rotated and revoked keys remain observable) from `RequestVoucher` issuance and `VerifyVoucher` verification.
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-CLOSED-SET-ORDER
/// // Contract: ClaimVerifierKeyStatusExpectation orders deterministically by variant declaration order then VerifierKeyStatus field order.
/// // Arrange: NotApplicableForKeyQuery, PostQuantumOnly(Active/Revoked), and BaseDualSigned(Active/Rotated vs Active/Revoked).
/// // Act: insert all five expectations into a BTreeSet in reversed order.
/// // Assert: BTreeSet iteration matches strictly ascending variant and field order.
/// use std::collections::BTreeSet;
/// use claim_verifier_port::acceptance::ClaimVerifierKeyStatusExpectation;
/// use claim_verifier_port::declaration::VerifierKeyStatus;
///
/// // Arrange
/// let expected = [
///     ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery,
///     ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
///         pq_key_status: VerifierKeyStatus::Active,
///     },
///     ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
///         pq_key_status: VerifierKeyStatus::Revoked,
///     },
///     ClaimVerifierKeyStatusExpectation::BaseDualSigned {
///         pq_key_status: VerifierKeyStatus::Active,
///         classical_key_status: VerifierKeyStatus::Rotated,
///     },
///     ClaimVerifierKeyStatusExpectation::BaseDualSigned {
///         pq_key_status: VerifierKeyStatus::Active,
///         classical_key_status: VerifierKeyStatus::Revoked,
///     },
/// ];
///
/// // Act
/// let ordered: Vec<ClaimVerifierKeyStatusExpectation> = expected
///     .iter()
///     .rev()
///     .copied()
///     .collect::<BTreeSet<_>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), expected.as_slice());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierKeyStatusExpectation {
    /// Key-discovery queries (`QueryKeys`) where active, rotated, and revoked keys must all remain discoverable.
    NotApplicableForKeyQuery,
    /// Pure post-quantum `Chain_PQ` (`PqPureMlDsa87`) key-status expectation carrying only the primary `ML-DSA-87` key status.
    PostQuantumOnly {
        /// Pre-fold observed status of the primary `ML-DSA-87` verifier key.
        pq_key_status: VerifierKeyStatus,
    },
    /// Dual-signed `Base` (`BaseDualSigned`) key-status expectation pairing both primary `ML-DSA-87` and classical key statuses.
    BaseDualSigned {
        /// Pre-fold observed status of the primary `ML-DSA-87` verifier key.
        pq_key_status: VerifierKeyStatus,
        /// Pre-fold observed status of the classical dual-signing verifier key.
        classical_key_status: VerifierKeyStatus,
    },
}

/// Pre-run fold and pre-decode compatibility payload declaring the operation input form and service-read verifier key status expectation without reading runtime payload bytes (`IC-05`, `PC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierAcceptancePayload {
    /// Closed operation input form descriptor evaluated against stage plan and member declaration.
    pub input_form: ClaimVerifierInputFormDescriptor,
    /// Pre-fold service-read or receipt-observed verifier key status expectation.
    pub key_status_expectation: ClaimVerifierKeyStatusExpectation,
}

/// Distinct uniquely owned thread-safe composition refusal returned by [`super::admit_claim_verifier_composition`], separate from runtime `claim-verifier-port/error` failures (`IC-05`, `PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerifierCompositionRefusal {
    /// Stage plan selects an operation absent from `declaration.supported_operations()`.
    UnsupportedOperation {
        /// Requested operation kind unsupported by the member declaration.
        operation_kind: ClaimVerifierOperationKind,
    },
    /// Input form descriptor's operation disagrees with `plan_params.operation_kind()`.
    InputOperationMismatch {
        /// Operation kind required by the stage plan.
        expected_operation: ClaimVerifierOperationKind,
        /// Operation kind projected from `payload.input_form`.
        actual_operation: ClaimVerifierOperationKind,
    },
    /// Member declaration omits a cross-slot invariant required for `(operation_kind, plan_namespace)`.
    MissingSlotRelation {
        /// Selected operation kind.
        operation_kind: ClaimVerifierOperationKind,
        /// Earliest missing required slot relation in `ClaimVerifierSlotRelation::ALL` order.
        missing_relation: ClaimVerifierSlotRelation,
    },
    /// Stage plan call deadline exceeds the member declaration's outside-service RPC ceiling.
    CallDeadlineExceedsDeclarationBound {
        /// Planned call deadline in milliseconds.
        planned_millis: u64,
        /// Declared maximum call deadline in milliseconds.
        declared_max_millis: u64,
    },
    /// Stage plan retry attempt budget exceeds the member declaration's non-irreversible retry ceiling.
    RetryAttemptsExceedDeclarationBound {
        /// Planned retry attempt count.
        planned_attempts: u8,
        /// Declared maximum retry attempt count.
        declared_max_attempts: u8,
    },
    /// Bound signature-adapter scheme set differs from `declaration.required_signature_schemes()`.
    SignatureSchemeCollaboratorMismatch {
        /// Required schemes absent from `bound_signature_schemes`.
        missing_schemes: BTreeSet<SignatureSchemeId>,
        /// Extra bound schemes absent from `declaration.required_signature_schemes()`.
        unexpected_schemes: BTreeSet<SignatureSchemeId>,
    },
    /// Stage plan targets a `CAIP-2` chain namespace absent from `declaration.accepted_caip2_namespaces()`.
    UnacceptedCaip2Namespace {
        /// Unaccepted `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
    },
    /// Member declaration omits the principal width mandated by `namespace`.
    UnacceptedPrincipalForm {
        /// Target `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
        /// Principal form mandated by `namespace`.
        expected_principal_form: PrincipalIdFormDescriptor,
    },
    /// Input form descriptor's `CAIP-2` namespace disagrees with `plan_params.caip2_chain_id()`.
    InputNamespaceMismatch {
        /// `CAIP-2` chain namespace declared by the stage plan.
        expected_namespace: Caip2ChainNamespace,
        /// `CAIP-2` chain namespace carried by `payload.input_form`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Input form descriptor's principal form disagrees with the namespace-mandated principal width.
    InputPrincipalFormMismatch {
        /// Principal form mandated by the stage plan's `CAIP-2` chain namespace.
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Principal form carried by `payload.input_form`.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
    /// Member declaration does not accept the stage plan's required `XA-11` TLS 1.3 profile form.
    UnacceptedTlsProfileForm {
        /// Required `XA-11` TLS 1.3 profile form absent from the declaration.
        required_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Operation input form carries an `XA-11` TLS 1.3 profile form disagreeing with the stage plan.
    InputTlsProfileFormMismatch {
        /// `XA-11` TLS 1.3 profile form required by the stage plan.
        expected_form: TlsProfileDescriptorFormDescriptor,
        /// `XA-11` TLS 1.3 profile form carried by the input form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Member declaration omits the chain-appropriate `CT-CLAIM-VOUCHER-V1` voucher form for `namespace`.
    UnacceptedVoucherForm {
        /// Target `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
        /// Chain-appropriate voucher form absent from `declaration.accepted_voucher_forms()`.
        expected_voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Operation input form carries a `CT-CLAIM-VOUCHER-V1` voucher form disagreeing with `namespace`.
    InputVoucherFormMismatch {
        /// Chain-appropriate voucher form mandated by the stage plan's `CAIP-2` namespace.
        expected_voucher_form: ClaimVoucherFormDescriptor,
        /// Voucher form carried by the input form descriptor.
        actual_voucher_form: ClaimVoucherFormDescriptor,
    },
    /// Voucher request selects a publisher proof class absent from `plan_params.admitted_proof_classes()`.
    UnadmittedProofClass {
        /// Publisher proof class outside the stage plan's admitted set.
        proof_class: ClaimProofClassIdentifier,
    },
    /// Voucher request selects a publisher proof class absent from `declaration.accepted_proof_classes()`.
    UnacceptedProofClass {
        /// Publisher proof class outside the member declaration's accepted set.
        proof_class: ClaimProofClassIdentifier,
    },
    /// Voucher request proof-material form is not an unscoped memory-only `VerificationSecret` single-use descriptor (`PC-06`).
    NonMemoryOnlyProofMaterialForm {
        /// Rejected single-use form descriptor.
        form_descriptor: SingleUseFormDescriptor,
    },
    /// Voucher request proof-material declared byte length lies outside `MIN_PROOF_MATERIAL_BYTES..=max_bytes` (`PC-06`).
    ProofMaterialLengthOutOfBounds {
        /// Declared proof-material byte length.
        actual_bytes: usize,
        /// Inclusive minimum proof-material byte length.
        min_bytes: usize,
        /// Inclusive maximum proof-material byte length from `declaration.operational_bounds()`.
        max_bytes: usize,
    },
    /// Voucher request proof-material form is absent from `declaration.accepted_proof_material_forms()` (`PC-06`).
    UnacceptedProofMaterialForm {
        /// Unaccepted single-use form descriptor.
        form_descriptor: SingleUseFormDescriptor,
    },
    /// Voucher request covered-record ceiling lies outside `MIN_COVERED_ESCROW_RECORDS..=max_limit` (`PC-06`).
    CoveredRecordLimitOutOfBounds {
        /// Requested covered-record ceiling.
        actual_limit: u32,
        /// Inclusive minimum covered-record ceiling.
        min_limit: u32,
        /// Inclusive maximum covered-record ceiling from `declaration.operational_bounds()`.
        max_limit: u32,
    },
    /// Verifier-key query selects a key form absent from `plan_params.admitted_verifier_key_forms()` (`PC-07`).
    UnadmittedVerifierKeyForm {
        /// Verifier key form outside the stage plan's admitted set.
        key_form: VerifierKeyFormDescriptor,
    },
    /// Verifier-key query selects a key form absent from `declaration.accepted_verifier_key_forms()` (`PC-07`).
    UnacceptedVerifierKeyForm {
        /// Verifier key form outside the member declaration's accepted set.
        key_form: VerifierKeyFormDescriptor,
    },
    /// Verifier-key query key-count limit lies outside `MIN_VERIFIER_KEYS_PER_QUERY..=max_limit` (`PC-07`).
    KeyQueryLimitOutOfBounds {
        /// Requested maximum keys returned per query.
        actual_limit: u16,
        /// Inclusive minimum keys returned per query.
        min_limit: u16,
        /// Inclusive maximum keys returned per query from `declaration.operational_bounds()`.
        max_limit: u16,
    },
    /// Voucher verification specifies a non-primary PQ verifier key form instead of `MlDsa87Primary` (`PC-03`, `PC-07`).
    NonPrimaryPqVerifierKeyForm {
        /// Non-primary verifier key form supplied in `pq_verifier_key_form`.
        actual_form: VerifierKeyFormDescriptor,
    },
    /// Voucher verification specifies an invalid classical dual verifier key form for `voucher_form` (`PC-03`, `PC-07`).
    InvalidClassicalVerifierKeyForm {
        /// Target claim-voucher form descriptor.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Invalid classical verifier key form (`None` or wrong variant on `BaseDualSigned`, or `Some(_)` on `PqPureMlDsa87`).
        actual_form: Option<VerifierKeyFormDescriptor>,
    },
    /// Pre-fold key-status expectation variant disagrees with the operation kind or voucher form (`PC-07`).
    KeyStatusExpectationShapeMismatch {
        /// Selected operation kind.
        operation_kind: ClaimVerifierOperationKind,
        /// Expected voucher form (`Some(_)` for issuance/verification, `None` for key query).
        expected_voucher_form: Option<ClaimVoucherFormDescriptor>,
        /// Mismatched pre-fold key-status expectation.
        actual_expectation: ClaimVerifierKeyStatusExpectation,
    },
    /// Pre-fold verifier key status refuses the requested operation for `key_role` (`PC-07`).
    KeyStatusRefusedForOperation {
        /// Selected operation kind (`RequestVoucher` or `VerifyVoucher`).
        operation_kind: ClaimVerifierOperationKind,
        /// Key role whose lifecycle status caused refusal.
        key_role: ClaimVerifierKeyRole,
        /// Refused verifier key lifecycle status (`Rotated` or `Revoked`).
        status: VerifierKeyStatus,
        /// Whether rotated keys were permitted (`false` on issuance, `plan_params.allow_rotated_keys_for_verification()` on verification).
        allow_rotated: bool,
    },
}

/// Direct two-arm return alias of [`super::admit_claim_verifier_composition`] pairing the computed [`ClaimVerifierOutputFormDescriptor`] with [`ClaimVerifierCompositionRefusal`] and zero per-function wrapper.
pub type ClaimVerifierAcceptanceReturn =
    Result<ClaimVerifierOutputFormDescriptor, ClaimVerifierCompositionRefusal>;

/// Named standalone four-slot function-pointer signature of [`super::admit_claim_verifier_composition`].
pub type ClaimVerifierAcceptanceFn = fn(
    &ClaimVerifierAcceptanceDeps,
    ClaimVerifierAcceptanceParams,
    ClaimVerifierAcceptancePayload,
) -> ClaimVerifierAcceptanceReturn;

pub(super) type AcceptanceCheckReturn = Result<(), ClaimVerifierCompositionRefusal>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NamespaceExpectedForms {
    pub(super) plan_namespace: Caip2ChainNamespace,
    pub(super) expected_principal_form: PrincipalIdFormDescriptor,
}

pub(super) type NamespaceExpectedFormsReturn =
    Result<NamespaceExpectedForms, ClaimVerifierCompositionRefusal>;
