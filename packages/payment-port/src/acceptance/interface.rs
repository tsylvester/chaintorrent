//! Public closed finality-ordering identifier, finality-wiring bundle, four-slot acceptance signature types, computed [`PaymentAcceptedForms`], and pre-run [`PaymentCompositionRefusal`] surface for [`super`].

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::deployment_identity::{PaymentAssetId, SettlementTierIdentifier};
use protocol_products::intent_and_voucher_forms::{Caip2ChainId, Caip2ChainNamespace};

use crate::declaration::{
    CheckedPaymentAmount, PaymentCrashRepetitionPolicy, PaymentDeclarationError,
    PaymentFinalityMode, PaymentIdentifier, PaymentInputFormDescriptor, PaymentMemberDeclaration,
    PaymentOperationKind, PaymentOutputFormDescriptor, PaymentPlanParams,
};

/// Closed-set finality-ordering identifier declaring whether any refusal-capable stage stands downstream of or concurrent with this payment stage in the DAG (`IC-05`, `LC-05`, `LC-10`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-05, LC-10, BRANCH-POSTURE-SPELLING, BRANCH-POSTURE-WIRE-CODE, BRANCH-POSTURE-ADMIT-KNOWN-NAME, BRANCH-POSTURE-ADMIT-KNOWN-WIRE-CODE
/// // Contract: DownstreamRefusalPosture maps each closed variant to its snake-case spelling and nonzero u8 wire code and round-trips through try_from_name and try_from_wire_code.
/// // Arrange: canonical boundary spelling "upstream_of_refusal" and wire code 2_u8.
/// // Act: admit via try_from_name and try_from_wire_code and project name() and wire_code().
/// // Assert: both admissions yield UpstreamOfRefusal with spelling "upstream_of_refusal" and wire code 2_u8.
/// use payment_port::acceptance::{DownstreamRefusalPosture, PaymentCompositionRefusal};
///
/// // Arrange
/// let text = "upstream_of_refusal";
/// let code = 2_u8;
///
/// // Act
/// let by_name = DownstreamRefusalPosture::try_from_name(text)?;
/// let by_code = DownstreamRefusalPosture::try_from_wire_code(code)?;
///
/// // Assert
/// assert_eq!(by_name, DownstreamRefusalPosture::UpstreamOfRefusal);
/// assert_eq!(by_code, DownstreamRefusalPosture::UpstreamOfRefusal);
/// assert_eq!(by_name.name(), "upstream_of_refusal");
/// assert_eq!(by_code.wire_code(), 2_u8);
/// # Ok::<(), PaymentCompositionRefusal>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DownstreamRefusalPosture {
    /// No refusal-capable stage stands downstream of or concurrent with this payment stage (`"isolated"`, wire code `1`).
    Isolated,
    /// At least one refusal-capable stage stands downstream of or concurrent with this payment stage, admitting `Compensable` stages alone (`"upstream_of_refusal"`, wire code `2`).
    UpstreamOfRefusal,
}

/// Two-arm boundary admission return type for [`DownstreamRefusalPosture::try_from_name`] and [`DownstreamRefusalPosture::try_from_wire_code`].
pub type DownstreamRefusalPostureAdmissionReturn =
    Result<DownstreamRefusalPosture, PaymentCompositionRefusal>;

/// Closed-set finality-wiring bundle declaring the plan's wired finalizer and compensation operations alongside [`DownstreamRefusalPosture`] (`IC-05`, `LC-05`, `LC-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentStageFinalityWiring {
    /// Wired finalizer operation (`Some(ReleaseOnDelivery)` for `Compensable` locks; `None` for `Terminal` stages).
    pub finalizer_operation: Option<PaymentOperationKind>,
    /// Wired compensation operation (`Some(RefundOnExpiry)` for `Compensable` locks; `None` for `Terminal` stages).
    pub compensation_operation: Option<PaymentOperationKind>,
    /// Downstream refusal ordering posture for this stage in the DAG.
    pub downstream_refusal_posture: DownstreamRefusalPosture,
}

/// Fieldless dependency struct supplying the `deps` slot for pure deterministic [`super::admit_payment_composition`] evaluation (`IC-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PaymentAcceptanceDeps {}

/// Stage declaration, plan parameters, checked positive minor-unit amount bounds, and finality wiring evaluated by [`super::admit_payment_composition`] (`IC-05`, `LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentAcceptanceParams {
    /// Selected `payment-port` member declaration.
    pub declaration: PaymentMemberDeclaration,
    /// Stage plan parameters governing operation, funding mode, chain, payment asset, settlement tier, expiry cap, deadline, and outcome-record version.
    pub plan_params: PaymentPlanParams,
    /// Inclusive minimum positive minor-unit payment amount bound (`LC-10`, `RO-02`).
    pub min_payment_amount: CheckedPaymentAmount,
    /// Inclusive maximum positive minor-unit payment amount bound (`LC-10`, `RO-02`).
    pub max_payment_amount: CheckedPaymentAmount,
    /// DAG finality wiring and downstream refusal ordering posture (`LC-05`, `LC-10`).
    pub finality_wiring: PaymentStageFinalityWiring,
}

/// Incoming slot form descriptor alongside an optional fixed-price or receipt [`CheckedPaymentAmount`] evaluated by [`super::admit_payment_composition`] (`IC-05`, `LC-10`, `RO-02`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PaymentAcceptancePayload {
    /// Closed bounded input form descriptor for the stage or received payment call.
    pub input_form: PaymentInputFormDescriptor,
    /// Optional fixed-price or receipt payment amount (`None` for pure form-level DAG folds; `Some(amount)` for fixed-price plans and pre-decode receipt checks).
    pub declared_amount: Option<CheckedPaymentAmount>,
}

/// Admitted stage parameters, computed [`PaymentOutputFormDescriptor`], and [`PublicSingleUseMaterialKind::SignedIntent`] custody metadata returned on the `Ok` arm of [`super::admit_payment_composition`] (`IC-05`, `LC-05`, `LC-10`, `RO-02`, `BS28`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentAcceptedForms {
    /// Admitted `payment-port` member identifier.
    pub member_id: PaymentIdentifier,
    /// Admitted settlement operation kind.
    pub operation_kind: PaymentOperationKind,
    /// Admitted settlement finality mode (`Compensable` or `Terminal`).
    pub finality_mode: PaymentFinalityMode,
    /// Declared crash-repetition policy for `operation_kind`.
    pub crash_repetition_policy: PaymentCrashRepetitionPolicy,
    /// Admitted `CAIP-2` chain identifier.
    pub chain_id: Caip2ChainId,
    /// Admitted `AdapterRegistry`-registered `CAIP-19` `bytes64` payment asset identifier (`BS28`).
    pub payment_asset_id: PaymentAssetId,
    /// Admitted inclusive minimum positive minor-unit payment amount (`LC-10`, `RO-02`).
    pub min_payment_amount: CheckedPaymentAmount,
    /// Admitted inclusive maximum positive minor-unit payment amount (`LC-10`, `RO-02`).
    pub max_payment_amount: CheckedPaymentAmount,
    /// Admitted input form descriptor.
    pub input_form: PaymentInputFormDescriptor,
    /// Deterministically computed output form descriptor.
    pub output_form: PaymentOutputFormDescriptor,
    /// Single-use custody material kind surfaced for the DAG fold (`PublicSingleUseMaterialKind::SignedIntent`).
    pub single_use_material_kind: PublicSingleUseMaterialKind,
    /// Admitted maximum lock expiry window ceiling in seconds (`LC-10`).
    pub max_lock_expiry_window_seconds: u64,
    /// Admitted process-boundary call deadline in milliseconds (`IC-05`).
    pub call_deadline_millis: u64,
}

/// Direct two-arm return alias for [`super::admit_payment_composition`] with zero per-function return wrappers.
pub type PaymentAcceptanceReturn = Result<PaymentAcceptedForms, PaymentCompositionRefusal>;

/// Function-pointer alias for [`super::admit_payment_composition`].
pub type AdmitPaymentCompositionFn = fn(
    &PaymentAcceptanceDeps,
    PaymentAcceptanceParams,
    PaymentAcceptancePayload,
) -> PaymentAcceptanceReturn;

/// Distinct pre-run and receipt-form composition refusal for `payment-port` carrying closed identifiers, form descriptors, and checked numeric bounds with zero raw secret bytes (`IC-05`, `LC-05`, `LC-10`, `RO-02`, `BS28`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-05, LC-10, RO-02, BS28, BRANCH-REFUSAL-DISPLAY-AND-SOURCE-SECRET-FREE
/// // Contract: PaymentCompositionRefusal formats secret-free diagnostics and delegates Error::source solely on Declaration.
/// // Arrange: one Declaration refusal wrapping ZeroPaymentAmount and one TerminalPrecedesRefusalCapableStage refusal.
/// // Act: inspect Error::source downcasting and Display output on both refusals.
/// // Assert: Declaration exposes ZeroPaymentAmount via source() while TerminalPrecedesRefusalCapableStage returns None and cites "release_on_delivery".
/// use std::error::Error;
///
/// use payment_port::acceptance::PaymentCompositionRefusal;
/// use payment_port::declaration::{PaymentDeclarationError, PaymentOperationKind};
///
/// // Arrange
/// let decl_refusal = PaymentCompositionRefusal::Declaration(PaymentDeclarationError::ZeroPaymentAmount);
/// let terminal_refusal = PaymentCompositionRefusal::TerminalPrecedesRefusalCapableStage {
///     operation_kind: PaymentOperationKind::ReleaseOnDelivery,
/// };
///
/// // Act
/// let decl_source = decl_refusal
///     .source()
///     .and_then(|src| src.downcast_ref::<PaymentDeclarationError>());
/// let terminal_source = terminal_refusal.source();
/// let terminal_msg = terminal_refusal.to_string();
///
/// // Assert
/// assert_eq!(decl_source, Some(&PaymentDeclarationError::ZeroPaymentAmount));
/// assert!(terminal_source.is_none());
/// assert!(terminal_msg.contains("release_on_delivery"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentCompositionRefusal {
    /// Propagated [`PaymentDeclarationError`] preserved unchanged for `std::error::Error::source` downcasting.
    Declaration(PaymentDeclarationError),
    /// Boundary text did not match any canonical [`DownstreamRefusalPosture`] spelling.
    UnknownPostureName { unrecognized_name: String },
    /// Boundary wire code was `0_u8` or outside the closed [`DownstreamRefusalPosture`] wire-code range (`1_u8..=2_u8`).
    UnknownPostureWireCode { wire_code: u8 },
    /// Stage plan targeted a different [`PaymentIdentifier`] than the supplied member declaration.
    PlanMemberMismatch {
        declaration_member: PaymentIdentifier,
        plan_member: PaymentIdentifier,
    },
    /// Stage plan targeted a [`Caip2ChainNamespace`] absent from `declaration.supported_chain_namespaces`.
    UnsupportedChainNamespace {
        member_id: PaymentIdentifier,
        chain_namespace: Caip2ChainNamespace,
    },
    /// Stage plan referenced a `CAIP-19` [`PaymentAssetId`] absent from or disagreeing with `declaration.admitted_payment_assets` (`BS28`, `LC-10`).
    UnadmittedPaymentAsset {
        member_id: PaymentIdentifier,
        payment_asset_id: PaymentAssetId,
    },
    /// Stage plan maximum lock expiry window exceeded the member declaration's ceiling (`LC-10`).
    ExpiryWindowExceedsDeclarationCap {
        plan_max_seconds: u64,
        declaration_max_seconds: u64,
    },
    /// Stage plan call deadline exceeded the member declaration's ceiling (`IC-05`).
    CallDeadlineExceedsDeclarationCap {
        plan_deadline_millis: u64,
        declaration_max_millis: u64,
    },
    /// Stage minimum payment amount exceeded its maximum payment amount (`LC-10`, `RO-02`).
    InvertedAmountBounds {
        min_payment_amount: CheckedPaymentAmount,
        max_payment_amount: CheckedPaymentAmount,
    },
    /// Fixed-price or received declared amount was strictly below `min_payment_amount` (`LC-10`, `RO-02`).
    DeclaredAmountBelowMinimum {
        declared_amount: CheckedPaymentAmount,
        min_payment_amount: CheckedPaymentAmount,
    },
    /// Fixed-price or received declared amount exceeded `max_payment_amount` (`LC-10`, `RO-02`).
    DeclaredAmountExceedsMaximum {
        declared_amount: CheckedPaymentAmount,
        max_payment_amount: CheckedPaymentAmount,
    },
    /// Input form descriptor carried a different [`PaymentIdentifier`] than the member declaration.
    InputFormMemberMismatch {
        declaration_member: PaymentIdentifier,
        input_member: PaymentIdentifier,
    },
    /// Input form descriptor carried a different [`PaymentOperationKind`] than `plan_params.operation_kind`.
    InputFormOperationMismatch {
        plan_operation: PaymentOperationKind,
        input_operation: PaymentOperationKind,
    },
    /// Input form descriptor targeted a different [`Caip2ChainNamespace`] than `plan_params.chain_id.namespace()`.
    InputFormChainNamespaceMismatch {
        plan_namespace: Caip2ChainNamespace,
        input_namespace: Caip2ChainNamespace,
    },
    /// Input form descriptor declared a weaker [`SettlementTierIdentifier`] than `plan_params.minimum_settlement_tier`.
    InputFormTierBelowPlanMinimum {
        plan_minimum_tier: SettlementTierIdentifier,
        input_tier: SettlementTierIdentifier,
    },
    /// Well-formed input form descriptor was absent from `declaration.accepted_input_forms`.
    UnacceptedInputForm {
        member_id: PaymentIdentifier,
        input_form: PaymentInputFormDescriptor,
    },
    /// `Compensable` lock stage did not wire `Some(PaymentOperationKind::ReleaseOnDelivery)` as its finalizer (`IC-05`, `LC-05`, `LC-10`).
    InvalidCompensableFinalizer {
        operation_kind: PaymentOperationKind,
        wired_finalizer: Option<PaymentOperationKind>,
    },
    /// `Compensable` lock stage did not wire `Some(PaymentOperationKind::RefundOnExpiry)` as its compensation (`IC-05`, `LC-05`, `LC-10`).
    InvalidCompensableCompensation {
        operation_kind: PaymentOperationKind,
        wired_compensation: Option<PaymentOperationKind>,
    },
    /// `Terminal` release or expiry-refund stage declared a finalizer or compensation operation (`IC-05`, `LC-05`, `LC-10`).
    TerminalWiringDisallowed {
        operation_kind: PaymentOperationKind,
        wired_finalizer: Option<PaymentOperationKind>,
        wired_compensation: Option<PaymentOperationKind>,
    },
    /// `Terminal` release or expiry-refund stage stood upstream of or concurrent with a refusal-capable stage (`IC-05`, `LC-05`, `LC-10`).
    TerminalPrecedesRefusalCapableStage {
        operation_kind: PaymentOperationKind,
    },
}
