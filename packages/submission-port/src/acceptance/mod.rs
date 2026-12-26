//! Submission explicit `IntentNonce` policy (`X33`), nonzero-paid `self_funded` guard (`RO-02`), `XA-11` TLS 1.3 profile, and finality acceptance function (`IC-05`, `LC-13@v2`, `LC07`, `RO-01`) over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This pure family-acceptance folder of `submission-port` holds zero process-boundary dependencies, zero runtime payload decoding, and zero concrete, adapter, or vendor runtime dependencies, owning the single `submission-port` acceptance function (`admit_submission_composition`), its input form descriptor bundle (`SubmissionInputFormDescriptors`), its computed output form descriptor bundle (`SubmissionAcceptedOutputForms`), and its distinct pre-run composition refusal error (`SubmissionCompositionRefusal`).
//! The DAG fold invokes `admit_submission_composition` ahead of member construction using member declarations, stage plan parameters, and declared upstream slot forms alone, and submission adapters invoke `admit_submission_composition` on receipt before decoding incoming boundary products; every emitted output property is computable solely from the member declaration, plan parameters, and input form descriptors without inspecting runtime payload bytes.
//! Because adding a further submission adapter requires changing only its own package, `SubmissionIdentifier` in [`crate::declaration`], and the composition root's selecting match, `admit_submission_composition` inspects `SubmissionMemberDeclaration`'s `funding_mode` and declared capability sets exclusively and never branches on `SubmissionIdentifier` variants.
//!
//! Requirements:
//! - `IC-05`
//! - `LC-13@v2`
//! - `LC07`
//! - `RO-01`
//! - `RO-02`
//! - `XA-11`
//! - `X33`
//!
//! Architectural surface and owned types (with zero production `Default` implementations, zero closed-set text fields, and zero shared prefix or suffix across closed-enum variants):
//! - Input slot form descriptor bundle `SubmissionInputFormDescriptors` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), carrying the declared or received forms for the four submission slots (`SignedIntent`, `TlsProfile`, `SponsorshipEnvelope`, `QuotaAllowance`) from [`crate::declaration`]:
//!   - `pub signed_intent_form: SignedIntentFormDescriptor` (`EvmEip712` or `PqNativeMlDsa87` from [`protocol_products::intent_and_voucher_forms`]) naming the chain-namespace signed-intent form.
//!   - `pub signed_intent_single_use_form: Option<SingleUseFormDescriptor>` (from [`boundary_wrappers::single_use_wrapper`]) naming the move-only single-use custody form presented at the `SignedIntent` slot: required as `Some(signed_intent_single_use_form_descriptor(signed_intent_form))` (`SingleUseFormDescriptor::PublicUnscoped` with `PublicSingleUseMaterialKind::SignedIntent` and zero `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]) on `SubmitIntent`, and required as `None` on `QueryReceipt`, `CompensateProvisional`, and `FinalizeProvisional` so non-submission operations never bind or consume a move-only single-use signed intent.
//!   - `pub intent_action: IntentActionKind` (from [`protocol_products::intent_and_voucher_forms`]) naming the declared intent action checked against `declaration.accepted_actions()` and, under `SubmissionFundingMode::Sponsored`, against `is_action_sponsorable_on_free_path` (`RO-01`, `RO-02`, `LC07`).
//!   - `pub replay_keying_mode: ReplayKeyingModeIdentifier` (from [`protocol_products::key_commitment`]) naming the slot's replay-keying mode, required to equal `ReplayKeyingModeIdentifier::IntentCounter` (`X33`).
//!   - `pub tls_profile_form: TlsProfileDescriptorFormDescriptor` (from [`protocol_products::key_commitment`]) and `pub tls_zero_rtt_disabled: bool` naming the transport endpoint's `XA-11` TLS 1.3 profile form and `0-RTT` rejection flag (`tls_zero_rtt_disabled == true` required so any endpoint advertising `0-RTT` early data fails closed ahead of handshake or decode).
//!   - `pub sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>` and `pub quota_allowance_form: Option<QuotaAllowanceFormDescriptor>` (from [`crate::declaration`]) naming optional fee-sponsorship and quota-allowance input slot forms: required to match `plan_params` on sponsored `SubmitIntent`, and required as `None` on `SubmissionFundingMode::SelfFunded` routes (`RO-02`) and on non-`SubmitIntent` operations (`QueryReceipt`, `CompensateProvisional`, `FinalizeProvisional`) which attach no new sponsorship or quota slot.
//! - Computed output form descriptor bundle `SubmissionAcceptedOutputForms` (`Clone`, `Debug`, `PartialEq`, `Eq`), returned directly on admission without a per-function return wrapper:
//!   - `pub identifier: SubmissionIdentifier` (from `declaration.identifier()`), `pub funding_mode: SubmissionFundingMode` (from `declaration.funding_mode()`), `pub target_chain_id: Caip2ChainId` (from `plan_params.target_chain_id()`), `pub signed_intent_form: SignedIntentFormDescriptor`, `pub principal_form: PrincipalIdFormDescriptor` (derived from `signed_intent_form.principal_form()` over [`protocol_products::deployment_identity`]), `pub intent_action: IntentActionKind`, `pub operation_kind: SubmissionOperationKind`, `pub payment_class: SubmissionPaymentClassForm`, and `pub payment_asset_form: Option<PaymentAssetIdFormDescriptor>` (derived from `payment_class.payment_asset_form()`).
//!   - `pub tls_profile_form: TlsProfileDescriptorFormDescriptor`, `pub tls_peer_auth_mode: TlsPeerAuthenticationMode` (derived from `tls_profile_form.peer_authentication_mode()`), `pub sponsorship_envelope_form: Option<SponsorshipEnvelopeFormDescriptor>`, and `pub quota_allowance_form: Option<QuotaAllowanceFormDescriptor>` (projected from `input_forms`, matching `plan_params` on `SubmitIntent` and `None` on `QueryReceipt`, `CompensateProvisional`, and `FinalizeProvisional`).
//!   - `pub consumed_single_use_signed_intent_form: Option<SingleUseFormDescriptor>` (`Some(signed_intent_single_use_form_descriptor(signed_intent_form))` on `SubmitIntent`; `None` on `QueryReceipt`, `CompensateProvisional`, and `FinalizeProvisional`) enabling the DAG fold to enforce single-consumer move rules over the single-use `SignedIntent` slot (`X33`).
//!   - `pub minimum_confirmation_tier: SettlementTierIdentifier`, `pub receipt_form: SubmissionReceiptFormDescriptor` (mapped deterministically from `plan_params.finality_mode()`: `Compensable` to `ProvisionalReservation`, `Terminal` to `OnChainCommit`, `Resumable` to `ConfirmedSettlement`), and `pub emitted_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>` (from `declaration.emitted_outcome_record_versions()`, non-empty additive versions from [`boundary_wrappers::idempotency_primitives`]).
//!   - `pub effective_finality_mode: SubmissionFinalityMode`, `pub performs_irreversible_effect: bool`, `pub requires_compensation_and_finalizer: bool`, `pub crash_repetition_policy: SubmissionCrashRepetitionPolicy`, `pub can_raise_post_admission_refusal: bool` (from `declaration.can_raise_post_admission_refusal()`), `pub refusal_can_follow_own_effect: bool`, `pub effective_max_call_payload_bytes: usize` (from `plan_params.max_call_payload_bytes()`), `pub effective_max_sponsor_units: u64` (from `plan_params.max_sponsor_units()`), `pub deadline_millis: u64` (from `plan_params.deadline_millis()`), and `pub output_field_inheritance: BTreeSet<SubmissionOutputFieldInheritance>` (from `declaration.output_field_inheritance()`, covering all entries of `SUBMISSION_RECEIPT_FIELD_INHERITANCE`).
//! - Distinct pre-run composition refusal error `SubmissionCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc`/`Rc`, zero raw secret bytes, and distinct from `SubmissionError` and `SubmissionDeclarationError` so pre-fold composition refusals stay separate from runtime family errors and declaration-parse errors; trusts single-object invariants already proven by `SubmissionMemberDeclaration::try_new` and `SubmissionPlanParameters::try_new` in [`crate::declaration`]):
//!   - Replay and transport policy variants: `InvalidReplayKeyingMode { actual_mode: ReplayKeyingModeIdentifier }`, `TlsZeroRttMustBeDisabled`, `TlsProfileFormPlanMismatch { plan_form: TlsProfileDescriptorFormDescriptor, input_form: TlsProfileDescriptorFormDescriptor }`, and `TlsProfileFormNotAccepted { form_descriptor: TlsProfileDescriptorFormDescriptor }`.
//!   - Funding, nonzero-paid guard, and action variants: `NonzeroPaidRequiresSelfFunded { funding_mode: SubmissionFundingMode, payment_class: SubmissionPaymentClassForm }`, `FundingModeMismatch { declaration_mode: SubmissionFundingMode, plan_mode: SubmissionFundingMode }`, `PaymentClassNotAccepted { payment_class: SubmissionPaymentClassForm }`, `UnsponsorableActionRefused { action_kind: IntentActionKind }`, and `IntentActionNotAccepted { action_kind: IntentActionKind }`.
//!   - Chain-namespace and signed-intent slot variants: `ChainNamespaceNotAccepted { namespace: Caip2ChainNamespace }`, `SignedIntentFormPlanMismatch { plan_form: SignedIntentFormDescriptor, input_form: SignedIntentFormDescriptor }`, `SignedIntentFormNotAccepted { form_descriptor: SignedIntentFormDescriptor }`, `MissingSingleUseSignedIntentSlot`, `SignedIntentSingleUseFormMismatch { expected_form: SingleUseFormDescriptor, actual_form: SingleUseFormDescriptor }`, and `UnexpectedSingleUseSignedIntentSlot { operation_kind: SubmissionOperationKind, actual_form: SingleUseFormDescriptor }`.
//!   - Sponsorship and budget policy variants: `SelfFundedForbidsSponsorship`, `SponsorUnitsExceedDeclaration { plan_units: u64, declaration_max_units: u64 }`, `SponsorshipEnvelopeFormNotAccepted { form_descriptor: SponsorshipEnvelopeFormDescriptor }`, and `QuotaAllowanceFormNotAccepted { form_descriptor: QuotaAllowanceFormDescriptor }`.
//!   - Sponsorship and quota slot-alignment variants: `SponsorshipEnvelopeSlotPlanMismatch { plan_form: Option<SponsorshipEnvelopeFormDescriptor>, input_form: Option<SponsorshipEnvelopeFormDescriptor> }`, `QuotaAllowanceSlotPlanMismatch { plan_form: Option<QuotaAllowanceFormDescriptor>, input_form: Option<QuotaAllowanceFormDescriptor> }`, and `UnexpectedSponsorshipSlotForOperation { operation_kind: SubmissionOperationKind, slot: SubmissionSlotIdentifier }`.
//!   - Bounds, operation, and finality variants: `CallPayloadBoundExceedsDeclaration { plan_max_bytes: usize, declaration_max_bytes: usize }`, `ConfirmationTierNotSupported { tier: SettlementTierIdentifier }`, `OperationNotSupported { operation_kind: SubmissionOperationKind }`, and `MemberFinalityMismatch { declaration_mode: SubmissionFinalityMode, plan_mode: SubmissionFinalityMode }`.
//! - Named return and acceptance function-pointer aliases:
//!   - `pub type SubmissionAcceptanceReturn = Result<SubmissionAcceptedOutputForms, SubmissionCompositionRefusal>;`
//!   - `pub type SubmissionAcceptanceFn = fn(&SubmissionMemberDeclaration, &SubmissionPlanParameters, SubmissionInputFormDescriptors) -> SubmissionAcceptanceReturn;`
//!   - Primary acceptance function `pub fn admit_submission_composition(declaration: &SubmissionMemberDeclaration, plan_params: &SubmissionPlanParameters, input_forms: SubmissionInputFormDescriptors) -> SubmissionAcceptanceReturn` (named directly for `IC-05` composition admission with direct two-arm return and zero per-function return wrapper).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` and `build_<type>` builders for `SubmissionInputFormDescriptors` (`SubmissionInputFormDescriptorsOverrides`, `build_submission_input_form_descriptors`) and `SubmissionAcceptedOutputForms` (`SubmissionAcceptedOutputFormsOverrides`, `build_submission_accepted_output_forms`), reusing upstream builders from [`crate::declaration`] and [`protocol_products::intent_and_voucher_forms`] without minting foreign builders.
//!   - Standalone function mock `mock_admit_submission_composition` matching `SubmissionAcceptanceFn`.
//!
//! Branches (`admit_submission_composition`):
//! - `BRANCH-ACCEPT-REPLAY-KEYING-REFUSED`: Condition: `input_forms.replay_keying_mode != ReplayKeyingModeIdentifier::IntentCounter` (`X33`; `SubmissionMemberDeclaration::try_new` and `SubmissionPlanParameters::try_new` already enforce `IntentCounter` on `declaration` and `plan_params`).
//!   Decision: enforces explicit monotonic `IntentNonce` replay policy on the incoming slot descriptor so signature-byte nullifiers and non-intent replay modes fail closed ahead of execution.
//!   Dependency: none.
//!   Outcome: returns `Err(SubmissionCompositionRefusal::InvalidReplayKeyingMode { actual_mode })`.
//! - `BRANCH-ACCEPT-TLS-PROFILE-REFUSED`: Condition: replay-keying checks hold, and `!input_forms.tls_zero_rtt_disabled`, `input_forms.tls_profile_form != plan_params.tls_profile_form()`, or `!declaration.accepted_tls_profile_forms().contains(&input_forms.tls_profile_form)` (`XA-11`).
//!   Decision: refuses `0-RTT` early-data transport profiles on the input slot descriptor and checks exact `TlsProfileDescriptorFormDescriptor` agreement between plan parameters, input slot descriptor, and member declaration.
//!   Dependency: `SubmissionMemberDeclaration::accepted_tls_profile_forms` and `SubmissionPlanParameters::tls_profile_form`.
//!   Outcome: returns `Err(SubmissionCompositionRefusal)` (`TlsZeroRttMustBeDisabled`, `TlsProfileFormPlanMismatch { plan_form, input_form }`, or `TlsProfileFormNotAccepted { form_descriptor }`).
//! - `BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED`: Condition: transport checks hold, and `plan_params.payment_class().is_nonzero_paid() && !declaration.funding_mode().admits_nonzero_paid()` (`RO-02`, evaluated before general funding-mode comparison so routing a nonzero paid plan to a sponsored member returns `NonzeroPaidRequiresSelfFunded`), `plan_params.funding_mode() != declaration.funding_mode()`, `!declaration.accepted_payment_classes().contains(&plan_params.payment_class())`, `declaration.funding_mode().is_sponsored() && !is_action_sponsorable_on_free_path(input_forms.intent_action)` (including `IntentActionKind::Lock` per `RO-02`), or `!declaration.accepted_actions().contains(&input_forms.intent_action)`.
//!   Decision: enforces direct `SubmissionFundingMode::SelfFunded` routing on nonzero paid intents (`RO-02`), orthogonal funding-mode agreement, declared payment-class admission, free-path sponsorship action exclusion (`RO-01`, `RO-02`, `LC07`), and declared action admission without inspecting `SubmissionIdentifier`.
//!   Dependency: `SubmissionFundingMode::{admits_nonzero_paid, is_sponsored}`, `SubmissionPaymentClassForm::is_nonzero_paid`, `is_action_sponsorable_on_free_path`, `SubmissionMemberDeclaration::{funding_mode, accepted_payment_classes, accepted_actions}`, and `SubmissionPlanParameters::{funding_mode, payment_class}`.
//!   Outcome: returns `Err(SubmissionCompositionRefusal)` (`NonzeroPaidRequiresSelfFunded`, `FundingModeMismatch`, `PaymentClassNotAccepted`, `UnsponsorableActionRefused`, or `IntentActionNotAccepted`).
//! - `BRANCH-ACCEPT-NAMESPACE-OR-INTENT-SLOT-REFUSED`: Condition: funding and action checks hold, and `!declaration.accepted_chain_namespaces().contains(&plan_params.target_chain_id().namespace())`, `input_forms.signed_intent_form != plan_params.signed_intent_form()`, `!declaration.accepted_signed_intent_forms().contains(&input_forms.signed_intent_form)`, or the single-use `SignedIntent` slot violates operation custody (`SubmitIntent` with `signed_intent_single_use_form == None` or `Some(actual_form)` disagreeing with `signed_intent_single_use_form_descriptor(input_forms.signed_intent_form)`, including any secret-backed `SingleUseFormDescriptor` carrying a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]; or `QueryReceipt`, `CompensateProvisional`, or `FinalizeProvisional` with `signed_intent_single_use_form == Some(actual_form)`).
//!   Decision: validates `CAIP-2` namespace and signed-intent form admission across target chain, plan parameters, input slot descriptor, and member declaration (`LC-13`), and enforces exact public move-only single-use custody on `SubmitIntent` (`X33`) while refusing single-use intent slots on non-submission operations.
//!   Dependency: `Caip2ChainId::namespace`, `signed_intent_single_use_form_descriptor`, `SubmissionMemberDeclaration::{accepted_chain_namespaces, accepted_signed_intent_forms}`, and `SubmissionPlanParameters::{target_chain_id, signed_intent_form, operation_kind}`.
//!   Outcome: returns `Err(SubmissionCompositionRefusal)` (`ChainNamespaceNotAccepted`, `SignedIntentFormPlanMismatch`, `SignedIntentFormNotAccepted`, `MissingSingleUseSignedIntentSlot`, `SignedIntentSingleUseFormMismatch`, or `UnexpectedSingleUseSignedIntentSlot`).
//! - `BRANCH-ACCEPT-SPONSORSHIP-OR-QUOTA-REFUSED`: Condition: namespace and intent-slot checks hold, and either `declaration.funding_mode() == SubmissionFundingMode::SelfFunded` while `input_forms.sponsorship_envelope_form.is_some()` or `input_forms.quota_allowance_form.is_some()`;
//!   or `declaration.funding_mode() == SubmissionFundingMode::Sponsored` while `plan_params.max_sponsor_units() > declaration.max_sponsor_units()`, a planned `SponsorshipEnvelopeFormDescriptor` is absent from `declaration.accepted_sponsorship_envelope_forms()`, a planned `QuotaAllowanceFormDescriptor` is absent from `declaration.accepted_quota_allowance_forms()`, `SubmitIntent` input sponsorship/quota slots disagree with `plan_params`, or `QueryReceipt`/`CompensateProvisional`/`FinalizeProvisional` supplies `Some(_)` on `input_forms.sponsorship_envelope_form` or `input_forms.quota_allowance_form`.
//!   Decision: enforces zero sponsorship input slots under `SelfFunded` (`RO-02`), member budget ceiling and declared `Base` `ERC-4337` or `Chain_PQ` native `LC07` sponsorship/quota form admission under `Sponsored` (`RO-01`, `LC07`), and `None` sponsorship/quota input slots on non-submission operations via exhaustive matches over `SubmissionFundingMode` and `SubmissionOperationKind`.
//!   Dependency: `SubmissionMemberDeclaration::{funding_mode, max_sponsor_units, accepted_sponsorship_envelope_forms, accepted_quota_allowance_forms}` and `SubmissionPlanParameters::{max_sponsor_units, sponsorship_envelope_form, quota_allowance_form, operation_kind}`.
//!   Outcome: returns `Err(SubmissionCompositionRefusal)` (`SelfFundedForbidsSponsorship`, `SponsorUnitsExceedDeclaration`, `SponsorshipEnvelopeFormNotAccepted`, `QuotaAllowanceFormNotAccepted`, `SponsorshipEnvelopeSlotPlanMismatch`, `QuotaAllowanceSlotPlanMismatch`, or `UnexpectedSponsorshipSlotForOperation`).
//! - `BRANCH-ACCEPT-BOUNDS-OPERATION-OR-FINALITY-REFUSED`: Condition: sponsorship checks hold, and `plan_params.max_call_payload_bytes() > declaration.max_call_payload_bytes()`, `!declaration.supported_confirmation_tiers().contains(&plan_params.minimum_confirmation_tier())`, `!declaration.supported_operations().contains(&plan_params.operation_kind())`, or `plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent` with `plan_params.finality_mode() != declaration.finality_mode()`.
//!   Decision: enforces calldata ceilings, confirmation-tier support, declared operation admission, and `SubmitIntent` plan-vs-member finality agreement via exhaustive `match` on `plan_params.operation_kind()` while admitting `CompensateProvisional`/`FinalizeProvisional` on `Compensable` members declaring them and read-only `Resumable` `QueryReceipt` against any `Compensable`, `Terminal`, or `Resumable` member that declares `QueryReceipt` in `supported_operations` (`IC-05`, `LC-13`).
//!   Dependency: `SubmissionMemberDeclaration::{max_call_payload_bytes, supported_confirmation_tiers, supported_operations, finality_mode}` and `SubmissionPlanParameters::{max_call_payload_bytes, minimum_confirmation_tier, operation_kind, finality_mode}`.
//!   Outcome: returns `Err(SubmissionCompositionRefusal)` (`CallPayloadBoundExceedsDeclaration`, `ConfirmationTierNotSupported`, `OperationNotSupported`, or `MemberFinalityMismatch`).
//! - `BRANCH-ACCEPT-SUBMIT-COMPENSABLE`: Condition: all acceptance checks hold, `plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent`, and `plan_params.finality_mode() == SubmissionFinalityMode::Compensable` (covering both `SelfFunded` and `Sponsored` provisional submission routes).
//!   Decision: projects `principal_form` from `input_forms.signed_intent_form.principal_form()`, `payment_asset_form` from `plan_params.payment_class().payment_asset_form()`, `tls_peer_auth_mode` from `input_forms.tls_profile_form.peer_authentication_mode()`, `sponsorship_envelope_form` and `quota_allowance_form` from `input_forms`, `receipt_form` to `SubmissionReceiptFormDescriptor::ProvisionalReservation`, `consumed_single_use_signed_intent_form` to `Some(signed_intent_single_use_form_descriptor(input_forms.signed_intent_form))`, `performs_irreversible_effect` to `true`, `requires_compensation_and_finalizer` to `true`, `crash_repetition_policy` to `SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation`, and `refusal_can_follow_own_effect` to `declaration.refusal_can_follow_own_effect()`.
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `SubmissionPaymentClassForm::payment_asset_form`, `TlsProfileDescriptorFormDescriptor::peer_authentication_mode`, `signed_intent_single_use_form_descriptor`, `SubmissionOperationKind::performs_irreversible_effect`, and `SubmissionFinalityMode::{requires_compensation_and_finalizer, permits_refusal_after_own_effect, default_crash_repetition_policy}`.
//!   Outcome: returns `Ok(SubmissionAcceptedOutputForms)` directly with `SubmissionReceiptFormDescriptor::ProvisionalReservation` and complete `output_field_inheritance`.
//! - `BRANCH-ACCEPT-SUBMIT-TERMINAL`: Condition: all acceptance checks hold, `plan_params.operation_kind() == SubmissionOperationKind::SubmitIntent`, and `plan_params.finality_mode() == SubmissionFinalityMode::Terminal` (covering both direct `SelfFunded` paid/free routes and `Sponsored` terminal commit routes).
//!   Decision: computes `principal_form`, `payment_asset_form`, `tls_peer_auth_mode`, `sponsorship_envelope_form` and `quota_allowance_form` from `input_forms`, `consumed_single_use_signed_intent_form: Some(signed_intent_single_use_form_descriptor(input_forms.signed_intent_form))`, `receipt_form: SubmissionReceiptFormDescriptor::OnChainCommit`, `performs_irreversible_effect: true`, `requires_compensation_and_finalizer: false`, `crash_repetition_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation`, and `refusal_can_follow_own_effect: false`.
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `SubmissionPaymentClassForm::payment_asset_form`, `TlsProfileDescriptorFormDescriptor::peer_authentication_mode`, `signed_intent_single_use_form_descriptor`, `SubmissionOperationKind::performs_irreversible_effect`, and `SubmissionFinalityMode::{requires_compensation_and_finalizer, permits_refusal_after_own_effect, default_crash_repetition_policy}`.
//!   Outcome: returns `Ok(SubmissionAcceptedOutputForms)` directly with `SubmissionReceiptFormDescriptor::OnChainCommit` and complete `output_field_inheritance`.
//! - `BRANCH-ACCEPT-PROVISIONAL-HOOK`: Condition: all acceptance checks hold and `plan_params.operation_kind()` is `SubmissionOperationKind::CompensateProvisional` or `SubmissionOperationKind::FinalizeProvisional` on a `Compensable` member with `None` single-use, sponsorship, and quota input slots.
//!   Decision: computes `principal_form`, `payment_asset_form`, `tls_peer_auth_mode`, `sponsorship_envelope_form: None`, `quota_allowance_form: None`, `consumed_single_use_signed_intent_form: None`, `receipt_form: SubmissionReceiptFormDescriptor::ProvisionalReservation`, `performs_irreversible_effect: true`, `requires_compensation_and_finalizer: true`, `crash_repetition_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation`, and `refusal_can_follow_own_effect: declaration.refusal_can_follow_own_effect()`.
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `SubmissionPaymentClassForm::payment_asset_form`, `TlsProfileDescriptorFormDescriptor::peer_authentication_mode`, `SubmissionOperationKind::performs_irreversible_effect`, and `SubmissionFinalityMode::{requires_compensation_and_finalizer, permits_refusal_after_own_effect, default_crash_repetition_policy}`.
//!   Outcome: returns `Ok(SubmissionAcceptedOutputForms)` directly with `SubmissionReceiptFormDescriptor::ProvisionalReservation`, `consumed_single_use_signed_intent_form: None`, `sponsorship_envelope_form: None`, `quota_allowance_form: None`, and complete `output_field_inheritance`.
//! - `BRANCH-ACCEPT-QUERY-RECEIPT`: Condition: all acceptance checks hold and `plan_params.operation_kind() == SubmissionOperationKind::QueryReceipt` with `plan_params.finality_mode() == SubmissionFinalityMode::Resumable` and `None` single-use, sponsorship, and quota input slots on any member declaring `QueryReceipt` in `supported_operations` (`Compensable`, `Terminal`, or `Resumable`).
//!   Decision: computes `principal_form`, `payment_asset_form`, `tls_peer_auth_mode`, `sponsorship_envelope_form: None`, `quota_allowance_form: None`, `consumed_single_use_signed_intent_form: None`, `receipt_form: SubmissionReceiptFormDescriptor::ConfirmedSettlement`, `effective_finality_mode: SubmissionFinalityMode::Resumable`, `performs_irreversible_effect: false`, `requires_compensation_and_finalizer: false`, `crash_repetition_policy: SubmissionCrashRepetitionPolicy::DirectIdempotentRetry`, and `refusal_can_follow_own_effect: false` (because read-only receipt queries perform no irreversible effect even when routed to a `Compensable` or `Terminal` submission member).
//!   Dependency: `SignedIntentFormDescriptor::principal_form`, `SubmissionPaymentClassForm::payment_asset_form`, `TlsProfileDescriptorFormDescriptor::peer_authentication_mode`, `SubmissionOperationKind::performs_irreversible_effect`, and `SubmissionFinalityMode::{requires_compensation_and_finalizer, permits_refusal_after_own_effect, default_crash_repetition_policy}`.
//!   Outcome: returns `Ok(SubmissionAcceptedOutputForms)` directly with `SubmissionReceiptFormDescriptor::ConfirmedSettlement`, `consumed_single_use_signed_intent_form: None`, `sponsorship_envelope_form: None`, `quota_allowance_form: None`, and complete `output_field_inheritance`.
//!
//! Branches (`SubmissionCompositionRefusal::fmt` for `std::fmt::Display` and `SubmissionCompositionRefusal::source` for `std::error::Error`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any `SubmissionCompositionRefusal` variant is formatted via `std::fmt::Display::fmt` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostic text from closed identifier `name()` methods, form-descriptor `Display` / `name()` projections, and numeric bounds alone (never `Debug` text), and `source()` returns `None` because every composition refusal is a direct pre-run admission fact wrapping no callee error.
//!   Dependency: closed identifier `name()` methods, `SingleUseFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `None` from `std::error::Error::source`.

mod checks;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_display;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_operations_and_display;
#[cfg(test)]
mod test_refusals;
#[cfg(test)]
mod test_refusals_sponsorship_and_bounds;

pub use interface::*;
#[cfg(any(test, feature = "test-support"))]
pub use mock::*;

use crate::declaration::{
    SubmissionFinalityMode, SubmissionMemberDeclaration, SubmissionPlanParameters,
    SubmissionReceiptFormDescriptor,
};

use checks::{
    validate_bounds_operation_and_finality, validate_funding_and_action,
    validate_namespace_and_intent_slot, validate_sponsorship_and_quota,
    validate_transport_and_replay,
};

/// Pure `submission-port` composition acceptance function evaluating member capabilities, plan parameters, and input slot descriptors ahead of construction or receipt decode (`IC-05`, `LC-13@v2`, `LC07`, `RO-01`, `RO-02`, `XA-11`, `X33`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, LC-13@v2, LC07, RO-01, RO-02, XA-11, X33, BRANCH-ACCEPT-SUBMIT-TERMINAL, BRANCH-ACCEPT-FUNDING-PAID-OR-ACTION-REFUSED
/// // Contract: admit_submission_composition admits a valid SelfFunded nonzero paid Base SubmitIntent and refuses routing that nonzero paid plan to a Sponsored member.
/// // Arrange: a SelfFunded Terminal member declaration, a Sponsored Terminal member declaration, a SelfFunded NonzeroPaidNative Base plan, and matching input form descriptors.
/// // Act: call admit_submission_composition against both declarations.
/// // Assert: SelfFunded returns Ok with OnChainCommit, EvmBytes20 principal form, Caip19Native asset form, and PinnedPureMlDsa87 TLS peer-auth mode; Sponsored returns Err(NonzeroPaidRequiresSelfFunded).
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use protocol_products::deployment_identity::{
///     PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, IntentActionKind,
///     SignedIntentFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     ReplayKeyingModeIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptorFormDescriptor,
/// };
/// use submission_port::acceptance::{
///     SubmissionCompositionRefusal, SubmissionInputFormDescriptors, admit_submission_composition,
/// };
/// use submission_port::declaration::{
///     SUBMISSION_RECEIPT_FIELD_INHERITANCE, SponsorshipEnvelopeFormDescriptor,
///     SubmissionCrashRepetitionPolicy, SubmissionFinalityMode, SubmissionFundingMode,
///     SubmissionIdentifier, SubmissionMemberDeclaration,
///     SubmissionMemberDeclarationConstructorParams, SubmissionOperationKind,
///     SubmissionPaymentClassForm, SubmissionPlanParameters,
///     SubmissionPlanParametersConstructorParams, SubmissionReceiptFormDescriptor,
///     signed_intent_single_use_form_descriptor,
/// };
///
/// // Arrange
/// let chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///     namespace: Caip2ChainNamespace::Eip155,
///     chain_id: 8_453,
/// })?;
/// let self_funded_decl = SubmissionMemberDeclaration::try_new(
///     SubmissionMemberDeclarationConstructorParams {
///         identifier: SubmissionIdentifier::SelfFunded,
///         funding_mode: SubmissionFundingMode::SelfFunded,
///         accepted_chain_namespaces: BTreeSet::from([Caip2ChainNamespace::Eip155]),
///         accepted_signed_intent_forms: BTreeSet::from([SignedIntentFormDescriptor::EvmEip712]),
///         accepted_tls_profile_forms: BTreeSet::from([
///             TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         ]),
///         accepted_sponsorship_envelope_forms: BTreeSet::new(),
///         accepted_quota_allowance_forms: BTreeSet::new(),
///         accepted_payment_classes: BTreeSet::from([SubmissionPaymentClassForm::NonzeroPaidNative]),
///         accepted_actions: BTreeSet::from([IntentActionKind::Lock]),
///         supported_operations: BTreeSet::from([
///             SubmissionOperationKind::SubmitIntent,
///             SubmissionOperationKind::QueryReceipt,
///         ]),
///         supported_confirmation_tiers: BTreeSet::from([SettlementTierIdentifier::Soft]),
///         emitted_outcome_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         output_field_inheritance: BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE),
///         replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         requires_zero_rtt_disabled: true,
///         max_call_payload_bytes: 4_096,
///         max_sponsor_units: 0,
///         has_fixed_inner_family_selections: false,
///         performs_irreversible_effect: true,
///         finality_mode: SubmissionFinalityMode::Terminal,
///         supports_idempotent_finalizer: false,
///         supports_idempotent_compensation: false,
///         crash_repetition_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///     },
/// )?;
/// let sponsored_decl = SubmissionMemberDeclaration::try_new(
///     SubmissionMemberDeclarationConstructorParams {
///         identifier: SubmissionIdentifier::Paymaster,
///         funding_mode: SubmissionFundingMode::Sponsored,
///         accepted_chain_namespaces: BTreeSet::from([Caip2ChainNamespace::Eip155]),
///         accepted_signed_intent_forms: BTreeSet::from([SignedIntentFormDescriptor::EvmEip712]),
///         accepted_tls_profile_forms: BTreeSet::from([
///             TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         ]),
///         accepted_sponsorship_envelope_forms: BTreeSet::from([
///             SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
///         ]),
///         accepted_quota_allowance_forms: BTreeSet::new(),
///         accepted_payment_classes: BTreeSet::from([
///             SubmissionPaymentClassForm::ZeroPricedFreePath,
///         ]),
///         accepted_actions: BTreeSet::from([IntentActionKind::Grant]),
///         supported_operations: BTreeSet::from([SubmissionOperationKind::SubmitIntent]),
///         supported_confirmation_tiers: BTreeSet::from([SettlementTierIdentifier::Soft]),
///         emitted_outcome_record_versions: BTreeSet::from(SettlementOutcomeRecordVersion::ALL),
///         output_field_inheritance: BTreeSet::from(SUBMISSION_RECEIPT_FIELD_INHERITANCE),
///         replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///         requires_zero_rtt_disabled: true,
///         max_call_payload_bytes: 4_096,
///         max_sponsor_units: 50_000,
///         has_fixed_inner_family_selections: false,
///         performs_irreversible_effect: true,
///         finality_mode: SubmissionFinalityMode::Terminal,
///         supports_idempotent_finalizer: false,
///         supports_idempotent_compensation: false,
///         crash_repetition_policy: SubmissionCrashRepetitionPolicy::KeyedLeaseReconciliation,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///     },
/// )?;
/// let plan_params = SubmissionPlanParameters::try_new(SubmissionPlanParametersConstructorParams {
///     funding_mode: SubmissionFundingMode::SelfFunded,
///     target_chain_id: chain_id,
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     operation_kind: SubmissionOperationKind::SubmitIntent,
///     payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     minimum_confirmation_tier: SettlementTierIdentifier::Soft,
///     finality_mode: SubmissionFinalityMode::Terminal,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     max_call_payload_bytes: 4_096,
///     deadline_millis: 5_000,
///     max_sponsor_units: 0,
/// })?;
/// let input_forms = SubmissionInputFormDescriptors {
///     signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
///     signed_intent_single_use_form: Some(signed_intent_single_use_form_descriptor(
///         SignedIntentFormDescriptor::EvmEip712,
///     )),
///     intent_action: IntentActionKind::Lock,
///     replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
///     tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     tls_zero_rtt_disabled: true,
///     sponsorship_envelope_form: None,
///     quota_allowance_form: None,
/// };
///
/// // Act
/// let admitted = admit_submission_composition(&self_funded_decl, &plan_params, input_forms)?;
/// let refused = admit_submission_composition(&sponsored_decl, &plan_params, input_forms);
///
/// // Assert
/// assert_eq!(admitted.receipt_form, SubmissionReceiptFormDescriptor::OnChainCommit);
/// assert_eq!(admitted.principal_form, PrincipalIdFormDescriptor::EvmBytes20);
/// assert_eq!(admitted.payment_asset_form, Some(PaymentAssetIdFormDescriptor::Caip19Native));
/// assert_eq!(admitted.tls_peer_auth_mode, TlsPeerAuthenticationMode::PinnedPureMlDsa87);
/// assert_eq!(
///     refused,
///     Err(SubmissionCompositionRefusal::NonzeroPaidRequiresSelfFunded {
///         funding_mode: SubmissionFundingMode::Sponsored,
///         payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_submission_composition(
    declaration: &SubmissionMemberDeclaration,
    plan_params: &SubmissionPlanParameters,
    input_forms: SubmissionInputFormDescriptors,
) -> SubmissionAcceptanceReturn {
    validate_transport_and_replay(declaration, plan_params, input_forms)?;
    validate_funding_and_action(declaration, plan_params, input_forms)?;
    let consumed_single_use_signed_intent_form =
        validate_namespace_and_intent_slot(declaration, plan_params, input_forms)?;
    validate_sponsorship_and_quota(declaration, plan_params, input_forms)?;
    validate_bounds_operation_and_finality(declaration, plan_params)?;

    let effective_finality_mode = plan_params.finality_mode();
    let operation_kind = plan_params.operation_kind();
    let receipt_form = match effective_finality_mode {
        SubmissionFinalityMode::Compensable => {
            SubmissionReceiptFormDescriptor::ProvisionalReservation
        }
        SubmissionFinalityMode::Terminal => SubmissionReceiptFormDescriptor::OnChainCommit,
        SubmissionFinalityMode::Resumable => SubmissionReceiptFormDescriptor::ConfirmedSettlement,
    };
    let performs_irreversible_effect = operation_kind.performs_irreversible_effect();
    let refusal_can_follow_own_effect = performs_irreversible_effect
        && effective_finality_mode.permits_refusal_after_own_effect()
        && declaration.refusal_can_follow_own_effect();

    Ok(SubmissionAcceptedOutputForms {
        identifier: declaration.identifier(),
        funding_mode: declaration.funding_mode(),
        target_chain_id: plan_params.target_chain_id().clone(),
        signed_intent_form: input_forms.signed_intent_form,
        principal_form: input_forms.signed_intent_form.principal_form(),
        intent_action: input_forms.intent_action,
        operation_kind,
        payment_class: plan_params.payment_class(),
        payment_asset_form: plan_params.payment_class().payment_asset_form(),
        tls_profile_form: input_forms.tls_profile_form,
        tls_peer_auth_mode: input_forms.tls_profile_form.peer_authentication_mode(),
        sponsorship_envelope_form: input_forms.sponsorship_envelope_form,
        quota_allowance_form: input_forms.quota_allowance_form,
        consumed_single_use_signed_intent_form,
        minimum_confirmation_tier: plan_params.minimum_confirmation_tier(),
        receipt_form,
        emitted_outcome_record_versions: declaration.emitted_outcome_record_versions().clone(),
        effective_finality_mode,
        performs_irreversible_effect,
        requires_compensation_and_finalizer: effective_finality_mode
            .requires_compensation_and_finalizer(),
        crash_repetition_policy: effective_finality_mode.default_crash_repetition_policy(),
        can_raise_post_admission_refusal: declaration.can_raise_post_admission_refusal(),
        refusal_can_follow_own_effect,
        effective_max_call_payload_bytes: plan_params.max_call_payload_bytes(),
        effective_max_sponsor_units: plan_params.max_sponsor_units(),
        deadline_millis: plan_params.deadline_millis(),
        output_field_inheritance: declaration.output_field_inheritance().clone(),
    })
}
