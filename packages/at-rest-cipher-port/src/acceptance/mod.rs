//! Pre-run DAG fold and receipt slot-form acceptance function for `at-rest-cipher-port`, checking member declarations, holder and lease associated-data context forms, and custody-eligible secret or single-use form descriptors while returning computed output forms or a composition refusal directly.
//!
//! Cross-references [`crate::declaration`], upstream custody wrappers and idempotency context primitives in [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], and [`boundary_wrappers::idempotency_primitives`], and secret or single-use custody product forms in [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!
//! This family-port folder owns the single vendor-free acceptance function for `at-rest-cipher-port`, called both during the pre-construction DAG fold over declared upstream slot forms and stage plan parameters and on runtime receipt ahead of any `decode_receipt`, `stage_custody_plaintext`, or consuming `commit_after_seal` transition.
//! Operating strictly over closed `Copy` form descriptors, `AtRestCipherPlanParams`, and `AtRestCipherDeclaration` from [`crate::declaration`] without inspecting runtime payload bytes or taking ownership of move-only custody wrappers keeps every output form computable from declarations and plan parameters alone and leaves unconsumed single-use `AtRestCustodySubject` and `SecretWrapper` inputs intact for by-move pre-effect recovery whenever receipt-form validation refuses a call.
//!
//! Requirements:
//! - `CR-07@v2`
//! - `IW-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across closed enum variants):
//! - Four-slot trusted acceptance inputs and direct return aliases (`interface.rs`):
//!   - `AtRestCipherAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): fieldless collaborator struct carrying zero port handles and zero production `Default` implementation because slot-form acceptance is a pure deterministic calculation over declarations, plan parameters, and form descriptors alone.
//!   - `AtRestCipherAcceptanceParams { pub declaration: AtRestCipherDeclaration, pub plan_params: AtRestCipherPlanParams }` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): plan-fixed member declaration and stage plan parameters from [`crate::declaration`], where `declaration: AtRestCipherDeclaration` is constructed in typed callers and public examples via infallible `AtRestCipherDeclaration::canonical_for_member` (`AtRestCanonicalDeclarationParams`) and at untrusted boundaries via `AtRestCipherDeclaration::try_new` in [`crate::declaration`].
//!   - `AtRestCipherAcceptancePayload { pub input_slot_forms: AtRestInputSlotForms }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): closed `Seal`, `Open`, or `Erase` slot-descriptor envelope over the wrapper and product descriptors of [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::envelope_and_pop_forms`], and [`protocol_products::intent_and_voucher_forms`].
//!   - `AtRestCipherAcceptanceReturn` (`Result<AtRestComputedOutputForms, AtRestCipherCompositionRefusal>`) and `AtRestCipherAcceptanceFn` (`fn(&AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload) -> AtRestCipherAcceptanceReturn`), returning `AtRestComputedOutputForms` or `AtRestCipherCompositionRefusal` directly with zero per-function return wrapper around either arm, implemented by `accept_at_rest_cipher_forms`.
//! - Distinct pre-run fold and pre-decode composition refusal `AtRestCipherCompositionRefusal` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero raw secret bytes, and zero text strings for closed-set names, separate from runtime family errors and configuration or service-declaration refusals):
//!   - `Declaration(AtRestCipherDeclarationError)` carrying `AtRestCipherDeclarationError` from [`crate::declaration`] unchanged and surfaced via `std::error::Error::source`.
//!   - `OperationSlotMismatch { plan_operation: AtRestCipherOperation, slot_operation: AtRestCipherOperation }`, `ContextPurposeMismatch { plan_purpose: AtRestCustodyPurpose, context_form: AtRestContextFormDescriptor }`, `ContextDeviceRoleMismatch { plan_device_role: Option<DeviceCustodyRole>, context_form: AtRestContextFormDescriptor }`, and `UnacceptedContextForm { member: AtRestCipherIdentifier, context_form: AtRestContextFormDescriptor }`.
//!   - `CiphertextContextMismatch { ciphertext_context_form: AtRestContextFormDescriptor, context_slot_form: AtRestContextFormDescriptor }`, `UnacceptedPlaintextTarget { member: AtRestCipherIdentifier, target_kind: AtRestPlaintextTargetKind }`, `PlaintextExceedsDeclaredCeiling { declared_max_bytes: usize, form_max_bytes: usize, plaintext_form: AtRestPlaintextFormDescriptor }`, and `IncompatibleErasureReason { purpose: AtRestCustodyPurpose, erasure_reason: AtRestErasureReason }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]` (`mock.rs`):
//!   - Owned-object `Default`-derived overrides and valid-instance builders `AtRestCipherAcceptanceDepsOverrides`, `build_at_rest_cipher_acceptance_deps`, `AtRestCipherAcceptanceParamsOverrides`, `build_at_rest_cipher_acceptance_params`, `AtRestCipherAcceptancePayloadOverrides`, and `build_at_rest_cipher_acceptance_payload` (composing mutually consistent default `Seal` declarations, plan parameters, and input slot forms from [`crate::declaration`] builders).
//!   - Production-typed function mock `mock_accept_at_rest_cipher_forms` matching `AtRestCipherAcceptanceFn` with zero extra parameters and returning `Ok(AtRestComputedOutputForms)` built via [`crate::declaration`].
//!
//! Branches (`accept_at_rest_cipher_forms`):
//! - `BRANCH-INVALID-PLAN-PARAMS`: Condition: `params.plan_params.validate()` fails (such as `purpose.key_binding_mode() != key_binding_mode`, `HolderKeyring` with `device_role == None`, `PairwiseReaderSync` with `device_role != Some(DeviceCustodyRole::Reader)`, or `InFlightLease` / `SettledOutcomeSlot` with `device_role.is_some()`).
//!   Decision: rejects internally inconsistent stage plan parameters ahead of slot-descriptor evaluation so misbound stage configurations fail closed before per-slot inspection, surfacing the `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestCipherPlanParams::validate` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::Declaration(error))`.
//! - `BRANCH-OPERATION-SLOT-MISMATCH`: Condition: `params.plan_params.validate()` succeeds and `params.plan_params.operation != payload.input_slot_forms.operation()`.
//!   Decision: refuses an input-slot envelope (`Seal`, `Open`, or `Erase`) that disagrees with `params.plan_params.operation`.
//!   Dependency: `AtRestCipherPlanParams::validate` and `AtRestInputSlotForms::operation` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::OperationSlotMismatch { plan_operation: params.plan_params.operation, slot_operation: payload.input_slot_forms.operation() })`.
//! - `BRANCH-CONTEXT-PURPOSE-MISMATCH`: Condition: `params.plan_params` is valid, `params.plan_params.operation == payload.input_slot_forms.operation()`, and `payload.input_slot_forms.context_form().purpose() != params.plan_params.purpose`.
//!   Decision: refuses an associated-data `AtRestContextFormDescriptor` whose `AtRestCustodyPurpose` disagrees with `params.plan_params.purpose` so ciphertexts and erasures cannot cross keyring, in-flight lease, settled outcome-slot, and `Q17g` pairwise-sync domains.
//!   Dependency: `AtRestInputSlotForms::context_form` and `AtRestContextFormDescriptor::purpose` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::ContextPurposeMismatch { plan_purpose: params.plan_params.purpose, context_form: payload.input_slot_forms.context_form() })`.
//! - `BRANCH-CONTEXT-DEVICE-ROLE-MISMATCH`: Condition: `params.plan_params` is valid, `operation` and `context_form.purpose()` match `params.plan_params`, and `payload.input_slot_forms.context_form().device_role() != params.plan_params.device_role` (such as a `DeviceCustodyRole::Reader` keyring stage receiving a `HolderKeyringRoot*` context descriptor or vice versa, `IW-05@v2`).
//!   Decision: refuses an associated-data context descriptor whose `Option<DeviceCustodyRole>` disagrees with `params.plan_params.device_role`.
//!   Dependency: `AtRestInputSlotForms::context_form` and `AtRestContextFormDescriptor::device_role` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch { plan_device_role: params.plan_params.device_role, context_form: payload.input_slot_forms.context_form() })`.
//! - `BRANCH-UNACCEPTED-CONTEXT-FORM`: Condition: `params.plan_params` is valid, `operation`, `purpose`, and `device_role` match `context_form`, and `!params.declaration.admits_context_form(context_form)`.
//!   Decision: refuses a `context_form` outside the member declaration's least-authority `accepted_context_forms` set.
//!   Dependency: `AtRestCipherDeclaration::admits_context_form` and `AtRestCipherDeclaration::member_identifier` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::UnacceptedContextForm { member: params.declaration.member_identifier(), context_form })`.
//! - `BRANCH-INVALID-SESSION-KEY-FORM`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Seal` or `AtRestInputSlotForms::Open`, `context_form` is admitted for `params.plan_params` and `params.declaration`, and `params.plan_params.key_binding_mode.validate_session_key_form(pairwise_session_key_form)` fails (`Some(_)` supplied under `HolderManagedSlot`, `None` supplied under `PairwiseSessionDerived`, or a `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`] whose byte width `!= 32` or whose `SecretMaterialKind` lies outside `{DerivedKeyMaterial, WrappingKey}`, `CR-07@v2`, `IW-05@v2`).
//!   Decision: enforces `AtRestSlotRelationRule::SessionKeyWidthMatchesSuite` across adapter-managed key slots and caller-derived `Q17g` pairwise session keys without reading secret bytes, surfacing the `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestKeyBindingMode::validate_session_key_form` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::Declaration(error))`.
//! - `BRANCH-SEAL-PLAINTEXT-POLICY-OR-BOUNDS-REFUSAL`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Seal(slots)`, `context_form` and `pairwise_session_key_form` pass admission, and `slots.plaintext_form.validate_for_context_form(slots.context_form)` fails — including `ZeroDeclaredPlaintextLength`, `PlaintextLengthExceedsMaximum`, every `SecretCustodyClass::MemoryOnly` wrapper or `is_always_memory_only()` product form (`DecryptedCredential`, `ReissueWitness`, `EncapsulatedKey`, `PieceGroupKey`, `WrapCoins`, and `Q17g` pairwise `dk_pair` `EnvelopeSecretKey`, `CR-07@v2`, `IW-05@v2`), `Root`-confined material (`HolderSeed`, `PostQuantumAnchorKey`, `IssuanceSecret`, `PublisherDerivationSeed`) on `DeviceCustodyRole::Reader` keyrings (`IW-05@v2`), single-use versus multi-use purpose mismatches, and `PairwiseReaderSync` non-`RecipientEnvelopeSecret` targets or byte lengths outside `16..=262_128` (`IW-05@v2`).
//!   Decision: enforces `AtRestSlotRelationRule::PlaintextAdmittedForContext` ahead of member target/ceiling checks and ciphertext-form resolution, surfacing the `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestPlaintextFormDescriptor::validate_for_context_form` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::Declaration(error))`.
//! - `BRANCH-CIPHERTEXT-DESCRIPTOR-INVALID`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Open(slots)` (with valid `pairwise_session_key_form`) or `AtRestInputSlotForms::Erase(slots)`, `context_form` is admitted for `params.plan_params` and `params.declaration`, and `slots.ciphertext_form.validate()` fails (outer ciphertext variant disagrees with `slots.ciphertext_form.context_form().purpose()`, or its inherited `plaintext_form` violates `validate_for_context_form` including `CR-07@v2` `MemoryOnly` persistence refusal or `IW-05@v2` role/pairwise restrictions).
//!   Decision: rejects an internally inconsistent or policy-violating `AtRestCiphertextFormDescriptor` before comparing cross-slot context descriptors or computing recovered forms, surfacing the `AtRestCipherDeclarationError` intact.
//!   Dependency: `AtRestCiphertextFormDescriptor::validate` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::Declaration(error))`.
//! - `BRANCH-CIPHERTEXT-CONTEXT-MISMATCH`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Open(slots)` or `AtRestInputSlotForms::Erase(slots)`, `slots.ciphertext_form.validate()` succeeds, and `slots.ciphertext_form.context_form() != slots.context_form`.
//!   Decision: enforces `AtRestSlotRelationRule::CiphertextMatchesContextAndSuite` by refusing cross-context decryption or erasure whenever the ciphertext descriptor's bound `AtRestContextFormDescriptor` differs from the stage's `context_form` slot.
//!   Dependency: `AtRestCiphertextFormDescriptor::context_form` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::CiphertextContextMismatch { ciphertext_context_form: slots.ciphertext_form.context_form(), context_slot_form: slots.context_form })`.
//! - `BRANCH-UNACCEPTED-PLAINTEXT-TARGET`: Condition: `plaintext_form` (`slots.plaintext_form` on `Seal`, or `slots.ciphertext_form.plaintext_form()` on `Open` and `Erase`) passes context, session-key, and ciphertext-descriptor validation, and `!params.declaration.admits_plaintext_target_kind(plaintext_form.target_kind())`.
//!   Decision: refuses a custody target kind outside the member declaration's least-authority `accepted_plaintext_target_kinds` set consistently across `Seal`, `Open`, and `Erase` so narrow handles cannot open or erase target kinds they do not admit.
//!   Dependency: `AtRestPlaintextFormDescriptor::target_kind`, `AtRestCipherDeclaration::admits_plaintext_target_kind`, and `AtRestCipherDeclaration::member_identifier` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget { member: params.declaration.member_identifier(), target_kind: plaintext_form.target_kind() })`.
//! - `BRANCH-PLAINTEXT-EXCEEDS-DECLARED-CEILING`: Condition: `plaintext_form` (`slots.plaintext_form` on `Seal`, or `slots.ciphertext_form.plaintext_form()` on `Open` and `Erase`) passes context, ciphertext-descriptor, and `admits_plaintext_target_kind` checks, and `plaintext_form.declared_plaintext_byte_bounds()` returns `PlaintextByteBounds { max_bytes, .. }` with `max_bytes > params.declaration.max_plaintext_bytes()`.
//!   Decision: refuses a plaintext form whose worst-case declared byte width exceeds the member declaration's `max_plaintext_bytes` allocation ceiling.
//!   Dependency: `AtRestPlaintextFormDescriptor::declared_plaintext_byte_bounds` and `AtRestCipherDeclaration::max_plaintext_bytes` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling { declared_max_bytes: params.declaration.max_plaintext_bytes(), form_max_bytes: max_bytes, plaintext_form })`.
//! - `BRANCH-ERASURE-REASON-INCOMPATIBLE`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Erase(slots)`, all context, ciphertext-descriptor, target-kind, and byte-ceiling checks succeed, and `!slots.erasure_reason.is_admitted_for_purpose(params.plan_params.purpose)` (such as `LeaseExpired` or `Claimed` on `HolderKeyring`, `UpgradeRetired` outside `HolderKeyring`, or `DeviceRevoked` on `InFlightLease` / `SettledOutcomeSlot`).
//!   Decision: enforces `AtRestSlotRelationRule::ErasureReasonAdmittedForPurpose` so erasure lifecycle transitions match `params.plan_params.purpose` (`CR-07@v2`, `IW-05@v2`).
//!   Dependency: `AtRestErasureReason::is_admitted_for_purpose` in [`crate::declaration`].
//!   Outcome: returns `Err(AtRestCipherCompositionRefusal::IncompatibleErasureReason { purpose: params.plan_params.purpose, erasure_reason: slots.erasure_reason })`.
//! - `BRANCH-ACCEPT-SEAL-COMPUTED-FORM@v2`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Seal(slots)` and all plan-parameter, context, session-key, custody-policy (`CR-07@v2`, `IW-05@v2`), target-kind, and `max_plaintext_bytes` checks succeed.
//!   Decision: resolves the purpose-aligned `AtRestCiphertextFormDescriptor` (`HolderKeyringBlob`, `InFlightLeaseRecord`, `SettledOutcomeRecordSlot`, or `PairwiseEnvelopeSyncPayload`) inheriting `params.plan_params.suite`, `slots.context_form`, and `slots.plaintext_form` with zero runtime payload inspection.
//!   Dependency: `AtRestCiphertextFormDescriptor::resolve` in [`crate::declaration`].
//!   Outcome: returns `Ok(AtRestComputedOutputForms::SealedCiphertext { ciphertext_form })`.
//! - `BRANCH-ACCEPT-OPEN-COMPUTED-FORM`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Open(slots)` and all plan-parameter, context, session-key, ciphertext-descriptor, cross-slot context, target-kind, and `max_plaintext_bytes` checks succeed.
//!   Decision: projects the recovered `AtRestPlaintextFormDescriptor` inherited directly from `slots.ciphertext_form.plaintext_form()` with zero runtime ciphertext inspection.
//!   Dependency: `AtRestCiphertextFormDescriptor::plaintext_form` in [`crate::declaration`].
//!   Outcome: returns `Ok(AtRestComputedOutputForms::OpenedPlaintext { plaintext_form: slots.ciphertext_form.plaintext_form() })`.
//! - `BRANCH-ACCEPT-ERASE-COMPUTED-FORM`: Condition: `payload.input_slot_forms` is `AtRestInputSlotForms::Erase(slots)` and all plan-parameter, context, ciphertext-descriptor, cross-slot context, target-kind, `max_plaintext_bytes`, and `erasure_reason` checks succeed.
//!   Decision: resolves and validates the purpose-aligned `AtRestErasureReceiptFormDescriptor` (`HolderKeyring`, `InFlightLease`, `SettledOutcomeSlot`, or `PairwiseReaderSync`) inheriting `params.plan_params.suite` and `slots.context_form`.
//!   Dependency: `AtRestErasureReceiptFormDescriptor::resolve` and `AtRestErasureReceiptFormDescriptor::validate` in [`crate::declaration`].
//!   Outcome: returns `Ok(AtRestComputedOutputForms::ErasureConfirmed { erasure_receipt_form })`.
//!
//! Branches (`AtRestCipherCompositionRefusal::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-REFUSAL-DISPLAY-SECRET-FREE`: Condition: any `AtRestCipherCompositionRefusal` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` delegates `Declaration(error)` to `AtRestCipherDeclarationError::fmt` and formats the eight local composition-refusal variants from closed identifier canonical spellings (`name()`) and declared byte bounds alone, never reading or emitting raw secret bytes (`CR-07@v2`).
//!   Dependency: `AtRestCipherDeclarationError::fmt` and closed identifier `name` projections in [`crate::declaration`], plus `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-REFUSAL-ERROR-SOURCE-DELEGATION`: Condition: `std::error::Error::source` is queried on `AtRestCipherCompositionRefusal`.
//!   Decision: exhaustive `match` returns `Some(error)` on `AtRestCipherCompositionRefusal::Declaration(error)` so callers recover `AtRestCipherDeclarationError` (and any upstream wrapper or product error in its source chain) intact by reference, and returns `None` on the eight local composition-refusal variants.
//!   Dependency: none.
//!   Outcome: returns `Option<&(dyn std::error::Error + 'static)>`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_computed_and_refusal;
#[cfg(test)]
mod test_outcomes_and_diagnostics;

use std::error::Error;
use std::fmt::{Display, Formatter};

use crate::declaration::{
    AtRestCipherDeclarationError, AtRestCiphertextFormDescriptor, AtRestComputedOutputForms,
    AtRestErasureReceiptFormDescriptor, AtRestInputSlotForms,
};

pub use self::interface::{
    AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceFn, AtRestCipherAcceptanceParams,
    AtRestCipherAcceptancePayload, AtRestCipherAcceptanceReturn, AtRestCipherCompositionRefusal,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AtRestCipherAcceptanceDepsOverrides, AtRestCipherAcceptanceParamsOverrides,
    AtRestCipherAcceptancePayloadOverrides, build_at_rest_cipher_acceptance_deps,
    build_at_rest_cipher_acceptance_params, build_at_rest_cipher_acceptance_payload,
    mock_accept_at_rest_cipher_forms,
};

/// Evaluates pre-run DAG fold and pre-decode receipt slot-form admission for `at-rest-cipher-port`, returning computed output forms or a composition refusal directly (`CR-07@v2`, `IW-05@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, IW-05@v2, BRANCH-ACCEPT-SEAL-COMPUTED-FORM@v2
/// // Contract: accept_at_rest_cipher_forms admits a valid Root HolderKeyring Seal stage and computes its SealedCiphertext output form.
/// // Arrange: canonical Aes256Gcm declaration via AtRestCipherDeclaration::canonical_for_member, Root HolderKeyring Seal plan parameters, and 32-byte WrappingKey Seal input slots.
/// // Act: invoke accept_at_rest_cipher_forms.
/// // Assert: returns Ok(AtRestComputedOutputForms::SealedCiphertext) carrying HolderKeyringBlob with inherited suite, context_form, and plaintext_form.
/// use at_rest_cipher_port::acceptance::{
///     AtRestCipherAcceptanceDeps, AtRestCipherAcceptanceParams, AtRestCipherAcceptancePayload,
///     AtRestCipherCompositionRefusal, accept_at_rest_cipher_forms,
/// };
/// use at_rest_cipher_port::declaration::{
///     AT_REST_AES_256_KEY_BYTES, AtRestCanonicalDeclarationParams, AtRestCipherDeclaration,
///     AtRestCipherIdentifier, AtRestCipherOperation, AtRestCipherPlanParams,
///     AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor, AtRestComputedOutputForms,
///     AtRestContextFormDescriptor, AtRestCustodyPurpose, AtRestInputSlotForms,
///     AtRestKeyBindingMode, AtRestPlaintextFormDescriptor, AtRestSealInputSlots,
///     DeviceCustodyRole,
/// };
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
///
/// // Arrange
/// let declaration = AtRestCipherDeclaration::canonical_for_member(
///     AtRestCanonicalDeclarationParams {
///         identifier: AtRestCipherIdentifier::Aes256Gcm,
///     },
/// );
/// let plaintext_form = AtRestPlaintextFormDescriptor::SecretBuffer {
///     secret_form: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: AT_REST_AES_256_KEY_BYTES,
///     },
/// };
/// let params = AtRestCipherAcceptanceParams {
///     declaration,
///     plan_params: AtRestCipherPlanParams {
///         operation: AtRestCipherOperation::Seal,
///         purpose: AtRestCustodyPurpose::HolderKeyring,
///         suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///         key_binding_mode: AtRestKeyBindingMode::HolderManagedSlot,
///         device_role: Some(DeviceCustodyRole::Root),
///     },
/// };
/// let payload = AtRestCipherAcceptancePayload {
///     input_slot_forms: AtRestInputSlotForms::Seal(AtRestSealInputSlots {
///         plaintext_form,
///         context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///         pairwise_session_key_form: None,
///     }),
/// };
///
/// // Act
/// let computed = accept_at_rest_cipher_forms(&AtRestCipherAcceptanceDeps, params, payload)?;
///
/// // Assert
/// assert_eq!(
///     computed,
///     AtRestComputedOutputForms::SealedCiphertext {
///         ciphertext_form: AtRestCiphertextFormDescriptor::HolderKeyringBlob {
///             suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
///             context_form: AtRestContextFormDescriptor::HolderKeyringRootEvm,
///             plaintext_form,
///         },
///     }
/// );
/// Ok::<(), AtRestCipherCompositionRefusal>(())
/// ```
pub fn accept_at_rest_cipher_forms(
    deps: &AtRestCipherAcceptanceDeps,
    params: AtRestCipherAcceptanceParams,
    payload: AtRestCipherAcceptancePayload,
) -> AtRestCipherAcceptanceReturn {
    let _ = deps;
    let validated_plan = params
        .plan_params
        .validate()
        .map_err(AtRestCipherCompositionRefusal::Declaration)?;

    let slot_operation = payload.input_slot_forms.operation();
    if validated_plan.operation != slot_operation {
        return Err(AtRestCipherCompositionRefusal::OperationSlotMismatch {
            plan_operation: validated_plan.operation,
            slot_operation,
        });
    }

    let context_form = payload.input_slot_forms.context_form();
    if context_form.purpose() != validated_plan.purpose {
        return Err(AtRestCipherCompositionRefusal::ContextPurposeMismatch {
            plan_purpose: validated_plan.purpose,
            context_form,
        });
    }

    if context_form.device_role() != validated_plan.device_role {
        return Err(AtRestCipherCompositionRefusal::ContextDeviceRoleMismatch {
            plan_device_role: validated_plan.device_role,
            context_form,
        });
    }

    if !params.declaration.admits_context_form(context_form) {
        return Err(AtRestCipherCompositionRefusal::UnacceptedContextForm {
            member: params.declaration.member_identifier(),
            context_form,
        });
    }

    let plaintext_form = match payload.input_slot_forms {
        AtRestInputSlotForms::Seal(slots) => {
            let _ = validated_plan
                .key_binding_mode
                .validate_session_key_form(slots.pairwise_session_key_form)
                .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            slots
                .plaintext_form
                .validate_for_context_form(slots.context_form)
                .map_err(AtRestCipherCompositionRefusal::Declaration)?
        }
        AtRestInputSlotForms::Open(slots) => {
            let _ = validated_plan
                .key_binding_mode
                .validate_session_key_form(slots.pairwise_session_key_form)
                .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            let validated_ciphertext = slots
                .ciphertext_form
                .validate()
                .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            if validated_ciphertext.context_form() != slots.context_form {
                return Err(AtRestCipherCompositionRefusal::CiphertextContextMismatch {
                    ciphertext_context_form: validated_ciphertext.context_form(),
                    context_slot_form: slots.context_form,
                });
            }
            validated_ciphertext.plaintext_form()
        }
        AtRestInputSlotForms::Erase(slots) => {
            let validated_ciphertext = slots
                .ciphertext_form
                .validate()
                .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            if validated_ciphertext.context_form() != slots.context_form {
                return Err(AtRestCipherCompositionRefusal::CiphertextContextMismatch {
                    ciphertext_context_form: validated_ciphertext.context_form(),
                    context_slot_form: slots.context_form,
                });
            }
            validated_ciphertext.plaintext_form()
        }
    };

    if !params
        .declaration
        .admits_plaintext_target_kind(plaintext_form.target_kind())
    {
        return Err(AtRestCipherCompositionRefusal::UnacceptedPlaintextTarget {
            member: params.declaration.member_identifier(),
            target_kind: plaintext_form.target_kind(),
        });
    }

    let bounds = plaintext_form
        .declared_plaintext_byte_bounds()
        .map_err(AtRestCipherCompositionRefusal::Declaration)?;
    let declared_max_bytes = params.declaration.max_plaintext_bytes();
    if bounds.max_bytes > declared_max_bytes {
        return Err(
            AtRestCipherCompositionRefusal::PlaintextExceedsDeclaredCeiling {
                declared_max_bytes,
                form_max_bytes: bounds.max_bytes,
                plaintext_form,
            },
        );
    }

    match payload.input_slot_forms {
        AtRestInputSlotForms::Seal(slots) => {
            let ciphertext_form = AtRestCiphertextFormDescriptor::resolve(
                validated_plan.suite,
                slots.context_form,
                plaintext_form,
            )
            .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            Ok(AtRestComputedOutputForms::SealedCiphertext { ciphertext_form })
        }
        AtRestInputSlotForms::Open(_) => {
            Ok(AtRestComputedOutputForms::OpenedPlaintext { plaintext_form })
        }
        AtRestInputSlotForms::Erase(slots) => {
            if !slots
                .erasure_reason
                .is_admitted_for_purpose(validated_plan.purpose)
            {
                return Err(AtRestCipherCompositionRefusal::IncompatibleErasureReason {
                    purpose: validated_plan.purpose,
                    erasure_reason: slots.erasure_reason,
                });
            }
            let erasure_receipt_form = AtRestErasureReceiptFormDescriptor::resolve(
                validated_plan.suite,
                slots.context_form,
            )
            .validate()
            .map_err(AtRestCipherCompositionRefusal::Declaration)?;
            Ok(AtRestComputedOutputForms::ErasureConfirmed {
                erasure_receipt_form,
            })
        }
    }
}

impl Display for AtRestCipherCompositionRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Declaration(error) => AtRestCipherDeclarationError::fmt(error, f),
            Self::OperationSlotMismatch {
                plan_operation,
                slot_operation,
            } => write!(
                f,
                "at-rest cipher operation slot mismatch (plan operation {}, input slot operation {})",
                plan_operation.name(),
                slot_operation.name()
            ),
            Self::ContextPurposeMismatch {
                plan_purpose,
                context_form,
            } => write!(
                f,
                "at-rest context form {} purpose {} disagrees with plan purpose {}",
                context_form.name(),
                context_form.purpose().name(),
                plan_purpose.name()
            ),
            Self::ContextDeviceRoleMismatch {
                plan_device_role,
                context_form,
            } => {
                let context_role = match context_form.device_role() {
                    Some(role) => role.name(),
                    None => "none",
                };
                let plan_role = match plan_device_role {
                    Some(role) => role.name(),
                    None => "none",
                };
                write!(
                    f,
                    "at-rest context form {} device role {context_role} disagrees with plan device role {plan_role}",
                    context_form.name()
                )
            }
            Self::UnacceptedContextForm {
                member,
                context_form,
            } => write!(
                f,
                "at-rest cipher member {} does not accept context form {}",
                member.name(),
                context_form.name()
            ),
            Self::CiphertextContextMismatch {
                ciphertext_context_form,
                context_slot_form,
            } => write!(
                f,
                "at-rest ciphertext context form {} disagrees with stage context slot form {}",
                ciphertext_context_form.name(),
                context_slot_form.name()
            ),
            Self::UnacceptedPlaintextTarget {
                member,
                target_kind,
            } => write!(
                f,
                "at-rest cipher member {} does not accept plaintext target kind {}",
                member.name(),
                target_kind.name()
            ),
            Self::PlaintextExceedsDeclaredCeiling {
                declared_max_bytes,
                form_max_bytes,
                plaintext_form,
            } => write!(
                f,
                "at-rest plaintext target {} declared maximum {form_max_bytes}B exceeds member ceiling {declared_max_bytes}B",
                plaintext_form.target_kind().name()
            ),
            Self::IncompatibleErasureReason {
                purpose,
                erasure_reason,
            } => write!(
                f,
                "at-rest erasure reason {} is not admitted for custody purpose {}",
                erasure_reason.name(),
                purpose.name()
            ),
        }
    }
}

impl Error for AtRestCipherCompositionRefusal {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::OperationSlotMismatch { .. }
            | Self::ContextPurposeMismatch { .. }
            | Self::ContextDeviceRoleMismatch { .. }
            | Self::UnacceptedContextForm { .. }
            | Self::CiphertextContextMismatch { .. }
            | Self::UnacceptedPlaintextTarget { .. }
            | Self::PlaintextExceedsDeclaredCeiling { .. }
            | Self::IncompatibleErasureReason { .. } => None,
        }
    }
}
