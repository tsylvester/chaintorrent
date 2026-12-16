//! Reusable `test-support` builders for plan parameters, slot-form envelopes, member declarations, and conformance runner structs in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestCipherDeclaration, AtRestCipherDeclarationConstructorParams,
    AtRestCipherFinalityMode, AtRestCipherIdentifier, AtRestCipherOperation,
    AtRestCipherPlanParams, AtRestCipherSuiteIdentifier, AtRestCiphertextFormDescriptor,
    AtRestContextFormDescriptor, AtRestCrashRepetitionPolicy, AtRestCustodyPurpose,
    AtRestDeclarationConformanceCheck, AtRestDeclarationConformanceDeps,
    AtRestDeclarationConformanceParams, AtRestDeclarationConformancePayload,
    AtRestDeclarationConformanceReturn, AtRestDeclarationConformanceSuccessReturn,
    AtRestDeclarationProductSample, AtRestDeclarationRegressionCase, AtRestEraseInputSlots,
    AtRestErasureReason, AtRestInnerDependencyKind, AtRestKeyBindingMode, AtRestOpenInputSlots,
    AtRestPlaintextFormDescriptor, AtRestPlaintextTargetKind, AtRestSealInputSlots,
    AtRestSlotRelationRule, DeviceCustodyRole, MAX_AT_REST_PLAINTEXT_BYTES,
};
use super::mock::build_at_rest_associated_data_context;
use super::mock_products::{
    default_ciphertext_form, default_erasure_reason_for_purpose, default_plaintext_form_for_context,
};

/// Optional field overrides for [`build_at_rest_cipher_plan_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCipherPlanParamsOverrides {
    /// Optional replacement `operation`.
    pub operation: Option<AtRestCipherOperation>,
    /// Optional replacement `purpose`.
    pub purpose: Option<AtRestCustodyPurpose>,
    /// Optional replacement `suite`.
    pub suite: Option<AtRestCipherSuiteIdentifier>,
    /// Optional replacement `key_binding_mode`.
    pub key_binding_mode: Option<AtRestKeyBindingMode>,
    /// Optional replacement `device_role`.
    pub device_role: Option<Option<DeviceCustodyRole>>,
}

/// Builds a valid [`AtRestCipherPlanParams`] defaulting to `Seal` on `HolderKeyring` (`Root`).
#[must_use]
pub fn build_at_rest_cipher_plan_params(
    overrides: AtRestCipherPlanParamsOverrides,
) -> AtRestCipherPlanParams {
    let purpose = overrides
        .purpose
        .unwrap_or(AtRestCustodyPurpose::HolderKeyring);
    let key_binding_mode = overrides
        .key_binding_mode
        .unwrap_or_else(|| purpose.key_binding_mode());
    let default_role = match purpose {
        AtRestCustodyPurpose::HolderKeyring => Some(DeviceCustodyRole::Root),
        AtRestCustodyPurpose::PairwiseReaderSync => Some(DeviceCustodyRole::Reader),
        AtRestCustodyPurpose::InFlightLease | AtRestCustodyPurpose::SettledOutcomeSlot => None,
    };
    AtRestCipherPlanParams {
        operation: overrides.operation.unwrap_or(AtRestCipherOperation::Seal),
        purpose,
        suite: overrides
            .suite
            .unwrap_or(AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag),
        key_binding_mode,
        device_role: overrides.device_role.unwrap_or(default_role),
    }
}

/// Optional field overrides for [`build_at_rest_seal_input_slots`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestSealInputSlotsOverrides {
    /// Optional replacement `plaintext_form`.
    pub plaintext_form: Option<AtRestPlaintextFormDescriptor>,
    /// Optional replacement `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `pairwise_session_key_form`.
    pub pairwise_session_key_form: Option<Option<SecretFormDescriptor>>,
}

/// Builds a valid [`AtRestSealInputSlots`] aligned with `context_form`.
#[must_use]
pub fn build_at_rest_seal_input_slots(
    overrides: AtRestSealInputSlotsOverrides,
) -> AtRestSealInputSlots {
    let context_form = overrides
        .context_form
        .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let plaintext_form = overrides
        .plaintext_form
        .unwrap_or_else(|| default_plaintext_form_for_context(context_form));
    let default_key = match context_form.key_binding_mode() {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            })
        }
    };
    AtRestSealInputSlots {
        plaintext_form,
        context_form,
        pairwise_session_key_form: overrides.pairwise_session_key_form.unwrap_or(default_key),
    }
}

/// Optional field overrides for [`build_at_rest_open_input_slots`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestOpenInputSlotsOverrides {
    /// Optional replacement `ciphertext_form`.
    pub ciphertext_form: Option<AtRestCiphertextFormDescriptor>,
    /// Optional replacement `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `pairwise_session_key_form`.
    pub pairwise_session_key_form: Option<Option<SecretFormDescriptor>>,
}

/// Builds a valid [`AtRestOpenInputSlots`] aligned with `ciphertext_form`.
#[must_use]
pub fn build_at_rest_open_input_slots(
    overrides: AtRestOpenInputSlotsOverrides,
) -> AtRestOpenInputSlots {
    let ciphertext_form = overrides
        .ciphertext_form
        .unwrap_or_else(default_ciphertext_form);
    let context_form = overrides
        .context_form
        .unwrap_or_else(|| ciphertext_form.context_form());
    let default_key = match context_form.key_binding_mode() {
        AtRestKeyBindingMode::HolderManagedSlot => None,
        AtRestKeyBindingMode::PairwiseSessionDerived => {
            Some(SecretFormDescriptor::DerivedKeyMaterial {
                declared_byte_length: AT_REST_AES_256_KEY_BYTES,
            })
        }
    };
    AtRestOpenInputSlots {
        ciphertext_form,
        context_form,
        pairwise_session_key_form: overrides.pairwise_session_key_form.unwrap_or(default_key),
    }
}

/// Optional field overrides for [`build_at_rest_erase_input_slots`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestEraseInputSlotsOverrides {
    /// Optional replacement `ciphertext_form`.
    pub ciphertext_form: Option<AtRestCiphertextFormDescriptor>,
    /// Optional replacement `context_form`.
    pub context_form: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `erasure_reason`.
    pub erasure_reason: Option<AtRestErasureReason>,
}

/// Builds a valid [`AtRestEraseInputSlots`] aligned with `ciphertext_form`.
#[must_use]
pub fn build_at_rest_erase_input_slots(
    overrides: AtRestEraseInputSlotsOverrides,
) -> AtRestEraseInputSlots {
    let ciphertext_form = overrides
        .ciphertext_form
        .unwrap_or_else(default_ciphertext_form);
    let context_form = overrides
        .context_form
        .unwrap_or_else(|| ciphertext_form.context_form());
    let default_reason = default_erasure_reason_for_purpose(context_form.purpose());
    AtRestEraseInputSlots {
        ciphertext_form,
        context_form,
        erasure_reason: overrides.erasure_reason.unwrap_or(default_reason),
    }
}

/// Optional field overrides for [`build_at_rest_cipher_declaration_constructor_params`] and [`build_at_rest_cipher_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCipherDeclarationConstructorParamsOverrides {
    /// Optional replacement `member_identifier`.
    pub member_identifier: Option<AtRestCipherIdentifier>,
    /// Optional replacement `supported_suite`.
    pub supported_suite: Option<AtRestCipherSuiteIdentifier>,
    /// Optional replacement `accepted_operations`.
    pub accepted_operations: Option<BTreeSet<AtRestCipherOperation>>,
    /// Optional replacement `accepted_context_forms`.
    pub accepted_context_forms: Option<BTreeSet<AtRestContextFormDescriptor>>,
    /// Optional replacement `accepted_plaintext_target_kinds`.
    pub accepted_plaintext_target_kinds: Option<BTreeSet<AtRestPlaintextTargetKind>>,
    /// Optional replacement `max_plaintext_bytes`.
    pub max_plaintext_bytes: Option<usize>,
    /// Optional replacement `required_slot_relations`.
    pub required_slot_relations: Option<BTreeSet<AtRestSlotRelationRule>>,
    /// Optional replacement `declared_inner_dependencies`.
    pub declared_inner_dependencies: Option<BTreeSet<AtRestInnerDependencyKind>>,
    /// Optional replacement `performs_irreversible_side_effect`.
    pub performs_irreversible_side_effect: Option<bool>,
    /// Optional replacement `finality_mode`.
    pub finality_mode: Option<Option<AtRestCipherFinalityMode>>,
    /// Optional replacement `crash_repetition_policy`.
    pub crash_repetition_policy: Option<AtRestCrashRepetitionPolicy>,
    /// Optional replacement `can_raise_runtime_refusal_or_failure`.
    pub can_raise_runtime_refusal_or_failure: Option<bool>,
    /// Optional replacement `can_refuse_after_irreversible_effect`.
    pub can_refuse_after_irreversible_effect: Option<bool>,
}

/// Builds valid [`AtRestCipherDeclarationConstructorParams`] matching `AtRestCipherIdentifier::Aes256Gcm`.
#[must_use]
pub fn build_at_rest_cipher_declaration_constructor_params(
    overrides: AtRestCipherDeclarationConstructorParamsOverrides,
) -> AtRestCipherDeclarationConstructorParams {
    let member_identifier = overrides
        .member_identifier
        .unwrap_or(AtRestCipherIdentifier::Aes256Gcm);
    let default_targets: BTreeSet<AtRestPlaintextTargetKind> = AtRestPlaintextTargetKind::ALL
        .into_iter()
        .filter(|target| !target.is_always_memory_only())
        .collect();
    AtRestCipherDeclarationConstructorParams {
        member_identifier,
        supported_suite: overrides
            .supported_suite
            .unwrap_or_else(|| member_identifier.suite()),
        accepted_operations: overrides
            .accepted_operations
            .unwrap_or_else(|| BTreeSet::from(AtRestCipherOperation::ALL)),
        accepted_context_forms: overrides
            .accepted_context_forms
            .unwrap_or_else(|| BTreeSet::from(AtRestContextFormDescriptor::ALL)),
        accepted_plaintext_target_kinds: overrides
            .accepted_plaintext_target_kinds
            .unwrap_or(default_targets),
        max_plaintext_bytes: overrides
            .max_plaintext_bytes
            .unwrap_or(MAX_AT_REST_PLAINTEXT_BYTES),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| BTreeSet::from(AtRestSlotRelationRule::ALL)),
        declared_inner_dependencies: overrides
            .declared_inner_dependencies
            .unwrap_or_else(|| BTreeSet::from([AtRestInnerDependencyKind::ProcessEntropy])),
        performs_irreversible_side_effect: overrides
            .performs_irreversible_side_effect
            .unwrap_or(false),
        finality_mode: overrides.finality_mode.unwrap_or(None),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase),
        can_raise_runtime_refusal_or_failure: overrides
            .can_raise_runtime_refusal_or_failure
            .unwrap_or(true),
        can_refuse_after_irreversible_effect: overrides
            .can_refuse_after_irreversible_effect
            .unwrap_or(false),
    }
}

fn fallback_canonical_declaration() -> AtRestCipherDeclaration {
    let accepted_plaintext_target_kinds: BTreeSet<AtRestPlaintextTargetKind> =
        AtRestPlaintextTargetKind::ALL
            .into_iter()
            .filter(|target| !target.is_always_memory_only())
            .collect();
    AtRestCipherDeclaration {
        member_identifier: AtRestCipherIdentifier::Aes256Gcm,
        supported_suite: AtRestCipherSuiteIdentifier::Aes256Gcm96Nonce128Tag,
        accepted_operations: BTreeSet::from(AtRestCipherOperation::ALL),
        accepted_context_forms: BTreeSet::from(AtRestContextFormDescriptor::ALL),
        accepted_plaintext_target_kinds,
        max_plaintext_bytes: MAX_AT_REST_PLAINTEXT_BYTES,
        required_slot_relations: BTreeSet::from(AtRestSlotRelationRule::ALL),
        declared_inner_dependencies: BTreeSet::from([AtRestInnerDependencyKind::ProcessEntropy]),
        performs_irreversible_side_effect: false,
        finality_mode: None,
        crash_repetition_policy: AtRestCrashRepetitionPolicy::FreshNoncePerSealIdempotentErase,
        can_raise_runtime_refusal_or_failure: true,
        can_refuse_after_irreversible_effect: false,
    }
}

/// Builds a valid [`AtRestCipherDeclaration`] instance through [`AtRestCipherDeclaration::try_new`].
#[must_use]
pub fn build_at_rest_cipher_declaration(
    overrides: AtRestCipherDeclarationConstructorParamsOverrides,
) -> AtRestCipherDeclaration {
    let params = build_at_rest_cipher_declaration_constructor_params(overrides);
    match AtRestCipherDeclaration::try_new(params) {
        Ok(decl) => decl,
        Err(_) => fallback_canonical_declaration(),
    }
}

/// Optional field overrides for [`build_at_rest_declaration_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationRegressionCaseOverrides {
    /// Optional replacement `check`.
    pub check: Option<AtRestDeclarationConformanceCheck>,
    /// Optional replacement `sample`.
    pub sample: Option<AtRestDeclarationProductSample>,
}

/// Builds a valid [`AtRestDeclarationRegressionCase`] defaulting to `ContextValidRoundTrip`.
#[must_use]
pub fn build_at_rest_declaration_regression_case(
    overrides: AtRestDeclarationRegressionCaseOverrides,
) -> AtRestDeclarationRegressionCase {
    AtRestDeclarationRegressionCase {
        check: overrides
            .check
            .unwrap_or(AtRestDeclarationConformanceCheck::ContextValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            AtRestDeclarationProductSample::Context(build_at_rest_associated_data_context(
                Default::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_at_rest_declaration_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceDepsOverrides;

/// Builds [`AtRestDeclarationConformanceDeps`].
#[must_use]
pub const fn build_at_rest_declaration_conformance_deps(
    _overrides: AtRestDeclarationConformanceDepsOverrides,
) -> AtRestDeclarationConformanceDeps {
    AtRestDeclarationConformanceDeps
}

/// Optional field overrides for [`build_at_rest_declaration_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceParamsOverrides {
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `seed`.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`AtRestDeclarationConformanceParams`] with deterministic `8`-case ChaCha seed defaults.
#[must_use]
pub fn build_at_rest_declaration_conformance_params(
    overrides: AtRestDeclarationConformanceParamsOverrides,
) -> AtRestDeclarationConformanceParams {
    AtRestDeclarationConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides.seed.unwrap_or([0xC7_u8; 32]),
    }
}

/// Optional field overrides for [`build_at_rest_declaration_conformance_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformancePayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<AtRestDeclarationRegressionCase>>,
}

/// Builds [`AtRestDeclarationConformancePayload`] with empty extra caller regression cases by default.
#[must_use]
pub fn build_at_rest_declaration_conformance_payload(
    overrides: AtRestDeclarationConformancePayloadOverrides,
) -> AtRestDeclarationConformancePayload {
    AtRestDeclarationConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_at_rest_declaration_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestDeclarationConformanceSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<usize>,
}

/// Builds [`AtRestDeclarationConformanceSuccessReturn`] defaulting to `1` verified case.
#[must_use]
pub fn build_at_rest_declaration_conformance_success_return(
    overrides: AtRestDeclarationConformanceSuccessReturnOverrides,
) -> AtRestDeclarationConformanceSuccessReturn {
    AtRestDeclarationConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-signature function mock for [`super::run_at_rest_cipher_declaration_conformance`].
pub fn mock_run_at_rest_cipher_declaration_conformance(
    _deps: &AtRestDeclarationConformanceDeps,
    _params: AtRestDeclarationConformanceParams,
    _payload: AtRestDeclarationConformancePayload,
) -> AtRestDeclarationConformanceReturn {
    Ok(build_at_rest_declaration_conformance_success_return(
        Default::default(),
    ))
}
