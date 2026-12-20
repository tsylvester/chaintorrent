//! Reusable `test-support` deterministic sample member error and owned-object `Overrides` and `build_*` builders for [`super`].

#![allow(clippy::expect_used)]

use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::credential_forms::IssuanceSecretProduct;
use protocol_products::envelope_and_pop_forms::EnvelopeSecretKeyProduct;

use crate::declaration::{CustodyIdentifier, CustodyOperationKind};

use super::interface::{
    CustodyCause, CustodyDisposition, CustodyError, CustodyErrorConstructorParams,
    CustodyErrorInfallibleParams, CustodyErrorParts, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyUnconsumedInputParts, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsConstructorParams, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet, OpaqueMemberError, PreCustodyDisposition,
};

const DEFAULT_SAMPLE_MEMBER_GENERATION: u64 = 1_u64;

/// Deterministic typed sample member error used to prove [`CustodyCause::MemberSource`] boxing and reference downcasting across unit, producer, consumer, and port contract tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleCustodyMemberError {
    /// Failed custody capability reported by the sample adapter member.
    pub capability: CustodyFailedCapability,
    /// Deterministic generation counter distinguishing sample error instances.
    pub generation: u64,
}

impl Display for SampleCustodyMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "sample custody member error (capability={}, generation={})",
            self.capability.name(),
            self.generation
        )
    }
}

impl std::error::Error for SampleCustodyMemberError {}

/// Optional field overrides for [`build_sample_custody_member_error`] and [`build_opaque_custody_member_error`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SampleCustodyMemberErrorOverrides {
    /// Optional replacement [`CustodyFailedCapability`].
    pub capability: Option<CustodyFailedCapability>,
    /// Optional replacement `generation`.
    pub generation: Option<u64>,
}

/// Builds a deterministic [`SampleCustodyMemberError`] with documented defaults and field overrides.
#[must_use]
pub fn build_sample_custody_member_error(
    overrides: SampleCustodyMemberErrorOverrides,
) -> SampleCustodyMemberError {
    SampleCustodyMemberError {
        capability: overrides
            .capability
            .unwrap_or(CustodyFailedCapability::WrappingKeyAndUserPresence),
        generation: overrides
            .generation
            .unwrap_or(DEFAULT_SAMPLE_MEMBER_GENERATION),
    }
}

/// Builds a uniquely owned [`OpaqueMemberError`] boxing [`build_sample_custody_member_error`].
#[must_use]
pub fn build_opaque_custody_member_error(
    overrides: SampleCustodyMemberErrorOverrides,
) -> OpaqueMemberError {
    Box::new(build_sample_custody_member_error(overrides))
}

/// Optional field overrides for [`build_custody_unconsumed_inputs_constructor_params`] and [`build_custody_unconsumed_inputs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyUnconsumedInputsConstructorParamsOverrides {
    /// Optional replacement [`SecretWrapper`] vector.
    pub secrets: Option<Vec<SecretWrapper>>,
    /// Optional replacement [`EnvelopeSecretKeyProduct`] vector.
    pub recipient_envelope_secrets: Option<Vec<EnvelopeSecretKeyProduct>>,
    /// Optional replacement `Option<IssuanceSecretProduct>` (`Some(None)` clears, `Some(Some(v))` populates).
    pub erased_rz_issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement [`SingleUseWrapper`] vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
}

/// Alias for [`CustodyUnconsumedInputsConstructorParamsOverrides`].
pub type CustodyUnconsumedInputsOverrides = CustodyUnconsumedInputsConstructorParamsOverrides;

/// Builds valid [`CustodyUnconsumedInputsConstructorParams`] (empty by default unless overridden).
#[must_use]
pub fn build_custody_unconsumed_inputs_constructor_params(
    overrides: CustodyUnconsumedInputsConstructorParamsOverrides,
) -> CustodyUnconsumedInputsConstructorParams {
    CustodyUnconsumedInputsConstructorParams {
        secrets: overrides.secrets.unwrap_or_default(),
        recipient_envelope_secrets: overrides.recipient_envelope_secrets.unwrap_or_default(),
        erased_rz_issuance_secret: overrides.erased_rz_issuance_secret.unwrap_or(None),
        single_use_wrappers: overrides.single_use_wrappers.unwrap_or_default(),
    }
}

/// Builds a validated [`CustodyUnconsumedInputs`] via [`CustodyUnconsumedInputs::try_new`].
#[must_use]
pub fn build_custody_unconsumed_inputs(
    overrides: CustodyUnconsumedInputsOverrides,
) -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::try_new(build_custody_unconsumed_inputs_constructor_params(
        overrides,
    ))
    .expect("built CustodyUnconsumedInputsConstructorParams satisfy wrapper count ceilings")
}

/// Optional field overrides for [`build_custody_unconsumed_inputs_infallible_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyUnconsumedInputsInfallibleParamsOverrides {
    /// Optional replacement [`CustodyUnconsumedSlotSet`].
    pub slots: Option<CustodyUnconsumedSlotSet>,
}

/// Builds valid [`CustodyUnconsumedInputsInfallibleParams`] defaulting to [`CustodyUnconsumedSlotSet::Empty`].
#[must_use]
pub fn build_custody_unconsumed_inputs_infallible_params(
    overrides: CustodyUnconsumedInputsInfallibleParamsOverrides,
) -> CustodyUnconsumedInputsInfallibleParams {
    CustodyUnconsumedInputsInfallibleParams {
        slots: overrides.slots.unwrap_or(CustodyUnconsumedSlotSet::Empty),
    }
}

/// Optional field overrides for [`build_custody_unconsumed_input_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyUnconsumedInputPartsOverrides {
    /// Optional replacement [`SecretWrapper`] vector.
    pub secrets: Option<Vec<SecretWrapper>>,
    /// Optional replacement [`EnvelopeSecretKeyProduct`] vector.
    pub recipient_envelope_secrets: Option<Vec<EnvelopeSecretKeyProduct>>,
    /// Optional replacement `Option<IssuanceSecretProduct>`.
    pub erased_rz_issuance_secret: Option<Option<IssuanceSecretProduct>>,
    /// Optional replacement [`SingleUseWrapper`] vector.
    pub single_use_wrappers: Option<Vec<SingleUseWrapper>>,
}

/// Builds valid [`CustodyUnconsumedInputParts`] (empty by default unless overridden).
#[must_use]
pub fn build_custody_unconsumed_input_parts(
    overrides: CustodyUnconsumedInputPartsOverrides,
) -> CustodyUnconsumedInputParts {
    CustodyUnconsumedInputParts {
        secrets: overrides.secrets.unwrap_or_default(),
        recipient_envelope_secrets: overrides.recipient_envelope_secrets.unwrap_or_default(),
        erased_rz_issuance_secret: overrides.erased_rz_issuance_secret.unwrap_or(None),
        single_use_wrappers: overrides.single_use_wrappers.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_custody_error_constructor_params`] and [`build_custody_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyErrorConstructorParamsOverrides {
    /// Optional replacement [`CustodyDisposition`].
    pub disposition: Option<CustodyDisposition>,
    /// Optional replacement `Option<CustodyIdentifier>`.
    pub member_identifier: Option<Option<CustodyIdentifier>>,
    /// Optional replacement `Option<CustodyOperationKind>`.
    pub operation_kind: Option<Option<CustodyOperationKind>>,
    /// Optional replacement [`CustodyCause`].
    pub cause: Option<CustodyCause>,
    /// Optional replacement [`CustodyUnconsumedInputs`].
    pub unconsumed_inputs: Option<CustodyUnconsumedInputs>,
}

/// Alias for [`CustodyErrorConstructorParamsOverrides`].
pub type CustodyErrorOverrides = CustodyErrorConstructorParamsOverrides;

/// Builds valid [`CustodyErrorConstructorParams`] defaulting to a pre-effect [`SampleCustodyMemberError`] with empty unconsumed inputs.
#[must_use]
pub fn build_custody_error_constructor_params(
    overrides: CustodyErrorConstructorParamsOverrides,
) -> CustodyErrorConstructorParams {
    CustodyErrorConstructorParams {
        disposition: overrides
            .disposition
            .unwrap_or(CustodyDisposition::PreEffectFailure),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(CustodyIdentifier::Keyring)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: overrides
            .cause
            .unwrap_or_else(|| CustodyCause::MemberSource {
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(
                    SampleCustodyMemberErrorOverrides::default(),
                ),
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides::default())
        }),
    }
}

/// Builds a validated [`CustodyError`] via [`CustodyError::try_new`].
#[must_use]
pub fn build_custody_error(overrides: CustodyErrorOverrides) -> CustodyError {
    CustodyError::try_new(build_custody_error_constructor_params(overrides))
        .expect("built CustodyErrorConstructorParams satisfy disposition and replay invariants")
}

/// Optional field overrides for [`build_custody_error_infallible_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyErrorInfallibleParamsOverrides {
    /// Optional replacement `Option<CustodyIdentifier>`.
    pub member_identifier: Option<Option<CustodyIdentifier>>,
    /// Optional replacement `Option<CustodyOperationKind>`.
    pub operation_kind: Option<Option<CustodyOperationKind>>,
    /// Optional replacement [`CustodyErrorSpec`].
    pub spec: Option<CustodyErrorSpec>,
}

/// Builds valid [`CustodyErrorInfallibleParams`] defaulting to `PreCustodyMemberSource`.
#[must_use]
pub fn build_custody_error_infallible_params(
    overrides: CustodyErrorInfallibleParamsOverrides,
) -> CustodyErrorInfallibleParams {
    CustodyErrorInfallibleParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(CustodyIdentifier::Keyring)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(CustodyOperationKind::ProvisionRootAuthority)),
        spec: overrides
            .spec
            .unwrap_or_else(|| CustodyErrorSpec::PreCustodyMemberSource {
                disposition: PreCustodyDisposition::PreEffectFailure,
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(
                    SampleCustodyMemberErrorOverrides::default(),
                ),
                unconsumed_inputs: build_custody_unconsumed_inputs(
                    CustodyUnconsumedInputsOverrides::default(),
                ),
            }),
    }
}

/// Optional field overrides for [`build_custody_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyErrorPartsOverrides {
    /// Optional replacement [`CustodyDisposition`].
    pub disposition: Option<CustodyDisposition>,
    /// Optional replacement `Option<CustodyIdentifier>`.
    pub member_identifier: Option<Option<CustodyIdentifier>>,
    /// Optional replacement `Option<CustodyOperationKind>`.
    pub operation_kind: Option<Option<CustodyOperationKind>>,
    /// Optional replacement [`CustodyCause`].
    pub cause: Option<CustodyCause>,
    /// Optional replacement [`CustodyUnconsumedInputs`].
    pub unconsumed_inputs: Option<CustodyUnconsumedInputs>,
}

/// Builds valid [`CustodyErrorParts`] aligned with [`build_custody_error_constructor_params`].
#[must_use]
pub fn build_custody_error_parts(overrides: CustodyErrorPartsOverrides) -> CustodyErrorParts {
    CustodyErrorParts {
        disposition: overrides
            .disposition
            .unwrap_or(CustodyDisposition::PreEffectFailure),
        member_identifier: overrides
            .member_identifier
            .unwrap_or(Some(CustodyIdentifier::Keyring)),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(Some(CustodyOperationKind::ProvisionRootAuthority)),
        cause: overrides
            .cause
            .unwrap_or_else(|| CustodyCause::MemberSource {
                failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
                recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
                source: build_opaque_custody_member_error(
                    SampleCustodyMemberErrorOverrides::default(),
                ),
            }),
        unconsumed_inputs: overrides.unconsumed_inputs.unwrap_or_else(|| {
            build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides::default())
        }),
    }
}
