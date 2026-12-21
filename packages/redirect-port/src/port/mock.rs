//! Reusable `test-support` owned-object `<Type>Overrides` and `build_*` builders for [`super`] invocation, observation, and pre-effect error parameter structs.

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_input_fingerprint,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdView};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    RedirectBackupSnapshot, RedirectBackupSnapshotReceiptView, RedirectInputOverrides,
    RedirectOutputSlotForms, RedirectOutputSlotFormsOverrides, RedirectScopeForm,
    RedirectScopeFormOverrides, RedirectScopedBinding, RedirectStagePlanParams,
    RedirectStagePlanParamsOverrides, RedirectValidatedInputViewOverrides, build_redirect_input,
    build_redirect_output_slot_forms, build_redirect_scope_form, build_redirect_stage_plan_params,
    build_redirect_validated_input_view,
};
use crate::error::RedirectPreEffectDisposition;

use super::interface_port::{
    RedirectObserveParams, RedirectObservePayload, RedirectPortParams,
    RedirectPortPreEffectErrorParams, RedirectValidatedObserveView,
};

const DEFAULT_PRESENCE_NONCE_BYTE_LENGTH: usize = 32;

fn build_default_presence_single_use_wrapper() -> SingleUseWrapper {
    build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: DEFAULT_PRESENCE_NONCE_BYTE_LENGTH,
        }),
        material: None,
    })
}

/// Optional field overrides for [`build_redirect_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectPortParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<RedirectStagePlanParams>,
    /// Optional replacement reclaimed-lease token (`Some(None)` clears explicitly; defaults to `None`).
    pub reclaimed_lease_token: Option<Option<FencingToken>>,
}

/// Builds valid [`RedirectPortParams`] defaulting to a `BackupAndApply` stage plan with `reclaimed_lease_token: None`.
#[must_use]
pub fn build_redirect_port_params(overrides: RedirectPortParamsOverrides) -> RedirectPortParams {
    RedirectPortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides::default())
        }),
        reclaimed_lease_token: overrides.reclaimed_lease_token.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_observe_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RedirectObserveParamsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<RedirectStagePlanParams>,
    /// Optional replacement expected active stage scope form.
    pub expected_active_scope_form: Option<RedirectScopeForm>,
    /// Optional replacement reclaimed lease fencing token.
    pub reclaimed_lease_token: Option<FencingToken>,
}

/// Builds valid [`RedirectObserveParams`] aligned with [`build_redirect_observe_payload`] defaults.
#[must_use]
pub fn build_redirect_observe_params(
    overrides: RedirectObserveParamsOverrides,
) -> RedirectObserveParams {
    RedirectObserveParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_redirect_stage_plan_params(RedirectStagePlanParamsOverrides::default())
        }),
        expected_active_scope_form: overrides
            .expected_active_scope_form
            .unwrap_or_else(|| build_redirect_scope_form(RedirectScopeFormOverrides::default())),
        reclaimed_lease_token: overrides.reclaimed_lease_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_observe_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectObservePayloadOverrides {
    /// Optional replacement execution idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement recorded input fingerprint.
    pub recorded_input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement authorizing control principal product.
    pub authorizing_principal: Option<PrincipalId>,
    /// Optional replacement runtime scoped binding.
    pub scoped_binding: Option<RedirectScopedBinding>,
    /// Optional replacement boxed prior backup snapshot (`Some(None)` clears explicitly; defaults to `None`).
    pub prior_snapshot: Option<Option<Box<RedirectBackupSnapshot>>>,
}

/// Builds a valid [`RedirectObservePayload`] aligned with [`build_redirect_observe_params`] defaults.
#[must_use]
pub fn build_redirect_observe_payload(
    overrides: RedirectObservePayloadOverrides,
) -> RedirectObservePayload {
    let default_input = build_redirect_input(RedirectInputOverrides::default());
    RedirectObservePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        recorded_input_fingerprint: overrides.recorded_input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        authorizing_principal: overrides
            .authorizing_principal
            .unwrap_or(default_input.authorizing_principal),
        scoped_binding: overrides
            .scoped_binding
            .unwrap_or(default_input.scoped_binding),
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_redirect_validated_observe_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedirectValidatedObserveViewOverrides {
    /// Optional replacement authorizing control principal view.
    pub authorizing_principal: Option<PrincipalIdView>,
    /// Optional replacement directory-root commitment (`Some(None)` clears explicitly).
    pub directory_root: Option<Option<MerkleRoot>>,
    /// Optional replacement boxed validated prior backup-snapshot view (`Some(None)` clears explicitly).
    pub prior_snapshot: Option<Option<Box<RedirectBackupSnapshotReceiptView>>>,
    /// Optional replacement expected output slot forms.
    pub expected_output_forms: Option<RedirectOutputSlotForms>,
}

/// Builds a valid [`RedirectValidatedObserveView`] matching the validated output of default [`build_redirect_observe_params`] and [`build_redirect_observe_payload`].
#[must_use]
pub fn build_redirect_validated_observe_view(
    overrides: RedirectValidatedObserveViewOverrides,
) -> RedirectValidatedObserveView {
    let default_input_view =
        build_redirect_validated_input_view(None, RedirectValidatedInputViewOverrides::default());
    RedirectValidatedObserveView {
        authorizing_principal: overrides
            .authorizing_principal
            .unwrap_or(default_input_view.authorizing_principal),
        directory_root: overrides
            .directory_root
            .unwrap_or(default_input_view.directory_root),
        prior_snapshot: overrides.prior_snapshot.unwrap_or(None),
        expected_output_forms: overrides.expected_output_forms.unwrap_or_else(|| {
            build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_redirect_port_pre_effect_error_params`].
#[derive(Debug, Default)]
pub struct RedirectPortPreEffectErrorParamsOverrides {
    /// Optional replacement narrowed pre-effect disposition.
    pub disposition: Option<RedirectPreEffectDisposition>,
    /// Optional replacement unconsumed move-only single-use wrapper (`Some(None)` clears explicitly).
    pub unconsumed_single_use: Option<Option<SingleUseWrapper>>,
}

/// Builds valid move-only [`RedirectPortPreEffectErrorParams`] carrying an unconsumed presence-nonce wrapper by default.
#[must_use]
pub fn build_redirect_port_pre_effect_error_params(
    overrides: RedirectPortPreEffectErrorParamsOverrides,
) -> RedirectPortPreEffectErrorParams {
    RedirectPortPreEffectErrorParams {
        disposition: overrides
            .disposition
            .unwrap_or(RedirectPreEffectDisposition::ValueRefusal),
        unconsumed_single_use: overrides
            .unconsumed_single_use
            .unwrap_or_else(|| Some(build_default_presence_single_use_wrapper())),
    }
}
