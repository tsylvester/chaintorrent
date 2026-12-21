//! `test-support` builders and `Overrides` structs for lifecycle outcomes, durable output-slot params, family envelopes, and [`RelatedLifecycleInputPair`] in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, MIN_ISSUED_AT_UNIX_MILLIS,
    SettledOutputSlot, build_fencing_token,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, build_compatibility_suite_id, build_principal_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, build_merkle_root,
    build_merkle_root_product,
};

use super::interface::{
    LifecycleHostPlatform, LifecycleLockScope, LifecycleLockStatus, LifecyclePrivilegeScope,
    LifecycleRestartPolicy, LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use super::interface_forms::{LifecycleOutcomeFormDescriptor, LifecycleUnitName};
use super::interface_products::{
    LifecycleCommandProduct, LifecycleFamilyInput, LifecycleFamilyOutput, LifecycleLockOutcomeView,
    LifecycleOutcomeDecodeFromSlotParams, LifecycleOutcomeProduct,
    LifecycleOutcomeProductConstructorParams, LifecycleOutcomeProductReceiptParams,
    LifecycleOutcomeToSettledSlotParams, LifecycleOutcomeView, LifecycleServiceOutcomeView,
    SingleUseLifecycleAuthorizationProduct,
};
use super::mock::{LifecycleUnitNameConstructorParamsOverrides, build_lifecycle_unit_name};
use super::mock_products::{
    LifecycleCommandProductConstructorParamsOverrides,
    SingleUseLifecycleAuthorizationConstructorParamsOverrides, build_lifecycle_command_product,
    build_single_use_lifecycle_authorization_product,
};

/// Optional field overrides for [`build_lifecycle_lock_outcome_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleLockOutcomeViewOverrides {
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement provisional flag.
    pub provisional: Option<bool>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement canonical lock unit name.
    pub service_unit_id: Option<LifecycleUnitName>,
    /// Optional replacement lock status.
    pub lock_status: Option<LifecycleLockStatus>,
    /// Optional replacement fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`LifecycleLockOutcomeView`].
#[must_use]
pub fn build_lifecycle_lock_outcome_view(
    overrides: LifecycleLockOutcomeViewOverrides,
) -> LifecycleLockOutcomeView {
    LifecycleLockOutcomeView {
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        provisional: overrides.provisional.unwrap_or(false),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
        lock_status: overrides
            .lock_status
            .unwrap_or(LifecycleLockStatus::HeldByCaller),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(MIN_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_lifecycle_service_outcome_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleServiceOutcomeViewOverrides {
    /// Optional replacement host platform.
    pub host_platform: Option<LifecycleHostPlatform>,
    /// Optional replacement privilege scope.
    pub privilege_scope: Option<LifecyclePrivilegeScope>,
    /// Optional replacement lock scope.
    pub lock_scope: Option<LifecycleLockScope>,
    /// Optional replacement provisional flag.
    pub provisional: Option<bool>,
    /// Optional replacement holder principal.
    pub owner_principal: Option<PrincipalId>,
    /// Optional replacement canonical service unit name.
    pub service_unit_id: Option<LifecycleUnitName>,
    /// Optional replacement compatibility suite identifier.
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    /// Optional replacement binary Merkle root codec.
    pub binary_root_codec: Option<MerkleCodecKind>,
    /// Optional replacement registration state.
    pub registration_state: Option<LifecycleServiceRegistrationState>,
    /// Optional replacement runtime state.
    pub runtime_state: Option<LifecycleServiceRuntimeState>,
    /// Optional replacement restart policy.
    pub restart_policy: Option<LifecycleRestartPolicy>,
    /// Optional replacement active binary commitment (`Some(None)` clears it for `NotInstalled`).
    pub active_binary_commitment: Option<Option<MerkleRootProduct>>,
    /// Optional replacement fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`LifecycleServiceOutcomeView`].
#[must_use]
pub fn build_lifecycle_service_outcome_view(
    overrides: LifecycleServiceOutcomeViewOverrides,
) -> LifecycleServiceOutcomeView {
    let binary_root_codec = overrides
        .binary_root_codec
        .unwrap_or(MerkleCodecKind::FieldFrame);
    let registration_state = overrides
        .registration_state
        .unwrap_or(LifecycleServiceRegistrationState::InstalledEnabled);
    let active_binary_commitment = overrides.active_binary_commitment.unwrap_or_else(|| {
        if registration_state == LifecycleServiceRegistrationState::NotInstalled {
            None
        } else {
            Some(build_merkle_root_product(
                MerkleRootProductConstructorParamsOverrides {
                    form: Some(MerkleRootForm::PlaintextPublic {
                        codec_kind: binary_root_codec,
                    }),
                    view: Some(MerkleRootView::PlaintextPublic {
                        root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                            scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                            bytes: Some([0x6B_u8; MERKLE_ROOT_BYTE_LENGTH]),
                        }),
                    }),
                },
            ))
        }
    });
    LifecycleServiceOutcomeView {
        host_platform: overrides
            .host_platform
            .unwrap_or(LifecycleHostPlatform::Linux),
        privilege_scope: overrides
            .privilege_scope
            .unwrap_or(LifecyclePrivilegeScope::UserPersistent),
        lock_scope: overrides
            .lock_scope
            .unwrap_or(LifecycleLockScope::UserPrincipalSingleInstance),
        provisional: overrides.provisional.unwrap_or(false),
        owner_principal: overrides.owner_principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        service_unit_id: overrides.service_unit_id.unwrap_or_else(|| {
            build_lifecycle_unit_name(LifecycleUnitNameConstructorParamsOverrides::default())
        }),
        compatibility_suite_id: overrides.compatibility_suite_id.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        binary_root_codec,
        registration_state,
        runtime_state: overrides
            .runtime_state
            .unwrap_or(LifecycleServiceRuntimeState::Running),
        restart_policy: overrides
            .restart_policy
            .unwrap_or(LifecycleRestartPolicy::OnFailure),
        active_binary_commitment,
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(MIN_ISSUED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_lifecycle_outcome_product_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleOutcomeProductConstructorParamsOverrides {
    /// Optional replacement outcome form descriptor.
    pub form_descriptor: Option<LifecycleOutcomeFormDescriptor>,
    /// Optional replacement outcome view.
    pub view: Option<LifecycleOutcomeView>,
}

/// Builds valid [`LifecycleOutcomeProductConstructorParams`].
#[must_use]
pub fn build_lifecycle_outcome_product_constructor_params(
    overrides: LifecycleOutcomeProductConstructorParamsOverrides,
) -> LifecycleOutcomeProductConstructorParams {
    let view = overrides.view.unwrap_or_else(|| {
        LifecycleOutcomeView::ServiceOutcome(build_lifecycle_service_outcome_view(
            LifecycleServiceOutcomeViewOverrides::default(),
        ))
    });
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or_else(|| view.form_descriptor());
    LifecycleOutcomeProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real validated [`LifecycleOutcomeProduct`].
#[must_use]
pub fn build_lifecycle_outcome_product(
    overrides: LifecycleOutcomeProductConstructorParamsOverrides,
) -> LifecycleOutcomeProduct {
    LifecycleOutcomeProduct::try_new(build_lifecycle_outcome_product_constructor_params(
        overrides,
    ))
    .expect("default lifecycle outcome product constructor params must be valid")
}

/// Optional field overrides for [`build_lifecycle_outcome_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeProductReceiptParamsOverrides {
    /// Optional replacement accepted outcome form descriptor.
    pub accepted_form: Option<LifecycleOutcomeFormDescriptor>,
}

/// Builds valid [`LifecycleOutcomeProductReceiptParams`].
#[must_use]
pub fn build_lifecycle_outcome_product_receipt_params(
    overrides: LifecycleOutcomeProductReceiptParamsOverrides,
) -> LifecycleOutcomeProductReceiptParams {
    LifecycleOutcomeProductReceiptParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_lifecycle_outcome_product(
                LifecycleOutcomeProductConstructorParamsOverrides::default(),
            )
            .form_descriptor()
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_outcome_to_settled_slot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeToSettledSlotParamsOverrides {
    /// Optional replacement slot index (`0` by default).
    pub slot_index: Option<u16>,
}

/// Builds valid [`LifecycleOutcomeToSettledSlotParams`].
#[must_use]
pub fn build_lifecycle_outcome_to_settled_slot_params(
    overrides: LifecycleOutcomeToSettledSlotParamsOverrides,
) -> LifecycleOutcomeToSettledSlotParams {
    LifecycleOutcomeToSettledSlotParams {
        slot_index: overrides.slot_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_lifecycle_outcome_decode_from_slot_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LifecycleOutcomeDecodeFromSlotParamsOverrides {
    /// Optional replacement accepted outcome form descriptor.
    pub accepted_form: Option<LifecycleOutcomeFormDescriptor>,
}

/// Builds valid [`LifecycleOutcomeDecodeFromSlotParams`] handing the borrowed slot ahead of `overrides`.
#[must_use]
pub fn build_lifecycle_outcome_decode_from_slot_params<'a>(
    slot: &'a SettledOutputSlot,
    overrides: LifecycleOutcomeDecodeFromSlotParamsOverrides,
) -> LifecycleOutcomeDecodeFromSlotParams<'a> {
    LifecycleOutcomeDecodeFromSlotParams {
        slot,
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_lifecycle_outcome_product(
                LifecycleOutcomeProductConstructorParamsOverrides::default(),
            )
            .form_descriptor()
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_family_input`].
#[derive(Default)]
pub struct LifecycleFamilyInputOverrides {
    /// Optional replacement command product.
    pub command: Option<LifecycleCommandProduct>,
    /// Optional replacement optional authorization (`Some(None)` sets `None`).
    pub authorization: Option<Option<SingleUseLifecycleAuthorizationProduct>>,
}

/// Builds a valid move-only [`LifecycleFamilyInput`].
#[must_use]
pub fn build_lifecycle_family_input(
    overrides: LifecycleFamilyInputOverrides,
) -> LifecycleFamilyInput {
    LifecycleFamilyInput {
        command: overrides.command.unwrap_or_else(|| {
            build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            )
        }),
        authorization: overrides.authorization.unwrap_or_else(|| {
            Some(build_single_use_lifecycle_authorization_product(
                SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_lifecycle_family_output`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LifecycleFamilyOutputOverrides {
    /// Optional replacement outcome product.
    pub outcome: Option<LifecycleOutcomeProduct>,
}

/// Builds a valid [`LifecycleFamilyOutput`].
#[must_use]
pub fn build_lifecycle_family_output(
    overrides: LifecycleFamilyOutputOverrides,
) -> LifecycleFamilyOutput {
    LifecycleFamilyOutput {
        outcome: overrides.outcome.unwrap_or_else(|| {
            build_lifecycle_outcome_product(
                LifecycleOutcomeProductConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Named cross-slot relational input pair satisfying `MatchingPrincipalUnitAndFencingFloor`.
#[derive(Debug, PartialEq, Eq)]
pub struct RelatedLifecycleInputPair {
    /// Primary lifecycle command boundary product.
    pub command: LifecycleCommandProduct,
    /// Companion move-only single-use lifecycle authorization bound to `command`.
    pub authorization: SingleUseLifecycleAuthorizationProduct,
}

/// Optional field overrides for [`build_related_lifecycle_input_pair`].
#[derive(Default)]
pub struct RelatedLifecycleInputPairOverrides {
    /// Optional replacement command product.
    pub command: Option<LifecycleCommandProduct>,
    /// Optional replacement companion authorization product.
    pub authorization: Option<SingleUseLifecycleAuthorizationProduct>,
}

/// Builds a valid [`RelatedLifecycleInputPair`] satisfying `MatchingPrincipalUnitAndFencingFloor`.
#[must_use]
pub fn build_related_lifecycle_input_pair(
    overrides: RelatedLifecycleInputPairOverrides,
) -> RelatedLifecycleInputPair {
    let command =
        overrides.command.unwrap_or_else(|| {
            build_lifecycle_command_product(
                LifecycleCommandProductConstructorParamsOverrides::default(),
            )
        });
    let authorization = overrides.authorization.unwrap_or_else(|| {
        build_single_use_lifecycle_authorization_product(
            SingleUseLifecycleAuthorizationConstructorParamsOverrides::default(),
        )
    });
    RelatedLifecycleInputPair {
        command,
        authorization,
    }
}
