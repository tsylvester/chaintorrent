//! Multi-sample seeded `proptest` strategies for [`RelatedLifecycleInputPair`] and [`LifecycleOutcomeProduct`] in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, INITIAL_FENCING_TOKEN_VALUE,
};
use proptest::prelude::{BoxedStrategy, Strategy, any};

use super::interface::{
    LifecycleAuthorizationKind, LifecycleLockStatus, LifecycleRestartPolicy,
    LifecycleServiceRegistrationState, LifecycleServiceRuntimeState,
};
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleOutcomeFormDescriptor,
};
use super::interface_products::{
    LifecycleAuthorizationView, LifecycleCommandProductReceiptParams, LifecycleLockOutcomeView,
    LifecycleOutcomeProduct, LifecycleOutcomeProductConstructorParams, LifecycleOutcomeView,
    LifecycleServiceOutcomeView, SingleUseLifecycleAuthorizationConstructorParams,
    SingleUseLifecycleAuthorizationProduct,
};
use super::mock_outcomes::RelatedLifecycleInputPair;
use super::mock_proptest::{
    all_outcome_forms, arb_binary_commitment, arb_compatibility_suite_id, arb_confirmation_nonce,
    arb_fencing_token, arb_lifecycle_command_product, arb_lifecycle_unit_name, arb_principal_id,
    arb_timestamp_millis,
};

/// Multi-sample seeded `proptest` builder emitting matching [`RelatedLifecycleInputPair`] values satisfying `MatchingPrincipalUnitAndFencingFloor`.
pub fn arb_related_lifecycle_input_pair() -> BoxedStrategy<RelatedLifecycleInputPair> {
    (
        arb_lifecycle_command_product(),
        proptest::sample::select(LifecycleAuthorizationKind::ALL.to_vec()),
        arb_confirmation_nonce(),
        arb_timestamp_millis(),
        any::<bool>(),
    )
        .prop_map(
            |(
                command,
                authorization_kind,
                confirmation_nonce,
                issued_at_unix_millis,
                lower_floor,
            )| {
                let cmd_form = command.form_descriptor();
                let cmd_view = command
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: cmd_form,
                    })
                    .expect("generated command must decode");
                let cmd_token = cmd_view.fencing_token();
                let min_seq = if lower_floor && cmd_token.sequence() > INITIAL_FENCING_TOKEN_VALUE {
                    cmd_token.sequence() - 1
                } else {
                    cmd_token.sequence()
                };
                let minimum_fencing_token =
                    FencingToken::try_new(FencingTokenConstructorParams { sequence: min_seq })
                        .expect("valid minimum fencing token");
                let auth_form = LifecycleAuthorizationFormDescriptor {
                    authorization_kind,
                    privilege_scope: cmd_form.privilege_scope(),
                    lock_scope: cmd_form.lock_scope(),
                    principal_id_form: cmd_form.principal_id_form(),
                };
                let authorization = SingleUseLifecycleAuthorizationProduct::try_new(
                    SingleUseLifecycleAuthorizationConstructorParams {
                        form_descriptor: auth_form,
                        view: LifecycleAuthorizationView {
                            authorization_kind,
                            privilege_scope: cmd_form.privilege_scope(),
                            lock_scope: cmd_form.lock_scope(),
                            owner_principal: cmd_view.owner_principal().clone(),
                            service_unit_id: cmd_view.service_unit_id().clone(),
                            confirmation_nonce,
                            minimum_fencing_token,
                            issued_at_unix_millis,
                        },
                    },
                )
                .expect("related single-use authorization must encode");
                RelatedLifecycleInputPair {
                    command,
                    authorization,
                }
            },
        )
        .boxed()
}

/// Multi-sample seeded `proptest` form builder emitting valid [`LifecycleOutcomeProduct`] values for `form`.
pub fn arb_lifecycle_outcome_product_for_form(
    form: LifecycleOutcomeFormDescriptor,
) -> BoxedStrategy<LifecycleOutcomeProduct> {
    match form {
        LifecycleOutcomeFormDescriptor::LockOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            provisional,
        } => (
            arb_principal_id(principal_id_form),
            arb_lifecycle_unit_name(),
            proptest::sample::select(LifecycleLockStatus::ALL.to_vec()),
            arb_fencing_token(),
            arb_timestamp_millis(),
        )
            .prop_map(
                move |(
                    owner_principal,
                    service_unit_id,
                    lock_status,
                    fencing_token,
                    observed_at_unix_millis,
                )| {
                    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
                        form_descriptor: form,
                        view: LifecycleOutcomeView::LockOutcome(LifecycleLockOutcomeView {
                            host_platform,
                            privilege_scope,
                            lock_scope,
                            provisional,
                            owner_principal,
                            service_unit_id,
                            lock_status,
                            fencing_token,
                            observed_at_unix_millis,
                        }),
                    })
                    .expect("valid LockOutcome encoding must succeed")
                },
            )
            .boxed(),
        LifecycleOutcomeFormDescriptor::ServiceOutcome {
            host_platform,
            privilege_scope,
            lock_scope,
            principal_id_form,
            suite_id_form,
            binary_root_codec,
            provisional,
        } => (
            arb_principal_id(principal_id_form),
            arb_lifecycle_unit_name(),
            arb_compatibility_suite_id(suite_id_form),
            proptest::sample::select(LifecycleServiceRegistrationState::ALL.to_vec()),
            proptest::sample::select(LifecycleServiceRuntimeState::ALL.to_vec()),
            proptest::sample::select(LifecycleRestartPolicy::ALL.to_vec()),
            arb_binary_commitment(binary_root_codec),
            arb_fencing_token(),
            arb_timestamp_millis(),
        )
            .prop_map(
                move |(
                    owner_principal,
                    service_unit_id,
                    compatibility_suite_id,
                    registration_state,
                    runtime_state,
                    restart_policy,
                    binary_commitment,
                    fencing_token,
                    observed_at_unix_millis,
                )| {
                    let active_binary_commitment =
                        if registration_state == LifecycleServiceRegistrationState::NotInstalled {
                            None
                        } else {
                            Some(binary_commitment)
                        };
                    LifecycleOutcomeProduct::try_new(LifecycleOutcomeProductConstructorParams {
                        form_descriptor: form,
                        view: LifecycleOutcomeView::ServiceOutcome(LifecycleServiceOutcomeView {
                            host_platform,
                            privilege_scope,
                            lock_scope,
                            provisional,
                            owner_principal,
                            service_unit_id,
                            compatibility_suite_id,
                            binary_root_codec,
                            registration_state,
                            runtime_state,
                            restart_policy,
                            active_binary_commitment,
                            fencing_token,
                            observed_at_unix_millis,
                        }),
                    })
                    .expect("valid ServiceOutcome encoding must succeed")
                },
            )
            .boxed(),
    }
}

/// Multi-sample seeded `proptest` form builder spanning all closed [`LifecycleOutcomeFormDescriptor`] variants.
pub fn arb_lifecycle_outcome_product() -> BoxedStrategy<LifecycleOutcomeProduct> {
    proptest::sample::select(all_outcome_forms())
        .prop_flat_map(arb_lifecycle_outcome_product_for_form)
        .boxed()
}
