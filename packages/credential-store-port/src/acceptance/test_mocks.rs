//! Unit tests for acceptance bundle thread safety, deterministic ordering, and `test-support` builders and function mock in [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreInputSlotFormsOverrides, build_credential_store_declaration,
    build_credential_store_input_slot_forms, build_credential_store_output_slot_forms,
};

use super::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceDepsOverrides,
    CredentialStoreAcceptanceFn, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptanceParamsOverrides, CredentialStoreAcceptancePayload,
    CredentialStoreAcceptancePayloadOverrides, CredentialStoreCompositionRefusal,
    accept_credential_store, build_credential_store_acceptance_deps,
    build_credential_store_acceptance_params, build_credential_store_acceptance_payload,
    mock_accept_credential_store,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: IC-05, IW-04, CR-07
/// Contract: acceptance input bundles and CredentialStoreCompositionRefusal are Send + Sync + 'static, and input bundles order deterministically in BTreeSet.
/// Arrange: CredentialStoreAcceptanceDeps, MacosKeychain vs LinuxSecretService params, and EvmBytes20 vs ProtocolBytes64 payloads.
/// Act: check Send + Sync + 'static bounds and insert bundles in reverse order into BTreeSet instances.
/// Assert: deps deduplicates to one element, MacosKeychain precedes LinuxSecretService in params, and EvmBytes20 precedes ProtocolBytes64 in payload.
#[test]
fn acceptance_types_are_send_sync_static_and_input_bundles_order_deterministically() {
    // Arrange
    assert_send_sync_static::<CredentialStoreAcceptanceDeps>();
    assert_send_sync_static::<CredentialStoreAcceptanceParams>();
    assert_send_sync_static::<CredentialStoreAcceptancePayload>();
    assert_send_sync_static::<CredentialStoreCompositionRefusal>();

    let macos_params = build_credential_store_acceptance_params(Default::default());
    let linux_params =
        build_credential_store_acceptance_params(CredentialStoreAcceptanceParamsOverrides {
            declaration: Some(build_credential_store_declaration(
                CredentialStoreDeclarationConstructorParamsOverrides {
                    identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let evm_payload = build_credential_store_acceptance_payload(Default::default());
    let pq_payload =
        build_credential_store_acceptance_payload(CredentialStoreAcceptancePayloadOverrides {
            input_forms: Some(build_credential_store_input_slot_forms(
                CredentialStoreInputSlotFormsOverrides {
                    holder_principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
        });

    // Act
    let deps_set = BTreeSet::from([
        CredentialStoreAcceptanceDeps {},
        build_credential_store_acceptance_deps(CredentialStoreAcceptanceDepsOverrides {}),
    ]);
    let params_ordered: Vec<_> = BTreeSet::from([linux_params.clone(), macos_params.clone()])
        .into_iter()
        .collect();
    let payload_ordered: Vec<_> = BTreeSet::from([pq_payload, evm_payload])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(deps_set.len(), 1);
    assert_eq!(params_ordered, vec![macos_params, linux_params]);
    assert_eq!(payload_ordered, vec![evm_payload, pq_payload]);
} // acceptance_types_are_send_sync_static_and_input_bundles_order_deterministically

/// Covers: IC-05, IW-04, CR-07, BRANCH-ACCEPT-COMPENSABLE-WRITE-ADMITTED
/// Contract: test-support builders compose mutually admitted defaults with saga_wiring_present: true and admits_crash_repetition: true, and both accept_credential_store and mock_accept_credential_store conform to CredentialStoreAcceptanceFn.
/// Arrange: default deps, params, and payload from build_credential_store_acceptance_* plus function pointers typed as CredentialStoreAcceptanceFn.
/// Act: invoke both accept_credential_store and mock_accept_credential_store through CredentialStoreAcceptanceFn.
/// Assert: default params carry saga_wiring_present == true and admits_crash_repetition == true, and both calls return Ok(build_credential_store_output_slot_forms(Default::default())).
#[test]
fn test_support_builders_and_function_mock_compose_mutually_admitted_defaults() {
    // Arrange
    let deps = build_credential_store_acceptance_deps(Default::default());
    let params = build_credential_store_acceptance_params(Default::default());
    let payload = build_credential_store_acceptance_payload(Default::default());
    let real_fn: CredentialStoreAcceptanceFn = accept_credential_store;
    let mock_fn: CredentialStoreAcceptanceFn = mock_accept_credential_store;
    let expected_output = build_credential_store_output_slot_forms(Default::default());

    // Act
    let real_result = real_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params.clone(), payload);

    // Assert
    assert!(params.plan_params.saga_wiring_present());
    assert!(params.plan_params.admits_crash_repetition());
    assert_eq!(real_result, Ok(expected_output));
    assert_eq!(mock_result, Ok(expected_output));
} // test_support_builders_and_function_mock_compose_mutually_admitted_defaults
