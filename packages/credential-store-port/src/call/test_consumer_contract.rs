//! Unit tests for `run_credential_store_consumer_contract` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::declaration::{
    CredentialStoreDeclarationConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreOperationKind, WrappingKeyWidthClass, build_credential_store_declaration,
    build_wrapping_key_slot_id,
};
use crate::error::CredentialStoreDisposition;
use protocol_products::deployment_identity::build_principal_id;

use super::test_support_port::{TestKeystoreFault, TestKeystorePort, block_on_future};
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreConsumerContractCheck,
    CredentialStoreConsumerContractError, CredentialStoreConsumerContractParamsOverrides,
    CredentialStoreConsumerContractPayloadOverrides, CredentialStoreMemberHandle,
    MAX_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT, PreSeededActiveSlotsMap,
    build_credential_store_call_deps, build_credential_store_consumer_contract_params,
    build_credential_store_consumer_contract_payload, run_credential_store_consumer_contract,
};

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-INVALID-PARAMS-OR-MISSING-SEED-SLOT
/// Contract: run_credential_store_consumer_contract refuses out-of-bounds sample counts and un-seeded read-only LoadWrappingKey fixture gaps before executing any consumer case.
/// Arrange: sample counts 0 and 65 on a cohesive declaration, plus a read-only LoadWrappingKey declaration with an empty pre_seeded_active_slots map.
/// Act: invoke run_credential_store_consumer_contract for all three invalid configurations.
/// Assert: returns exact SampleCountOutOfBounds and MissingPreSeededActiveSlotForReadOnlyLoad errors with zero port invocations.
#[test]
fn consumer_contract_refuses_out_of_bounds_sample_count_and_missing_read_only_seed_slot() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let port = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::None,
    ));
    let handle: CredentialStoreMemberHandle = port.clone();
    let deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), handle)]),
        CredentialStoreCallDepsOverrides {},
    );
    let read_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        });

    // Act
    let zero_res = block_on_future(run_credential_store_consumer_contract(
        &deps,
        build_credential_store_consumer_contract_params(
            CredentialStoreConsumerContractParamsOverrides {
                declaration: Some(decl.clone()),
                sample_count_per_form: Some(0),
            },
        ),
        build_credential_store_consumer_contract_payload(Default::default()),
    ));
    let over_max_res = block_on_future(run_credential_store_consumer_contract(
        &deps,
        build_credential_store_consumer_contract_params(
            CredentialStoreConsumerContractParamsOverrides {
                declaration: Some(decl),
                sample_count_per_form: Some(MAX_CONTRACT_SAMPLE_COUNT.saturating_add(1)),
            },
        ),
        build_credential_store_consumer_contract_payload(Default::default()),
    ));
    let missing_seed_res = block_on_future(run_credential_store_consumer_contract(
        &deps,
        build_credential_store_consumer_contract_params(
            CredentialStoreConsumerContractParamsOverrides {
                declaration: Some(read_only_decl),
                sample_count_per_form: Some(1),
            },
        ),
        build_credential_store_consumer_contract_payload(
            CredentialStoreConsumerContractPayloadOverrides {
                deterministic_seed: None,
                pre_seeded_active_slots: Some(PreSeededActiveSlotsMap::new()),
            },
        ),
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(
            CredentialStoreConsumerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 0,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            }
        )
    );
    assert_eq!(
        over_max_res,
        Err(
            CredentialStoreConsumerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 65,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            }
        )
    );
    assert_eq!(
        missing_seed_res,
        Err(
            CredentialStoreConsumerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier: CredentialStoreIdentifier::WindowsDpapi,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
            }
        )
    );
    assert!(port.observed_lease_authorities().is_empty());
} // consumer_contract_refuses_out_of_bounds_sample_count_and_missing_read_only_seed_slot

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_credential_store_consumer_contract halts with the exact CredentialStoreConsumerContractError when a faulty member accepts malformed principals, returns a non-ValueRefusal disposition, or fails to recover unconsumed SingleUseWrapper custody.
/// Arrange: three faulty ports configured with AcceptUnauthorizedOrMalformedPrincipal, WrongDispositionOnPrincipalRefusal, and DropUnconsumedSingleUseOnPrincipalRefusal.
/// Act: invoke run_credential_store_consumer_contract against each faulty port.
/// Assert: the three runs return UnexpectedCallSuccess, UnexpectedErrorDisposition, and UnconsumedSingleUseInputNotRecovered under MalformedAndMismatchedPrincipalRefused.
#[test]
fn consumer_contract_detects_silent_acceptance_wrong_disposition_and_lost_single_use_key() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let params = build_credential_store_consumer_contract_params(
        CredentialStoreConsumerContractParamsOverrides {
            declaration: Some(decl.clone()),
            sample_count_per_form: Some(1),
        },
    );
    let payload = build_credential_store_consumer_contract_payload(Default::default());

    let accept_port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::AcceptUnauthorizedOrMalformedPrincipal,
    ));
    let wrong_disp_port: CredentialStoreMemberHandle =
        Arc::new(TestKeystorePort::from_declaration(
            &decl,
            TestKeystoreFault::WrongDispositionOnPrincipalRefusal,
        ));
    let drop_key_port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::DropUnconsumedSingleUseOnPrincipalRefusal,
    ));
    let accept_deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), accept_port)]),
        CredentialStoreCallDepsOverrides {},
    );
    let wrong_disp_deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), wrong_disp_port)]),
        CredentialStoreCallDepsOverrides {},
    );
    let drop_key_deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), drop_key_port)]),
        CredentialStoreCallDepsOverrides {},
    );

    // Act
    let accept_res = block_on_future(run_credential_store_consumer_contract(
        &accept_deps,
        params.clone(),
        payload.clone(),
    ));
    let wrong_disp_res = block_on_future(run_credential_store_consumer_contract(
        &wrong_disp_deps,
        params.clone(),
        payload.clone(),
    ));
    let drop_key_res = block_on_future(run_credential_store_consumer_contract(
        &drop_key_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        accept_res,
        Err(
            CredentialStoreConsumerContractError::UnexpectedCallSuccess {
                check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
                identifier: decl.identifier(),
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            }
        )
    );
    assert_eq!(
        wrong_disp_res,
        Err(
            CredentialStoreConsumerContractError::UnexpectedErrorDisposition {
                check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                expected_disposition: CredentialStoreDisposition::ValueRefusal,
                actual_disposition: CredentialStoreDisposition::PreEffectFailure,
            }
        )
    );
    assert_eq!(
        drop_key_res,
        Err(
            CredentialStoreConsumerContractError::UnconsumedSingleUseInputNotRecovered {
                check: CredentialStoreConsumerContractCheck::MalformedAndMismatchedPrincipalRefused,
                identifier: decl.identifier(),
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            }
        )
    );
} // consumer_contract_detects_silent_acceptance_wrong_disposition_and_lost_single_use_key

/// Covers: IW-04@v2, CR-07@v2, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_credential_store_consumer_contract verifies accepted Fresh and ResumeByKey cases and all seven refusal probe classes for cohesive single-width/multi-width and read-only LoadWrappingKey declarations.
/// Arrange: (1) a cohesive MacosKeychain declaration accepting Bits256 only (exercising unaccepted Bits512 and ProtocolBytes64 refusal probes), and (2) a read-only LoadWrappingKey declaration with a pre-seeded active slot.
/// Act: invoke run_credential_store_consumer_contract on both conformant ports.
/// Assert: both runs resolve to Ok with positive verified case counts covering accepted and refused probes.
#[test]
fn consumer_contract_succeeds_for_cohesive_and_read_only_declarations()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let cohesive_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            ..Default::default()
        });
    let cohesive_port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &cohesive_decl,
        TestKeystoreFault::None,
    ));
    let cohesive_deps = build_credential_store_call_deps(
        BTreeMap::from([(cohesive_decl.identifier(), cohesive_port)]),
        CredentialStoreCallDepsOverrides {},
    );

    let read_only_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            accepted_wrapping_key_widths: Some(BTreeSet::from([WrappingKeyWidthClass::Bits256])),
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        });
    let read_only_slot = build_wrapping_key_slot_id(Default::default());
    let read_only_port = Arc::new(TestKeystorePort::from_declaration(
        &read_only_decl,
        TestKeystoreFault::None,
    ));
    read_only_port.seed_active_slot(
        build_principal_id(Default::default()),
        read_only_slot,
        WrappingKeyWidthClass::Bits256,
        vec![0x5D_u8; 32],
    );
    let read_only_handle: CredentialStoreMemberHandle = read_only_port;
    let read_only_deps = build_credential_store_call_deps(
        BTreeMap::from([(read_only_decl.identifier(), read_only_handle)]),
        CredentialStoreCallDepsOverrides {},
    );

    // Act
    let cohesive_res = block_on_future(run_credential_store_consumer_contract(
        &cohesive_deps,
        build_credential_store_consumer_contract_params(
            CredentialStoreConsumerContractParamsOverrides {
                declaration: Some(cohesive_decl),
                sample_count_per_form: Some(2),
            },
        ),
        build_credential_store_consumer_contract_payload(Default::default()),
    ))?;
    let read_only_res = block_on_future(run_credential_store_consumer_contract(
        &read_only_deps,
        build_credential_store_consumer_contract_params(
            CredentialStoreConsumerContractParamsOverrides {
                declaration: Some(read_only_decl),
                sample_count_per_form: Some(2),
            },
        ),
        build_credential_store_consumer_contract_payload(
            CredentialStoreConsumerContractPayloadOverrides {
                deterministic_seed: None,
                pre_seeded_active_slots: Some(BTreeMap::from([(
                    WrappingKeyWidthClass::Bits256,
                    read_only_slot,
                )])),
            },
        ),
    ))?;

    // Assert
    assert!(cohesive_res.cases_verified >= 25);
    assert!(read_only_res.cases_verified >= 15);
    Ok(())
} // consumer_contract_succeeds_for_cohesive_and_read_only_declarations
