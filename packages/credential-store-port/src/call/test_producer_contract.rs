//! Unit tests for `run_credential_store_producer_contract` in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, build_principal_id,
};

use crate::declaration::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationConstructorParamsOverrides,
    CredentialStoreHolderScopeConstructorParamsOverrides, CredentialStoreIdentifier,
    CredentialStoreOperationKind, CredentialStorePostEffectRefusalCapability,
    WrappingKeyWidthClass, build_credential_store_declaration, build_credential_store_holder_scope,
    build_wrapping_key_slot_id,
};
use crate::error::{
    CredentialStoreUnconsumedInputsOverrides, PreEffectCredentialStoreDisposition,
    PreEffectCredentialStoreRefusalDetail, PreEffectRefusalErrorParamsOverrides,
    build_credential_store_unconsumed_inputs, build_pre_effect_refusal_credential_store_error,
};

use super::test_support_port::{TestKeystoreFault, TestKeystorePort, block_on_future};
use super::{
    CredentialStoreCallDepsOverrides, CredentialStoreMemberHandle, CredentialStoreMemberMap,
    CredentialStoreProducerContractCheck, CredentialStoreProducerContractError,
    CredentialStoreProducerContractParamsOverrides,
    CredentialStoreProducerContractPayloadOverrides, MAX_CONTRACT_SAMPLE_COUNT,
    MIN_CONTRACT_SAMPLE_COUNT, PreSeededActiveSlotsMap, build_credential_store_call_deps,
    build_credential_store_producer_contract_params,
    build_credential_store_producer_contract_payload, run_credential_store_producer_contract,
};

/// Covers: IW-04@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-INVALID-PARAMS-OR-MISSING-SEED-SLOT
/// Contract: run_credential_store_producer_contract refuses sample counts outside 1..=64 with SampleCountOutOfBounds and refuses read-only LoadWrappingKey declarations lacking a pre-seeded active slot for any accepted width with MissingPreSeededActiveSlotForReadOnlyLoad.
/// Arrange: sample counts 0 and 65 on a cohesive declaration, plus a read-only LoadWrappingKey declaration over Bits256 and Bits512 given an empty pre_seeded_active_slots map.
/// Act: invoke run_credential_store_producer_contract for all three invalid configurations.
/// Assert: returns exact SampleCountOutOfBounds and MissingPreSeededActiveSlotForReadOnlyLoad errors before invoking any keystore operation.
#[test]
fn producer_contract_refuses_out_of_bounds_sample_count_and_missing_read_only_seed_slot() {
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
            identifier: Some(CredentialStoreIdentifier::LinuxSecretService),
            supported_operations: Some(BTreeSet::from([
                CredentialStoreOperationKind::LoadWrappingKey,
            ])),
            performs_irreversible_effect: Some(false),
            supported_finality_modes: Some(BTreeSet::new()),
            ..Default::default()
        });

    // Act
    let zero_res = block_on_future(run_credential_store_producer_contract(
        &deps,
        build_credential_store_producer_contract_params(
            CredentialStoreProducerContractParamsOverrides {
                declaration: Some(decl.clone()),
                sample_count_per_form: Some(0),
            },
        ),
        build_credential_store_producer_contract_payload(Default::default()),
    ));
    let over_max_res = block_on_future(run_credential_store_producer_contract(
        &deps,
        build_credential_store_producer_contract_params(
            CredentialStoreProducerContractParamsOverrides {
                declaration: Some(decl),
                sample_count_per_form: Some(MAX_CONTRACT_SAMPLE_COUNT.saturating_add(1)),
            },
        ),
        build_credential_store_producer_contract_payload(Default::default()),
    ));
    let missing_seed_res = block_on_future(run_credential_store_producer_contract(
        &deps,
        build_credential_store_producer_contract_params(
            CredentialStoreProducerContractParamsOverrides {
                declaration: Some(read_only_decl),
                sample_count_per_form: Some(1),
            },
        ),
        build_credential_store_producer_contract_payload(
            CredentialStoreProducerContractPayloadOverrides {
                deterministic_seed: None,
                pre_seeded_active_slots: Some(PreSeededActiveSlotsMap::new()),
            },
        ),
    ));

    // Assert
    assert_eq!(
        zero_res,
        Err(
            CredentialStoreProducerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 0,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            }
        )
    );
    assert_eq!(
        over_max_res,
        Err(
            CredentialStoreProducerContractError::SampleCountOutOfBounds {
                sample_count_per_form: 65,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            }
        )
    );
    assert_eq!(
        missing_seed_res,
        Err(
            CredentialStoreProducerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier: CredentialStoreIdentifier::LinuxSecretService,
                wrapping_key_width: WrappingKeyWidthClass::Bits256,
            }
        )
    );
    assert!(port.observed_lease_authorities().is_empty());
} // producer_contract_refuses_out_of_bounds_sample_count_and_missing_read_only_seed_slot

/// Covers: IW-04@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-VIOLATION
/// Contract: run_credential_store_producer_contract detects call failures and corrupted loaded wrapping-key round-trips, returning the exact whole CredentialStoreProducerContractError.
/// Arrange: (1) empty deps missing the declared member, and (2) a registered member configured with CorruptLoadedWrappingKeyBytes.
/// Act: invoke run_credential_store_producer_contract against both faulty setups.
/// Assert: empty deps equals the whole Call { check: CallExecution, .. } error preserving the first generated SingleUseWrapper, and the corrupt-load member equals ContractViolation { check: LoadedWrappingKeyCustodyAndRoundTrip, operation_kind: LoadWrappingKey, .. }.
#[test]
fn producer_contract_reports_call_failure_and_corrupted_load_round_trip() {
    // Arrange
    let decl = build_credential_store_declaration(Default::default());
    let empty_deps = build_credential_store_call_deps(
        CredentialStoreMemberMap::new(),
        CredentialStoreCallDepsOverrides {},
    );
    let corrupt_port: CredentialStoreMemberHandle = Arc::new(TestKeystorePort::from_declaration(
        &decl,
        TestKeystoreFault::CorruptLoadedWrappingKeyBytes,
    ));
    let corrupt_deps = build_credential_store_call_deps(
        BTreeMap::from([(decl.identifier(), corrupt_port)]),
        CredentialStoreCallDepsOverrides {},
    );
    let params = build_credential_store_producer_contract_params(
        CredentialStoreProducerContractParamsOverrides {
            declaration: Some(decl.clone()),
            sample_count_per_form: Some(1),
        },
    );
    let payload = build_credential_store_producer_contract_payload(Default::default());
    let mut expected_first_key_bytes = vec![0x01_u8; 32];
    expected_first_key_bytes[31] = 0x11_u8;
    let expected_first_su = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor()),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()),
                secret_bytes: Some(expected_first_key_bytes),
            },
        ))),
    });

    // Act
    let missing_member_res = block_on_future(run_credential_store_producer_contract(
        &empty_deps,
        params.clone(),
        payload.clone(),
    ));
    let corrupt_load_res = block_on_future(run_credential_store_producer_contract(
        &corrupt_deps,
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        missing_member_res,
        Err(CredentialStoreProducerContractError::Call {
            check: CredentialStoreProducerContractCheck::CallExecution,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            source: build_pre_effect_refusal_credential_store_error(
                PreEffectRefusalErrorParamsOverrides {
                    disposition: Some(PreEffectCredentialStoreDisposition::PreEffectFailure),
                    operation_kind: Some(CredentialStoreOperationKind::StoreWrappingKey),
                    detail: Some(
                        PreEffectCredentialStoreRefusalDetail::UnselectedIdentifier {
                            identifier: decl.identifier(),
                        }
                    ),
                    unconsumed_inputs: Some(build_credential_store_unconsumed_inputs(
                        CredentialStoreUnconsumedInputsOverrides {
                            single_use_wrapping_key: Some(Some(expected_first_su)),
                            secret_material: Some(None),
                        },
                    )),
                }
            ),
        })
    );
    assert_eq!(
        corrupt_load_res,
        Err(CredentialStoreProducerContractError::ContractViolation {
            check: CredentialStoreProducerContractCheck::LoadedWrappingKeyCustodyAndRoundTrip,
            identifier: decl.identifier(),
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
            wrapping_key_width: WrappingKeyWidthClass::Bits256,
        })
    );
} // producer_contract_reports_call_failure_and_corrupted_load_round_trip

/// Covers: IW-04@v2, CR-07@v2, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_credential_store_producer_contract verifies complete Store/Finalize/Load, Store/Compensate, Rotate/Compensate, and Rotate/Finalize/Retire lifecycles across multi-principal cohesive declarations and read-only pre-seeded LoadWrappingKey declarations.
/// Arrange: (1) a cohesive MacosKeychain declaration covering both EvmBytes20 and ProtocolBytes64 principals and both Bits256 and Bits512 widths, and (2) a narrow read-only LoadWrappingKey WindowsDpapi declaration with pre-seeded active slots.
/// Act: run run_credential_store_producer_contract against conformant stateful ports for both declarations.
/// Assert: both runs resolve to Ok with nonzero verified case counts matching all generated lifecycle invocations.
#[test]
fn producer_contract_succeeds_for_cohesive_and_read_only_declarations()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let evm_principal = build_principal_id(Default::default());
    let proto_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: None,
    });
    let holder_scope =
        build_credential_store_holder_scope(CredentialStoreHolderScopeConstructorParamsOverrides {
            keystore_namespace: None,
            authorized_principals: Some(BTreeSet::from([evm_principal.clone(), proto_principal])),
        });
    let cohesive_decl =
        build_credential_store_declaration(CredentialStoreDeclarationConstructorParamsOverrides {
            holder_scope: Some(holder_scope),
            crash_repetition_policy: Some(
                CredentialStoreCrashRepetitionPolicy::MayRepeatAfterCrash,
            ),
            post_effect_refusal_capability: Some(
                CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect,
            ),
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
            identifier: Some(CredentialStoreIdentifier::WindowsDpapi),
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
        evm_principal,
        read_only_slot,
        WrappingKeyWidthClass::Bits256,
        vec![0x7A_u8; 32],
    );
    let read_only_handle: CredentialStoreMemberHandle = read_only_port;
    let read_only_deps = build_credential_store_call_deps(
        BTreeMap::from([(read_only_decl.identifier(), read_only_handle)]),
        CredentialStoreCallDepsOverrides {},
    );

    // Act
    let cohesive_res = block_on_future(run_credential_store_producer_contract(
        &cohesive_deps,
        build_credential_store_producer_contract_params(
            CredentialStoreProducerContractParamsOverrides {
                declaration: Some(cohesive_decl),
                sample_count_per_form: Some(2),
            },
        ),
        build_credential_store_producer_contract_payload(Default::default()),
    ))?;
    let read_only_res = block_on_future(run_credential_store_producer_contract(
        &read_only_deps,
        build_credential_store_producer_contract_params(
            CredentialStoreProducerContractParamsOverrides {
                declaration: Some(read_only_decl),
                sample_count_per_form: Some(2),
            },
        ),
        build_credential_store_producer_contract_payload(
            CredentialStoreProducerContractPayloadOverrides {
                deterministic_seed: None,
                pre_seeded_active_slots: Some(BTreeMap::from([(
                    WrappingKeyWidthClass::Bits256,
                    read_only_slot,
                )])),
            },
        ),
    ))?;

    // Assert
    assert!(cohesive_res.cases_verified >= 40);
    assert_eq!(read_only_res.cases_verified, 2);
    Ok(())
} // producer_contract_succeeds_for_cohesive_and_read_only_declarations
