//! Unit tests for validated per-object seeding entries/policies and network contract bindings in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, build_principal_id,
};
use seed_host_port::declaration::{ObjectSeedingDirective, SeedHostHoldingKind};

use crate::declaration::{
    ChainNetworkProfileIdentifier, SettingIdentifier, SettingValueDomainKind,
};
use crate::error::{SettingsConstraintViolationKind, SettingsLocalRefusalCause};

use super::test::expected_setting_local_error;

use super::{
    DefaultPerObjectSeedingPolicyParamsOverrides, MAX_PER_OBJECT_SEEDING_OVERRIDES,
    SingleNetworkContractBindingParamsOverrides, ValidatedNetworkContractBinding,
    ValidatedNetworkContractBindingConstructorParamsOverrides, ValidatedNetworkContractBindings,
    ValidatedNetworkContractBindingsConstructorParamsOverrides, ValidatedObjectSeedingEntry,
    ValidatedObjectSeedingEntryConstructorParamsOverrides,
    ValidatedObjectSeedingEntrySpecParamsOverrides, ValidatedObjectSeedingSpec,
    ValidatedPerObjectSeedingPolicy, ValidatedPerObjectSeedingPolicyConstructorParamsOverrides,
    build_default_per_object_seeding_policy_params, build_single_network_contract_binding_params,
    build_validated_network_contract_binding,
    build_validated_network_contract_binding_constructor_params,
    build_validated_network_contract_bindings_constructor_params,
    build_validated_object_seeding_entry_constructor_params,
    build_validated_object_seeding_entry_spec_params, build_validated_per_object_seeding_policy,
    build_validated_per_object_seeding_policy_constructor_params,
};

/// Covers: ST-03@v2, XA-01, BRANCH-OBJECT-SEEDING-OBLIGATED-DO-NOT-SEED-REFUSED, BRANCH-OBJECT-SEEDING-ENTRY-VALID, BRANCH-PER-OBJECT-SEEDING-POLICY-INVALID, BRANCH-PER-OBJECT-SEEDING-POLICY-VALID
/// Contract: ValidatedObjectSeedingEntry refuses (Obligated, DoNotSeed) and admits valid pairs; ValidatedPerObjectSeedingPolicy refuses zeroed roots and > 1024 overrides while admitting bounded non-zero overrides.
/// Arrange: (Obligated, DoNotSeed), valid entries, zeroed root override map, 1025-entry map, and valid policy.
/// Act: invoke try_new and infallible constructors on both types.
/// Assert: exact ObligatedHoldingProtectionViolation and OutOfBounds refusals; valid entries and policies preserve accessors.
#[test]
fn object_seeding_entry_and_policy_enforce_obligated_protection_and_bounds() {
    // Arrange
    let refused = ValidatedObjectSeedingEntry::try_new(
        build_validated_object_seeding_entry_constructor_params(
            ValidatedObjectSeedingEntryConstructorParamsOverrides {
                holding_kind: Some(SeedHostHoldingKind::Obligated),
                directive: Some(ObjectSeedingDirective::DoNotSeed),
            },
        ),
    );
    let voluntary_skip = ValidatedObjectSeedingEntry::from_validated(
        build_validated_object_seeding_entry_spec_params(
            ValidatedObjectSeedingEntrySpecParamsOverrides {
                spec: Some(ValidatedObjectSeedingSpec::Voluntary {
                    directive: ObjectSeedingDirective::DoNotSeed,
                }),
            },
        ),
    );
    let mut zero_root_map = BTreeMap::new();
    zero_root_map.insert([0_u8; BYTES64_IDENTIFIER_BYTES], voluntary_skip);
    let mut over_max_map = BTreeMap::new();
    for idx in 1_u32
        ..=u32::try_from(MAX_PER_OBJECT_SEEDING_OVERRIDES.saturating_add(1)).expect("1025 fits u32")
    {
        let mut key = [0_u8; BYTES64_IDENTIFIER_BYTES];
        key[..4].copy_from_slice(&idx.to_be_bytes());
        over_max_map.insert(key, voluntary_skip);
    }

    // Act
    let zero_err = ValidatedPerObjectSeedingPolicy::try_new(
        build_validated_per_object_seeding_policy_constructor_params(
            ValidatedPerObjectSeedingPolicyConstructorParamsOverrides {
                default_directive: Some(ObjectSeedingDirective::Seed),
                overrides: Some(zero_root_map),
            },
        ),
    );
    let over_err = ValidatedPerObjectSeedingPolicy::try_new(
        build_validated_per_object_seeding_policy_constructor_params(
            ValidatedPerObjectSeedingPolicyConstructorParamsOverrides {
                default_directive: Some(ObjectSeedingDirective::Seed),
                overrides: Some(over_max_map),
            },
        ),
    );
    let default_policy = ValidatedPerObjectSeedingPolicy::from_default_directive(
        build_default_per_object_seeding_policy_params(
            DefaultPerObjectSeedingPolicyParamsOverrides {
                default_directive: Some(ObjectSeedingDirective::DoNotSeed),
            },
        ),
    );
    let valid_policy = build_validated_per_object_seeding_policy(
        ValidatedPerObjectSeedingPolicyConstructorParamsOverrides::default(),
    );

    // Assert
    assert_eq!(
        refused,
        Err(expected_setting_local_error(
            SettingIdentifier::PerObjectSeedingPolicy,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::PerObjectSeedingPolicy,
                violation: SettingsConstraintViolationKind::ObligatedHoldingProtectionViolation,
                expected_domain: Some(SettingValueDomainKind::ObjectSeedingDirective),
                bound_field: None,
            },
        ))
    );
    assert_eq!(
        voluntary_skip.holding_kind(),
        SeedHostHoldingKind::Voluntary
    );
    assert_eq!(
        voluntary_skip.directive(),
        ObjectSeedingDirective::DoNotSeed
    );
    for err in [zero_err, over_err] {
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::PerObjectSeedingPolicy,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::PerObjectSeedingPolicy,
                    violation: SettingsConstraintViolationKind::OutOfBounds,
                    expected_domain: Some(SettingValueDomainKind::ObjectSeedingDirective),
                    bound_field: None,
                },
            ))
        );
    }
    assert_eq!(
        default_policy.default_directive(),
        ObjectSeedingDirective::DoNotSeed
    );
    assert!(default_policy.overrides().is_empty());
    assert_eq!(valid_policy.overrides().len(), 1);
} // object_seeding_entry_and_policy_enforce_obligated_protection_and_bounds

/// Covers: ST-03@v2, BRANCH-NETWORK-CONTRACT-BINDING-INVALID, BRANCH-NETWORK-CONTRACT-BINDING-VALID
/// Contract: ValidatedNetworkContractBinding refuses mismatched principal forms, equal contracts, Base B_freeze roots, and zero ChainPq B_freeze roots; ValidatedNetworkContractBindings refuses empty maps and key mismatches while admitting valid bindings.
/// Arrange: mismatched-form principal, equal registry/entitlement principals, Base with B_freeze root, ChainPq with zero B_freeze root, empty/mismatched binding maps, and valid Base and ChainPq bindings.
/// Act: invoke try_new and from_single on both types.
/// Assert: every invalid case returns IncompatibleCompositionPolicy; valid bindings expose expected accessors.
#[test]
fn network_contract_bindings_enforce_principal_form_distinctness_and_freeze_roots() {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x99_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let evm_same = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let invalid_bindings = [
        build_validated_network_contract_binding_constructor_params(
            ValidatedNetworkContractBindingConstructorParamsOverrides {
                network_profile: Some(ChainNetworkProfileIdentifier::BaseMainnet),
                registry_contract: Some(pq_principal),
                entitlement_contract: None,
                b_freeze_snapshot_root: Some(None),
            },
        ),
        build_validated_network_contract_binding_constructor_params(
            ValidatedNetworkContractBindingConstructorParamsOverrides {
                network_profile: Some(ChainNetworkProfileIdentifier::BaseMainnet),
                registry_contract: Some(evm_same.clone()),
                entitlement_contract: Some(evm_same),
                b_freeze_snapshot_root: Some(None),
            },
        ),
        build_validated_network_contract_binding_constructor_params(
            ValidatedNetworkContractBindingConstructorParamsOverrides {
                network_profile: Some(ChainNetworkProfileIdentifier::BaseMainnet),
                registry_contract: None,
                entitlement_contract: None,
                b_freeze_snapshot_root: Some(Some([0x11_u8; BYTES64_IDENTIFIER_BYTES])),
            },
        ),
        build_validated_network_contract_binding_constructor_params(
            ValidatedNetworkContractBindingConstructorParamsOverrides {
                network_profile: Some(ChainNetworkProfileIdentifier::ChainPqMainnet),
                registry_contract: None,
                entitlement_contract: None,
                b_freeze_snapshot_root: Some(Some([0_u8; BYTES64_IDENTIFIER_BYTES])),
            },
        ),
    ];
    let valid_base = build_validated_network_contract_binding(
        ValidatedNetworkContractBindingConstructorParamsOverrides::default(),
    );
    let valid_pq = build_validated_network_contract_binding(
        ValidatedNetworkContractBindingConstructorParamsOverrides {
            network_profile: Some(ChainNetworkProfileIdentifier::ChainPqMainnet),
            registry_contract: None,
            entitlement_contract: None,
            b_freeze_snapshot_root: Some(Some([0x88_u8; BYTES64_IDENTIFIER_BYTES])),
        },
    );
    let mut mismatched_key_map = BTreeMap::new();
    mismatched_key_map.insert(
        ChainNetworkProfileIdentifier::BaseSepolia,
        valid_base.clone(),
    );

    // Act & Assert
    for params in invalid_bindings {
        let err = ValidatedNetworkContractBinding::try_new(params);
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
                    violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                    expected_domain: Some(SettingValueDomainKind::NetworkContractBindings),
                    bound_field: None,
                },
            ))
        );
    }
    for bad_map in [BTreeMap::new(), mismatched_key_map] {
        let err = ValidatedNetworkContractBindings::try_new(
            build_validated_network_contract_bindings_constructor_params(
                ValidatedNetworkContractBindingsConstructorParamsOverrides {
                    bindings: Some(bad_map),
                },
            ),
        );
        assert_eq!(
            err,
            Err(expected_setting_local_error(
                SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
                SettingsLocalRefusalCause::ConstraintViolation {
                    setting: SettingIdentifier::NetworkContractAddressesAndFreezeRoots,
                    violation: SettingsConstraintViolationKind::IncompatibleCompositionPolicy,
                    expected_domain: Some(SettingValueDomainKind::NetworkContractBindings),
                    bound_field: None,
                },
            ))
        );
    }
    let single = ValidatedNetworkContractBindings::from_single(
        build_single_network_contract_binding_params(SingleNetworkContractBindingParamsOverrides {
            binding: Some(valid_pq.clone()),
        }),
    );
    assert_eq!(
        single.get(ChainNetworkProfileIdentifier::ChainPqMainnet),
        Some(&valid_pq)
    );
    assert_eq!(
        valid_pq.b_freeze_snapshot_root(),
        Some(&[0x88_u8; BYTES64_IDENTIFIER_BYTES])
    );
    assert_eq!(valid_base.b_freeze_snapshot_root(), None);
} // network_contract_bindings_enforce_principal_form_distinctness_and_freeze_roots
