//! Unit tests for allowlist witnesses and [`ChainAccessScope`] boundary admissions, refusals, infallible construction, chain narrowing, and least-authority containment checks.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, build_principal_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace,
    ChainPqCaip2ChainIdConstructorParamsOverrides, Eip155Caip2ChainIdConstructorParamsOverrides,
    build_caip2_chain_id, build_chain_pq_caip2_chain_id, build_eip155_caip2_chain_id,
};

use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAccessScope, ChainAccessScopeChainNarrowing, ChainAccessScopeConstructorParamsOverrides,
    ChainAccessScopeOverrides, ChainContractTargetScope, ChainDeclarationError,
    ChainNamespaceTargetScope, ChainOperation, MAX_ALIAS_NAMESPACE_BYTES,
    MAX_SCOPE_ALLOWED_CONTRACTS, MAX_SCOPE_ALLOWED_NAMESPACES, NonArchiveChainOperation,
    ValidatedChainAccessScopeParamsOverrides, ValidatedChainContractBinding,
    ValidatedOperationsAndNamespaces, VerifiedAliasNamespaceAllowlist,
    VerifiedAliasNamespaceAllowlistConstructorParamsOverrides,
    VerifiedAliasNamespaceAllowlistOverrides, VerifiedBaseContractAllowlist,
    VerifiedBaseContractAllowlistConstructorParamsOverrides,
    VerifiedBaseContractAllowlistOverrides, VerifiedChainPqContractAllowlist,
    VerifiedChainPqContractAllowlistConstructorParamsOverrides,
    VerifiedChainPqContractAllowlistOverrides, build_chain_access_scope,
    build_chain_access_scope_constructor_params, build_validated_chain_access_scope_params,
    build_verified_alias_namespace_allowlist,
    build_verified_alias_namespace_allowlist_constructor_params,
    build_verified_base_contract_allowlist,
    build_verified_base_contract_allowlist_constructor_params,
    build_verified_chain_pq_contract_allowlist,
    build_verified_chain_pq_contract_allowlist_constructor_params,
};

/// Covers: LC-01, LC-05, LC04, BRANCH-SCOPE-NAMESPACE-OR-OPERATION-REFUSAL
/// Contract: ChainAccessScope::try_new refuses cross-chain CAIP-2 namespaces, empty allowed_operations sets, and RecoverArchiveEnvelope when !permits_archive_history_reads.
/// Arrange: Base scope params with ChainPq CAIP-2, ChainPq scope params with Eip155 CAIP-2, Base scope params with empty allowed_operations, and Base scope params containing RecoverArchiveEnvelope while permits_archive_history_reads is false.
/// Act: evaluate ChainAccessScope::try_new on each invalid parameter bundle.
/// Assert: both cross-namespace cases return ScopeCaip2NamespaceMismatch, empty operations returns EmptyAllowedOperations, and unpermitted archive recovery returns ArchiveRecoveryDisallowedByScope.
#[test]
fn access_scope_refuses_mismatched_caip2_namespace_empty_operations_and_unpermitted_archive_recovery()
 {
    // Arrange
    let wrong_base_caip2 =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });
    let wrong_pq_caip2 =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::Eip155),
                    chain_id: Some(8_453),
                },
            )),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });
    let empty_ops =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::new()),
            namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });
    let unpermitted_archive =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::from([
                ChainOperation::ReadAssetSupplyAndParameterSets,
                ChainOperation::RecoverArchiveEnvelope,
            ])),
            permits_archive_history_reads: Some(false),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });

    // Act
    let wrong_base_caip2_res = ChainAccessScope::try_new(wrong_base_caip2);
    let wrong_pq_caip2_res = ChainAccessScope::try_new(wrong_pq_caip2);
    let empty_ops_res = ChainAccessScope::try_new(empty_ops);
    let archive_res = ChainAccessScope::try_new(unpermitted_archive);

    // Assert
    assert_eq!(
        wrong_base_caip2_res,
        Err(ChainDeclarationError::ScopeCaip2NamespaceMismatch {
            chain: ChainIdentifier::Base,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        })
    );
    assert_eq!(
        wrong_pq_caip2_res,
        Err(ChainDeclarationError::ScopeCaip2NamespaceMismatch {
            chain: ChainIdentifier::ChainPq,
            actual_namespace: Caip2ChainNamespace::Eip155,
        })
    );
    assert_eq!(
        empty_ops_res,
        Err(ChainDeclarationError::EmptyAllowedOperations)
    );
    assert_eq!(
        archive_res,
        Err(ChainDeclarationError::ArchiveRecoveryDisallowedByScope)
    );
} // access_scope_refuses_mismatched_caip2_namespace_empty_operations_and_unpermitted_archive_recovery

/// Covers: LC-01, LC04, BRANCH-SCOPE-CONTRACT-OR-ALIAS-ALLOWLIST-REFUSAL
/// Contract: VerifiedBaseContractAllowlist, VerifiedChainPqContractAllowlist, VerifiedAliasNamespaceAllowlist, and ChainAccessScope::try_new refuse empty or >32 contract sets, mismatched 20B/64B PrincipalId widths, AllowlistedNamespaces without ReadAssetSupplyAndParameterSets, empty or >64 namespace sets, and empty/>128B/whitespace/non-ASCII namespaces.
/// Arrange: empty and 33-item contract sets, a 64B PrincipalId on Base and 20B PrincipalId on ChainPq, AllowlistedNamespaces without ReadAssetSupplyAndParameterSets, empty and 65-item namespace sets, and invalid namespace strings ("", "bad space", "\x7f", and 129-byte ASCII).
/// Act: evaluate try_new across all three allowlist witnesses and ChainAccessScope.
/// Assert: each invalid input returns its exact whole ChainDeclarationError (including reference-downcast DeploymentIdentityError on wrong PrincipalId width).
#[test]
fn allowlist_witnesses_and_access_scope_refuse_wrong_width_out_of_bounds_and_invalid_alias_namespaces()
 {
    // Arrange
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            ProtocolBytes64PrincipalView {
                bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
            },
        )),
    });
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let too_many_contracts: BTreeSet<_> = (1_u8..=33_u8)
        .map(|b| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                    bytes: [b; EVM_PRINCIPAL_ID_BYTES],
                })),
            })
        })
        .collect();
    let too_many_namespaces: BTreeSet<_> = (0_u8..65_u8).map(|i| format!("ns-{i}")).collect();
    let oversized_ns = "n".repeat(129);

    // Act
    let empty_base_contracts = VerifiedBaseContractAllowlist::try_new(
        build_verified_base_contract_allowlist_constructor_params(
            VerifiedBaseContractAllowlistConstructorParamsOverrides {
                principals: Some(BTreeSet::new()),
            },
        ),
    );
    let over_base_contracts = VerifiedBaseContractAllowlist::try_new(
        build_verified_base_contract_allowlist_constructor_params(
            VerifiedBaseContractAllowlistConstructorParamsOverrides {
                principals: Some(too_many_contracts),
            },
        ),
    );
    let wrong_width_base = VerifiedBaseContractAllowlist::try_new(
        build_verified_base_contract_allowlist_constructor_params(
            VerifiedBaseContractAllowlistConstructorParamsOverrides {
                principals: Some(BTreeSet::from([pq_principal])),
            },
        ),
    );
    let wrong_width_pq = VerifiedChainPqContractAllowlist::try_new(
        build_verified_chain_pq_contract_allowlist_constructor_params(
            VerifiedChainPqContractAllowlistConstructorParamsOverrides {
                principals: Some(BTreeSet::from([evm_principal])),
            },
        ),
    );
    let missing_asset_read = ChainAccessScope::try_new(
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
            namespace_scope: Some(ChainNamespaceTargetScope::AllowlistedNamespaces(
                BTreeSet::from(["crates.io".to_owned()]),
            )),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        }),
    );
    let empty_ns = VerifiedAliasNamespaceAllowlist::try_new(
        build_verified_alias_namespace_allowlist_constructor_params(
            VerifiedAliasNamespaceAllowlistConstructorParamsOverrides {
                namespaces: Some(BTreeSet::new()),
            },
        ),
    );
    let over_ns = VerifiedAliasNamespaceAllowlist::try_new(
        build_verified_alias_namespace_allowlist_constructor_params(
            VerifiedAliasNamespaceAllowlistConstructorParamsOverrides {
                namespaces: Some(too_many_namespaces),
            },
        ),
    );
    let bad_alias_spellings = [("", 0_usize), ("bad space", 9_usize), ("\x7f", 1_usize)];
    let long_ns = ChainAccessScope::try_new(build_chain_access_scope_constructor_params(
        ChainAccessScopeConstructorParamsOverrides {
            namespace_scope: Some(ChainNamespaceTargetScope::AllowlistedNamespaces(
                BTreeSet::from([oversized_ns]),
            )),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        empty_base_contracts,
        Err(ChainDeclarationError::ContractAllowlistCountOutOfBounds {
            actual_count: 0,
            max_count: MAX_SCOPE_ALLOWED_CONTRACTS,
        })
    );
    assert_eq!(
        over_base_contracts,
        Err(ChainDeclarationError::ContractAllowlistCountOutOfBounds {
            actual_count: 33,
            max_count: MAX_SCOPE_ALLOWED_CONTRACTS,
        })
    );
    let expected_base_width_err = DeploymentIdentityError::PrincipalIdFormMismatch {
        expected_form: PrincipalIdFormDescriptor::EvmBytes20,
        actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let actual_base_err = wrong_width_base.expect_err("64B principal on Base must fail");
    assert_eq!(
        actual_base_err,
        ChainDeclarationError::DeploymentIdentity(expected_base_width_err.clone())
    );
    assert_eq!(
        std::error::Error::source(&actual_base_err)
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>()),
        Some(&expected_base_width_err)
    );
    assert_eq!(
        wrong_width_pq,
        Err(ChainDeclarationError::DeploymentIdentity(
            DeploymentIdentityError::PrincipalIdFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            }
        ))
    );
    assert_eq!(
        missing_asset_read,
        Err(ChainDeclarationError::NamespaceAllowlistRequiresAssetReadOperation)
    );
    assert_eq!(
        empty_ns,
        Err(ChainDeclarationError::NamespaceAllowlistCountOutOfBounds {
            actual_count: 0,
            max_count: MAX_SCOPE_ALLOWED_NAMESPACES,
        })
    );
    assert_eq!(
        over_ns,
        Err(ChainDeclarationError::NamespaceAllowlistCountOutOfBounds {
            actual_count: 65,
            max_count: MAX_SCOPE_ALLOWED_NAMESPACES,
        })
    );
    for (spelling, byte_length) in bad_alias_spellings {
        assert_eq!(
            VerifiedAliasNamespaceAllowlist::try_new(
                build_verified_alias_namespace_allowlist_constructor_params(
                    VerifiedAliasNamespaceAllowlistConstructorParamsOverrides {
                        namespaces: Some(BTreeSet::from([spelling.to_owned()])),
                    },
                ),
            ),
            Err(ChainDeclarationError::InvalidAliasNamespaceSpelling { byte_length })
        );
    }
    assert_eq!(
        long_ns,
        Err(ChainDeclarationError::InvalidAliasNamespaceSpelling {
            byte_length: MAX_ALIAS_NAMESPACE_BYTES + 1,
        })
    );
} // allowlist_witnesses_and_access_scope_refuse_wrong_width_out_of_bounds_and_invalid_alias_namespaces

/// Covers: LC-01, LC04, BRANCH-SCOPE-TRY-NEW-INFALLIBLE-AND-NARROWING-VALID
/// Contract: VerifiedBaseContractAllowlist, VerifiedChainPqContractAllowlist, VerifiedAliasNamespaceAllowlist, and ChainAccessScope::try_new admit valid inputs, ChainAccessScope::from_validated constructs Base and ChainPq scopes across all 4 ValidatedOperationsAndNamespaces arms, and into_chain_narrowing round-trips losslessly.
/// Arrange: validated Base and ChainPq contract and alias-namespace allowlists and ValidatedChainAccessScopeParams across Base and ChainPq arms.
/// Act: construct scopes via try_new and from_validated and narrow both via into_chain_narrowing.
/// Assert: getters match declared inputs, allowlist namespaces guarantee ReadAssetSupplyAndParameterSets inclusion and archive-flag parity, and Base/ChainPq narrowing round-trips via as_access_scope and into_access_scope.
#[test]
fn allowlist_witnesses_access_scope_from_validated_and_chain_narrowing_preserve_exact_authority() {
    // Arrange
    let base_allow =
        build_verified_base_contract_allowlist(VerifiedBaseContractAllowlistOverrides::default());
    let pq_allow = build_verified_chain_pq_contract_allowlist(
        VerifiedChainPqContractAllowlistOverrides::default(),
    );
    let ns_allow = build_verified_alias_namespace_allowlist(
        VerifiedAliasNamespaceAllowlistOverrides::default(),
    );
    let base_params =
        build_validated_chain_access_scope_params(ValidatedChainAccessScopeParamsOverrides {
            contract_binding: Some(ValidatedChainContractBinding::Base {
                caip2_chain_id: build_eip155_caip2_chain_id(
                    Eip155Caip2ChainIdConstructorParamsOverrides {
                        chain_id: Some(8_453),
                    },
                ),
                allowlisted_contracts: Some(base_allow.clone()),
            }),
            operations_and_namespaces: Some(
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchiveDisallowed {
                    allowlisted_namespaces: ns_allow.clone(),
                    additional_operations: BTreeSet::from([
                        NonArchiveChainOperation::EvaluateAuthorization,
                    ]),
                },
            ),
        });
    let pq_params =
        build_validated_chain_access_scope_params(ValidatedChainAccessScopeParamsOverrides {
            contract_binding: Some(ValidatedChainContractBinding::ChainPq {
                caip2_chain_id: build_chain_pq_caip2_chain_id(
                    ChainPqCaip2ChainIdConstructorParamsOverrides {
                        chain_id: Some(512_001),
                    },
                ),
                allowlisted_contracts: Some(pq_allow.clone()),
            }),
            operations_and_namespaces: Some(
                ValidatedOperationsAndNamespaces::AllowlistedNamespacesArchivePermitted {
                    allowlisted_namespaces: ns_allow,
                    additional_operations: BTreeSet::from([ChainOperation::RecoverArchiveEnvelope]),
                },
            ),
        });

    let base_try_params =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::Base),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });
    let pq_try_params =
        build_chain_access_scope_constructor_params(ChainAccessScopeConstructorParamsOverrides {
            chain_identifier: Some(ChainIdentifier::ChainPq),
            ..ChainAccessScopeConstructorParamsOverrides::default()
        });
    let no_ns_no_archive_params =
        build_validated_chain_access_scope_params(ValidatedChainAccessScopeParamsOverrides {
            operations_and_namespaces: Some(
                ValidatedOperationsAndNamespaces::NoNamespacesArchiveDisallowed {
                    primary_operation: NonArchiveChainOperation::EvaluateAuthorization,
                    additional_operations: BTreeSet::new(),
                },
            ),
            ..ValidatedChainAccessScopeParamsOverrides::default()
        });
    let no_ns_archive_params =
        build_validated_chain_access_scope_params(ValidatedChainAccessScopeParamsOverrides {
            operations_and_namespaces: Some(
                ValidatedOperationsAndNamespaces::NoNamespacesArchivePermitted {
                    primary_operation: ChainOperation::RecoverArchiveEnvelope,
                    additional_operations: BTreeSet::new(),
                },
            ),
            ..ValidatedChainAccessScopeParamsOverrides::default()
        });

    // Act
    let base_try_scope = ChainAccessScope::try_new(base_try_params).expect("valid Base try_new");
    let pq_try_scope = ChainAccessScope::try_new(pq_try_params).expect("valid ChainPq try_new");
    let no_ns_no_archive = ChainAccessScope::from_validated(no_ns_no_archive_params);
    let no_ns_archive = ChainAccessScope::from_validated(no_ns_archive_params);
    let base_scope = ChainAccessScope::from_validated(base_params);
    let pq_scope = ChainAccessScope::from_validated(pq_params);
    let base_narrowed = base_scope.clone().into_chain_narrowing();
    let pq_narrowed = pq_scope.clone().into_chain_narrowing();

    // Assert
    assert_eq!(base_try_scope.chain_identifier(), ChainIdentifier::Base);
    assert_eq!(pq_try_scope.chain_identifier(), ChainIdentifier::ChainPq);
    assert_eq!(
        no_ns_no_archive.namespace_scope(),
        &ChainNamespaceTargetScope::NoAliasNamespaceReads
    );
    assert!(!no_ns_no_archive.permits_archive_history_reads());
    assert_eq!(
        no_ns_archive.namespace_scope(),
        &ChainNamespaceTargetScope::NoAliasNamespaceReads
    );
    assert!(no_ns_archive.permits_archive_history_reads());
    assert!(no_ns_archive.admits_operation(ChainOperation::RecoverArchiveEnvelope));
    assert_eq!(base_allow.principals().len(), 1);
    assert_eq!(pq_allow.principals().len(), 1);
    assert_eq!(base_scope.chain_identifier(), ChainIdentifier::Base);
    assert!(!base_scope.permits_archive_history_reads());
    assert!(base_scope.admits_operation(ChainOperation::ReadAssetSupplyAndParameterSets));
    assert!(base_scope.admits_operation(ChainOperation::EvaluateAuthorization));
    assert!(!base_scope.admits_operation(ChainOperation::RecoverArchiveEnvelope));
    assert_eq!(pq_scope.chain_identifier(), ChainIdentifier::ChainPq);
    assert!(pq_scope.permits_archive_history_reads());
    assert!(pq_scope.admits_operation(ChainOperation::ReadAssetSupplyAndParameterSets));
    assert!(pq_scope.admits_operation(ChainOperation::RecoverArchiveEnvelope));
    match base_narrowed {
        ChainAccessScopeChainNarrowing::Base(narrow) => {
            assert_eq!(narrow.as_access_scope(), &base_scope);
            assert_eq!(narrow.into_access_scope(), base_scope);
        }
        ChainAccessScopeChainNarrowing::ChainPq(_) => panic!("expected Base narrowing"),
    }
    match pq_narrowed {
        ChainAccessScopeChainNarrowing::ChainPq(narrow) => {
            assert_eq!(narrow.as_access_scope(), &pq_scope);
            assert_eq!(narrow.into_access_scope(), pq_scope);
        }
        ChainAccessScopeChainNarrowing::Base(_) => panic!("expected ChainPq narrowing"),
    }
} // allowlist_witnesses_access_scope_from_validated_and_chain_narrowing_preserve_exact_authority

/// Covers: LC-01, LC04, BRANCH-SCOPE-CONTAINMENT-CHECKS
/// Contract: admits_operation, admits_contract, admits_namespace, and contains_subscope admit exact subsets and refuse any widened operation, archive flag, contract target, alias namespace, or mismatched CAIP-2 chain ID.
/// Arrange: Base registry/adapter/extra contracts, a parent scope with allowlisted contracts {c1, c2} and namespaces {"crates.io", "npmjs.org"}, a registry-defaults scope, and candidate subscopes narrowing or widening each dimension.
/// Act: evaluate admits_operation, admits_contract, admits_namespace, and contains_subscope across positive and widened counterfactuals.
/// Assert: subset child returns true while widened operation, widened archive flag, widened contract, RegistryBoundDefaultsOnly against narrow contract allowlist, widened namespace, and different CAIP-2 chain ID all return false.
#[test]
fn access_scope_evaluates_operation_contract_namespace_and_subscope_containment_without_widening() {
    // Arrange
    let reg = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let adapter = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let c1 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let c2 = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
        })),
    });
    let parent = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::EvaluateAuthorization,
            ChainOperation::ReadAssetSupplyAndParameterSets,
        ])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone(), c2.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::AllowlistedNamespaces(
            BTreeSet::from(["crates.io".to_owned(), "npmjs.org".to_owned()]),
        )),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let valid_child = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let registry_default_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        contract_scope: Some(ChainContractTargetScope::RegistryBoundDefaultsOnly),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let widened_archive = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(true),
        ..Default::default()
    });
    let widened_op_only = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::EvaluateAuthorization,
            ChainOperation::EstimateFeeAndResources,
        ])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let widened_contract_only = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone(), c2.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let no_ns_asset_parent = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::EvaluateAuthorization,
            ChainOperation::ReadAssetSupplyAndParameterSets,
        ])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone(), c2.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let narrow_ns_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        allowed_operations: Some(BTreeSet::from([
            ChainOperation::EvaluateAuthorization,
            ChainOperation::ReadAssetSupplyAndParameterSets,
        ])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone(), c2]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::AllowlistedNamespaces(
            BTreeSet::from(["crates.io".to_owned()]),
        )),
        permits_archive_history_reads: Some(false),
        ..Default::default()
    });
    let diff_caip2_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(1),
            },
        )),
        allowed_operations: Some(BTreeSet::from([ChainOperation::EvaluateAuthorization])),
        contract_scope: Some(ChainContractTargetScope::AllowlistedPrincipals(
            BTreeSet::from([c1.clone()]),
        )),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        permits_archive_history_reads: Some(false),
        ..ChainAccessScopeOverrides::default()
    });

    // Act
    let widened_refusals = [
        ("widened_operation", &valid_child, &widened_op_only),
        ("widened_contract", &valid_child, &widened_contract_only),
        ("reg_default_in_allowlist", &parent, &registry_default_scope),
        (
            "allowlist_in_reg_default",
            &registry_default_scope,
            &valid_child,
        ),
        (
            "ns_widened_from_none",
            &no_ns_asset_parent,
            &narrow_ns_scope,
        ),
        ("ns_widened_superset", &narrow_ns_scope, &parent),
        ("widened_archive", &parent, &widened_archive),
        ("diff_caip2", &parent, &diff_caip2_scope),
    ];

    // Assert
    assert!(parent.admits_operation(ChainOperation::EvaluateAuthorization));
    assert!(!parent.admits_operation(ChainOperation::EstimateFeeAndResources));
    assert!(parent.admits_contract(&c1, &reg, &adapter));
    assert!(!parent.admits_contract(&reg, &reg, &adapter));
    assert!(registry_default_scope.admits_contract(&reg, &reg, &adapter));
    assert!(registry_default_scope.admits_contract(&adapter, &reg, &adapter));
    assert!(!registry_default_scope.admits_contract(&c1, &reg, &adapter));
    assert!(parent.admits_namespace("crates.io"));
    assert!(!parent.admits_namespace("pypi.org"));
    assert!(!valid_child.admits_namespace("crates.io"));
    assert!(parent.contains_subscope(&valid_child));
    assert!(parent.contains_subscope(&narrow_ns_scope));
    for (case_name, outer, candidate) in widened_refusals {
        assert!(
            !outer.contains_subscope(candidate),
            "widened subscope case '{case_name}' must be refused"
        );
    }
} // access_scope_evaluates_operation_contract_namespace_and_subscope_containment_without_widening
