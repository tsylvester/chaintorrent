//! Unit tests proving `accept_chain` for `ReadAssetSupplyAndParameterSets`.

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::ClaimVoucherFormDescriptor;
use protocol_products::key_commitment::PqKeyCommitmentFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    BaseServiceCapabilitiesOverrides, ChainAccessScopeOverrides, ChainInputForms,
    ChainMemberDeclarationOverrides, ChainNamespaceTargetScope, ChainOperation, ChainOutputForms,
    ChainServiceCapabilities, ChainStagePlanParamsOverrides,
    ReadAssetSupplyAndParameterSetsInputFormsOverrides, ReadAssetSupplyAndParameterSetsOutputForms,
    build_base_service_capabilities, build_chain_access_scope, build_chain_member_declaration,
    build_chain_stage_plan_params, build_read_asset_supply_and_parameter_sets_input_forms,
};
use crate::ledger_views::ChainIdentifier;

use super::{
    ChainAcceptanceDepsOverrides, ChainAcceptanceParamsOverrides, ChainAcceptancePayloadOverrides,
    ChainAcceptanceSlot, ChainCompositionRefusal, accept_chain, build_chain_acceptance_deps,
    build_chain_acceptance_params, build_chain_acceptance_payload,
};

/// Covers: IC-05, BRANCH-ACCEPT-ASSET-SUPPLY-SCOPE-SUITE-TERMS-OR-VOUCHER-REFUSAL
/// Contract: ReadAssetSupplyAndParameterSets refuses alias lookups under NoAliasNamespaceReads, wrong principal width, non-CtMerkle512_4kV1 or non-Plaintext asset roots, non-InitialMlDsa87Anchor pq_anchor_form, unsupported or unexpected content terms, inadmissible parameter-set capability, and mismatched claim_voucher_form.
/// Arrange: Base and ChainPq ReadAssetSupplyAndParameterSets fixtures exercising each refusal trigger.
/// Act: invoke accept_chain over every failure case.
/// Assert: returns exact AliasNamespaceScopeDenied, PrincipalWidthConflict, InadmissibleMerkleCommitmentForm, InadmissibleKeyOrAnchorCommitmentForm, UnsupportedServiceContentTermsForm, IncompatibleSuiteOrReleaseCapability, and PlanExpectationViolated errors.
#[test]
fn accept_chain_asset_supply_refuses_alias_width_root_anchor_terms_parameter_and_voucher_violations()
 {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let no_alias_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: Some(build_chain_member_declaration(
            ChainMemberDeclarationOverrides {
                access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
                    namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
                    ..ChainAccessScopeOverrides::default()
                })),
                ..ChainMemberDeclarationOverrides::default()
            },
        )),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                required_access_scope: Some(build_chain_access_scope(ChainAccessScopeOverrides {
                    namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
                    ..ChainAccessScopeOverrides::default()
                })),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let base_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: Some(build_chain_member_declaration(
            ChainMemberDeclarationOverrides {
                service_capabilities: Some(ChainServiceCapabilities::Base(
                    build_base_service_capabilities(BaseServiceCapabilitiesOverrides {
                        admitted_content_terms_forms: Some(BTreeSet::from([
                            ContentTermsFormDescriptor::RightsHolder,
                        ])),
                        ..BaseServiceCapabilitiesOverrides::default()
                    }),
                )),
                ..ChainMemberDeclarationOverrides::default()
            },
        )),
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let pq_params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                expected_chain: Some(ChainIdentifier::ChainPq),
                release_compatibility_form: Some(
                    ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                ),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let ciphertext_root = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    // Act
    let bad_alias = accept_chain(
        &deps,
        no_alias_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        uses_alias_lookup: Some(true),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_principal = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_root = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        asset_root_form: Some(ciphertext_root),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_anchor = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        pq_anchor_form: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_terms = accept_chain(
        &deps,
        base_params.clone(),
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        content_terms_form: Some(ContentTermsFormDescriptor::ProjectPackage),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_param_set = accept_chain(
        &deps,
        pq_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        chain_identifier: Some(ChainIdentifier::ChainPq),
                        parameter_set_form: Some(
                            ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
                        ),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );
    let bad_voucher = accept_chain(
        &deps,
        base_params,
        build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
            input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(
                build_read_asset_supply_and_parameter_sets_input_forms(
                    ReadAssetSupplyAndParameterSetsInputFormsOverrides {
                        claim_voucher_form: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                        ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
                    },
                ),
            )),
            ..ChainAcceptancePayloadOverrides::default()
        }),
    );

    // Assert
    assert_eq!(
        bad_alias,
        Err(ChainCompositionRefusal::AliasNamespaceScopeDenied {
            chain: ChainIdentifier::Base,
        })
    );
    assert_eq!(
        bad_principal,
        Err(ChainCompositionRefusal::PrincipalWidthConflict {
            slot: ChainAcceptanceSlot::PrincipalAddress,
            expected_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
    );
    assert_eq!(
        bad_root,
        Err(ChainCompositionRefusal::InadmissibleMerkleCommitmentForm {
            slot: ChainAcceptanceSlot::AssetRootCommitment,
            chain: ChainIdentifier::Base,
            root_form: ciphertext_root,
        })
    );
    assert_eq!(
        bad_anchor,
        Err(
            ChainCompositionRefusal::InadmissibleKeyOrAnchorCommitmentForm {
                slot: ChainAcceptanceSlot::PostQuantumAnchor,
            }
        )
    );
    assert_eq!(
        bad_terms,
        Err(
            ChainCompositionRefusal::UnsupportedServiceContentTermsForm {
                chain: ChainIdentifier::Base,
                content_terms_form: ContentTermsFormDescriptor::ProjectPackage,
            }
        )
    );
    assert_eq!(
        bad_param_set,
        Err(
            ChainCompositionRefusal::IncompatibleSuiteOrReleaseCapability {
                slot: ChainAcceptanceSlot::ParameterSet,
                chain: ChainIdentifier::ChainPq,
                release_form: ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            }
        )
    );
    assert_eq!(
        bad_voucher,
        Err(ChainCompositionRefusal::PlanExpectationViolated {
            slot: ChainAcceptanceSlot::ClaimVoucher,
        })
    );
} // accept_chain_asset_supply_refuses_alias_width_root_anchor_terms_parameter_and_voucher_violations

/// Covers: IC-05, BRANCH-ACCEPT-ASSET-SUPPLY-VALID
/// Contract: ReadAssetSupplyAndParameterSets computes ReadAssetSupplyAndParameterSetsOutputForms inheriting all seven descriptors when alias scope, widths, Plaintext CtMerkle512_4kV1 root, InitialMlDsa87Anchor, terms, capability, and claim voucher hold.
/// Arrange: valid Base ReadAssetSupplyAndParameterSets with alias lookup enabled under allowlisted namespaces.
/// Act: invoke accept_chain.
/// Assert: returns exact ReadAssetSupplyAndParameterSetsOutputForms.
#[test]
fn accept_chain_asset_supply_computes_valid_output_forms() {
    // Arrange
    let deps = build_chain_acceptance_deps(ChainAcceptanceDepsOverrides);
    let params = build_chain_acceptance_params(ChainAcceptanceParamsOverrides {
        declaration: None,
        plan_params: Some(build_chain_stage_plan_params(
            ChainStagePlanParamsOverrides {
                operation: Some(ChainOperation::ReadAssetSupplyAndParameterSets),
                ..ChainStagePlanParamsOverrides::default()
            },
        )),
    });
    let input = build_read_asset_supply_and_parameter_sets_input_forms(
        ReadAssetSupplyAndParameterSetsInputFormsOverrides {
            uses_alias_lookup: Some(true),
            ..ReadAssetSupplyAndParameterSetsInputFormsOverrides::default()
        },
    );
    let payload = build_chain_acceptance_payload(ChainAcceptancePayloadOverrides {
        input_forms: Some(ChainInputForms::ReadAssetSupplyAndParameterSets(input)),
        ..ChainAcceptancePayloadOverrides::default()
    });

    // Act
    let result = accept_chain(&deps, params, payload);

    // Assert
    assert_eq!(
        result,
        Ok(ChainOutputForms::ReadAssetSupplyAndParameterSets(
            ReadAssetSupplyAndParameterSetsOutputForms {
                chain_identifier: ChainIdentifier::Base,
                asset_root_form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                content_terms_form: ContentTermsFormDescriptor::RightsHolder,
                parameter_set_form: ParameterSetFormDescriptor::C12MpCat5Asset,
                claim_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
            }
        ))
    );
} // accept_chain_asset_supply_computes_valid_output_forms
