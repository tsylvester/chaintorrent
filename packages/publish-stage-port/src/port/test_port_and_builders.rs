//! Unit tests for form-descriptor-only secret-free `Debug`, `Send + Sync + 'static` thread safety, constant-time test-only `PartialEq`/`Eq`, and all `16` owned-object `test-support` builders in [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedSettlementOutcomeConstructorParamsOverrides,
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_fencing_token,
    build_observed_settlement_outcome, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitReceiptOverrides, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_receipt,
    build_single_use_wrapper,
};
use protocol_products::compatibility_suite::HashCardAdvisoryBacklinkView;
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use crate::declaration::{
    CatalogPricingTier, DependencyClosureMode, PublishStageOperationKind,
    PublishStagePlanParamsOverrides, build_publish_stage_plan_params,
};

use super::interface::{
    DependencyClosureEntry, DependencyClosurePublicationSummary, PublishPricingSpecification,
    PublishStagePortParams, PublishStageSettlementQueryPayload,
};
use super::interface_inputs::{
    AbsentEscrowDependencyTarget, BootstrapDependencyClosureInput,
    DependencyClosureBootstrapTarget, DerivePublisherKeysInput, PresentDependencyTarget,
    PublishDeploymentInput, PublishInvocationEnvelope, PublishStageInput, PublishStagePayload,
    SetDynamicPricingAndMintInput,
};
use super::interface_outputs::{
    BootstrapDependencyClosureOutput, DerivePublisherKeysOutput, DerivedPieceGroupKeyMaterial,
    PublishDeploymentOutput, PublishStageOutput, PublishStageSettlementObservation,
    SetDynamicPricingAndMintOutput,
};
use super::mock::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    BootstrapDependencyClosureOutputOverrides, DependencyClosureEntryOverrides,
    DependencyClosurePublicationSummaryOverrides, DerivePublisherKeysInputOverrides,
    DerivePublisherKeysOutputOverrides, DerivedPieceGroupKeyMaterialOverrides,
    PresentDependencyTargetOverrides, PublishDeploymentInputOverrides,
    PublishDeploymentOutputOverrides, PublishStagePayloadOverrides,
    PublishStagePortParamsOverrides, PublishStageSettlementQueryPayloadOverrides,
    SetDynamicPricingAndMintInputOverrides, SetDynamicPricingAndMintOutputOverrides,
    build_absent_escrow_dependency_target, build_bootstrap_dependency_closure_input,
    build_bootstrap_dependency_closure_output, build_dependency_closure_entry,
    build_dependency_closure_publication_summary, build_derive_publisher_keys_input,
    build_derive_publisher_keys_output, build_derived_piece_group_key_material,
    build_present_dependency_target, build_publish_deployment_input,
    build_publish_deployment_output, build_publish_stage_payload, build_publish_stage_port_params,
    build_publish_stage_settlement_query_payload, build_set_dynamic_pricing_and_mint_input,
    build_set_dynamic_pricing_and_mint_output,
};

const SECRET_SEED_CANARY: &[u8; 32] = b"PUBLISH_STAGE_PORT_CANARY_SEED!!";
const SECRET_SEED_CANARY_TEXT: &str = "PUBLISH_STAGE_PORT_CANARY_SEED!!";
const SECRET_SEED_CANARY_DEC_PREFIX: &str = "80, 85, 66";
const SECRET_SEED_CANARY_HEX_PREFIX: &str = "505542";

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10
/// Contract: every owned port input, output, envelope, payload, and observation type is Send + Sync + 'static and PublishStageInput stays compact via boxed variants.
/// Arrange: enumerate all owned structs and unions exported by the port module.
/// Act: evaluate assert_send_sync_static::<T>() over every owned type and measure std::mem::size_of::<PublishStageInput>().
/// Assert: compilation succeeds proving Send + Sync + 'static across every type and PublishStageInput stack size is at most 24 bytes.
#[test]
fn all_owned_port_types_satisfy_send_sync_static() {
    // Arrange
    const MAX_STAGE_INPUT_BYTES: usize = 24;

    // Act
    assert_send_sync_static::<PublishStagePortParams>();
    assert_send_sync_static::<PublishStageSettlementQueryPayload>();
    assert_send_sync_static::<PublishPricingSpecification>();
    assert_send_sync_static::<DependencyClosureEntry>();
    assert_send_sync_static::<DependencyClosurePublicationSummary>();
    assert_send_sync_static::<DerivePublisherKeysInput>();
    assert_send_sync_static::<DerivedPieceGroupKeyMaterial>();
    assert_send_sync_static::<DerivePublisherKeysOutput>();
    assert_send_sync_static::<PublishDeploymentInput>();
    assert_send_sync_static::<PublishDeploymentOutput>();
    assert_send_sync_static::<PresentDependencyTarget>();
    assert_send_sync_static::<AbsentEscrowDependencyTarget>();
    assert_send_sync_static::<DependencyClosureBootstrapTarget>();
    assert_send_sync_static::<BootstrapDependencyClosureInput>();
    assert_send_sync_static::<BootstrapDependencyClosureOutput>();
    assert_send_sync_static::<SetDynamicPricingAndMintInput>();
    assert_send_sync_static::<SetDynamicPricingAndMintOutput>();
    assert_send_sync_static::<PublishStageInput>();
    assert_send_sync_static::<PublishInvocationEnvelope>();
    assert_send_sync_static::<PublishStagePayload>();
    assert_send_sync_static::<PublishStageOutput>();
    assert_send_sync_static::<PublishStageSettlementObservation>();
    let input_size = std::mem::size_of::<PublishStageInput>();

    // Assert
    assert!(input_size <= MAX_STAGE_INPUT_BYTES);
} // all_owned_port_types_satisfy_send_sync_static

/// Covers: CR-05, PC-01, PC-02, PC-03, LI-01, R10
/// Contract: Debug formatting on move-only secret-bearing and single-use-bearing port types delegates strictly to form descriptors and never leaks raw secret bytes.
/// Arrange: embed a 32-byte ASCII canary secret inside DerivePublisherKeysInput, PublishDeploymentInput, PublishStagePayload, and supplementary SingleUseWrapper, plus a move-only DerivePublisherKeysOutput wrapped in PublishStageSettlementObservation::Settled.
/// Act: format Debug text for each move-only type.
/// Assert: derive_debug and payload_debug mention PublisherDerivationSeed without containing the canary text, decimal byte prefix, or hex prefix, and observation_debug is non-empty and mentions C12MpCat5Asset.
#[test]
fn move_only_port_types_emit_form_descriptor_only_debug_without_leaking_secrets() {
    // Arrange
    let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
        declared_byte_length: SECRET_SEED_CANARY.len(),
    };
    let single_use_canary = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(
            boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor::Unscoped {
                secret_form,
            },
        ),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_SEED_CANARY.to_vec()),
            },
        ))),
    });
    let derive_input = build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
        publisher_derivation_seed: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_SEED_CANARY.to_vec()),
            },
        )),
        supplementary_single_use_entropy: Some(Some(single_use_canary)),
        ..Default::default()
    });
    let publish_input = build_publish_deployment_input(PublishDeploymentInputOverrides {
        publisher_derivation_seed: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_SEED_CANARY.to_vec()),
            },
        )),
        ..Default::default()
    });
    let payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::Fresh(
            PublishStageInput::PublishDeployment(Box::new(publish_input)),
        )),
        ..Default::default()
    });
    let derive_output = build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
        derived_group_keys: Some(vec![build_derived_piece_group_key_material(
            DerivedPieceGroupKeyMaterialOverrides {
                wrap_coins: Some(Some(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                        view: None,
                    },
                ))),
                ..Default::default()
            },
        )]),
        ..Default::default()
    });
    let observation = PublishStageSettlementObservation::Settled(
        PublishStageOutput::DerivePublisherKeys(Box::new(derive_output)),
    );

    // Act
    let derive_debug = format!("{derive_input:?}");
    let payload_debug = format!("{payload:?}");
    let observation_debug = format!("{observation:?}");

    // Assert
    assert!(derive_debug.contains("PublisherDerivationSeed"));
    assert!(!derive_debug.contains(SECRET_SEED_CANARY_TEXT));
    assert!(!derive_debug.contains(SECRET_SEED_CANARY_DEC_PREFIX));
    assert!(!derive_debug.contains(SECRET_SEED_CANARY_HEX_PREFIX));
    assert!(payload_debug.contains("PublisherDerivationSeed"));
    assert!(!payload_debug.contains(SECRET_SEED_CANARY_TEXT));
    assert!(!payload_debug.contains(SECRET_SEED_CANARY_DEC_PREFIX));
    assert!(!payload_debug.contains(SECRET_SEED_CANARY_HEX_PREFIX));
    assert!(!observation_debug.is_empty());
    assert!(observation_debug.contains("C12MpCat5Asset"));
} // move_only_port_types_emit_form_descriptor_only_debug_without_leaking_secrets

/// Covers: CR-05, FF-09, PC-01, PC-02, PC-03, R10
/// Contract: test-only constant-time PartialEq/Eq holds reflexively across identical move-only instances and detects single-field, secret-byte, optional-field, vector-length, and enum-variant differences.
/// Arrange: construct matching pairs and single-difference mutations across move-only input, output, envelope, payload, and observation types.
/// Act: compare equal pairs and mutated pairs via == and !=.
/// Assert: identical instances compare equal and every single-field or variant mutation compares unequal.
#[test]
fn test_only_constant_time_equality_detects_field_and_variant_differences() {
    // Arrange
    let derive_a = build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default());
    let derive_b = build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides::default());
    let derive_diff_seed = build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
        publisher_derivation_seed: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::PublisherDerivationSeed {
                    declared_byte_length: SECRET_SEED_CANARY.len(),
                }),
                secret_bytes: Some(SECRET_SEED_CANARY.to_vec()),
            },
        )),
        ..Default::default()
    });
    let publish_a = build_publish_deployment_input(PublishDeploymentInputOverrides::default());
    let publish_b = build_publish_deployment_input(PublishDeploymentInputOverrides::default());
    let publish_diff_proof = build_publish_deployment_input(PublishDeploymentInputOverrides {
        authority_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
        ..Default::default()
    });
    let escrow_a =
        build_absent_escrow_dependency_target(AbsentEscrowDependencyTargetOverrides::default());
    let escrow_b =
        build_absent_escrow_dependency_target(AbsentEscrowDependencyTargetOverrides::default());
    let escrow_diff_sidecar =
        build_absent_escrow_dependency_target(AbsentEscrowDependencyTargetOverrides {
            escrow_sidecar_entries: Some(Vec::new()),
            ..Default::default()
        });
    let bootstrap_a = build_bootstrap_dependency_closure_input(
        BootstrapDependencyClosureInputOverrides::default(),
    );
    let bootstrap_b = build_bootstrap_dependency_closure_input(
        BootstrapDependencyClosureInputOverrides::default(),
    );
    let bootstrap_diff_parent =
        build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
            parent_deployment_id: Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                        bytes: Some([0xEE; 64]),
                    })),
                },
            )),
            ..Default::default()
        });
    let mint_a =
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides::default());
    let mint_b =
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides::default());
    let mint_diff_price =
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
            pricing: Some(PublishPricingSpecification::ZeroPrice),
            ..Default::default()
        });
    let out_a = build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides::default());
    let out_b = build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides::default());
    let out_diff = build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
        deployment_allocation_receipt: Some(build_single_use_commit_receipt(
            SingleUseCommitReceiptOverrides {
                commit_mode: Some(SingleUseCommitMode::OutputEmission),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let obs_settled = PublishStageSettlementObservation::Settled(
        PublishStageOutput::PublishDeployment(Box::new(build_publish_deployment_output(
            PublishDeploymentOutputOverrides::default(),
        ))),
    );
    let obs_refusal =
        PublishStageSettlementObservation::DefinitiveRefusal(build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ));
    let payload_fresh = build_publish_stage_payload(PublishStagePayloadOverrides::default());
    let payload_resume = build_publish_stage_payload(PublishStagePayloadOverrides {
        envelope: Some(PublishInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let derive_eq = derive_a == derive_b;
    let derive_ne = derive_a != derive_diff_seed;
    let publish_eq = publish_a == publish_b;
    let publish_ne = publish_a != publish_diff_proof;
    let escrow_eq = escrow_a == escrow_b;
    let escrow_ne = escrow_a != escrow_diff_sidecar;
    let bootstrap_eq = bootstrap_a == bootstrap_b;
    let bootstrap_ne = bootstrap_a != bootstrap_diff_parent;
    let mint_eq = mint_a == mint_b;
    let mint_ne = mint_a != mint_diff_price;
    let out_eq = out_a == out_b;
    let out_ne = out_a != out_diff;
    let obs_ne = obs_settled != obs_refusal;
    let payload_ne = payload_fresh != payload_resume;
    let no_effect_eq = PublishStageSettlementObservation::NoEffectRecorded
        == PublishStageSettlementObservation::NoEffectRecorded;
    let no_effect_ne = PublishStageSettlementObservation::NoEffectRecorded
        != PublishStageSettlementObservation::IndeterminateUnqueryable;

    // Assert
    assert!(derive_eq);
    assert!(derive_ne);
    assert!(publish_eq);
    assert!(publish_ne);
    assert!(escrow_eq);
    assert!(escrow_ne);
    assert!(bootstrap_eq);
    assert!(bootstrap_ne);
    assert!(mint_eq);
    assert!(mint_ne);
    assert!(out_eq);
    assert!(out_ne);
    assert!(obs_ne);
    assert!(payload_ne);
    assert!(no_effect_eq);
    assert!(no_effect_ne);
} // test_only_constant_time_equality_detects_field_and_variant_differences

/// Covers: CR-05, FF-09, LC-03, LI-01, PC-01, PC-02, PC-03, R10
/// Contract: all 16 owned-object builders return valid defaults on Default::default() and honor caller field overrides cleanly.
/// Arrange: prepare non-default override values (plan params, fencing token, deployment id, summary counts, envelope, wrap coins, advisory backlink).
/// Act: invoke every owned-object builder with explicit non-default overrides and inspect the overridden fields.
/// Assert: every overridden field reflects the caller-provided replacement value.
#[test]
fn all_sixteen_owned_object_builders_apply_field_overrides() {
    // Arrange
    let custom_plan = build_publish_stage_plan_params(PublishStagePlanParamsOverrides {
        operation: Some(PublishStageOperationKind::DerivePublisherKeys),
        catalog_pricing_tier: Some(CatalogPricingTier::ExplicitZeroPricePublic),
        dependency_closure_mode: Some(DependencyClosureMode::LeafPackageZeroDependencies),
        declared_closure_dependency_count: Some(0),
        ..Default::default()
    });
    let alt_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        form_descriptor: None,
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([0xCC; 64]),
        })),
    });
    let custom_token = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(7_u64),
    });
    let custom_envelope = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let custom_wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
        view: None,
    });

    // Act
    let port_params = build_publish_stage_port_params(PublishStagePortParamsOverrides {
        plan_params: Some(custom_plan),
    });
    let query_payload =
        build_publish_stage_settlement_query_payload(PublishStageSettlementQueryPayloadOverrides {
            fencing_token: Some(custom_token),
            target_deployment_id: Some(None),
            ..Default::default()
        });
    let closure_entry = build_dependency_closure_entry(DependencyClosureEntryOverrides {
        known_deployment_id: Some(None),
        requires_escrow_bootstrap: Some(true),
        ..Default::default()
    });
    let closure_summary = build_dependency_closure_publication_summary(
        DependencyClosurePublicationSummaryOverrides {
            verified_present_count: Some(3_u16),
            bootstrapped_escrow_deployment_ids: Some(vec![alt_id.clone()]),
        },
    );
    let present_target = build_present_dependency_target(PresentDependencyTargetOverrides {
        existing_deployment_id: Some(alt_id.clone()),
        ..Default::default()
    });
    let publish_in = build_publish_deployment_input(PublishDeploymentInputOverrides {
        advisory_backlink: Some(HashCardAdvisoryBacklinkView::Anchored {
            advisory_root: [0xAB_u8; 64],
        }),
        ..Default::default()
    });
    let publish_out = build_publish_deployment_output(PublishDeploymentOutputOverrides {
        closure_summary: Some(closure_summary.clone()),
        settlement_outcome_envelope: Some(Some(custom_envelope.clone())),
        ..Default::default()
    });
    let bootstrap_out =
        build_bootstrap_dependency_closure_output(BootstrapDependencyClosureOutputOverrides {
            parent_deployment_id: Some(alt_id.clone()),
            settlement_outcome_envelope: Some(Some(custom_envelope.clone())),
            ..Default::default()
        });
    let mint_out =
        build_set_dynamic_pricing_and_mint_output(SetDynamicPricingAndMintOutputOverrides {
            deployment_id: Some(alt_id.clone()),
            settlement_outcome_envelope: Some(Some(custom_envelope.clone())),
            ..Default::default()
        });
    let derive_in = build_derive_publisher_keys_input(DerivePublisherKeysInputOverrides {
        target_group_indices: Some(Vec::new()),
        ..Default::default()
    });
    let derived_group =
        build_derived_piece_group_key_material(DerivedPieceGroupKeyMaterialOverrides {
            wrap_coins: Some(Some(custom_wrap_coins)),
            ..Default::default()
        });
    let derive_out = build_derive_publisher_keys_output(DerivePublisherKeysOutputOverrides {
        deployment_id: Some(alt_id.clone()),
        settlement_outcome_envelope: Some(Some(custom_envelope.clone())),
        ..Default::default()
    });
    let absent_escrow =
        build_absent_escrow_dependency_target(AbsentEscrowDependencyTargetOverrides {
            escrow_sidecar_entries: Some(Vec::new()),
            ..Default::default()
        });
    let bootstrap_in =
        build_bootstrap_dependency_closure_input(BootstrapDependencyClosureInputOverrides {
            parent_deployment_id: Some(alt_id.clone()),
            ..Default::default()
        });
    let mint_in =
        build_set_dynamic_pricing_and_mint_input(SetDynamicPricingAndMintInputOverrides {
            deployment_id: Some(alt_id.clone()),
            pricing: Some(PublishPricingSpecification::ZeroPrice),
            ..Default::default()
        });
    let stage_payload = build_publish_stage_payload(PublishStagePayloadOverrides {
        fencing_token: Some(Some(custom_token)),
        ..Default::default()
    });

    // Assert
    assert_eq!(port_params.plan_params, custom_plan);
    assert_eq!(query_payload.fencing_token, custom_token);
    assert_eq!(query_payload.target_deployment_id, None);
    assert_eq!(closure_entry.known_deployment_id, None);
    assert!(closure_entry.requires_escrow_bootstrap);
    assert_eq!(closure_summary.verified_present_count, 3_u16);
    assert_eq!(
        closure_summary.bootstrapped_escrow_deployment_ids,
        vec![alt_id.clone()]
    );
    assert_eq!(present_target.existing_deployment_id, alt_id);
    assert!(derive_in.target_group_indices.is_empty());
    assert!(derived_group.wrap_coins.is_some());
    assert_eq!(derive_out.deployment_id, alt_id);
    assert_eq!(
        derive_out.settlement_outcome_envelope,
        Some(custom_envelope.clone())
    );
    assert!(absent_escrow.escrow_sidecar_entries.is_empty());
    assert_eq!(bootstrap_in.parent_deployment_id, alt_id);
    assert_eq!(mint_in.deployment_id, alt_id);
    assert_eq!(mint_in.pricing, PublishPricingSpecification::ZeroPrice);
    assert_eq!(
        publish_in.advisory_backlink,
        HashCardAdvisoryBacklinkView::Anchored {
            advisory_root: [0xAB_u8; 64],
        }
    );
    assert_eq!(publish_out.closure_summary, closure_summary);
    assert_eq!(
        publish_out.settlement_outcome_envelope,
        Some(custom_envelope.clone())
    );
    assert_eq!(bootstrap_out.parent_deployment_id, alt_id);
    assert_eq!(
        bootstrap_out.settlement_outcome_envelope,
        Some(custom_envelope.clone())
    );
    assert_eq!(mint_out.deployment_id, alt_id);
    assert_eq!(mint_out.settlement_outcome_envelope, Some(custom_envelope));
    assert_eq!(stage_payload.fencing_token, Some(custom_token));
} // all_sixteen_owned_object_builders_apply_field_overrides
