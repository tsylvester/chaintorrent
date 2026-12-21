//! Unit tests covering `PackageHostInput::project_input_form_bundle` and `PackageHostInput::fingerprint`.

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProductConstructorParamsOverrides, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProductConstructorParamsOverrides,
    MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, MetadataStorePolicy, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostInputSlot, PackageHostOperationKind,
    PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, ProductFingerprintParams,
    UpstreamRegistryAvailability, build_client_evidence_alias_product,
    build_loopback_registry_product, build_package_host_stage_plan_params,
    build_portable_packument_product, build_pre_parse_request_ceiling,
};
use crate::error::{
    PackageHostError, PackageHostRefusalDetail, PackageHostSlot, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};

use super::interface::{PackageHostInput, PackageHostPortFingerprintParams};
use super::mock::{
    PackageHostPortFingerprintParamsOverrides, PackageHostPortParamsOverrides,
    build_package_host_port_fingerprint_params, build_package_host_port_params,
};

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-INPUT-PROJECT-FORMS-MATCHING-INBOUND
/// Contract: project_input_form_bundle overlays the received product's actual inbound form descriptor onto the active slot when slot and inbound polarity match.
/// Arrange: matching slot pairs across all three operations where each received inbound product carries a distinct inbound descriptor from params.plan_params.
/// Act: call input.project_input_form_bundle(params) on each of the three variants.
/// Assert: each returned PackageHostInputFormBundle carries the received product's inbound descriptor in the active slot and params' expected descriptors in inactive slots.
#[test]
fn input_project_forms_overlays_received_inbound_descriptor_for_all_operations() {
    // Arrange
    let custom_ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(8_192),
        });
    let received_loopback_form = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: custom_ceiling,
    };
    let loopback_params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let loopback_input = PackageHostInput::ServeLoopbackRequest {
        loopback_request: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(received_loopback_form),
                view: None,
            },
        ),
    };

    let received_alias_form = ClientEvidenceAliasFormDescriptor::LookupQuery {
        namespace: PackageNamespaceIdentifier::Npm,
        evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let alias_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                ..Default::default()
            },
        )),
    });
    let alias_input = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides {
                form_descriptor: Some(received_alias_form),
                view: None,
            },
        ),
    };

    let received_packument_form = PortablePackumentFormDescriptor::SynthesisInput {
        namespace: PackageNamespaceIdentifier::Npm,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Outage,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    };
    let packument_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..Default::default()
            },
        )),
    });
    let packument_input = PackageHostInput::SynthesizePortablePackument {
        packument_input: build_portable_packument_product(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(received_packument_form),
                view: None,
            },
        ),
    };

    // Act
    let loopback_projected = loopback_input.project_input_form_bundle(loopback_params);
    let alias_projected = alias_input.project_input_form_bundle(alias_params);
    let packument_projected = packument_input.project_input_form_bundle(packument_params);

    // Assert
    let mut expected_loopback = loopback_params.expected_input_forms();
    expected_loopback.loopback_request = received_loopback_form;
    assert_eq!(loopback_projected, Ok(expected_loopback));

    let mut expected_alias = alias_params.expected_input_forms();
    expected_alias.alias_lookup = received_alias_form;
    assert_eq!(alias_projected, Ok(expected_alias));

    let mut expected_packument = packument_params.expected_input_forms();
    expected_packument.packument_input = received_packument_form;
    assert_eq!(packument_projected, Ok(expected_packument));
} // input_project_forms_overlays_received_inbound_descriptor_for_all_operations

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL
/// Contract: project_input_form_bundle refuses cross-slot mismatches and inverted outbound descriptors with ReceiptFormRefusal naming expected input slot.
/// Arrange: a cross-slot mismatch (alias input for loopback params) and three outbound-for-inbound inverted products across all operations.
/// Act: call project_input_form_bundle for each mismatched or inverted case.
/// Assert: every call returns Err matching whole expected ValueRefusal ReceiptFormRefusal naming PackageHostSlot::Input(expected_slot) with empty single-use inputs.
#[test]
fn input_project_forms_refuses_slot_mismatch_and_outbound_polarity() {
    // Arrange
    let cases = [
        (
            "cross_slot_alias_input_for_loopback_params",
            "BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides::default()),
            PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: build_client_evidence_alias_product(
                    ClientEvidenceAliasProductConstructorParamsOverrides::default(),
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(
                        PackageHostInputSlot::LoopbackInboundRequest,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "inverted_outbound_loopback_descriptor_on_inbound_slot",
            "BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides::default()),
            PackageHostInput::ServeLoopbackRequest {
                loopback_request: build_loopback_registry_product(
                    LoopbackRegistryProductConstructorParamsOverrides {
                        form_descriptor: Some(LoopbackRegistryFormDescriptor::OutboundResponse {
                            namespace: PackageNamespaceIdentifier::Npm,
                            authority_scope:
                                PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                        }),
                        view: None,
                    },
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(
                        PackageHostInputSlot::LoopbackInboundRequest,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "inverted_resolution_record_descriptor_on_alias_lookup_slot",
            "BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides {
                plan_params: Some(build_package_host_stage_plan_params(
                    PackageHostStagePlanParamsOverrides {
                        operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                        ..Default::default()
                    },
                )),
            }),
            PackageHostInput::ResolveClientEvidenceAlias {
                alias_lookup: build_client_evidence_alias_product(
                    ClientEvidenceAliasProductConstructorParamsOverrides {
                        form_descriptor: Some(
                            ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                                namespace: PackageNamespaceIdentifier::Npm,
                                evidence_policy:
                                    AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                            },
                        ),
                        view: None,
                    },
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(PackageHostInputSlot::AliasLookupQuery),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
        (
            "inverted_assembled_packument_descriptor_on_synthesis_slot",
            "BRANCH-INPUT-PROJECT-FORMS-SLOT-OR-POLARITY-REFUSAL",
            build_package_host_port_params(PackageHostPortParamsOverrides {
                plan_params: Some(build_package_host_stage_plan_params(
                    PackageHostStagePlanParamsOverrides {
                        operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                        ..Default::default()
                    },
                )),
            }),
            PackageHostInput::SynthesizePortablePackument {
                packument_input: build_portable_packument_product(
                    PortablePackumentProductConstructorParamsOverrides::default(),
                ),
            },
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PackageHostSlot::Input(
                        PackageHostInputSlot::PackumentSynthesisInput,
                    ),
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(|(case_name, branch_tag, params, input, expected)| {
            (
                case_name,
                branch_tag,
                input.project_input_form_bundle(params),
                expected,
            )
        })
        .collect();

    // Assert
    for (case_name, branch_tag, result, expected) in outcomes {
        assert_eq!(
            result,
            Err(expected),
            "case `{case_name}` ({branch_tag}) must refuse with ReceiptFormRefusal"
        );
        if let Err(err) = result {
            assert!(
                err.into_unconsumed_single_use_inputs().is_empty(),
                "case `{case_name}` ({branch_tag}) must carry empty unconsumed single-use inputs"
            );
        }
    }
} // input_project_forms_refuses_slot_mismatch_and_outbound_polarity

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-INPUT-FINGERPRINT-SUCCESS
/// Contract: PackageHostInput::fingerprint delegates to the carried product's fingerprint with or without SecretWrapper without exposing raw secret bytes.
/// Arrange: all three PackageHostInput variants, a SecretWrapper holding sentinel bytes, and public vs secret-backed PackageHostPortFingerprintParams.
/// Act: fingerprint each input with secret: None and secret: Some(&secret), and inspect Debug formatting of fingerprint params.
/// Assert: port fingerprints equal direct product fingerprints, secret-backed digests differ from public digests, and Debug never renders raw secret bytes.
#[test]
fn input_fingerprint_delegates_secret_safely_for_all_variants() {
    // Arrange
    let sentinel = b"TOP-SECRET-INPUT-FP-SENTINEL-001";
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: sentinel.len(),
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let public_fp_params = build_package_host_port_fingerprint_params(
        None,
        PackageHostPortFingerprintParamsOverrides::default(),
    );
    let secret_fp_params = build_package_host_port_fingerprint_params(
        Some(&secret),
        PackageHostPortFingerprintParamsOverrides::default(),
    );
    let loopback_product = build_loopback_registry_product(
        LoopbackRegistryProductConstructorParamsOverrides::default(),
    );
    let alias_product = build_client_evidence_alias_product(
        ClientEvidenceAliasProductConstructorParamsOverrides::default(),
    );
    let packument_product =
        build_portable_packument_product(PortablePackumentProductConstructorParamsOverrides {
            form_descriptor: Some(PortablePackumentFormDescriptor::SynthesisInput {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Available,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            }),
            view: None,
        });
    let loopback_input = PackageHostInput::ServeLoopbackRequest {
        loopback_request: loopback_product.clone(),
    };
    let alias_input = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: alias_product.clone(),
    };
    let packument_input = PackageHostInput::SynthesizePortablePackument {
        packument_input: packument_product.clone(),
    };

    // Act
    let loopback_pub = loopback_input.fingerprint(public_fp_params);
    let loopback_sec = loopback_input.fingerprint(secret_fp_params);
    let alias_pub = alias_input.fingerprint(public_fp_params);
    let alias_sec = alias_input.fingerprint(secret_fp_params);
    let packument_pub = packument_input.fingerprint(public_fp_params);
    let packument_sec = packument_input.fingerprint(secret_fp_params);
    let debug_text = format!("{secret_fp_params:?}");

    // Assert
    fn to_decl<'a>(p: PackageHostPortFingerprintParams<'a>) -> ProductFingerprintParams<'a> {
        ProductFingerprintParams {
            secret: p.secret,
            digest_key: p.digest_key,
            context: p.context,
        }
    }
    assert_eq!(
        loopback_pub,
        Ok(loopback_product
            .fingerprint(to_decl(public_fp_params))
            .expect("built loopback product fingerprints under valid public params"))
    );
    assert_eq!(
        loopback_sec,
        Ok(loopback_product
            .fingerprint(to_decl(secret_fp_params))
            .expect("built loopback product fingerprints under valid secret params"))
    );
    assert_ne!(loopback_pub, loopback_sec);
    assert_eq!(
        alias_pub,
        Ok(alias_product
            .fingerprint(to_decl(public_fp_params))
            .expect("built alias product fingerprints under valid public params"))
    );
    assert_eq!(
        alias_sec,
        Ok(alias_product
            .fingerprint(to_decl(secret_fp_params))
            .expect("built alias product fingerprints under valid secret params"))
    );
    assert_ne!(alias_pub, alias_sec);
    assert_eq!(
        packument_pub,
        Ok(packument_product
            .fingerprint(to_decl(public_fp_params))
            .expect("built packument product fingerprints under valid public params"))
    );
    assert_eq!(
        packument_sec,
        Ok(packument_product
            .fingerprint(to_decl(secret_fp_params))
            .expect("built packument product fingerprints under valid secret params"))
    );
    assert_ne!(packument_pub, packument_sec);
    assert!(!debug_text.contains("TOP-SECRET-INPUT-FP-SENTINEL-001"));
} // input_fingerprint_delegates_secret_safely_for_all_variants

/// Covers: XA-01, BRANCH-INPUT-FINGERPRINT-DECLARATION-REFUSAL
/// Contract: PackageHostInput::fingerprint captures invalid digest_key or oversized context PackageHostDeclarationError inside ValueRefusal Declaration.
/// Arrange: loopback input with empty digest_key and alias input with oversized context exceeding MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES.
/// Act: call fingerprint on both inputs.
/// Assert: both return Err matching whole expected Declaration PackageHostError with Error::source preserving PackageHostDeclarationError and empty single-use inputs.
#[test]
fn input_fingerprint_wraps_declaration_refusal_intact() {
    // Arrange
    let loopback_input = PackageHostInput::ServeLoopbackRequest {
        loopback_request: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides::default(),
        ),
    };
    let alias_input = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides::default(),
        ),
    };
    let empty_key_params = build_package_host_port_fingerprint_params(
        None,
        PackageHostPortFingerprintParamsOverrides {
            digest_key: Some(b""),
            context: None,
        },
    );
    let oversized_context = vec![0xAA_u8; MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1];
    let oversized_context_params = build_package_host_port_fingerprint_params(
        None,
        PackageHostPortFingerprintParamsOverrides {
            digest_key: None,
            context: Some(&oversized_context),
        },
    );
    let expected_key_decl = PackageHostDeclarationError::IdempotencyPrimitive(
        IdempotencyPrimitiveError::EmptyFingerprintDigestKey,
    );
    let expected_ctx_decl = PackageHostDeclarationError::FingerprintContextExceedsMaximum {
        actual_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES + 1,
        max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
    };
    let expected_key_err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(expected_key_decl.clone()),
        unconsumed_single_use_inputs: BTreeMap::new(),
    });
    let expected_ctx_err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(expected_ctx_decl.clone()),
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let key_res = loopback_input.fingerprint(empty_key_params);
    let ctx_res = alias_input.fingerprint(oversized_context_params);

    // Assert
    assert_eq!(key_res, Err(expected_key_err));
    if let Err(err) = key_res {
        assert_eq!(
            err.refusal_detail(),
            Some(&PackageHostRefusalDetail::Declaration(
                expected_key_decl.clone()
            ))
        );
        let source_decl = err
            .source()
            .and_then(|src| src.downcast_ref::<PackageHostDeclarationError>());
        assert_eq!(source_decl, Some(&expected_key_decl));
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
    assert_eq!(ctx_res, Err(expected_ctx_err));
    if let Err(err) = ctx_res {
        let source_decl = err
            .source()
            .and_then(|src| src.downcast_ref::<PackageHostDeclarationError>());
        assert_eq!(source_decl, Some(&expected_ctx_decl));
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // input_fingerprint_wraps_declaration_refusal_intact
