//! Unit tests covering `PackageHostPortParams` ordering, operation slots/forms, commitment/deployment posture validation, secret-exposure refusal, and `PackageHostInput` metadata/namespace projection.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AliasEvidencePolicy, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProductConstructorParamsOverrides, DistTagsTrustClass,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProductConstructorParamsOverrides,
    MetadataStorePolicy, PackageHostAuthorityScope, PackageHostInputFormBundle,
    PackageHostInputSlot, PackageHostOperationKind, PackageHostOutputFormBundle,
    PackageHostOutputSlot, PackageHostStagePlanParamsOverrides, PackageNamespaceIdentifier,
    PortablePackumentFormDescriptor, PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, UpstreamRegistryAvailability,
    build_client_evidence_alias_product, build_loopback_registry_product,
    build_package_host_stage_plan_params, build_portable_packument_product,
    build_pre_parse_request_ceiling,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};

use super::interface::{
    PackageHostInput, PackageHostPortParams, ValidatedPackageHostCommitmentPosture,
};
use super::mock::{
    PackageHostPortParamsOverrides, ValidatedPackageHostCommitmentPostureOverrides,
    build_package_host_port_params, build_validated_package_host_commitment_posture,
};

/// Covers: XA-01, PR-02, PR-09, BRANCH-CLOSED-SET-ORDER
/// Contract: PackageHostPortParams and ValidatedPackageHostCommitmentPosture derive deterministic Ord matching declared field precedence and BTreeSet iteration order.
/// Arrange: three distinct PackageHostPortParams values across operation kinds and two distinct ValidatedPackageHostCommitmentPosture values across CommitmentSchemeId variants.
/// Act: compare pairs with Ord::cmp and collect reverse-inserted values into BTreeSet.
/// Assert: Ord::cmp matches declared field order and BTreeSet yields strictly ascending sequences.
#[test]
fn closed_set_order_for_port_params_and_posture_matches_declared_fields() {
    // Arrange
    let loopback_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ServeLoopbackRequest),
                ..Default::default()
            },
        )),
    });
    let alias_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                ..Default::default()
            },
        )),
    });
    let packument_params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..Default::default()
            },
        )),
    });
    let ct512_posture = build_validated_package_host_commitment_posture(
        ValidatedPackageHostCommitmentPostureOverrides {
            commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
            ..Default::default()
        },
    );
    let bao_posture = build_validated_package_host_commitment_posture(
        ValidatedPackageHostCommitmentPostureOverrides {
            commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            ..Default::default()
        },
    );

    // Act
    let ordered_params: Vec<PackageHostPortParams> =
        BTreeSet::from([packument_params, loopback_params, alias_params])
            .into_iter()
            .collect();
    let ordered_postures: Vec<ValidatedPackageHostCommitmentPosture> =
        BTreeSet::from([bao_posture, ct512_posture])
            .into_iter()
            .collect();

    // Assert
    assert!(loopback_params < alias_params);
    assert!(alias_params < packument_params);
    assert_eq!(
        ordered_params,
        vec![loopback_params, alias_params, packument_params]
    );
    assert!(ct512_posture < bao_posture);
    assert_eq!(ordered_postures, vec![ct512_posture, bao_posture]);
} // closed_set_order_for_port_params_and_posture_matches_declared_fields

/// Covers: XA-01, XA-02, PR-01, BRANCH-PARAMS-OPERATION-LOOPBACK-SLOTS-AND-FORMS
/// Contract: PackageHostPortParams with ServeLoopbackRequest projects loopback input/output slots and deterministic form bundles binding all plan_params fields.
/// Arrange: PackageHostPortParams configured with ServeLoopbackRequest, custom 2048-byte ceiling, SignedStatementOnly policy, and Outage availability.
/// Act: read operation_kind, expected_input_slot, expected_output_slot, expected_input_forms, and expected_output_forms.
/// Assert: slots map to LoopbackInboundRequest / LoopbackOutboundResponse and form bundles carry exact plan_params fields.
#[test]
fn params_loopback_operation_projects_expected_slots_and_form_bundles() {
    // Arrange
    let ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ServeLoopbackRequest),
                pre_parse_ceiling: Some(ceiling),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                ..Default::default()
            },
        )),
    });

    // Act
    let op = params.operation_kind();
    let in_slot = params.expected_input_slot();
    let out_slot = params.expected_output_slot();
    let in_forms = params.expected_input_forms();
    let out_forms = params.expected_output_forms();

    // Assert
    assert_eq!(op, PackageHostOperationKind::ServeLoopbackRequest);
    assert_eq!(in_slot, PackageHostInputSlot::LoopbackInboundRequest);
    assert_eq!(out_slot, PackageHostOutputSlot::LoopbackOutboundResponse);
    assert_eq!(
        in_forms,
        PackageHostInputFormBundle {
            loopback_request: LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: ceiling,
            },
            alias_lookup: ClientEvidenceAliasFormDescriptor::LookupQuery {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            packument_input: PortablePackumentFormDescriptor::SynthesisInput {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Outage,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }
    );
    assert_eq!(
        out_forms,
        PackageHostOutputFormBundle {
            loopback_response: LoopbackRegistryFormDescriptor::OutboundResponse {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            },
            alias_resolution: ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                namespace: PackageNamespaceIdentifier::Npm,
                evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            assembled_packument: PortablePackumentFormDescriptor::AssembledPackument {
                namespace: PackageNamespaceIdentifier::Npm,
                metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                upstream_availability: UpstreamRegistryAvailability::Outage,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
        }
    );
} // params_loopback_operation_projects_expected_slots_and_form_bundles

/// Covers: PR-02, BRANCH-PARAMS-OPERATION-ALIAS-SLOTS-AND-FORMS
/// Contract: PackageHostPortParams with ResolveClientEvidenceAlias maps to AliasLookupQuery / AliasResolutionRecord and binds evidence_policy, commitment_scheme, and deployment_id_form.
/// Arrange: PackageHostPortParams configured with ResolveClientEvidenceAlias and SignedStatementOnly.
/// Act: read operation_kind, expected_input_slot, expected_output_slot, expected_input_forms, and expected_output_forms.
/// Assert: slots and alias form descriptors match ResolveClientEvidenceAlias and SignedStatementOnly.
#[test]
fn params_alias_operation_projects_expected_slots_and_form_bundles() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                evidence_policy: Some(AliasEvidencePolicy::SignedStatementOnly),
                ..Default::default()
            },
        )),
    });

    // Act
    let op = params.operation_kind();
    let in_slot = params.expected_input_slot();
    let out_slot = params.expected_output_slot();
    let in_forms = params.expected_input_forms();
    let out_forms = params.expected_output_forms();

    // Assert
    assert_eq!(op, PackageHostOperationKind::ResolveClientEvidenceAlias);
    assert_eq!(in_slot, PackageHostInputSlot::AliasLookupQuery);
    assert_eq!(out_slot, PackageHostOutputSlot::AliasResolutionRecord);
    assert_eq!(
        in_forms.alias_lookup,
        ClientEvidenceAliasFormDescriptor::LookupQuery {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
    assert_eq!(
        out_forms.alias_resolution,
        ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            namespace: PackageNamespaceIdentifier::Npm,
            evidence_policy: AliasEvidencePolicy::SignedStatementOnly,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
} // params_alias_operation_projects_expected_slots_and_form_bundles

/// Covers: PR-09, BRANCH-PARAMS-OPERATION-PACKUMENT-SLOTS-AND-FORMS
/// Contract: PackageHostPortParams with SynthesizePortablePackument maps to PackumentSynthesisInput / AssembledPortablePackument and binds metadata_store_policy, dist_tags_trust, upstream_availability, commitment_scheme, and deployment_id_form.
/// Arrange: PackageHostPortParams configured with SynthesizePortablePackument and UpstreamRegistryAvailability::Outage.
/// Act: read operation_kind, expected_input_slot, expected_output_slot, expected_input_forms, and expected_output_forms.
/// Assert: slots and packument form descriptors match SynthesizePortablePackument and Outage.
#[test]
fn params_packument_operation_projects_expected_slots_and_form_bundles() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                upstream_availability: Some(UpstreamRegistryAvailability::Outage),
                ..Default::default()
            },
        )),
    });

    // Act
    let op = params.operation_kind();
    let in_slot = params.expected_input_slot();
    let out_slot = params.expected_output_slot();
    let in_forms = params.expected_input_forms();
    let out_forms = params.expected_output_forms();

    // Assert
    assert_eq!(op, PackageHostOperationKind::SynthesizePortablePackument);
    assert_eq!(in_slot, PackageHostInputSlot::PackumentSynthesisInput);
    assert_eq!(out_slot, PackageHostOutputSlot::AssembledPortablePackument);
    assert_eq!(
        in_forms.packument_input,
        PortablePackumentFormDescriptor::SynthesisInput {
            namespace: PackageNamespaceIdentifier::Npm,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: UpstreamRegistryAvailability::Outage,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
    assert_eq!(
        out_forms.assembled_packument,
        PortablePackumentFormDescriptor::AssembledPackument {
            namespace: PackageNamespaceIdentifier::Npm,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: UpstreamRegistryAvailability::Outage,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        }
    );
} // params_packument_operation_projects_expected_slots_and_form_bundles

/// Covers: PR-02, PR-09, BRANCH-POSTURE-ADMIT-CT-MERKLE-512-AND-BYTES64
/// Contract: validate_commitment_and_deployment_posture admits CtMerkle512_4kV1 and CanonicalBytes64 and returns ValidatedPackageHostCommitmentPosture.
/// Arrange: PackageHostPortParams carrying CtMerkle512_4kV1 and CanonicalBytes64.
/// Act: call params.validate_commitment_and_deployment_posture().
/// Assert: returns Ok matching build_validated_package_host_commitment_posture defaults.
#[test]
fn validate_posture_admits_ct_merkle_512_and_canonical_bytes64() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let expected = build_validated_package_host_commitment_posture(
        ValidatedPackageHostCommitmentPostureOverrides::default(),
    );

    // Act
    let result = params.validate_commitment_and_deployment_posture();

    // Assert
    assert_eq!(result, Ok(expected));
} // validate_posture_admits_ct_merkle_512_and_canonical_bytes64

/// Covers: PR-02, PR-09, BRANCH-POSTURE-REFUSE-UNSUPPORTED-COMMITMENT-SCHEME
/// Contract: validate_commitment_and_deployment_posture refuses Blake3Bao1k with ValueRefusal and UnsupportedCommitmentOrDeploymentForm carrying empty unconsumed single-use inputs.
/// Arrange: PackageHostPortParams carrying CommitmentSchemeId::Blake3Bao1k.
/// Act: call params.validate_commitment_and_deployment_posture().
/// Assert: returns Err matching whole expected PackageHostError with ValueRefusal, UnsupportedCommitmentOrDeploymentForm, and empty recovered single-use inputs.
#[test]
fn validate_posture_refuses_blake3_bao_commitment_scheme() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = params.validate_commitment_and_deployment_posture();

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        assert_eq!(err.disposition(), PackageHostDisposition::ValueRefusal);
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // validate_posture_refuses_blake3_bao_commitment_scheme

/// Covers: XA-02, BRANCH-REFUSE-SECRET-MATERIAL-EXPOSURE
/// Contract: refuse_secret_material_exposure constructs an XA-02 ValueRefusal LeastAuthorityViolation recording SecretMaterialExposure with empty unconsumed single-use inputs.
/// Arrange: PackageHostPortParams and SecretFormDescriptor::IdentitySigningKey { declared_byte_length: 32 }.
/// Act: call params.refuse_secret_material_exposure(secret_form).
/// Assert: returned PackageHostError equals expected whole error with ValueRefusal, SecretMaterialExposure, and empty recovered single-use inputs.
#[test]
fn refuse_secret_material_exposure_records_least_authority_violation() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::SecretMaterialExposure { secret_form },
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let error = params.refuse_secret_material_exposure(secret_form);

    // Assert
    assert_eq!(error, expected);
    assert_eq!(error.disposition(), PackageHostDisposition::ValueRefusal);
    assert!(error.into_unconsumed_single_use_inputs().is_empty());
} // refuse_secret_material_exposure_records_least_authority_violation

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-INPUT-METADATA-AND-NAMESPACE
/// Contract: PackageHostInput maps each of its three variants to matching operation_kind, input_slot, and namespace.
/// Arrange: ServeLoopbackRequest, ResolveClientEvidenceAlias, and SynthesizePortablePackument inputs built from declaration builders.
/// Act: inspect operation_kind(), input_slot(), and namespace() on all three inputs.
/// Assert: every variant returns its exact PackageHostOperationKind, PackageHostInputSlot, and PackageNamespaceIdentifier::Npm.
#[test]
fn input_metadata_and_namespace_match_each_variant() {
    // Arrange
    let loopback = PackageHostInput::ServeLoopbackRequest {
        loopback_request: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides::default(),
        ),
    };
    let alias = PackageHostInput::ResolveClientEvidenceAlias {
        alias_lookup: build_client_evidence_alias_product(
            ClientEvidenceAliasProductConstructorParamsOverrides::default(),
        ),
    };
    let packument = PackageHostInput::SynthesizePortablePackument {
        packument_input: build_portable_packument_product(
            PortablePackumentProductConstructorParamsOverrides {
                form_descriptor: Some(PortablePackumentFormDescriptor::SynthesisInput {
                    namespace: PackageNamespaceIdentifier::Npm,
                    metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
                    dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
                    upstream_availability: UpstreamRegistryAvailability::Available,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                }),
                view: None,
            },
        ),
    };

    // Act
    let actual = [
        (
            loopback.operation_kind(),
            loopback.input_slot(),
            loopback.namespace(),
        ),
        (
            alias.operation_kind(),
            alias.input_slot(),
            alias.namespace(),
        ),
        (
            packument.operation_kind(),
            packument.input_slot(),
            packument.namespace(),
        ),
    ];

    // Assert
    assert_eq!(
        actual,
        [
            (
                PackageHostOperationKind::ServeLoopbackRequest,
                PackageHostInputSlot::LoopbackInboundRequest,
                PackageNamespaceIdentifier::Npm,
            ),
            (
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                PackageHostInputSlot::AliasLookupQuery,
                PackageNamespaceIdentifier::Npm,
            ),
            (
                PackageHostOperationKind::SynthesizePortablePackument,
                PackageHostInputSlot::PackumentSynthesisInput,
                PackageNamespaceIdentifier::Npm,
            ),
        ]
    );
} // input_metadata_and_namespace_match_each_variant
