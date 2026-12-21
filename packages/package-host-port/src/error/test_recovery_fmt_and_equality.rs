//! Unit tests covering single-use inspection and move recovery, secret-free `Display`/`Debug` formatting (including deterministic `PR-02` competing-root hex), and outer plus test-configuration wrapper equality.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, build_deployment_id};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasEvidencePolicy, CompetingAssetRootsConstructorParamsOverrides, PackageHostAuthorityScope,
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageNamespaceIdentifier, UpstreamRegistryAvailability, build_canonical_registry_host,
    build_competing_asset_roots, build_dist_tag_name, build_package_alias_key, build_package_name,
    build_package_version, build_pre_parse_request_ceiling,
};

use super::interface::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostErrorCause,
    PackageHostRefusalDetail, PackageHostSlot, PackumentSynthesisFailureReason,
    PreEffectPackageHostRefusalDetail,
};
use super::mock::{
    PackageHostErrorPartsOverrides, PreEffectMemberErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, SamplePackageHostMemberErrorOverrides,
    build_package_host_error, build_package_host_error_parts,
    build_post_custody_member_package_host_error, build_pre_effect_member_package_host_error,
    build_replayed_failure_package_host_error, build_sample_package_host_member_error,
};

const SECRET_CANARY_ASCII: &str = "SECRET-CANARY-BYTES-DO-NOT-PRINT";
const SECRET_CANARY_HEX: &str = "5345435245542d43414e4152592d42595445532d444f2d4e4f542d5052494e54";
const EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY: &str =
    "asset_scope:decrypted_credential:memory_only:32B";
const EXPECTED_LOW_ROOT_HEX: &str = "11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111";
const EXPECTED_HIGH_ROOT_HEX: &str = "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab";

/// Covers: XA-04, BRANCH-INSPECT-UNCONSUMED-SINGLE-USE-FORMS
/// Contract: has_unconsumed_single_use_inputs and unconsumed_single_use_forms inspect empty and populated custody maps in deterministic slot order without consuming or exposing payload bytes.
/// Arrange: an empty PackageHostError and a populated PackageHostError holding two single-use wrappers inserted out of slot order.
/// Act: call has_unconsumed_single_use_inputs and unconsumed_single_use_forms on both errors.
/// Assert: the empty error reports false and an empty map; the populated error reports true and a BTreeMap ordered by PackageHostInputSlot carrying exact form descriptors.
#[test]
fn inspect_unconsumed_single_use_forms_preserves_slot_order_and_descriptors() {
    // Arrange
    let empty_err = build_package_host_error(Default::default());
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let public_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
            },
        ))),
    });
    let public_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(public_single_use_form),
        material: Some(SingleUseMaterial::Public(vec![0x7a_u8; 16])),
    });
    let expected_forms = BTreeMap::from([
        (
            PackageHostInputSlot::LoopbackInboundRequest,
            secret_single_use_form,
        ),
        (
            PackageHostInputSlot::PackumentSynthesisInput,
            public_single_use_form,
        ),
    ]);
    let populated_err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([
            (
                PackageHostInputSlot::PackumentSynthesisInput,
                public_wrapper,
            ),
            (PackageHostInputSlot::LoopbackInboundRequest, secret_wrapper),
        ])),
        ..Default::default()
    });

    // Act
    let empty_flag = empty_err.has_unconsumed_single_use_inputs();
    let empty_forms = empty_err.unconsumed_single_use_forms();
    let populated_flag = populated_err.has_unconsumed_single_use_inputs();
    let populated_forms = populated_err.unconsumed_single_use_forms();

    // Assert
    assert!(!empty_flag);
    assert!(empty_forms.is_empty());
    assert!(populated_flag);
    assert_eq!(populated_forms, expected_forms);
} // inspect_unconsumed_single_use_forms_preserves_slot_order_and_descriptors

/// Covers: XA-04, BRANCH-EXTRACT-UNCONSUMED-SINGLE-USE-INPUTS
/// Contract: into_unconsumed_single_use_inputs and into_parts move carried SingleUseWrapper inputs (alongside disposition and cause in PackageHostErrorParts) out by value intact.
/// Arrange: two pre-effect errors carrying secret-backed SingleUseWrapper inputs on AliasLookupQuery.
/// Act: consume one via into_unconsumed_single_use_inputs and the other via into_parts.
/// Assert: both moved SingleUseWrapper maps equal the expected secret-backed wrapper map, and PackageHostErrorParts carries the exact disposition and cause.
#[test]
fn extract_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let expected_map = BTreeMap::from([(
        PackageHostInputSlot::AliasLookupQuery,
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(single_use_form),
            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(secret_form),
                    secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                },
            ))),
        }),
    )]);
    let err_for_inputs =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::AliasLookupQuery,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });
    let err_for_parts = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(PreEffectPackageHostRefusalDetail::KeyPayloadMismatch),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::AliasLookupQuery,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                    },
                ))),
            }),
        )])),
    });

    // Act
    let extracted_inputs = err_for_inputs.into_unconsumed_single_use_inputs();
    let parts = err_for_parts.into_parts();

    // Assert
    assert_eq!(extracted_inputs, expected_map);
    assert_eq!(parts.disposition, PackageHostDisposition::ValueRefusal);
    assert_eq!(
        parts.cause,
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(parts.unconsumed_single_use_inputs, expected_map);
} // extract_unconsumed_single_use_inputs_and_into_parts_move_wrappers_intact

/// Covers: XA-04, PR-01, BRANCH-DISPLAY-AND-DEBUG-MEMBER-SOURCE-SECRET-FREE
/// Contract: Display and Debug on MemberSource PackageHostError, PackageHostErrorCause, and PackageHostErrorParts render package_host, disposition name, member name, member error text, and form-descriptor-only single-use summaries with zero raw secret bytes.
/// Arrange: a MemberSource PackageHostError carrying a secret-canary SingleUseWrapper on LoopbackInboundRequest, then decomposed into PackageHostErrorParts.
/// Act: format Display and Debug on PackageHostError, PackageHostErrorParts, and PackageHostErrorCause.
/// Assert: Display includes package_host, Debug includes struct and cause names, and Display and Debug both include disposition, member name, member label, slot name, and form-descriptor metadata while omitting both ASCII and hex secret canary bytes.
#[test]
fn display_and_debug_member_source_are_secret_free_and_informative() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
            },
        ))),
    });
    let member_err =
        build_sample_package_host_member_error(SamplePackageHostMemberErrorOverrides {
            label: Some("npm_adapter_socket_refused".to_owned()),
        });
    let err = build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
        source: Some(Box::new(member_err)),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            secret_wrapper,
        )])),
        ..Default::default()
    });

    // Act
    let err_str = format!("{err}");
    let err_dbg = format!("{err:?}");
    let parts = err.into_parts();
    let parts_str = format!("{parts}");
    let parts_dbg = format!("{parts:?}");
    let cause_str = format!("{}", parts.cause);
    let cause_dbg = format!("{:?}", parts.cause);

    // Assert
    for rendered in [&err_str, &parts_str] {
        assert!(rendered.contains("package_host"));
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("npm"));
        assert!(rendered.contains("npm_adapter_socket_refused"));
        assert!(rendered.contains("loopback_inbound_request"));
        assert!(rendered.contains(EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY));
    }
    assert!(err_dbg.contains("PackageHostError"));
    assert!(parts_dbg.contains("PackageHostErrorParts"));
    for dbg_rendered in [&err_dbg, &parts_dbg] {
        assert!(dbg_rendered.contains("pre_effect_failure"));
        assert!(dbg_rendered.contains("npm"));
        assert!(dbg_rendered.contains("npm_adapter_socket_refused"));
        assert!(dbg_rendered.contains("loopback_inbound_request"));
        assert!(dbg_rendered.contains("AssetScoped"));
        assert!(dbg_rendered.contains("DecryptedCredential"));
    }
    assert!(cause_str.contains("npm"));
    assert!(cause_str.contains("npm_adapter_socket_refused"));
    assert!(cause_dbg.contains("MemberSource"));
    assert!(cause_dbg.contains("npm"));
    assert!(cause_dbg.contains("npm_adapter_socket_refused"));
    for rendered in [
        &err_str, &err_dbg, &parts_str, &parts_dbg, &cause_str, &cause_dbg,
    ] {
        assert!(!rendered.contains(SECRET_CANARY_ASCII));
        assert!(!rendered.contains(SECRET_CANARY_HEX));
    }
} // display_and_debug_member_source_are_secret_free_and_informative

/// Covers: XA-01, XA-02, XA-04, PR-01, PR-02, PR-09, BRANCH-DISPLAY-AND-DEBUG-REFUSAL-DETAIL-SECRET-FREE
/// Contract: Display and Debug on PreEffectPackageHostRefusalDetail, PackageHostRefusalDetail, PackageHostErrorCause, PackageHostErrorParts, and PackageHostError render canonical disposition/detail names, deterministic ascending lowercase hex competing roots on PR-02 refusals, and form-descriptor-only single-use summaries with zero secret bytes.
/// Arrange: a CompetingAliasRoots error carrying two distinct CtMerkle512Roots and a secret-canary SingleUseWrapper, all 13 pre-effect refusal details, ReplayedFailure, and every PackageHostAuthorityViolation and PackumentSynthesisFailureReason arm.
/// Act: format Display and Debug on the competing-roots error, its parts, and its cause, and format Display across every refusal detail variant and nested authority-violation and packument-reason arm.
/// Assert: competing-roots Display orders the smaller root hex strictly ahead of the larger root hex alongside package_host, disposition, detail name, slot name, and form descriptor; Debug includes struct, disposition, cause, slot, and form-descriptor metadata; every variant Display carries its detail name and nested kind name; and zero secret canary bytes appear in any output.
#[test]
fn display_and_debug_refusal_details_render_deterministic_competing_roots_secret_free() {
    // Arrange
    let root_low = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_high = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xAB_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let competing_roots =
        build_competing_asset_roots(CompetingAssetRootsConstructorParamsOverrides {
            roots: Some(BTreeSet::from([root_high, root_low])),
        });
    let competing_detail = PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
        alias_key: build_package_alias_key(Default::default()),
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        competing_roots,
    };
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
            },
        ))),
    });
    let competing_err = build_package_host_error(PreEffectRefusalErrorParamsOverrides {
        detail: Some(competing_detail.clone()),
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::AliasLookupQuery,
            secret_wrapper,
        )])),
    });
    let pre_effect_samples = [
        (
            PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
            },
            "receipt_form_refusal",
        ),
        (
            PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
                identifier: PackageHostIdentifier::Npm,
            },
            "unselected_identifier",
        ),
        (
            PreEffectPackageHostRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            PreEffectPackageHostRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
        (
            PreEffectPackageHostRefusalDetail::Declaration(
                PackageHostDeclarationError::EmptyRawRequest,
            ),
            "declaration",
        ),
        (
            PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                actual_bytes: 70_000,
                ceiling: build_pre_parse_request_ceiling(Default::default()),
            },
            "pre_parse_request_size_bounds",
        ),
        (
            PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
            },
            "least_authority_violation",
        ),
        (
            PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
                namespace: PackageNamespaceIdentifier::Npm,
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            },
            "unsupported_commitment_or_deployment_form",
        ),
        (competing_detail.clone(), "competing_alias_roots"),
        (
            PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
                alias_key: build_package_alias_key(Default::default()),
            },
            "unregistered_package_alias",
        ),
        (
            PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
                alias_key: build_package_alias_key(Default::default()),
                expected_root: build_ct_merkle_512_root(Default::default()),
                deployment_id: build_deployment_id(Default::default()),
            },
            "verified_tarball_root_mismatch",
        ),
        (
            PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: build_package_name(Default::default()),
                upstream_availability: UpstreamRegistryAvailability::Outage,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            "packument_synthesis",
        ),
    ];
    let extra_authority_details = [
        (
            PackageHostRefusalDetail::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                    slot: PackageHostInputSlot::LoopbackInboundRequest,
                    single_use_form: SingleUseFormDescriptor::AssetScoped { secret_form },
                },
            },
            "single_use_input_on_read_only_slot",
        ),
        (
            PackageHostRefusalDetail::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::SecretMaterialExposure { secret_form },
            },
            "secret_material_exposure",
        ),
        (
            PackageHostRefusalDetail::LeastAuthorityViolation {
                scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                    scope_kind: IdempotencyScopeKind::SagaRun,
                },
            },
            "non_execution_idempotency_scope",
        ),
    ];
    let extra_packument_details = [
        (
            PackageHostRefusalDetail::PackumentSynthesis {
                package_name: build_package_name(Default::default()),
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::DanglingDistTag {
                    dist_tag: build_dist_tag_name(Default::default()),
                    referenced_version: build_package_version(Default::default()),
                },
            },
            "dangling_dist_tag",
        ),
        (
            PackageHostRefusalDetail::PackumentSynthesis {
                package_name: build_package_name(Default::default()),
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::NonCanonicalTarballHost {
                    expected_host: build_canonical_registry_host(Default::default()),
                },
            },
            "non_canonical_tarball_host",
        ),
    ];
    let replayed_err = build_replayed_failure_package_host_error(Default::default());

    // Act
    let pre_str = format!("{competing_detail}");
    let err_str = format!("{competing_err}");
    let err_dbg = format!("{competing_err:?}");
    let parts = competing_err.into_parts();
    let parts_str = format!("{parts}");
    let parts_dbg = format!("{parts:?}");
    let cause_str = format!("{}", parts.cause);
    let cause_dbg = format!("{:?}", parts.cause);
    let rendered_pre_samples: Vec<(String, String, &'static str)> = pre_effect_samples
        .into_iter()
        .map(|(detail, expected_name)| {
            let pre_out = format!("{detail}");
            let wide_out = format!("{}", detail.into_refusal_detail());
            (pre_out, wide_out, expected_name)
        })
        .collect();
    let rendered_authority: Vec<(String, &'static str)> = extra_authority_details
        .into_iter()
        .map(|(detail, expected_kind)| (format!("{detail}"), expected_kind))
        .collect();
    let rendered_packument: Vec<(String, &'static str)> = extra_packument_details
        .into_iter()
        .map(|(detail, expected_kind)| (format!("{detail}"), expected_kind))
        .collect();
    let replayed_str = format!("{replayed_err}");

    // Assert
    for rendered in [&pre_str, &err_str, &parts_str, &cause_str] {
        let low_pos = rendered.find(EXPECTED_LOW_ROOT_HEX);
        let high_pos = rendered.find(EXPECTED_HIGH_ROOT_HEX);
        assert!(low_pos.is_some());
        assert!(high_pos.is_some());
        assert!(low_pos < high_pos);
        assert!(rendered.contains("competing_alias_roots"));
    }
    assert!(err_str.contains("package_host"));
    assert!(err_str.contains("value_refusal"));
    assert!(err_str.contains("alias_lookup_query"));
    assert!(err_str.contains(EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY));
    assert!(err_dbg.contains("PackageHostError"));
    assert!(parts_dbg.contains("PackageHostErrorParts"));
    for dbg_rendered in [&err_dbg, &parts_dbg] {
        assert!(dbg_rendered.contains("value_refusal"));
        assert!(dbg_rendered.contains("CompetingAliasRoots"));
        assert!(dbg_rendered.contains("alias_lookup_query"));
        assert!(dbg_rendered.contains("AssetScoped"));
        assert!(dbg_rendered.contains("DecryptedCredential"));
    }
    assert!(cause_dbg.contains("RefusalDetail"));
    assert!(cause_dbg.contains("CompetingAliasRoots"));
    for rendered in [
        &err_str, &err_dbg, &parts_str, &parts_dbg, &cause_str, &cause_dbg,
    ] {
        assert!(!rendered.contains(SECRET_CANARY_ASCII));
        assert!(!rendered.contains(SECRET_CANARY_HEX));
    }
    for (pre_str, wide_str, expected_name) in rendered_pre_samples {
        assert!(pre_str.contains(expected_name));
        assert!(wide_str.contains(expected_name));
    }
    for (rendered, expected_kind) in rendered_authority {
        assert!(rendered.contains("least_authority_violation"));
        assert!(rendered.contains(expected_kind));
    }
    for (rendered, expected_kind) in rendered_packument {
        assert!(rendered.contains("packument_synthesis"));
        assert!(rendered.contains(expected_kind));
    }
    assert!(replayed_str.contains("replayed_failure"));
    assert!(replayed_str.contains("settled_post_effect_failure"));
} // display_and_debug_refusal_details_render_deterministic_competing_roots_secret_free

/// Covers: XA-04, PR-02, BRANCH-OUTER-EQUALITY-CAUSE-AND-TEST-WRAPPER-EQUALITY
/// Contract: PackageHostErrorCause compares MemberSource by member ignoring opaque sources and RefusalDetail by full value equality, and under test configurations PackageHostError and PackageHostErrorParts also compare SingleUseWrapper descriptor and content in constant time.
/// Arrange: pairs of PackageHostErrorCause, PackageHostError, and PackageHostErrorParts differing in opaque source type, disposition, refusal detail, and single-use wrapper secret bytes.
/// Act: compare equal and unequal pairs via PartialEq.
/// Assert: MemberSource with distinct opaque error types for the same member compares equal, MemberSource != RefusalDetail, differing dispositions/details/single-use contents compare unequal, and matching parts/errors compare equal.
#[test]
fn outer_equality_ignores_opaque_source_and_compares_test_single_use_wrappers() {
    // Arrange
    let secret_form = SecretFormDescriptor::DecryptedCredential {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let cause_member_a = PackageHostErrorCause::MemberSource {
        member: PackageHostIdentifier::Npm,
        source: Box::new(build_sample_package_host_member_error(
            SamplePackageHostMemberErrorOverrides {
                label: Some("first_opaque_label".to_owned()),
            },
        )),
    };
    let cause_member_b = PackageHostErrorCause::MemberSource {
        member: PackageHostIdentifier::Npm,
        source: Box::new(PackageHostDeclarationError::EmptyRawRequest),
    };
    let cause_refusal_a =
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::LiveLeaseConflict);
    let cause_refusal_b =
        PackageHostErrorCause::RefusalDetail(PackageHostRefusalDetail::KeyPayloadMismatch);

    let err_same_member_a =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(build_sample_package_host_member_error(
                SamplePackageHostMemberErrorOverrides {
                    label: Some("alpha".to_owned()),
                },
            ))),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });
    let err_same_member_b =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            source: Some(Box::new(PackageHostDeclarationError::EmptyRawRequest)),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });
    let err_different_disposition =
        build_post_custody_member_package_host_error(Default::default());
    let different_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0x42_u8; 32]),
            },
        ))),
    });
    let err_different_secret_content =
        build_pre_effect_member_package_host_error(PreEffectMemberErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                different_wrapper,
            )])),
            ..Default::default()
        });

    let parts_a = build_package_host_error_parts(Default::default());
    let parts_b = build_package_host_error_parts(Default::default());
    let parts_diff = build_package_host_error_parts(PackageHostErrorPartsOverrides {
        disposition: Some(PackageHostDisposition::PreEffectFailure),
        cause: Some(PackageHostErrorCause::RefusalDetail(
            PackageHostRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let causes_same_member_eq = cause_member_a == cause_member_b;
    let cause_member_vs_refusal_eq = cause_member_a == cause_refusal_a;
    let distinct_refusals_eq = cause_refusal_a == cause_refusal_b;
    let errs_same_member_eq = err_same_member_a == err_same_member_b;
    let errs_diff_disp_eq = err_same_member_a == err_different_disposition;
    let errs_diff_secret_eq = err_same_member_a == err_different_secret_content;
    let parts_matching_eq = parts_a == parts_b;
    let parts_diff_eq = parts_a == parts_diff;

    // Assert
    assert!(causes_same_member_eq);
    assert!(!cause_member_vs_refusal_eq);
    assert!(!distinct_refusals_eq);
    assert!(errs_same_member_eq);
    assert!(!errs_diff_disp_eq);
    assert!(!errs_diff_secret_eq);
    assert!(parts_matching_eq);
    assert!(!parts_diff_eq);
} // outer_equality_ignores_opaque_source_and_compares_test_single_use_wrappers
