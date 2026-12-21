//! Unit tests covering secret-free `Display`/`Debug` formatting on [`PreEffectPackageHostRefusalDetail`], [`PackageHostRefusalDetail`], and [`super::interface::PackageHostError`], including deterministic `PR-02` competing-root hex.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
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
    PackageHostAuthorityViolation, PackageHostRefusalDetail, PackageHostSlot,
    PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail,
};
use super::mock::{
    PreEffectRefusalErrorParamsOverrides, build_package_host_error,
    build_replayed_failure_package_host_error,
};

const SECRET_CANARY_ASCII: &str = "SECRET-CANARY-BYTES-DO-NOT-PRINT";
const SECRET_CANARY_HEX: &str = "5345435245542d43414e4152592d42595445532d444f2d4e4f542d5052494e54";
const EXPECTED_SECRET_SINGLE_USE_FORM_DISPLAY: &str =
    "asset_scope:identity_signing_key:custody_protected:32B";
const EXPECTED_LOW_ROOT_HEX: &str = "11111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111";
const EXPECTED_HIGH_ROOT_HEX: &str = "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab";

/// Covers: XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, BRANCH-DISPLAY-AND-DEBUG-REFUSAL-DETAIL-SECRET-FREE
/// Contract: Display and Debug on PreEffectPackageHostRefusalDetail, PackageHostRefusalDetail, PackageHostErrorCause, PackageHostErrorParts, and PackageHostError render canonical disposition/detail names, deterministic ascending lowercase hex competing roots on PR-02 refusals, and form-descriptor-only single-use summaries with zero secret bytes.
/// Arrange: a CompetingAliasRoots error carrying two distinct CtMerkle512Roots and a secret-canary SingleUseWrapper, all 13 pre-effect refusal details, ReplayedFailure, and every PackageHostAuthorityViolation and PackumentSynthesisFailureReason arm.
/// Act: format Display and Debug on the competing-roots error, its parts, and its cause, and format Display across every refusal detail variant and nested authority-violation and packument-reason arm.
/// Assert: competing-roots Display orders the smaller root hex strictly ahead of the larger root hex alongside package_host, disposition, detail name, slot name, and form descriptor; Debug includes struct, disposition, cause, slot, and form-descriptor metadata; every variant Display carries its detail name and nested kind name (with ReplayedFailure carrying settled_post_effect_failure); and zero secret canary bytes appear in any output.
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
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(SECRET_CANARY_ASCII.as_bytes().to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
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
                violation: PackageHostAuthorityViolation::WriteVerbOnReadOnlyEndpoint,
            },
            "write_verb_on_read_only_endpoint",
        ),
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
                upstream_availability: UpstreamRegistryAvailability::Outage,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            "no_decryptable_versions",
        ),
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
        assert!(dbg_rendered.contains("IdentitySigningKey"));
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
