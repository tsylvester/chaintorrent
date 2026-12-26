//! Unit tests for `IPackageHostPort::invoke` loopback route serving and fail-closed refusals on `InMemoryPackageHostPortSubstitute`.

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};

use crate::declaration::{
    DecodePortablePackumentParams, DistTagNameConstructorParamsOverrides, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackOutboundResponseView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostAuthorityScope, PackageHostStagePlanParamsOverrides,
    PackageNameConstructorParamsOverrides, PackageNamespaceIdentifier,
    PackageVersionConstructorParamsOverrides, PortablePackumentView, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParamsOverrides, arb_malformed_loopback_registry_product,
    build_dist_tag_name, build_package_alias_key, build_package_host_stage_plan_params,
    build_package_name, build_package_version,
};
use crate::error::{
    PackageHostDisposition, PackageHostError, PackageHostRefusalDetail,
    PackumentSynthesisFailureReason, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
    VerifiedPackageHostOutputView,
};

use super::test_harness::{poll_ready, sample_one};
use super::{
    InMemoryPackageHostPortSubstituteOverrides, SeededPackageTarballRecordOverrides,
    UpsertSeededDistTagsParamsOverrides, UpsertSeededTarballParamsOverrides,
    build_in_memory_package_host_port_substitute, build_seeded_package_tarball_record,
    build_upsert_seeded_dist_tags_params, build_upsert_seeded_tarball_params,
};

/// Covers: XA-01@v3, PR-01@v3, PR-09@v3, BRANCH-SUBSTITUTE-INVOKE-LOOPBACK-READINESS-PACKUMENT-OR-TARBALL@v3, BRANCH-SUBSTITUTE-INVOKE-LOOPBACK-REFUSAL@v3
/// Contract: loopback invoke serves ReadinessPing, online/outage Packument (pruning dangling dist-tags during Outage), and Tarball, and refuses malformed frames, missing packuments, online dangling dist-tags, unregistered tarballs, and simulated root mismatches.
/// Arrange: InMemoryPackageHostPortSubstitute with seeded tarball, dangling dist-tag, and root-mismatch variant.
/// Act: invoke GET/HEAD ping, online/outage packument, tarball, missing packument, unregistered tarball, root-mismatch tarball, and malformed loopback product.
/// Assert: valid routes decode cleanly with served_loopback_count == 4; online dangling, missing packument, unregistered tarball, and root-mismatch refusals equal their whole expected PackageHostError values; malformed loopback refusal has ValueRefusal disposition, zero unconsumed single-use inputs, and Declaration detail; refused_count == 5.
#[test]
fn invoke_serves_and_refuses_loopback_routes() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let default_pkg = build_package_name(PackageNameConstructorParamsOverrides::default());
    let default_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let params = PackageHostPortParams {
        plan_params: build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides::default(),
        ),
    };
    let make_lb = |method: LoopbackHttpMethod, route: LoopbackRegistryRoute| {
        let req = LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: params.expected_input_forms().loopback_request,
            view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                method,
                route,
                raw_byte_length: 64,
            }),
        })
        .expect("loopback request encodes");
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: req,
            },
            single_use_inputs: BTreeMap::new(),
        }
    };

    // Act — valid HEAD ping, Packument, Tarball
    let head_out = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Head,
            LoopbackRegistryRoute::ReadinessPing,
        ),
    ))
    .expect("ready")
    .expect("HEAD ping succeeds");
    let pack_out = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Packument {
                package_name: default_pkg.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect("packument succeeds");
    let tarball_out = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Tarball {
                alias_key: default_alias.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect("tarball succeeds");

    // Add dangling dist-tag: online must fail closed, Outage must prune and succeed
    let canary_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("canary".to_owned()),
    });
    let canary_version = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("9.0.0".to_owned()),
    });
    let mut dangling_tags = BTreeMap::from([
        (
            build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
            build_package_version(PackageVersionConstructorParamsOverrides::default()),
        ),
        (canary_tag.clone(), canary_version.clone()),
    ]);
    substitute
        .upsert_seeded_dist_tags(build_upsert_seeded_dist_tags_params(
            UpsertSeededDistTagsParamsOverrides {
                dist_tags: Some(std::mem::take(&mut dangling_tags)),
                ..UpsertSeededDistTagsParamsOverrides::default()
            },
        ))
        .expect("dangling tag upserted");
    let online_dangling_err = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Packument {
                package_name: default_pkg.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect_err("online dangling dist-tag must refuse");

    substitute.set_upstream_availability(UpstreamRegistryAvailability::Outage);
    let outage_pack_out = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Packument {
                package_name: default_pkg.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect("outage packument prunes dangling tag");
    substitute.set_upstream_availability(UpstreamRegistryAvailability::Available);

    // Missing package packument, unregistered tarball, simulated root mismatch, malformed frame
    let missing_pkg = build_package_name(PackageNameConstructorParamsOverrides {
        name: Some("missing-pkg".to_owned()),
    });
    let missing_pack_err = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Packument {
                package_name: missing_pkg.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect_err("missing package packument must refuse");

    let unreg_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(missing_pkg.clone()),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    });
    let unreg_err = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Tarball {
                alias_key: unreg_alias.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect_err("unregistered tarball must refuse");

    let mismatch_record =
        build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides {
            simulate_root_mismatch: Some(true),
            ..SeededPackageTarballRecordOverrides::default()
        });
    substitute
        .upsert_seeded_tarball(build_upsert_seeded_tarball_params(
            UpsertSeededTarballParamsOverrides {
                record: Some(mismatch_record.clone()),
                ..UpsertSeededTarballParamsOverrides::default()
            },
        ))
        .expect("root mismatch record upserted");
    let mismatch_err = poll_ready(substitute.invoke(
        params,
        make_lb(
            LoopbackHttpMethod::Get,
            LoopbackRegistryRoute::Tarball {
                alias_key: default_alias.clone(),
            },
        ),
    ))
    .expect("ready")
    .expect_err("simulated root mismatch must refuse");

    let bad_product = sample_one(
        arb_malformed_loopback_registry_product(params.expected_input_forms().loopback_request),
        0x11,
    );
    let decode_err = poll_ready(substitute.invoke(
        params,
        PackageHostPortPayload {
            idempotency_key: build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides::default(),
            ),
            input: PackageHostInput::ServeLoopbackRequest {
                loopback_request: bad_product,
            },
            single_use_inputs: BTreeMap::new(),
        },
    ))
    .expect("ready")
    .expect_err("corrupt loopback product must refuse");

    // Assert
    assert_eq!(
        head_out
            .decode_verified_output(params)
            .expect("head decodes"),
        VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::ReadinessAck {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            }
        )
    );
    assert!(matches!(
        pack_out
            .decode_verified_output(params)
            .expect("pack decodes"),
        VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::PackumentServed { .. }
        )
    ));
    assert!(matches!(
        tarball_out
            .decode_verified_output(params)
            .expect("tarball decodes"),
        VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::TarballServed { .. }
        )
    ));
    if let VerifiedPackageHostOutputView::LoopbackResponse(
        LoopbackOutboundResponseView::PackumentServed { packument, .. },
    ) = outage_pack_out
        .decode_verified_output(params)
        .expect("outage decodes")
    {
        let decoded = packument
            .decode_receipt(DecodePortablePackumentParams {
                accepted_form: packument.form_descriptor(),
            })
            .expect("packument receipt valid");
        if let PortablePackumentView::AssembledPackument(assembled) = decoded {
            assert_eq!(assembled.dist_tags.len(), 1);
        } else {
            panic!("expected AssembledPackument view");
        }
    } else {
        panic!("expected PackumentServed response");
    }
    assert_eq!(
        online_dangling_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: default_pkg,
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::DanglingDistTag {
                    dist_tag: canary_tag,
                    referenced_version: canary_version,
                },
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        missing_pack_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::PackumentSynthesis {
                package_name: missing_pkg,
                upstream_availability: UpstreamRegistryAvailability::Available,
                reason: PackumentSynthesisFailureReason::NoDecryptableVersions,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        unreg_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::UnregisteredPackageAlias {
                alias_key: unreg_alias,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        mismatch_err,
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::VerifiedTarballRootMismatch {
                alias_key: default_alias,
                expected_root: mismatch_record.asset_root,
                deployment_id: mismatch_record.deployment_id,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        })
    );
    assert_eq!(
        decode_err.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert!(!decode_err.has_unconsumed_single_use_inputs());
    assert!(matches!(
        decode_err.refusal_detail(),
        Some(PackageHostRefusalDetail::Declaration(_))
    ));
    let snap = substitute.snapshot();
    assert_eq!(snap.served_loopback_count, 4);
    assert_eq!(snap.refused_count, 5);
} // invoke_serves_and_refuses_loopback_routes
