//! Unit tests for `IPackageHostPort::invoke` inner-error propagation, `PR-02` alias resolution & competing roots, `PR-09` packument synthesis, and loopback readiness/tarball/packument serving in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use cas_port::call::{CasCallDeps, CasRegisteredMember};
use cas_port::declaration::{CasIdentifier, build_cas_member_declaration};
use cas_port::port_substitute::CasSubstituteState;
use package_host_port::declaration::{
    AliasLookupQueryView, AliasResolutionRecordView, AliasStatementRecord,
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, ClientHeldAliasEvidence, LedgerAliasCandidate, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackOutboundResponseView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostOperationKind, PackumentSynthesisInputViewOverrides, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView, UpstreamRegistryAvailability,
    build_packument_synthesis_input_view,
};
use package_host_port::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
    VerifiedPackageHostOutputView,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};
use storage_port::error::StoragePreCustodyDisposition;
use storage_port::port_substitute::{
    StorageOuterEdgePreCustodyFault, StorageSubstituteServiceState,
};

use crate::error::{NpmPackageHostError, NpmPackageHostFailureCategory};
use crate::settings::NpmPackageHostSettingsConstructorParamsOverrides;

use super::interface::NpmPackageHostAdapter;
use super::mock::{
    NpmPackageHostAdapterConstructorParamsOverrides, NpmPackageHostInnerDepsOverrides,
    build_npm_package_host_adapter_constructor_params, build_npm_package_host_inner_deps,
};
use super::test_support_harness::{
    TamperedTarballCasPort, build_cas_deps_with_state, build_default_adapter_with_settings,
    build_real_ct_merkle_hashing_deps, build_resolutions_storage_deps,
    default_loopback_plan_params, make_alias_key, make_dist_tag, run_async, test_stage_key,
};
use super::test_support_seeding::{
    build_ustar_tarball_with_package_json, compute_tarball_commitment, seed_tarball_and_resolution,
};

/// Covers: XA-04@v2, PR-01, PR-02, PR-09, BRANCH-INVOKE-INNER-FAMILY-ERROR-PROPAGATED, BRANCH-INVOKE-ALIAS-RESOLVED-OR-ABSENT, BRANCH-INVOKE-ALIAS-COMPETING-ROOTS-REFUSAL, BRANCH-INVOKE-PACKUMENT-SYNTHESIZED-ONLINE-OR-OUTAGE, BRANCH-INVOKE-PACKUMENT-SYNTHESIS-REFUSAL
/// Contract: IPackageHostPort::invoke propagates inner storage errors intact, resolves absent/competing alias lookups fail-closed with competing_roots(), and synthesizes online/outage portable packuments while refusing online dangling dist-tags.
/// Arrange: an adapter with a failing storage substitute for inner-error propagation and a healthy default adapter for alias and packument invocations.
/// Act: invoke failing-storage tarball lookup, absent alias lookup, competing-roots alias lookup, outage packument synthesis, and online dangling dist-tag refusal.
/// Assert: storage error downcasts to InnerStorage, absent alias returns AbsentFromLedger, competing roots exposes competing_roots().is_some(), outage packument succeeds, and dangling online dist-tag fails with PackumentSynthesis.
#[test]
fn invoke_propagates_inner_errors_and_handles_alias_and_packument_contracts() {
    // Arrange
    let failing_storage =
        build_resolutions_storage_deps(StorageSubstituteServiceState::OuterEdgePreCustodyFailure {
            disposition: StoragePreCustodyDisposition::PreEffectFailure,
            fault: StorageOuterEdgePreCustodyFault::StoreUnavailable,
        });
    let failing_adapter =
        match NpmPackageHostAdapter::try_new(build_npm_package_host_adapter_constructor_params(
            build_npm_package_host_inner_deps(
                build_real_ct_merkle_hashing_deps(),
                failing_storage,
                build_cas_deps_with_state(CasSubstituteState::Healthy),
                NpmPackageHostInnerDepsOverrides::default(),
            ),
            NpmPackageHostAdapterConstructorParamsOverrides::default(),
        )) {
            Ok(a) => a,
            Err(err) => unreachable!("failing-storage adapter try_new failed: {err}"),
        };
    let healthy_adapter = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );

    let loopback_params = PackageHostPortParams {
        plan_params: default_loopback_plan_params(&failing_adapter),
    };
    let tgz_req = match LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: loopback_params.expected_input_forms().loopback_request,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::Tarball {
                alias_key: make_alias_key("missing-pkg", "1.0.0"),
            },
            raw_byte_length: 56,
        }),
    }) {
        Ok(p) => p,
        Err(err) => unreachable!("tgz req failed: {err}"),
    };

    let mut alias_plan = default_loopback_plan_params(&healthy_adapter);
    alias_plan.operation_kind = PackageHostOperationKind::ResolveClientEvidenceAlias;
    let alias_params = PackageHostPortParams {
        plan_params: alias_plan,
    };
    let absent_query =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: alias_params.expected_input_forms().alias_lookup,
            view: ClientEvidenceAliasView::LookupQuery(AliasLookupQueryView {
                alias_key: make_alias_key("absent-pkg", "1.0.0"),
                ledger_candidates: Vec::new(),
                client_evidence: ClientHeldAliasEvidence {
                    lockfile_integrity: None,
                    verified_source_key_ids: BTreeSet::new(),
                    decrypted_root_integrities: BTreeMap::new(),
                },
            }),
        });
    let root_a = match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0x11; MERKLE_ROOT_BYTE_LENGTH],
    }) {
        Ok(r) => r,
        Err(err) => unreachable!("root_a failed: {err}"),
    };
    let root_b = match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0x22; MERKLE_ROOT_BYTE_LENGTH],
    }) {
        Ok(r) => r,
        Err(err) => unreachable!("root_b failed: {err}"),
    };
    let dep = match DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [0x33; BYTES64_IDENTIFIER_BYTES],
        },
    }) {
        Ok(d) => d,
        Err(err) => unreachable!("dep failed: {err}"),
    };
    let competing_query =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: alias_params.expected_input_forms().alias_lookup,
            view: ClientEvidenceAliasView::LookupQuery(AliasLookupQueryView {
                alias_key: make_alias_key("competing-pkg", "1.0.0"),
                ledger_candidates: vec![
                    LedgerAliasCandidate {
                        asset_root: root_b,
                        deployment_id: dep.clone(),
                        statement: AliasStatementRecord::RecordedAbsence,
                    },
                    LedgerAliasCandidate {
                        asset_root: root_a,
                        deployment_id: dep,
                        statement: AliasStatementRecord::RecordedAbsence,
                    },
                ],
                client_evidence: ClientHeldAliasEvidence {
                    lockfile_integrity: None,
                    verified_source_key_ids: BTreeSet::new(),
                    decrypted_root_integrities: BTreeMap::new(),
                },
            }),
        });

    let mut pack_online_plan = default_loopback_plan_params(&healthy_adapter);
    pack_online_plan.operation_kind = PackageHostOperationKind::SynthesizePortablePackument;
    pack_online_plan.upstream_availability = UpstreamRegistryAvailability::Available;
    let pack_online_params = PackageHostPortParams {
        plan_params: pack_online_plan,
    };
    let mut pack_outage_plan = pack_online_plan;
    pack_outage_plan.upstream_availability = UpstreamRegistryAvailability::Outage;
    let pack_outage_params = PackageHostPortParams {
        plan_params: pack_outage_plan,
    };
    let mut dangling_view =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default());
    dangling_view.source_dist_tags.insert(
        make_dist_tag("canary"),
        make_alias_key("ignored", "9.9.9").version().clone(),
    );
    let online_dangling_prod =
        match PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor: pack_online_params.expected_input_forms().packument_input,
            view: PortablePackumentView::SynthesisInput(dangling_view.clone()),
        }) {
            Ok(p) => p,
            Err(err) => unreachable!("online dangling prod failed: {err}"),
        };
    let outage_dangling_prod =
        match PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor: pack_outage_params.expected_input_forms().packument_input,
            view: PortablePackumentView::SynthesisInput(dangling_view),
        }) {
            Ok(p) => p,
            Err(err) => unreachable!("outage dangling prod failed: {err}"),
        };

    // Act
    let (inner_err, absent_out, competing_err, outage_out, online_err) = run_async(async {
        let e_inner = match failing_adapter
            .invoke(
                loopback_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x31),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: tgz_req,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await
        {
            Err(e) => e,
            Ok(_) => unreachable!("failing storage must propagate error"),
        };
        let abs_prod = match absent_query {
            Ok(p) => p,
            Err(err) => unreachable!("absent query failed: {err}"),
        };
        let out_abs = match healthy_adapter
            .invoke(
                alias_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x32),
                    input: PackageHostInput::ResolveClientEvidenceAlias {
                        alias_lookup: abs_prod,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await
        {
            Ok(o) => o,
            Err(err) => unreachable!("absent alias failed: {err}"),
        };
        let comp_prod = match competing_query {
            Ok(p) => p,
            Err(err) => unreachable!("competing query failed: {err}"),
        };
        let e_comp = match healthy_adapter
            .invoke(
                alias_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x33),
                    input: PackageHostInput::ResolveClientEvidenceAlias {
                        alias_lookup: comp_prod,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await
        {
            Err(e) => e,
            Ok(_) => unreachable!("competing roots must fail closed"),
        };
        let out_outage = match healthy_adapter
            .invoke(
                pack_outage_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x34),
                    input: PackageHostInput::SynthesizePortablePackument {
                        packument_input: outage_dangling_prod,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await
        {
            Ok(o) => o,
            Err(err) => unreachable!("outage packument failed: {err}"),
        };
        let e_online = match healthy_adapter
            .invoke(
                pack_online_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x35),
                    input: PackageHostInput::SynthesizePortablePackument {
                        packument_input: online_dangling_prod,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await
        {
            Err(e) => e,
            Ok(_) => unreachable!("online dangling dist-tag must be refused"),
        };
        (e_inner, out_abs, e_comp, out_outage, e_online)
    });

    // Assert
    let inner_npm = inner_err.downcast_member_source::<NpmPackageHostError>();
    assert_eq!(
        inner_npm.map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::InnerStorage)
    );
    assert!(
        inner_npm
            .and_then(NpmPackageHostError::inner_storage_error)
            .is_some()
    );
    let decoded_abs = absent_out.decode_verified_output(alias_params);
    assert!(matches!(
        decoded_abs,
        Ok(VerifiedPackageHostOutputView::AliasResolution(
            AliasResolutionRecordView::AbsentFromLedger { .. }
        ))
    ));
    assert!(competing_err.competing_roots().is_some());
    assert_eq!(
        competing_err.competing_roots().map(|r| r.roots().len()),
        Some(2)
    );
    assert!(
        outage_out
            .decode_verified_output(pack_outage_params)
            .is_ok()
    );
    assert_eq!(
        online_err
            .downcast_member_source::<NpmPackageHostError>()
            .map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::PackumentSynthesis)
    );
} // invoke_propagates_inner_errors_and_handles_alias_and_packument_contracts

/// Covers: PR-01, PR-02, PR-09, XA-01, BRANCH-INVOKE-LOOPBACK-READINESS-PING, BRANCH-INVOKE-LOOPBACK-TARBALL-VERIFIED-OR-REFUSED, BRANCH-INVOKE-LOOPBACK-PACKUMENT-SERVED-OR-REFUSED
/// Contract: ServeLoopbackRequest serves ReadinessPing, verified CAS tarballs (refusing unregistered aliases and tampered roots), and zero-metadata-store packuments extracted exclusively from verified USTAR tarballs.
/// Arrange: healthy adapter seeded with a real USTAR tarball containing package/package.json in Resolutions V1 and CasPortSubstitute, plus a second adapter wired with TamperedTarballCasPort.
/// Act: invoke ReadinessPing, verified Tarball, Packument, unregistered Tarball, and tampered-root Tarball.
/// Assert: ping, verified tarball, and zero-metadata-store packument succeed; unregistered tarball returns UnregisteredAlias; tampered tarball returns VerifiedTarballMismatch.
#[test]
fn invoke_serves_loopback_ping_verified_tarball_and_zero_metadata_packument() {
    // Arrange
    let adapter = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let alias_key = make_alias_key("@chaintorrent/demo-pkg", "1.2.3");
    let pkg_json = br#"{"name":"@chaintorrent/demo-pkg","version":"1.2.3"}"#;
    let tarball_bytes = build_ustar_tarball_with_package_json(pkg_json);
    let port_params = PackageHostPortParams {
        plan_params: default_loopback_plan_params(&adapter),
    };
    let inbound_form = port_params.expected_input_forms().loopback_request;

    // Act
    let (ping_out, tgz_out, pack_out, unreg_err, mismatch_err) = run_async(async {
        let seeded_entry = seed_tarball_and_resolution(
            &adapter,
            alias_key.clone(),
            &tarball_bytes,
            BTreeSet::from([make_dist_tag("latest")]),
            0x41,
        )
        .await;

        let make_req = |route: LoopbackRegistryRoute| -> LoopbackRegistryProduct {
            match LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                form_descriptor: inbound_form,
                view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                    method: LoopbackHttpMethod::Get,
                    route,
                    raw_byte_length: 64,
                }),
            }) {
                Ok(p) => p,
                Err(err) => unreachable!("req build failed: {err}"),
            }
        };

        let ping_res = adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x51),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: make_req(LoopbackRegistryRoute::ReadinessPing),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
        let tgz_res = adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x52),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: make_req(LoopbackRegistryRoute::Tarball {
                            alias_key: alias_key.clone(),
                        }),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
        let pack_res = adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x53),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: make_req(LoopbackRegistryRoute::Packument {
                            package_name: alias_key.package_name().clone(),
                        }),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
        let unreg_res = adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x54),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: make_req(LoopbackRegistryRoute::Tarball {
                            alias_key: make_alias_key("unknown-pkg", "0.1.0"),
                        }),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;

        let hashing_deps = build_real_ct_merkle_hashing_deps();
        let wrong_commitment = compute_tarball_commitment(&hashing_deps, b"tampered-tar");
        let cas_decl = build_cas_member_declaration(Default::default());
        let tampered_cas = CasCallDeps {
            members: BTreeMap::from([(
                CasIdentifier::Filesystem,
                CasRegisteredMember {
                    declaration: cas_decl,
                    port: Box::new(TamperedTarballCasPort {
                        expected_root: seeded_entry.asset_root,
                        wrong_commitment,
                    }),
                },
            )]),
        };
        let tampered_adapter =
            match NpmPackageHostAdapter::try_new(build_npm_package_host_adapter_constructor_params(
                build_npm_package_host_inner_deps(
                    hashing_deps,
                    adapter.inner_deps.storage_deps.clone(),
                    tampered_cas,
                    NpmPackageHostInnerDepsOverrides::default(),
                ),
                NpmPackageHostAdapterConstructorParamsOverrides::default(),
            )) {
                Ok(a) => a,
                Err(err) => unreachable!("tampered adapter build failed: {err}"),
            };
        let mismatch_res = tampered_adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x55),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: make_req(LoopbackRegistryRoute::Tarball {
                            alias_key: alias_key.clone(),
                        }),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;

        (
            ping_res,
            tgz_res,
            pack_res,
            match unreg_res {
                Err(e) => e,
                Ok(_) => unreachable!("unregistered tarball must fail"),
            },
            match mismatch_res {
                Err(e) => e,
                Ok(_) => unreachable!("tampered tarball must fail"),
            },
        )
    });

    // Assert
    assert!(matches!(
        ping_out.and_then(|o| o.decode_verified_output(port_params)),
        Ok(VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::ReadinessAck { .. }
        ))
    ));
    assert!(matches!(
        tgz_out.and_then(|o| o.decode_verified_output(port_params)),
        Ok(VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::TarballServed { tarball_bytes: ref served, .. }
        )) if served == &tarball_bytes
    ));
    assert!(matches!(
        pack_out.and_then(|o| o.decode_verified_output(port_params)),
        Ok(VerifiedPackageHostOutputView::LoopbackResponse(
            LoopbackOutboundResponseView::PackumentServed { .. }
        ))
    ));
    assert_eq!(
        unreg_err
            .downcast_member_source::<NpmPackageHostError>()
            .map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::UnregisteredAlias)
    );
    assert_eq!(
        mismatch_err
            .downcast_member_source::<NpmPackageHostError>()
            .map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::VerifiedTarballMismatch)
    );
} // invoke_serves_loopback_ping_verified_tarball_and_zero_metadata_packument
