//! Unit tests for the private `127.0.0.1` loopback TCP listener, `package-host-port` producer/consumer/port contract runners, and `telemetry_capture::capture::arm` instrumentation assertions in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use cas_port::declaration::CasIdentifier;
use cas_port::port_substitute::CasSubstituteState;
use hashing_port::declaration::HashingIdentifier;
use package_host_port::call::{
    PackageHostConsumerContractPayload, PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams, PackageHostProducerContractPayload,
    run_package_host_consumer_contract, run_package_host_producer_contract,
};
use package_host_port::declaration::{
    LoopbackHttpMethod, LoopbackInboundRequestView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostIdentifier, PackageHostInputSlot, PreParseRequestCeilingConstructorParamsOverrides,
    build_package_alias_key, build_pre_parse_request_ceiling,
};
use package_host_port::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
};
use package_host_port::port_substitute::{
    PackageHostPortContractCheck, PackageHostPortContractDeps,
    PackageHostPortContractParamsOverrides, PackageHostPortContractPayloadOverrides,
    build_package_host_port_contract_params, build_package_host_port_contract_payload,
    run_package_host_port_contract,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::declaration::StorageIdentifier;
use telemetry_capture::capture::{ArmCaptureParams, arm};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::declaration::{
    NpmPackageHostDeclarationBundleOverrides, build_npm_package_host_declaration_bundle,
};
use crate::error::NpmPackageHostFailureCategory;
use crate::settings::{
    NpmPackageHostSettingsConstructorParamsOverrides, build_npm_package_host_settings,
};

use super::http_wire::parse_loopback_http_request;
use super::interface::{
    NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, NPM_PACKAGE_HOST_TRACE_TARGET, NpmPackageHostAdapter,
    NpmPackageHostAdapterConstructorParams, NpmPackageHostBoundSettingKind,
    NpmPackageHostInnerDeps, StartLoopbackListenerParams,
};
use super::mock::{
    ParseLoopbackHttpRequestParamsOverrides, build_parse_loopback_http_request_params,
};
use super::test_support_harness::{
    DelayedStoragePort, build_cas_deps_with_state, build_default_adapter_with_settings,
    build_real_ct_merkle_hashing_deps, build_resolutions_storage_declaration,
    default_loopback_plan_params, make_alias_key, make_dist_tag, run_async, run_async_paused,
    test_stage_key,
};
use super::test_support_seeding::{
    build_ustar_tarball_with_package_json, seed_tarball_and_resolution,
};

async fn send_loopback_request(port: u16, raw_request: &[u8]) -> Vec<u8> {
    let mut stream = match TcpStream::connect((NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, port)).await {
        Ok(s) => s,
        Err(err) => unreachable!("loopback TCP connect failed: {err}"),
    };
    assert!(stream.write_all(raw_request).await.is_ok());
    let mut response = Vec::new();
    assert!(stream.read_to_end(&mut response).await.is_ok());
    response
}

/// Covers: XA-01, XA-02, PR-01, PR-09, BRANCH-LISTENER-BIND-TRANSPORT-FAILURE, BRANCH-LISTENER-SERVE-LOOPBACK-AND-SHUTDOWN
/// Contract: start_loopback_listener confines bind collisions into LoopbackTransport (BindAddressInUse) and, when free, serves live 127.0.0.1 HTTP/1.1 GET/HEAD ping, packument, tarball, and 405 write refusals until shutdown().
/// Arrange: an occupied 127.0.0.1 port, an adapter bound to that port seeded with a verified USTAR tarball, and StartLoopbackListenerParams.
/// Act: attempt start_loopback_listener while occupied, release the port, start the server, issue live HTTP/1.1 requests over 127.0.0.1, and call shutdown().
/// Assert: occupied bind returns LoopbackTransport; live server returns 200 OK for GET/HEAD ping, packument, and tarball, 405 for PUT, and shuts down cleanly.
#[test]
fn loopback_listener_confines_bind_failure_serves_http_and_shuts_down() {
    // Arrange
    let occupied = match StdTcpListener::bind((NPM_PACKAGE_HOST_LOOPBACK_BIND_IPV4, 0)) {
        Ok(l) => l,
        Err(err) => unreachable!("ephemeral loopback bind failed: {err}"),
    };
    let port = match occupied.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => unreachable!("local_addr failed: {err}"),
    };
    let adapter = Arc::new(build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides {
            loopback_bind_port: Some(port),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        },
    ));
    let alias_key = make_alias_key("live-pkg", "1.0.0");
    let pkg_json = br#"{"name":"live-pkg","version":"1.0.0"}"#;
    let tarball_bytes = build_ustar_tarball_with_package_json(pkg_json);
    let listener_params = StartLoopbackListenerParams {
        plan_params: default_loopback_plan_params(&adapter),
        base_execution_key: build_execution_stage_idempotency_key(
            ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
        ),
    };

    // Act
    let (bind_err, bound_port, server_debug, ping_resp, head_resp, pack_resp, tgz_resp, put_resp) =
        run_async(async {
            let _ = seed_tarball_and_resolution(
                &adapter,
                alias_key.clone(),
                &tarball_bytes,
                BTreeSet::from([make_dist_tag("latest")]),
                0x61,
            )
            .await;

            let err = match adapter.start_loopback_listener(listener_params).await {
                Err(e) => e,
                Ok(_) => unreachable!("occupied bind must fail"),
            };
            drop(occupied);

            let server = match adapter.start_loopback_listener(listener_params).await {
                Ok(s) => s,
                Err(e) => unreachable!("free loopback bind failed: {e}"),
            };
            let b_port = server.bound_port();
            let dbg = format!("{server:?}");

            let host = format!("127.0.0.1:{b_port}");
            let ping = send_loopback_request(
                b_port,
                format!("GET /-/ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
            .await;
            let head = send_loopback_request(
                b_port,
                format!("HEAD /-/ping HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
            .await;
            let pack = send_loopback_request(
                b_port,
                format!("GET /live-pkg HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
            .await;
            let tgz = send_loopback_request(
                b_port,
                format!("GET /live-pkg/-/live-pkg-1.0.0.tgz HTTP/1.1\r\nHost: {host}\r\n\r\n")
                    .as_bytes(),
            )
            .await;
            let put = send_loopback_request(
                b_port,
                format!("PUT /live-pkg HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            )
            .await;

            server.shutdown().await;
            (err, b_port, dbg, ping, head, pack, tgz, put)
        });

    // Assert
    assert_eq!(
        bind_err.category(),
        NpmPackageHostFailureCategory::LoopbackTransport
    );
    assert_eq!(bound_port, port);
    assert!(server_debug.contains("NpmPackageHostLoopbackServer"));
    assert!(String::from_utf8_lossy(&ping_resp).starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(String::from_utf8_lossy(&head_resp).starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(head_resp.ends_with(b"\r\n\r\n"));
    let pack_str = String::from_utf8_lossy(&pack_resp);
    assert!(pack_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(pack_str.contains("https://registry.npmjs.org/live-pkg/-/live-pkg-1.0.0.tgz"));
    assert!(tgz_resp.ends_with(&tarball_bytes));
    assert!(String::from_utf8_lossy(&put_resp).starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
} // loopback_listener_confines_bind_failure_serves_http_and_shuts_down

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09
/// Contract: NpmPackageHostAdapter wired with real concrete-hashing-ct-merkle, InMemoryStoragePort, and CasPortSubstitute passes run_package_host_producer_contract, run_package_host_consumer_contract, and run_package_host_port_contract.
/// Arrange: default NpmPackageHostAdapter seeded with the contract corpus's default @chaintorrent/example-pkg@1.0.0 USTAR tarball, wrapped via into_call_deps().
/// Act: execute run_package_host_producer_contract, run_package_host_consumer_contract, and run_package_host_port_contract.
/// Assert: all three contract runners return Ok and verify every PackageHostPortContractCheck variant.
#[test]
fn adapter_passes_package_host_producer_consumer_and_port_contracts() {
    // Arrange
    let adapter = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let default_alias = build_package_alias_key(Default::default());
    let pkg_json = br#"{"name":"@chaintorrent/example-pkg","version":"1.0.0"}"#;
    let tarball_bytes = build_ustar_tarball_with_package_json(pkg_json);
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    let port_params =
        build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
            cases_per_form: Some(1),
            ..PackageHostPortContractParamsOverrides::default()
        });

    // Act
    let (prod_res, cons_res, port_res) = run_async(async {
        let _ = seed_tarball_and_resolution(
            &adapter,
            default_alias,
            &tarball_bytes,
            BTreeSet::from([make_dist_tag("latest")]),
            0x77,
        )
        .await;
        let call_deps = adapter.into_call_deps();
        let runner_deps = PackageHostContractRunnerDeps {
            call_deps: call_deps.clone(),
        };
        let runner_params = PackageHostContractRunnerParams {
            identifier: PackageHostIdentifier::Npm,
            cases_per_form: 1,
            proptest_seed: port_params.proptest_seed,
        };
        let prod = run_package_host_producer_contract(
            &runner_deps,
            runner_params,
            PackageHostProducerContractPayload {
                corpus: payload.corpus.clone(),
            },
        )
        .await;
        let cons = run_package_host_consumer_contract(
            &runner_deps,
            runner_params,
            PackageHostConsumerContractPayload {
                corpus: payload.corpus.clone(),
                persisted_regressions: payload.persisted_regressions.clone(),
            },
        )
        .await;
        let port = run_package_host_port_contract(
            &PackageHostPortContractDeps { call_deps },
            port_params,
            payload,
        )
        .await;
        (prod, cons, port)
    });

    // Assert
    assert!(prod_res.is_ok(), "producer contract failed: {prod_res:?}");
    assert!(cons_res.is_ok(), "consumer contract failed: {cons_res:?}");
    let report = match port_res {
        Ok(r) => r,
        Err(err) => unreachable!("port contract failed: {err:?}"),
    };
    assert_eq!(report.identifier, PackageHostIdentifier::Npm);
    assert_eq!(
        report.verified_checks,
        PackageHostPortContractCheck::ALL
            .into_iter()
            .collect::<BTreeSet<_>>()
    );
} // adapter_passes_package_host_producer_consumer_and_port_contracts

/// Covers: RO-04, RO-05@v2, XA-04@v2, BRANCH-INSTRUMENTATION-SPANS-OUTCOMES-BOUNDS-ZERO-DURATIONS
/// Contract: NpmPackageHostAdapter emits package_host.invoke and package_host.inner_call spans, structured outcome events, bound/deadline setting events, secret-free fields, and zero duration/timing fields.
/// Arrange: telemetry_capture::capture::arm targeting NPM_PACKAGE_HOST_TRACE_TARGET, a healthy adapter, and a delayed single-permit adapter.
/// Act: drive pre-parse ceiling refusal, verified tarball invoke, misrouted secret SingleUseWrapper refusal, concurrency-limit refusal, and paused-clock call deadline expiry directly on the arming thread.
/// Assert: all required spans, outcome events, and all three bound_setting values are captured with zero secret markers and zero duration/timing field keys.
#[test]
fn telemetry_capture_proves_spans_outcomes_bounds_secret_redaction_and_zero_durations() {
    // Arrange
    let healthy_adapter = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let alias_key = make_alias_key("trace-pkg", "1.0.0");
    let tarball_bytes =
        build_ustar_tarball_with_package_json(br#"{"name":"trace-pkg","version":"1.0.0"}"#);
    let port_params = PackageHostPortParams {
        plan_params: default_loopback_plan_params(&healthy_adapter),
    };
    let inbound_form = port_params.expected_input_forms().loopback_request;

    run_async(async {
        let _ = seed_tarball_and_resolution(
            &healthy_adapter,
            alias_key.clone(),
            &tarball_bytes,
            BTreeSet::from([make_dist_tag("latest")]),
            0x81,
        )
        .await;
    });

    let storage_decl = build_resolutions_storage_declaration();
    let delayed_storage = match StorageCallDeps::try_new(StorageCallDepsConstructorParams {
        members: vec![StorageRegisteredMember {
            declaration: storage_decl,
            port: Arc::new(DelayedStoragePort {
                delay: Duration::from_secs(10),
            }),
        }],
    }) {
        Ok(d) => d,
        Err(err) => unreachable!("delayed storage failed: {err}"),
    };
    let slow_settings =
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(100),
            max_concurrent_loopback_requests: Some(1),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        });
    let slow_bundle =
        build_npm_package_host_declaration_bundle(NpmPackageHostDeclarationBundleOverrides {
            admitted_settings: Some(slow_settings),
            ..NpmPackageHostDeclarationBundleOverrides::default()
        });
    let slow_adapter =
        match NpmPackageHostAdapter::try_new(NpmPackageHostAdapterConstructorParams {
            declaration_bundle: slow_bundle,
            inner_deps: NpmPackageHostInnerDeps {
                hashing_identifier: HashingIdentifier::CtMerkle,
                hashing_deps: build_real_ct_merkle_hashing_deps(),
                storage_identifier: StorageIdentifier::Redb,
                storage_deps: delayed_storage,
                cas_identifier: CasIdentifier::Filesystem,
                cas_deps: build_cas_deps_with_state(CasSubstituteState::Healthy),
            },
        }) {
            Ok(a) => Arc::new(a),
            Err(err) => unreachable!("slow adapter failed: {err}"),
        };
    let slow_params = PackageHostPortParams {
        plan_params: default_loopback_plan_params(&slow_adapter),
    };

    // Act
    let guard = arm(ArmCaptureParams {
        targets: vec![NPM_PACKAGE_HOST_TRACE_TARGET.to_owned()],
        max_records: 256,
    });

    let ceiling =
        build_pre_parse_request_ceiling(PreParseRequestCeilingConstructorParamsOverrides {
            max_bytes: Some(256),
        });
    let parse_params =
        build_parse_loopback_http_request_params(ParseLoopbackHttpRequestParamsOverrides {
            pre_parse_ceiling: Some(ceiling),
            ..ParseLoopbackHttpRequestParamsOverrides::default()
        });
    let _ = parse_loopback_http_request(parse_params, &vec![b'X'; 300]);

    let tgz_req = match LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: inbound_form,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::Tarball {
                alias_key: alias_key.clone(),
            },
            raw_byte_length: 60,
        }),
    }) {
        Ok(p) => p,
        Err(err) => unreachable!("tgz req failed: {err}"),
    };
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: 16,
    };
    let secret_inner = match SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: b"TRACE_SECRET_16!".to_vec(),
    }) {
        Ok(s) => s,
        Err(err) => unreachable!("secret wrapper failed: {err}"),
    };
    let secret_wrapper = match SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret_inner),
    }) {
        Ok(w) => w,
        Err(err) => unreachable!("single-use wrapper failed: {err}"),
    };

    run_async(async {
        let _ = healthy_adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x91),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: tgz_req.clone(),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
        let _ = healthy_adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x92),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: tgz_req.clone(),
                    },
                    single_use_inputs: BTreeMap::from([(
                        PackageHostInputSlot::LoopbackInboundRequest,
                        secret_wrapper,
                    )]),
                },
            )
            .await;
    });

    run_async_paused(async {
        let held_permit = Arc::clone(&slow_adapter.concurrency_limiter).try_acquire_owned();
        assert!(held_permit.is_ok(), "sole permit must be available");
        let _ = slow_adapter
            .invoke(
                slow_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x93),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: tgz_req.clone(),
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
        drop(held_permit);
        let _ = slow_adapter
            .invoke(
                slow_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x94),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: tgz_req,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await;
    });

    let captured = guard.finish();

    // Assert
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == "package_host.invoke")
    );
    assert!(
        captured
            .spans
            .iter()
            .any(|s| s.name == "package_host.inner_call")
    );
    assert!(captured.events.iter().any(|e| {
        e.field("message") == Some("package_host_invoke_outcome")
            && e.field("outcome") == Some("succeeded")
    }));
    assert!(captured.events.iter().any(|e| {
        e.field("message") == Some("package_host_invoke_outcome")
            && e.field("outcome") == Some("refused")
    }));
    assert!(captured.events.iter().any(|e| {
        e.field("message") == Some("package_host_inner_call_outcome")
            && e.field("outcome") == Some("succeeded")
    }));
    let bound_settings: BTreeSet<&str> = captured
        .events
        .iter()
        .filter_map(|e| e.field("bound_setting"))
        .collect();
    for setting in NpmPackageHostBoundSettingKind::ALL {
        assert!(
            bound_settings.contains(setting.name()),
            "missing bound_setting telemetry for {}",
            setting.name()
        );
    }
    for span in &captured.spans {
        for (k, v) in &span.fields {
            assert!(
                !k.contains("duration")
                    && !k.contains("elapsed")
                    && !k.contains("millis")
                    && !k.contains("micros")
            );
            assert!(!v.contains("TRACE_SECRET_16!"));
        }
    }
    for event in &captured.events {
        for (k, v) in &event.fields {
            assert!(
                !k.contains("duration")
                    && !k.contains("elapsed")
                    && !k.contains("millis")
                    && !k.contains("micros")
            );
            assert!(!v.contains("TRACE_SECRET_16!"));
        }
    }
} // telemetry_capture_proves_spans_outcomes_bounds_secret_redaction_and_zero_durations
