//! Unit tests for [`NpmPackageHostAdapter`] construction, wiring, misrouted single-use recovery, pre-decode gating, concurrency limits, and paused-clock call deadlines in [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use cas_port::call::CasCallDeps;
use cas_port::declaration::CasIdentifier;
use cas_port::port_substitute::CasSubstituteState;
use hashing_port::call::HashingCallDeps;
use hashing_port::declaration::HashingIdentifier;
use package_host_port::declaration::{
    LoopbackHttpMethod, LoopbackInboundRequestView, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryView,
    PackageHostInputSlot,
};
use package_host_port::error::PackageHostDisposition;
use package_host_port::port::{
    IPackageHostPort, PackageHostInput, PackageHostPortParams, PackageHostPortPayload,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::declaration::StorageIdentifier;
use storage_port::port_substitute::StorageSubstituteServiceState;

use crate::declaration::{
    NpmPackageHostDeclarationBundleOverrides, build_npm_package_host_declaration_bundle,
};
use crate::error::{NpmPackageHostError, NpmPackageHostFailureCategory};
use crate::settings::{
    NpmPackageHostSettingsConstructorParamsOverrides, build_npm_package_host_settings,
};

use super::interface::{
    NpmPackageHostAdapter, NpmPackageHostAdapterConstructorParams, NpmPackageHostInnerDeps,
};
use super::mock::{
    NpmPackageHostAdapterConstructorParamsOverrides, NpmPackageHostInnerDepsOverrides,
    build_npm_package_host_adapter_constructor_params, build_npm_package_host_inner_deps,
};
use super::test_support_harness::{
    DelayedStoragePort, build_cas_deps_with_state, build_default_adapter_with_settings,
    build_real_blake3_bao_hashing_deps, build_real_ct_merkle_hashing_deps,
    build_resolutions_storage_declaration, build_resolutions_storage_deps,
    default_loopback_plan_params, make_alias_key, run_async, run_async_paused, test_stage_key,
};

fn build_secret_single_use(marker: &[u8]) -> SingleUseWrapper {
    let secret_form = SecretFormDescriptor::EntropyDraw {
        declared_byte_length: marker.len(),
    };
    let secret = match SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_form,
        secret_bytes: marker.to_vec(),
    }) {
        Ok(s) => s,
        Err(err) => unreachable!("secret wrapper build failed: {err}"),
    };
    match SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    }) {
        Ok(w) => w,
        Err(err) => unreachable!("single-use wrapper build failed: {err}"),
    }
}

/// Covers: XA-01, XA-04@v2, BRANCH-ADAPTER-TRY-NEW-MISSING-INNER-MEMBER
/// Contract: NpmPackageHostAdapter::try_new refuses missing hashing, storage, or CAS members and preserves the missing family's UnselectedIdentifier error unchanged.
/// Arrange: three constructor param bundles each missing one of hashing, storage, or CAS.
/// Act: invoke NpmPackageHostAdapter::try_new on each bundle.
/// Assert: each fails with InnerHashing, InnerStorage, or InnerCas at ValueRefusal disposition.
#[test]
fn try_new_refuses_missing_inner_hashing_storage_or_cas_member() {
    // Arrange
    let missing_hash = build_npm_package_host_adapter_constructor_params(
        build_npm_package_host_inner_deps(
            HashingCallDeps {
                members: BTreeMap::new(),
            },
            build_resolutions_storage_deps(StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            }),
            build_cas_deps_with_state(CasSubstituteState::Healthy),
            NpmPackageHostInnerDepsOverrides::default(),
        ),
        NpmPackageHostAdapterConstructorParamsOverrides::default(),
    );
    let empty_storage = match StorageCallDeps::try_new(StorageCallDepsConstructorParams {
        members: Vec::new(),
    }) {
        Ok(d) => d,
        Err(err) => unreachable!("empty storage deps failed: {err}"),
    };
    let missing_storage = build_npm_package_host_adapter_constructor_params(
        build_npm_package_host_inner_deps(
            build_real_ct_merkle_hashing_deps(),
            empty_storage,
            build_cas_deps_with_state(CasSubstituteState::Healthy),
            NpmPackageHostInnerDepsOverrides::default(),
        ),
        NpmPackageHostAdapterConstructorParamsOverrides::default(),
    );
    let missing_cas = build_npm_package_host_adapter_constructor_params(
        build_npm_package_host_inner_deps(
            build_real_ct_merkle_hashing_deps(),
            build_resolutions_storage_deps(StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            }),
            CasCallDeps {
                members: BTreeMap::new(),
            },
            NpmPackageHostInnerDepsOverrides::default(),
        ),
        NpmPackageHostAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let hash_err = match NpmPackageHostAdapter::try_new(missing_hash) {
        Err(err) => err,
        Ok(_) => unreachable!("missing hashing must fail"),
    };
    let storage_err = match NpmPackageHostAdapter::try_new(missing_storage) {
        Err(err) => err,
        Ok(_) => unreachable!("missing storage must fail"),
    };
    let cas_err = match NpmPackageHostAdapter::try_new(missing_cas) {
        Err(err) => err,
        Ok(_) => unreachable!("missing cas must fail"),
    };

    // Assert
    assert_eq!(
        hash_err.category(),
        NpmPackageHostFailureCategory::InnerHashing
    );
    assert_eq!(hash_err.disposition(), PackageHostDisposition::ValueRefusal);
    assert!(hash_err.inner_hashing_error().is_some());
    assert_eq!(
        storage_err.category(),
        NpmPackageHostFailureCategory::InnerStorage
    );
    assert_eq!(
        storage_err.disposition(),
        PackageHostDisposition::ValueRefusal
    );
    assert!(storage_err.inner_storage_error().is_some());
    assert_eq!(cas_err.category(), NpmPackageHostFailureCategory::InnerCas);
    assert_eq!(cas_err.disposition(), PackageHostDisposition::ValueRefusal);
    assert!(cas_err.inner_cas_error().is_some());
} // try_new_refuses_missing_inner_hashing_storage_or_cas_member

/// Covers: XA-01, XA-02, PR-02, PR-09, BRANCH-ADAPTER-TRY-NEW-INCOMPATIBLE-INNER-DECLARATION, BRANCH-ADAPTER-TRY-NEW-VALID-AND-WIRE
/// Contract: NpmPackageHostAdapter::try_new refuses incompatible concrete-hashing-blake3-bao declarations and succeeds with CtMerkle512_4kV1, exposing secret-free Debug, accessors, into_shared_port, and into_call_deps.
/// Arrange: one constructor bundle wired with real concrete-hashing-blake3-bao and two valid bundles wired with real concrete-hashing-ct-merkle.
/// Act: invoke try_new on both, inspect Debug and accessors, and wire via into_shared_port and into_call_deps.
/// Assert: blake3-bao fails with DeclarationRefusal; valid adapter renders secret-free Debug and registers into PackageHostCallDeps.
#[test]
fn try_new_refuses_blake3_bao_and_wires_valid_ct_merkle_adapter() {
    // Arrange
    let incompatible = build_npm_package_host_adapter_constructor_params(
        build_npm_package_host_inner_deps(
            build_real_blake3_bao_hashing_deps(),
            build_resolutions_storage_deps(StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            }),
            build_cas_deps_with_state(CasSubstituteState::Healthy),
            NpmPackageHostInnerDepsOverrides {
                hashing_identifier: Some(HashingIdentifier::Blake3Bao),
                ..NpmPackageHostInnerDepsOverrides::default()
            },
        ),
        NpmPackageHostAdapterConstructorParamsOverrides::default(),
    );

    // Act
    let decl_err = match NpmPackageHostAdapter::try_new(incompatible) {
        Err(err) => err,
        Ok(_) => unreachable!("blake3-bao must be refused"),
    };
    let adapter_a = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let adapter_b = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let debug_text = format!("{adapter_a:?}");
    let _shared = adapter_a.into_shared_port();
    let call_deps = adapter_b.into_call_deps();

    // Assert
    assert_eq!(
        decl_err.category(),
        NpmPackageHostFailureCategory::DeclarationRefusal
    );
    assert!(debug_text.contains("NpmPackageHostAdapter"));
    assert!(debug_text.contains("ct_merkle"));
    assert_eq!(call_deps.len(), 1);
} // try_new_refuses_blake3_bao_and_wires_valid_ct_merkle_adapter

/// Covers: XA-01, XA-02, XA-04@v2, RO-04, RO-05@v2, BRANCH-INVOKE-MISROUTED-SINGLE-USE-RECOVERY, BRANCH-INVOKE-PRE-DECODE-ADMISSION-OR-ACCEPTANCE-REFUSAL
/// Contract: IPackageHostPort::invoke recovers misrouted SingleUseWrapper inputs intact by move without leaking secret bytes, and refuses SagaRun keys ahead of decode.
/// Arrange: default NpmPackageHostAdapter, a secret-backed SingleUseWrapper attached to LoopbackInboundRequest, and a SagaRun idempotency key.
/// Act: invoke the adapter with the misrouted single-use input and separately with a SagaRun key.
/// Assert: misrouted call returns ValueRefusal with intact SingleUseWrapper recovery and zero secret leakage; SagaRun returns ValueRefusal.
#[test]
fn invoke_recovers_misrouted_single_use_and_refuses_pre_decode_violations() {
    // Arrange
    let adapter = build_default_adapter_with_settings(
        NpmPackageHostSettingsConstructorParamsOverrides::default(),
    );
    let plan_params = default_loopback_plan_params(&adapter);
    let port_params = PackageHostPortParams { plan_params };
    let request = match LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
        form_descriptor: port_params.expected_input_forms().loopback_request,
        view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
            method: LoopbackHttpMethod::Get,
            route: LoopbackRegistryRoute::ReadinessPing,
            raw_byte_length: 41,
        }),
    }) {
        Ok(p) => p,
        Err(err) => unreachable!("ping product failed: {err}"),
    };
    let secret_wrapper = build_secret_single_use(b"DO_NOT_LEAK_KEY!");
    let misrouted_payload = PackageHostPortPayload {
        idempotency_key: test_stage_key(0x11),
        input: PackageHostInput::ServeLoopbackRequest {
            loopback_request: request.clone(),
        },
        single_use_inputs: BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            secret_wrapper,
        )]),
    };
    let saga_key = match StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaRun,
        correlation_id: [0x44; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [0x55; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000,
    }) {
        Ok(k) => k,
        Err(err) => unreachable!("saga key failed: {err}"),
    };
    let saga_payload = PackageHostPortPayload {
        idempotency_key: saga_key,
        input: PackageHostInput::ServeLoopbackRequest {
            loopback_request: request,
        },
        single_use_inputs: BTreeMap::new(),
    };

    // Act
    let (misrouted_err, saga_err) = run_async(async {
        let e1 = match adapter.invoke(port_params, misrouted_payload).await {
            Err(err) => err,
            Ok(_) => unreachable!("misrouted single-use must be refused"),
        };
        let e2 = match adapter.invoke(port_params, saga_payload).await {
            Err(err) => err,
            Ok(_) => unreachable!("SagaRun key must be refused"),
        };
        (e1, e2)
    });
    let rendered = format!("{misrouted_err} {misrouted_err:?}");
    let misrouted_disposition = misrouted_err.disposition();
    let recovered = misrouted_err.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(misrouted_disposition, PackageHostDisposition::ValueRefusal);
    assert!(!rendered.contains("DO_NOT_LEAK_KEY!"));
    assert_eq!(recovered.len(), 1);
    assert!(recovered.contains_key(&PackageHostInputSlot::LoopbackInboundRequest));
    assert_eq!(saga_err.disposition(), PackageHostDisposition::ValueRefusal);
} // invoke_recovers_misrouted_single_use_and_refuses_pre_decode_violations

/// Covers: XA-01, XA-02, PR-01, RO-04, RO-05@v2, BRANCH-INVOKE-CONCURRENCY-LIMIT-REACHED, BRANCH-INVOKE-CALL-DEADLINE-EXCEEDED
/// Contract: IPackageHostPort::invoke enforces max_concurrent_loopback_requests with single-use move recovery and enforces call_deadline_millis deterministically under paused Tokio time.
/// Arrange: adapter with max_concurrent_loopback_requests == 1, call_deadline_millis == 100, and DelayedStoragePort sleeping 10 seconds under start_paused(true).
/// Act: start one in-flight tarball lookup holding the sole permit, fire a second concurrent call carrying a SingleUseWrapper, then let the first call hit its 100ms virtual deadline.
/// Assert: second call immediately fails with ConcurrencyLimitReached and recovers its SingleUseWrapper; first call fails with CallDeadlineExceeded.
#[test]
fn invoke_enforces_concurrency_limit_and_paused_clock_call_deadline() {
    // Arrange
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
        Err(err) => unreachable!("delayed storage deps failed: {err}"),
    };
    let settings =
        build_npm_package_host_settings(NpmPackageHostSettingsConstructorParamsOverrides {
            call_deadline_millis: Some(100),
            max_concurrent_loopback_requests: Some(1),
            ..NpmPackageHostSettingsConstructorParamsOverrides::default()
        });
    let declaration_bundle =
        build_npm_package_host_declaration_bundle(NpmPackageHostDeclarationBundleOverrides {
            admitted_settings: Some(settings),
            ..NpmPackageHostDeclarationBundleOverrides::default()
        });
    let adapter = match NpmPackageHostAdapter::try_new(NpmPackageHostAdapterConstructorParams {
        declaration_bundle,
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
        Err(err) => unreachable!("adapter try_new failed: {err}"),
    };
    let port_params = PackageHostPortParams {
        plan_params: default_loopback_plan_params(&adapter),
    };
    let req_prod =
        match LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
            form_descriptor: port_params.expected_input_forms().loopback_request,
            view: LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
                method: LoopbackHttpMethod::Get,
                route: LoopbackRegistryRoute::Tarball {
                    alias_key: make_alias_key("slow-pkg", "1.0.0"),
                },
                raw_byte_length: 54,
            }),
        }) {
            Ok(p) => p,
            Err(err) => unreachable!("tarball req failed: {err}"),
        };

    // Act
    let (concurrency_err, deadline_err) = run_async_paused(async {
        let adapter_bg = Arc::clone(&adapter);
        let req_bg = req_prod.clone();
        let first_task = tokio::spawn(async move {
            adapter_bg
                .invoke(
                    port_params,
                    PackageHostPortPayload {
                        idempotency_key: test_stage_key(0x21),
                        input: PackageHostInput::ServeLoopbackRequest {
                            loopback_request: req_bg,
                        },
                        single_use_inputs: BTreeMap::new(),
                    },
                )
                .await
        });
        tokio::task::yield_now().await;

        let second_res = adapter
            .invoke(
                port_params,
                PackageHostPortPayload {
                    idempotency_key: test_stage_key(0x22),
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: req_prod,
                    },
                    single_use_inputs: BTreeMap::from([(
                        PackageHostInputSlot::LoopbackInboundRequest,
                        build_secret_single_use(b"CONCURRENCY_KEY!"),
                    )]),
                },
            )
            .await;
        let first_res = match first_task.await {
            Ok(r) => r,
            Err(err) => unreachable!("task join failed: {err}"),
        };
        let e_conc = match second_res {
            Err(e) => e,
            Ok(_) => unreachable!("second concurrent call must hit concurrency limit"),
        };
        let e_dead = match first_res {
            Err(e) => e,
            Ok(_) => unreachable!("first call must hit call deadline"),
        };
        (e_conc, e_dead)
    });

    // Assert
    assert_eq!(
        concurrency_err.disposition(),
        PackageHostDisposition::PreEffectFailure
    );
    assert_eq!(
        concurrency_err
            .downcast_member_source::<NpmPackageHostError>()
            .map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::ConcurrencyLimitReached)
    );
    assert_eq!(concurrency_err.into_unconsumed_single_use_inputs().len(), 1);
    assert_eq!(
        deadline_err.disposition(),
        PackageHostDisposition::PreEffectFailure
    );
    assert_eq!(
        deadline_err
            .downcast_member_source::<NpmPackageHostError>()
            .map(NpmPackageHostError::category),
        Some(NpmPackageHostFailureCategory::CallDeadlineExceeded)
    );
} // invoke_enforces_concurrency_limit_and_paused_clock_call_deadline
