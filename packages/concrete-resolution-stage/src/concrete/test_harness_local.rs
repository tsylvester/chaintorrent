//! Test-only local port harnesses wiring real `concrete-hashing-ct-merkle` and `concrete-hashing-blake3-bao` alongside deterministic local `Cas`, `Ingest`, `Storage`, and `Clock` substitutes.

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, ready};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::FencingToken;
use cas_port::call::{
    CasCallDeps, CasCallDepsOverrides, CasRegisteredMemberOverrides, build_cas_call_deps,
    build_cas_registered_member,
};
use cas_port::declaration::{
    CasIdentifier, CasLocalHitBoundaryGuarantee, CasOperationKind, CasRootFormDescriptor,
    CasZeroSymlinkGuarantee,
};
use cas_port::error::{
    CasError, CasPreEffectDisposition, CasPreEffectRefusalErrorParams,
    CasTicketEligibleRefusalDetail,
};
use cas_port::port::{
    CasCachePolicyReportOverrides, CasCallFuture, CasCallPayload, CasInspectCachePolicyOutput,
    CasInvocationEnvelope, CasOperationInput, CasOutput, CasPortParams, CasServeHitOutput,
    CasServedTarball, ICasPort, build_cas_cache_policy_report,
};
use clock_port::call::{
    CallClockDeps, CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, ClockRequestForm,
    FreshnessWindowBounds, FreshnessWindowBoundsParams, RetryBackoffBoundsOverrides,
    build_clock_declaration, build_retry_backoff_bounds,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use concrete_hashing_blake3_bao::concrete::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, construct_blake3_bao_hashing,
};
use concrete_hashing_blake3_bao::settings::{
    AdmitBlake3BaoSettingsDeps, AdmitBlake3BaoSettingsParams, admit_blake3_bao_settings,
};
use concrete_hashing_ct_merkle::concrete::{
    CtMerkleHashingConcrete, CtMerkleHashingConcreteConstructorParams,
};
use concrete_hashing_ct_merkle::declaration::{
    CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
};
use concrete_hashing_ct_merkle::settings::{CtMerkleSettings, CtMerkleSettingsConstructorParams};
use hashing_port::call::{
    HashingCallDeps, HashingCallDepsOverrides, HashingCallMember, build_hashing_call_deps,
};
use hashing_port::declaration::HashingIdentifier;
use ingest_port::call::{
    IngestCallDeps, IngestCallDepsOverrides, IngestRegisteredMemberOverrides,
    build_ingest_call_deps, build_ingest_registered_member,
};
use ingest_port::declaration::{
    IngestIdentifier, UpstreamTarballFormDescriptor,
    UpstreamTarballProductConstructorParamsOverrides, UpstreamTarballView,
    VerifiedUpstreamTarballViewOverrides, build_upstream_tarball_product,
    build_verified_upstream_tarball_view,
};
use ingest_port::port::{
    IIngestPort, IngestCallFuture, IngestOutput, IngestPortParams, IngestPortPayload,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
    CtMerkle512RootConstructorParamsOverrides, DecodeMerkleRootParams, MERKLE_ROOT_BYTE_LENGTH,
    MerkleCodecKind, MerkleOutboardForm, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, MerkleRootForm, MerkleRootProductConstructorParamsOverrides,
    MerkleRootView, MerkleVerifiedSliceForm, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, build_ct_merkle_512_root, build_merkle_outboard_product,
    build_merkle_outboard_view, build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParamsOverrides, StorageRegisteredMemberOverrides,
    build_storage_call_deps, build_storage_registered_member,
};
use storage_port::declaration::{
    STORAGE_BYTES64_WIDTH, StorageKeyedRecordEntryView, StorageSchemaVersion,
    StorageStageOperationPlan, StorageTableKeyView, StorageTableRecordView, StorageTableSchemaForm,
    StorageTransactionMode, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseConstructorParamsOverrides, StorageTransactionResponseProduct,
    StorageTransactionResponseView, StorageTransactionResultForm, TransactionalMetadataRecordView,
    build_storage_transaction_response_product,
};
use storage_port::port::{
    IStoragePort, StorageCallFuture, StorageOutput, StoragePayload, StoragePortParams,
};

use super::interface::HedgedResolutionLocalDeps;

pub(super) fn run_future<F: Future>(fut: F) -> Result<F::Output, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|err| format!("tokio current-thread runtime build failed: {err}"))?;
    Ok(rt.block_on(fut))
}

pub(super) fn root_with_byte(fill: u8) -> CtMerkle512Root {
    build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([fill; MERKLE_ROOT_BYTE_LENGTH]),
    })
}

pub(super) fn make_real_hashing_deps() -> Result<HashingCallDeps, String> {
    let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })
    .map_err(|err| format!("ct-merkle settings: {err}"))?;
    let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(ct_settings),
    })
    .map_err(|err| format!("ct-merkle declaration: {err}"))?;
    let ct_port_decl = ct_decl.member_declaration().clone();
    let ct_concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings: ct_settings,
        declaration: ct_decl,
    });
    let ct_member = HashingCallMember {
        declaration: ct_port_decl,
        port: Arc::new(ct_concrete),
    };

    let b3_admitted = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )
    .map_err(|err| format!("blake3-bao settings: {err}"))?;
    let b3_out = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: b3_admitted.settings,
        },
    )
    .map_err(|err| format!("blake3-bao construct: {err}"))?;

    Ok(build_hashing_call_deps(HashingCallDepsOverrides {
        members: Some(BTreeMap::from([
            (HashingIdentifier::CtMerkle, ct_member),
            (HashingIdentifier::Blake3Bao, b3_out.member),
        ])),
    }))
}

struct DynamicHitCasPort;

impl ICasPort for DynamicHitCasPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let op = params.plan_params.operation;
        match op {
            CasOperationKind::InspectCachePolicy => {
                let report =
                    build_cas_cache_policy_report(CasCachePolicyReportOverrides::default());
                Box::pin(ready(Ok(CasOutput::InspectCachePolicy(
                    CasInspectCachePolicyOutput {
                        cache_policy_report: report,
                    },
                ))))
            }
            CasOperationKind::ServeHit => {
                let target_root = match payload.envelope {
                    CasInvocationEnvelope::Fresh(cas_in) => match cas_in.operation_input {
                        CasOperationInput::ServeHit(req) => req
                            .target_root
                            .decode_receipt(DecodeMerkleRootParams {
                                accepted_form: req.target_root.form(),
                            })
                            .ok()
                            .and_then(|decoded| match decoded.view {
                                MerkleRootView::PlaintextPublic { root }
                                | MerkleRootView::PlaintextKeyed { root, .. }
                                | MerkleRootView::Ciphertext { root, .. }
                                | MerkleRootView::Sidecar { root, .. }
                                | MerkleRootView::ClaimSet { root } => {
                                    CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                                        bytes: root.to_bytes(),
                                    })
                                    .ok()
                                }
                                MerkleRootView::PlaintextAbsent => None,
                            })
                            .unwrap_or_else(|| root_with_byte(0x42)),
                        CasOperationInput::CommitArtifact(_)
                        | CasOperationInput::FinalizeCommit(_)
                        | CasOperationInput::CompensateCommit(_)
                        | CasOperationInput::PinProject(_)
                        | CasOperationInput::UnpinProject(_)
                        | CasOperationInput::EnforceQuotaEviction(_)
                        | CasOperationInput::InspectCachePolicy(_) => root_with_byte(0x42),
                    },
                    CasInvocationEnvelope::ResumeByKey => root_with_byte(0x42),
                };
                let codec_kind = MerkleCodecKind::FieldFrame;
                let tarball_bytes = 4_096_u64;
                let merkle_root = target_root.into_merkle_root();
                let root_prod =
                    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                        form: Some(MerkleRootForm::PlaintextPublic { codec_kind }),
                        view: Some(MerkleRootView::PlaintextPublic { root: merkle_root }),
                    });
                let slice_prod = build_merkle_verified_slice_product(
                    MerkleVerifiedSliceProductConstructorParamsOverrides {
                        form: Some(MerkleVerifiedSliceForm::PlaintextPublic { codec_kind }),
                        view: Some(build_merkle_verified_slice_view(
                            MerkleVerifiedSliceViewOverrides {
                                root: Some(merkle_root),
                                total_byte_length: Some(tarball_bytes),
                                slice_start: Some(0_u64),
                                ..MerkleVerifiedSliceViewOverrides::default()
                            },
                        )),
                    },
                );
                let outboard_prod = build_merkle_outboard_product(
                    MerkleOutboardProductConstructorParamsOverrides {
                        form: Some(MerkleOutboardForm::PlaintextPublic { codec_kind }),
                        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                            root: Some(merkle_root),
                            total_byte_length: Some(tarball_bytes),
                            ..MerkleOutboardViewOverrides::default()
                        })),
                    },
                );
                let served_tarball = CasServedTarball {
                    committed_root: root_prod,
                    verified_root: target_root,
                    root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic { codec_kind },
                    tarball_outboard: outboard_prod,
                    tarball_slices: vec![slice_prod],
                    tarball_byte_length: tarball_bytes,
                    hit_access_boundary:
                        CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                    symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
                };
                Box::pin(ready(Ok(CasOutput::ServeHit(CasServeHitOutput {
                    served_tarball,
                }))))
            }
            CasOperationKind::CommitArtifact
            | CasOperationKind::FinalizeCommit
            | CasOperationKind::CompensateCommit
            | CasOperationKind::PinProject
            | CasOperationKind::UnpinProject
            | CasOperationKind::EnforceQuotaEviction => {
                let ticket = payload.into_unconsumed_single_use_ticket();
                let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: op,
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasTicketEligibleRefusalDetail::ArtifactNotFound {
                        target_root: root_with_byte(0x42),
                    },
                    unconsumed_single_use_ticket: ticket,
                });
                Box::pin(ready(Err(err)))
            }
        }
    }
}

pub(super) fn make_cas_deps() -> CasCallDeps {
    let member = build_cas_registered_member(
        Box::new(DynamicHitCasPort),
        CasRegisteredMemberOverrides::default(),
    );
    build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(CasIdentifier::Filesystem, member)])),
    })
}

struct ReadyIngestPort;

impl IIngestPort for ReadyIngestPort {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        _payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        let plan = params.plan_params;
        let form_descriptor = UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: plan.source_id,
            namespace: plan.namespace,
            tarball_ceiling: plan.tarball_ceiling,
            mutability_posture: plan.mutability_posture,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        };
        let verified =
            build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides::default());
        let product =
            build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
                form_descriptor: Some(form_descriptor),
                view: Some(UpstreamTarballView::VerifiedTarball(verified)),
            });
        Box::pin(ready(Ok(IngestOutput::VerifiedUpstreamTarball(product))))
    }
}

pub(super) fn make_ingest_deps() -> IngestCallDeps {
    let member = build_ingest_registered_member(
        Arc::new(ReadyIngestPort),
        IngestRegisteredMemberOverrides::default(),
    );
    build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    )
}

struct ReadyStoragePort;

impl IStoragePort for ReadyStoragePort {
    fn invoke<'a>(
        &'a self,
        params: StoragePortParams,
        payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let (table_schema, is_read, fenced) = match params.plan_params.operation_plan() {
            StorageStageOperationPlan::Transaction {
                expected_table_schema,
                required_mode,
                requires_fencing_token,
                ..
            } => (
                expected_table_schema,
                required_mode == StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token,
            ),
            StorageStageOperationPlan::Checkpoint { .. } => (
                StorageTableSchemaForm::Resolutions {
                    schema_version: StorageSchemaVersion::V1,
                },
                false,
                false,
            ),
        };
        if is_read {
            let records = if let StorageTableSchemaForm::Independence { .. } = table_schema {
                vec![StorageKeyedRecordEntryView {
                    key: StorageTableKeyView::Bytes64Key([0x11_u8; STORAGE_BYTES64_WIDTH]),
                    record: StorageTableRecordView::TransactionalMetadata(Box::new(
                        TransactionalMetadataRecordView {
                            record_schema_version: StorageSchemaVersion::V1,
                            settlement_tier: None,
                            stage_idempotency_key: None,
                            updated_at_unix_millis: 1_700_000_000_000_u64,
                            canonical_data_bytes: b"SET_MATCHED".to_vec(),
                        },
                    )),
                }]
            } else {
                Vec::new()
            };
            let form = StorageTransactionResultForm::SnapshotRecords { table_schema };
            let resp = StorageTransactionResponseProduct::try_new(
                StorageTransactionResponseConstructorParams {
                    form,
                    view: StorageTransactionResponseView::SnapshotRecords { records },
                },
            );
            let output = match resp {
                Ok(product) => StorageOutput::Transaction(product),
                Err(_) => StorageOutput::Transaction(build_storage_transaction_response_product(
                    StorageTransactionResponseConstructorParamsOverrides::default(),
                )),
            };
            return Box::pin(ready(Ok(output)));
        }
        let form = StorageTransactionResultForm::CommittedWriteReceipt {
            table_schema,
            fenced,
        };
        let authoritative_fencing_token = if fenced {
            Some(payload.fencing_token.unwrap_or_else(FencingToken::initial))
        } else {
            None
        };
        let resp = StorageTransactionResponseProduct::try_new(
            StorageTransactionResponseConstructorParams {
                form,
                view: StorageTransactionResponseView::CommittedWrite {
                    applied_operation_count: 1_u16,
                    committed_at_unix_millis: 1_700_000_000_000_u64,
                    authoritative_fencing_token,
                    retained_holding_kind: None,
                },
            },
        );
        let output = match resp {
            Ok(product) => StorageOutput::Transaction(product),
            Err(_) => StorageOutput::Transaction(build_storage_transaction_response_product(
                StorageTransactionResponseConstructorParamsOverrides::default(),
            )),
        };
        Box::pin(ready(Ok(output)))
    }
}

pub(super) fn make_storage_deps() -> StorageCallDeps {
    let member = build_storage_registered_member(
        Arc::new(ReadyStoragePort),
        StorageRegisteredMemberOverrides::default(),
    );
    build_storage_call_deps(StorageCallDepsConstructorParamsOverrides {
        members: Some(vec![member]),
    })
}

pub(super) fn make_clock_deps() -> Result<CallClockDeps, String> {
    let freshness_30s = FreshnessWindowBounds::try_new(FreshnessWindowBoundsParams {
        declared_window_millis: 30_000_u64,
        stricter_local_cap_millis: None,
    })
    .map_err(|err| format!("freshness: {err}"))?;
    let clock_decl = build_clock_declaration(ClockDeclarationOverrides {
        identifier: Some(ClockIdentifier::OsClock),
        granted_authority_scope: Some(ClockAuthorityScope::WallAndMonotonicReadAndWait),
        accepted_request_forms: Some(BTreeSet::from([
            ClockRequestForm::WallClockSample,
            ClockRequestForm::MonotonicSample,
            ClockRequestForm::FreshnessWindowCheck(freshness_30s),
            ClockRequestForm::RetryBackoffWait(build_retry_backoff_bounds(
                RetryBackoffBoundsOverrides::default(),
            )),
        ])),
        can_raise_post_admission_refusal_or_failure: Some(true),
    });
    let clock_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(clock_decl.clone()),
        ..ClockPortSubstituteConstructorParamsOverrides::default()
    });
    let member = build_wired_clock_member(
        Box::new(clock_sub),
        WiredClockMemberOverrides {
            declaration: Some(clock_decl),
        },
    );
    Ok(build_call_clock_deps(
        BTreeMap::from([(ClockIdentifier::OsClock, member)]),
        CallClockDepsOverrides::default(),
    ))
}

pub(super) fn make_local_deps() -> Result<HedgedResolutionLocalDeps, String> {
    Ok(HedgedResolutionLocalDeps {
        cas: make_cas_deps(),
        ingest: make_ingest_deps(),
        hashing: make_real_hashing_deps()?,
        storage: make_storage_deps(),
        clock: make_clock_deps()?,
    })
}
