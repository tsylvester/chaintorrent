//! Deterministic local `Cas` and `Ingest` port stubs, fixture helpers, and runtime runner for [`super`] unit tests.

use std::collections::BTreeMap;
use std::future::{Future, pending, ready};
use std::sync::Arc;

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
    CasOutput, CasPortParams, CasServeHitOutput, CasServedTarball, ICasPort,
    build_cas_cache_policy_report,
};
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
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdView, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    ParameterSetDigestView, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleOutboardForm,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_ct_merkle_512_root,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_root_product,
    build_merkle_verified_slice_product,
};

pub(super) use super::test_harness_storage_clock::{
    ClockStubBehavior, HashingStubBehavior, StorageStubBehavior, make_clock_deps,
    make_hashing_deps, make_storage_deps,
};

/// Executes a test future on a single-threaded current-thread Tokio runtime.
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

pub(super) fn deployment_id_with_byte(fill: u8) -> DeploymentId {
    build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    })
}

pub(super) fn parameter_set_with_byte(fill: u8) -> ParameterSetDigest {
    build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(ParameterSetDigestView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        }),
        ..ParameterSetDigestConstructorParamsOverrides::default()
    })
}

#[derive(Clone, Copy)]
pub(super) enum CasStubBehavior {
    ReadyAndHit(CtMerkle512Root),
    ReadyButMiss,
    PreEffectUnready,
}

struct StubCasPort {
    behavior: CasStubBehavior,
}

impl ICasPort for StubCasPort {
    fn invoke<'a>(&'a self, params: CasPortParams, payload: CasCallPayload) -> CasCallFuture<'a> {
        let op = params.plan_params.operation;
        let ticket = payload.into_unconsumed_single_use_ticket();
        match self.behavior {
            CasStubBehavior::PreEffectUnready => {
                let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                    disposition: CasPreEffectDisposition::PreEffectFailure,
                    operation: op,
                    member: Some(CasIdentifier::Filesystem),
                    detail: CasTicketEligibleRefusalDetail::SymlinkEntryRejected,
                    unconsumed_single_use_ticket: ticket,
                });
                Box::pin(ready(Err(err)))
            }
            CasStubBehavior::ReadyButMiss => match op {
                CasOperationKind::InspectCachePolicy => {
                    let report =
                        build_cas_cache_policy_report(CasCachePolicyReportOverrides::default());
                    Box::pin(ready(Ok(CasOutput::InspectCachePolicy(
                        CasInspectCachePolicyOutput {
                            cache_policy_report: report,
                        },
                    ))))
                }
                CasOperationKind::CommitArtifact
                | CasOperationKind::FinalizeCommit
                | CasOperationKind::CompensateCommit
                | CasOperationKind::ServeHit
                | CasOperationKind::PinProject
                | CasOperationKind::UnpinProject
                | CasOperationKind::EnforceQuotaEviction => {
                    let err = CasError::from_pre_effect_refusal(CasPreEffectRefusalErrorParams {
                        disposition: CasPreEffectDisposition::PreEffectFailure,
                        operation: op,
                        member: Some(CasIdentifier::Filesystem),
                        detail: CasTicketEligibleRefusalDetail::ArtifactNotFound {
                            target_root: root_with_byte(0xA1),
                        },
                        unconsumed_single_use_ticket: ticket,
                    });
                    Box::pin(ready(Err(err)))
                }
            },
            CasStubBehavior::ReadyAndHit(ct_root) => match op {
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
                    let root_prod =
                        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                            form: Some(MerkleRootForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            view: Some(MerkleRootView::PlaintextPublic {
                                root: ct_root.into_merkle_root(),
                            }),
                        });
                    let outboard = build_merkle_outboard_product(
                        MerkleOutboardProductConstructorParamsOverrides {
                            form: Some(MerkleOutboardForm::PlaintextPublic {
                                codec_kind: MerkleCodecKind::FieldFrame,
                            }),
                            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                                root: Some(ct_root.into_merkle_root()),
                                ..MerkleOutboardViewOverrides::default()
                            })),
                        },
                    );
                    let slice = build_merkle_verified_slice_product(
                        MerkleVerifiedSliceProductConstructorParamsOverrides::default(),
                    );
                    let served = CasServedTarball {
                        committed_root: root_prod,
                        verified_root: ct_root,
                        root_form: CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                        tarball_outboard: outboard,
                        tarball_slices: vec![slice],
                        tarball_byte_length: 16_u64,
                        hit_access_boundary:
                            CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                        symlink_policy: CasZeroSymlinkGuarantee::ZeroSymlinks,
                    };
                    Box::pin(ready(Ok(CasOutput::ServeHit(CasServeHitOutput {
                        served_tarball: served,
                    }))))
                }
                CasOperationKind::CommitArtifact
                | CasOperationKind::FinalizeCommit
                | CasOperationKind::CompensateCommit
                | CasOperationKind::PinProject
                | CasOperationKind::UnpinProject
                | CasOperationKind::EnforceQuotaEviction => {
                    let report =
                        build_cas_cache_policy_report(CasCachePolicyReportOverrides::default());
                    Box::pin(ready(Ok(CasOutput::InspectCachePolicy(
                        CasInspectCachePolicyOutput {
                            cache_policy_report: report,
                        },
                    ))))
                }
            },
        }
    }
}

pub(super) fn make_cas_deps(behavior: CasStubBehavior) -> CasCallDeps {
    let member = build_cas_registered_member(
        Box::new(StubCasPort { behavior }),
        CasRegisteredMemberOverrides::default(),
    );
    build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(CasIdentifier::Filesystem, member)])),
    })
}

#[derive(Clone, Copy)]
pub(super) enum IngestStubBehavior {
    Ready,
    PendingForever,
}

struct StubIngestPort {
    behavior: IngestStubBehavior,
}

impl IIngestPort for StubIngestPort {
    fn invoke<'a>(
        &'a self,
        params: IngestPortParams,
        _payload: IngestPortPayload,
    ) -> IngestCallFuture<'a> {
        let plan = params.plan_params;
        match self.behavior {
            IngestStubBehavior::PendingForever => Box::pin(pending()),
            IngestStubBehavior::Ready => {
                let form_descriptor = UpstreamTarballFormDescriptor::VerifiedTarball {
                    source_id: plan.source_id,
                    namespace: plan.namespace,
                    tarball_ceiling: plan.tarball_ceiling,
                    mutability_posture: plan.mutability_posture,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                };
                let product = build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: Some(UpstreamTarballView::VerifiedTarball(
                            build_verified_upstream_tarball_view(
                                VerifiedUpstreamTarballViewOverrides::default(),
                            ),
                        )),
                    },
                );
                Box::pin(ready(Ok(IngestOutput::VerifiedUpstreamTarball(product))))
            }
        }
    }
}

pub(super) fn make_ingest_deps(behavior: IngestStubBehavior) -> IngestCallDeps {
    let member = build_ingest_registered_member(
        Arc::new(StubIngestPort { behavior }),
        IngestRegisteredMemberOverrides::default(),
    );
    build_ingest_call_deps(
        BTreeMap::from([(IngestIdentifier::Npm, member)]),
        IngestCallDepsOverrides::default(),
    )
}
