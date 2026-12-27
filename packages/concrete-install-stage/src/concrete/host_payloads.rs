//! Collaborator-table materialization and inner-port payload builders supporting [`super::host_dispatch`].

use std::collections::{BTreeMap, BTreeSet};

use artifact_verifier_port::call::{ArtifactVerifierCallParams, ArtifactVerifierCallPayload};
use artifact_verifier_port::declaration::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleView, ArtifactProvenanceFormDescriptor, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierExecutionContext,
    ArtifactVerifierExecutionContextConstructorParams, ArtifactVerifierInput,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole,
    SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleFormDescriptor, SignedArtifactBundleView,
};
use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, InputFingerprint, StageIdempotencyKey,
};
use filesystem_port::call::{CallFilesystemDeps, FilesystemMemberBinding};
use filesystem_port::declaration::FilesystemIdentifier;
use install_stage_port::declaration::{
    ArtifactSignatureScheme, InstallOperationKind, InstallStoreRootKind, TargetCpuArchitecture,
    TargetOperatingSystem,
};
use install_stage_port::port::{
    ArtifactBundleInput, StoreMigrationReceiptOutput, StoreRootLayoutInput,
};
use ipc_port::call::{IpcCallParams, IpcCallPayload};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParams,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcControlPrincipalView,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeView, IpcOperationIdentifier,
    IpcPrincipalAuthMechanism,
};
use ipc_port::port::IpcInput;
use package_host_port::call::{PackageHostCallParams, PackageHostCallPayload};
use package_host_port::declaration::{
    LoopbackRegistryFormDescriptor, LoopbackRegistryProduct, RawLoopbackRequestParams,
};
use package_host_port::port::PackageHostInput;
use platform_paths_port::call::PlatformPathsCallPayload;
use platform_paths_port::declaration::{
    HostArchitectureIdentifier, PathSyntaxKind, PrincipalPermissionScope,
};
use platform_paths_port::port::{
    HostTargetProduct, HostTargetProductConstructorParams, HostTargetView,
    PlatformPathsDiscoveryInput, PlatformPathsInvocationEnvelope,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use protocol_products::key_commitment::SignatureSchemeId;
use submission_port::call::SubmissionCallDeps;

use crate::host_provisioning::{ArtifactVerifierDispatchRequest, HostProvisioningDeps};

use super::interface::{
    InstallCoordinatorDeps, OwnedFilesystemMemberBinding, OwnedSubmissionMemberMap,
};

pub(super) fn materialize_filesystem_deps(
    members: &BTreeMap<FilesystemIdentifier, OwnedFilesystemMemberBinding>,
) -> CallFilesystemDeps<'_> {
    let borrowed = members
        .iter()
        .map(|(&id, binding)| {
            (
                id,
                FilesystemMemberBinding {
                    declaration: &binding.declaration,
                    port: binding.port.as_ref(),
                },
            )
        })
        .collect();
    CallFilesystemDeps { members: borrowed }
}

pub(super) fn materialize_submission_deps(
    members: &OwnedSubmissionMemberMap,
) -> SubmissionCallDeps<'_> {
    let borrowed = members
        .iter()
        .map(|(&id, port)| (id, port.as_ref()))
        .collect();
    SubmissionCallDeps { members: borrowed }
}

pub(super) fn build_host_deps<'a>(
    deps: &'a InstallCoordinatorDeps,
    fs_deps: &'a CallFilesystemDeps<'a>,
) -> HostProvisioningDeps<'a> {
    HostProvisioningDeps {
        platform_paths: &deps.platform_paths,
        artifact_verifier: &deps.artifact_verifier,
        filesystem: fs_deps,
        storage: &deps.storage,
        lifecycle: &deps.lifecycle,
        credential_store: &deps.credential_store,
        firewall: &deps.firewall,
        redirect: &deps.redirect,
        cas: &deps.cas,
        ipc: &deps.ipc,
        package_host: &deps.package_host,
        ingest: &deps.ingest,
        filesystem_reconcile: deps.filesystem_reconcile.as_ref(),
        lifecycle_reconcile: deps.lifecycle_reconcile.as_ref(),
        credential_store_reconcile: deps.credential_store_reconcile.as_ref(),
        firewall_reconcile: deps.firewall_reconcile.as_ref(),
        redirect_reconcile: deps.redirect_reconcile.as_ref(),
        cas_reconcile: deps.cas_reconcile.as_ref(),
    }
}

pub(super) fn build_verifier_dispatch_request(
    av_params: ArtifactVerifierCallParams,
    artifact: &ArtifactBundleInput,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    signed_at_unix_millis: u64,
) -> Option<ArtifactVerifierDispatchRequest> {
    let suite_id = CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView {
            bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
        },
    })
    .ok()?;
    let (bundle_form, provenance_form) = match artifact.artifact_verifier {
        ArtifactSignatureScheme::Sigstore => (
            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
            ArtifactProvenanceFormDescriptor::TransparencyLogAttestation,
        ),
        ArtifactSignatureScheme::Authenticode => (
            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            ArtifactProvenanceFormDescriptor::TimestampedCounterSignature,
        ),
        ArtifactSignatureScheme::AppleNotarization => (
            SignedArtifactBundleFormDescriptor::AppleNotarizedTicket,
            ArtifactProvenanceFormDescriptor::StapledNotarizationReceipt,
        ),
    };
    let target_os = match artifact.operating_system {
        TargetOperatingSystem::Linux => ArtifactTargetOs::Linux,
        TargetOperatingSystem::MacOs => ArtifactTargetOs::Macos,
        TargetOperatingSystem::Windows => ArtifactTargetOs::Windows,
    };
    let target_arch = match artifact.architecture {
        TargetCpuArchitecture::X86_64 => ArtifactTargetArchitecture::X86_64,
        TargetCpuArchitecture::Aarch64 => ArtifactTargetArchitecture::Aarch64,
    };
    let release_version =
        ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
            major: 1,
            minor: 0,
            patch: 0,
            build_sequence: artifact.release_sequence.max(1),
        })
        .ok()?;
    let signed_bundle = SignedArtifactBundle::try_new(SignedArtifactBundleConstructorParams {
        form_descriptor: bundle_form,
        view: SignedArtifactBundleView {
            target_os,
            target_arch,
            artifact_role: NativeArtifactRole::StandaloneExecutable,
            update_channel: ArtifactUpdateChannel::Stable,
            release_version,
            artifact_byte_length: artifact
                .artifact_byte_length
                .clamp(MIN_VERIFIED_ARTIFACT_BYTES, MAX_VERIFIED_ARTIFACT_BYTES),
            artifact_sha512_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
            signer_scheme: SignatureSchemeId::MlDsa87,
            signer_key_commitment: [0x22_u8; BYTES64_IDENTIFIER_BYTES],
            signature_bundle_bytes: vec![0xAA_u8; 32],
        },
    })
    .ok()?;
    let provenance_bundle =
        ArtifactProvenanceBundle::try_new(ArtifactProvenanceBundleConstructorParams {
            form_descriptor: provenance_form,
            view: ArtifactProvenanceBundleView {
                bundle_digest: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
                compatibility_suite_digest: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
                signed_at_unix_millis: signed_at_unix_millis.max(1),
                transparency_or_ticket_sequence: 1,
                provenance_payload_bytes: vec![0xBB_u8; 32],
            },
        })
        .ok()?;
    let execution_context = ArtifactVerifierExecutionContext::try_new(
        ArtifactVerifierExecutionContextConstructorParams {
            idempotency_key: stage_key,
            input_fingerprint,
        },
    )
    .ok()?;
    Some(ArtifactVerifierDispatchRequest {
        params: av_params,
        payload: ArtifactVerifierCallPayload {
            execution_context,
            input: ArtifactVerifierInput {
                signed_bundle,
                provenance_bundle,
                compatibility_suite: suite_id,
                signer_key_commitment: artifact.signer_key_commitment.clone(),
                rotation_anchor: None,
                single_use_ticket: None,
            },
        },
    })
}

pub(super) fn build_platform_paths_payload(
    execution_key: ExecutionStageIdempotencyKey,
) -> Option<PlatformPathsCallPayload> {
    let holder_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .ok()?;
    let host_view = HostTargetView {
        path_syntax: PathSyntaxKind::PosixAbsolute,
        architecture: HostArchitectureIdentifier::X86_64,
        permission_scope: PrincipalPermissionScope::HolderUserExclusive,
    };
    let host_target = HostTargetProduct::try_new(HostTargetProductConstructorParams {
        form_descriptor: host_view.form_descriptor(),
        view: host_view,
    })
    .ok()?;
    Some(PlatformPathsCallPayload {
        execution_key,
        envelope: PlatformPathsInvocationEnvelope::Fresh(PlatformPathsDiscoveryInput {
            holder_principal,
            host_target,
        }),
    })
}

pub(super) fn build_ipc_probe_payload(
    ipc_params: &IpcCallParams,
    stage_key: StageIdempotencyKey,
    input_fingerprint: InputFingerprint,
    observed_at_unix_millis: u64,
) -> Option<IpcCallPayload> {
    let frame_bound = ipc_params.port_params.plan_params.frame_bound();
    let frame_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let inbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: frame_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Inbound,
            operation: IpcOperationIdentifier::PackageStatus,
            correlation_id: *stage_key.correlation_id(),
            idempotency_key: None,
            payload_body: b"probe".to_vec(),
        },
    })
    .ok()?;
    let caller_principal =
        IpcControlPrincipalProduct::try_new(IpcControlPrincipalConstructorParams {
            form_descriptor: IpcControlPrincipalFormDescriptor::PackageCallerOnly,
            view: IpcControlPrincipalView {
                authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
                auth_mechanism: IpcPrincipalAuthMechanism::UnauthenticatedLocal,
                principal: None,
                auth_token: None,
            },
        })
        .ok()?;
    Some(IpcCallPayload {
        idempotency_key: stage_key,
        input_fingerprint,
        observed_at_unix_millis,
        input: IpcInput {
            inbound_frame,
            caller_principal,
            presence_nonce: None,
        },
    })
}

pub(super) fn build_package_host_probe_payload(
    ph_params: &PackageHostCallParams,
    stage_key: StageIdempotencyKey,
    observed_at_unix_millis: u64,
) -> Option<PackageHostCallPayload> {
    let form_descriptor = LoopbackRegistryFormDescriptor::InboundRequest {
        namespace: ph_params.plan_params.namespace,
        authority_scope: ph_params.plan_params.authority_scope,
        pre_parse_ceiling: ph_params.plan_params.pre_parse_ceiling,
    };
    let loopback_request =
        LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
            form_descriptor,
            raw_bytes: b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        })
        .ok()?;
    Some(PackageHostCallPayload {
        idempotency_key: stage_key,
        observed_at_unix_millis,
        input: PackageHostInput::ServeLoopbackRequest { loopback_request },
        single_use_inputs: BTreeMap::new(),
    })
}

pub(super) fn synthesize_store_migration_receipt(
    operation: InstallOperationKind,
    layout: &StoreRootLayoutInput,
) -> StoreMigrationReceiptOutput {
    let provisioned_or_migrated_roots = if operation == InstallOperationKind::StoreRootMigration
        && !layout.repointed_roots.is_empty()
    {
        layout.repointed_roots.clone()
    } else {
        BTreeSet::from(InstallStoreRootKind::ALL)
    };
    StoreMigrationReceiptOutput {
        layout: layout.layout.clone(),
        ipc_isolated_from_store_roots: layout.ipc_isolated_from_store_roots,
        operation,
        provisioned_or_migrated_roots,
        existing_user_data_preserved: operation.preserves_existing_user_state()
            && layout.preserve_existing_populated_stores,
    }
}
