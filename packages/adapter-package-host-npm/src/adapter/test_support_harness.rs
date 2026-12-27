//! Shared `#[cfg(test)]` harness wiring real `concrete-hashing-ct-merkle`, `concrete-hashing-blake3-bao`, `storage_port::port_substitute`, `cas_port::port_substitute`, and deterministic test doubles for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use cas_port::call::{CasCallDeps, CasRegisteredMember};
use cas_port::declaration::{CasIdentifier, build_cas_member_declaration};
use cas_port::port::{
    CasCallFuture, CasCallPayload, CasOutput, CasPortParams, CasServeHitOutput, CasServedTarball,
    ICasPort,
};
use cas_port::port_substitute::{
    CasPortSubstituteConstructorParamsOverrides, CasSubstituteState, build_cas_port_substitute,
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
use hashing_port::call::{HashingCallDeps, HashingCallMember};
use hashing_port::declaration::HashingIdentifier;
use package_host_port::declaration::{
    AliasEvidencePolicy, DistTagName, DistTagNameConstructorParams, DistTagsTrustClass,
    MetadataStorePolicy, PackageAliasKey, PackageHostAuthorityScope, PackageHostOperationKind,
    PackageHostStagePlanParams, PackageName, PackageNameConstructorParams,
    PackageNamespaceIdentifier, PackageVersion, PackageVersionConstructorParams,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParams,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, MerkleCodecKind, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use storage_port::call::{
    StorageCallDeps, StorageCallDepsConstructorParams, StorageRegisteredMember,
};
use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageCheckpointForm, StorageCrashRepetitionBehavior,
    StorageCrossSlotRelation, StorageDeclaration, StorageDeclarationConstructorParams,
    StorageFinalityMode, StorageIdentifier, StorageInnerBackingKind, StorageRootIdentifier,
    StorageSchemaVersion, StorageTransactionForm, StorageTransactionResponseConstructorParams,
    StorageTransactionResponseProduct, StorageTransactionResponseView,
    StorageTransactionResultForm,
};
use storage_port::port::{
    IStoragePort, StorageCallFuture, StorageOutput, StoragePayload, StoragePortParams,
};
use storage_port::port_substitute::{
    InMemoryStoragePortConstructorParamsOverrides, StorageSubstituteServiceState,
    build_in_memory_storage_port,
};

use crate::declaration::{
    NpmPackageHostDeclarationBundle, NpmPackageHostDeclarationBundleOverrides,
    build_npm_package_host_declaration_bundle,
};
use crate::settings::{
    NpmPackageHostSettings, NpmPackageHostSettingsConstructorParamsOverrides,
    build_npm_package_host_settings,
};

use super::interface::{
    NPM_PACKAGE_HOST_CAS_ROOT_FORM, NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
    NpmPackageHostAdapter, NpmPackageHostAdapterConstructorParams, NpmPackageHostInnerDeps,
};
use super::test_support_seeding::ComputedTarballCommitment;

pub(super) fn run_async<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    match runtime {
        Ok(rt) => rt.block_on(future),
        Err(err) => {
            assert!(
                err.to_string().is_empty(),
                "tokio runtime build failed: {err}"
            );
            unreachable!("assert above halts on runtime failure")
        }
    }
}

pub(super) fn run_async_paused<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build();
    match runtime {
        Ok(rt) => rt.block_on(future),
        Err(err) => {
            assert!(
                err.to_string().is_empty(),
                "tokio paused runtime build failed: {err}"
            );
            unreachable!("assert above halts on runtime failure")
        }
    }
}

pub(super) fn test_stage_key(seed: u8) -> StageIdempotencyKey {
    let res = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::StageExecution,
        correlation_id: [seed; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [seed.wrapping_add(1); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000 + u64::from(seed),
    });
    match res {
        Ok(key) => key,
        Err(err) => {
            assert!(err.to_string().is_empty(), "stage key build failed: {err}");
            unreachable!()
        }
    }
}

pub(super) fn build_real_ct_merkle_hashing_deps() -> HashingCallDeps {
    let settings = match CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    }) {
        Ok(s) => s,
        Err(err) => {
            assert!(
                err.to_string().is_empty(),
                "ct-merkle settings failed: {err}"
            );
            unreachable!()
        }
    };
    let declaration = match CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(settings),
    }) {
        Ok(d) => d,
        Err(err) => {
            assert!(err.to_string().is_empty(), "ct-merkle decl failed: {err}");
            unreachable!()
        }
    };
    let member_decl = declaration.member_declaration().clone();
    let concrete = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings,
        declaration,
    });
    HashingCallDeps {
        members: BTreeMap::from([(
            HashingIdentifier::CtMerkle,
            HashingCallMember {
                declaration: member_decl,
                port: Arc::new(concrete),
            },
        )]),
    }
}

pub(super) fn build_real_blake3_bao_hashing_deps() -> HashingCallDeps {
    let settings = match admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    ) {
        Ok(outcome) => outcome.settings,
        Err(err) => {
            assert!(
                err.to_string().is_empty(),
                "blake3-bao settings failed: {err}"
            );
            unreachable!()
        }
    };
    let built = match construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload { settings },
    ) {
        Ok(ok) => ok,
        Err(err) => {
            assert!(err.to_string().is_empty(), "blake3-bao build failed: {err}");
            unreachable!()
        }
    };
    HashingCallDeps {
        members: BTreeMap::from([(HashingIdentifier::Blake3Bao, built.member)]),
    }
}

pub(super) fn build_resolutions_storage_declaration() -> StorageDeclaration {
    let table = NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA;
    let res = StorageDeclaration::try_new(StorageDeclarationConstructorParams {
        member_id: StorageIdentifier::Redb,
        scoped_store_roots: BTreeSet::from([StorageRootIdentifier::JobStore]),
        accepted_table_schemas: BTreeSet::from([table]),
        accepted_transaction_forms: BTreeSet::from([
            StorageTransactionForm::ReadSnapshot {
                table_schema: table,
            },
            StorageTransactionForm::AtomicWrite {
                table_schema: table,
            },
        ]),
        accepted_checkpoint_forms: BTreeSet::from([StorageCheckpointForm::CreateCheckpoint {
            store_root: StorageRootIdentifier::JobStore,
            schema_version: StorageSchemaVersion::V1,
        }]),
        min_retained_schema_version: StorageSchemaVersion::V1,
        max_supported_schema_version: StorageSchemaVersion::V1,
        max_operations_per_transaction: MAX_TRANSACTION_OPERATIONS_U16,
        cross_slot_relations: BTreeSet::from([
            StorageCrossSlotRelation::TransactionOperationsMatchTableSchema,
            StorageCrossSlotRelation::ZeroRawSecretAndZeroErrorPersistence,
        ]),
        inner_backing: StorageInnerBackingKind::ScopedFilesystem,
        performs_irreversible_effect: true,
        finality_mode: Some(StorageFinalityMode::Compensable),
        crash_repetition: StorageCrashRepetitionBehavior::AcidRollbackAndKeyIdempotent,
        can_raise_post_admission_refusal: true,
        refusal_can_follow_own_effect: false,
    });
    match res {
        Ok(decl) => decl,
        Err(err) => {
            assert!(err.to_string().is_empty(), "storage decl failed: {err}");
            unreachable!()
        }
    }
}

pub(super) fn build_resolutions_storage_deps(
    initial_state: StorageSubstituteServiceState,
) -> StorageCallDeps {
    let declaration = build_resolutions_storage_declaration();
    let port = Arc::new(build_in_memory_storage_port(
        InMemoryStoragePortConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
            initial_state: Some(initial_state),
        },
    ));
    let res = StorageCallDeps::try_new(StorageCallDepsConstructorParams {
        members: vec![StorageRegisteredMember { declaration, port }],
    });
    match res {
        Ok(deps) => deps,
        Err(err) => {
            assert!(err.to_string().is_empty(), "storage deps failed: {err}");
            unreachable!()
        }
    }
}

pub(super) fn build_cas_deps_with_state(initial_state: CasSubstituteState) -> CasCallDeps {
    let declaration = build_cas_member_declaration(Default::default());
    let substitute = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
        declaration: Some(declaration.clone()),
        initial_state: Some(initial_state),
        ..CasPortSubstituteConstructorParamsOverrides::default()
    });
    CasCallDeps {
        members: BTreeMap::from([(
            CasIdentifier::Filesystem,
            CasRegisteredMember {
                declaration,
                port: Box::new(substitute),
            },
        )]),
    }
}

pub(super) fn build_default_adapter_with_settings(
    settings_overrides: NpmPackageHostSettingsConstructorParamsOverrides,
) -> NpmPackageHostAdapter {
    let settings: NpmPackageHostSettings = build_npm_package_host_settings(settings_overrides);
    let declaration_bundle: NpmPackageHostDeclarationBundle =
        build_npm_package_host_declaration_bundle(NpmPackageHostDeclarationBundleOverrides {
            admitted_settings: Some(settings),
            ..NpmPackageHostDeclarationBundleOverrides::default()
        });
    let inner_deps = NpmPackageHostInnerDeps {
        hashing_identifier: HashingIdentifier::CtMerkle,
        hashing_deps: build_real_ct_merkle_hashing_deps(),
        storage_identifier: StorageIdentifier::Redb,
        storage_deps: build_resolutions_storage_deps(StorageSubstituteServiceState::Operational {
            initial_fencing_floor: None,
        }),
        cas_identifier: CasIdentifier::Filesystem,
        cas_deps: build_cas_deps_with_state(CasSubstituteState::Healthy),
    };
    match NpmPackageHostAdapter::try_new(NpmPackageHostAdapterConstructorParams {
        declaration_bundle,
        inner_deps,
    }) {
        Ok(adapter) => adapter,
        Err(err) => {
            assert!(err.to_string().is_empty(), "adapter try_new failed: {err}");
            unreachable!()
        }
    }
}

pub(super) fn make_alias_key(pkg: &str, ver: &str) -> PackageAliasKey {
    let package_name = match PackageName::try_new(PackageNameConstructorParams {
        name: pkg.to_owned(),
    }) {
        Ok(n) => n,
        Err(err) => {
            assert!(err.to_string().is_empty(), "pkg name failed: {err}");
            unreachable!()
        }
    };
    let version = match PackageVersion::try_new(PackageVersionConstructorParams {
        version: ver.to_owned(),
    }) {
        Ok(v) => v,
        Err(err) => {
            assert!(err.to_string().is_empty(), "pkg version failed: {err}");
            unreachable!()
        }
    };
    PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
        namespace: PackageNamespaceIdentifier::Npm,
        package_name,
        version,
    })
}

pub(super) fn make_dist_tag(tag: &str) -> DistTagName {
    match DistTagName::try_new(DistTagNameConstructorParams {
        tag: tag.to_owned(),
    }) {
        Ok(t) => t,
        Err(err) => {
            assert!(err.to_string().is_empty(), "dist tag failed: {err}");
            unreachable!()
        }
    }
}

/// Test-only delayed `IStoragePort` sleeping under paused Tokio clock to deterministically trigger `CallDeadlineExceeded` and `ConcurrencyLimitReached`.
pub(super) struct DelayedStoragePort {
    pub(super) delay: Duration,
}

impl IStoragePort for DelayedStoragePort {
    fn invoke<'a>(
        &'a self,
        _params: StoragePortParams,
        _payload: StoragePayload,
    ) -> StorageCallFuture<'a> {
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            let res_form = StorageTransactionResultForm::SnapshotRecords {
                table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
            };
            let resp = StorageTransactionResponseProduct::try_new(
                StorageTransactionResponseConstructorParams {
                    form: res_form,
                    view: StorageTransactionResponseView::SnapshotRecords {
                        records: Vec::new(),
                    },
                },
            );
            match resp {
                Ok(prod) => Ok(StorageOutput::Transaction(prod)),
                Err(_) => unreachable!("empty snapshot response is valid"),
            }
        })
    }
}

/// Test-only `ICasPort` returning a verified slice for different bytes than the requested root to exercise `VerifiedTarballMismatch`.
pub(super) struct TamperedTarballCasPort {
    pub(super) expected_root: CtMerkle512Root,
    pub(super) wrong_commitment: ComputedTarballCommitment,
}

impl ICasPort for TamperedTarballCasPort {
    fn invoke<'a>(&'a self, _params: CasPortParams, _payload: CasCallPayload) -> CasCallFuture<'a> {
        let expected_root = self.expected_root;
        let root_product = match MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: *expected_root.as_bytes(),
        })
        .and_then(|root| {
            MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
                form: MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
                view: MerkleRootView::PlaintextPublic { root },
            })
        }) {
            Ok(p) => p,
            Err(_) => unreachable!("valid root product"),
        };
        let outboard = self.wrong_commitment.outboard.clone();
        let slice = self.wrong_commitment.slice.clone();
        Box::pin(async move {
            Ok(CasOutput::ServeHit(CasServeHitOutput {
                served_tarball: CasServedTarball {
                    committed_root: root_product,
                    verified_root: expected_root,
                    root_form: NPM_PACKAGE_HOST_CAS_ROOT_FORM,
                    tarball_outboard: outboard,
                    tarball_slices: vec![slice],
                    tarball_byte_length: 12,
                    hit_access_boundary:
                        cas_port::declaration::CasLocalHitBoundaryGuarantee::LocalRetainedZeroRemoteZeroAuth,
                    symlink_policy: cas_port::declaration::CasZeroSymlinkGuarantee::ZeroSymlinks,
                },
            }))
        })
    }
}

pub(super) fn default_loopback_plan_params(
    adapter: &NpmPackageHostAdapter,
) -> PackageHostStagePlanParams {
    PackageHostStagePlanParams {
        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        namespace: PackageNamespaceIdentifier::Npm,
        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        pre_parse_ceiling: adapter.settings().pre_parse_request_ceiling(),
        evidence_policy: AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
        metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
        dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
        upstream_availability: UpstreamRegistryAvailability::Available,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
    }
}
