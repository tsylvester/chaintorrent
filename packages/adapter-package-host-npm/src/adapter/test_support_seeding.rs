//! Shared `#[cfg(test)]` USTAR tarball construction, Option C1 `CtMerkle512_4kV1` commitment helpers, and `Resolutions` `V1` + CAS seeding helpers for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, InputFingerprint,
    InputFingerprintConstructorParams, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;
use cas_port::call::{CasCallParams, call_cas};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasIdentifier, CasOperationKind, CasPinFormDescriptor,
    CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use cas_port::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasFinalizeCommitInput,
    CasInput, CasInvocationEnvelope, CasOperationInput, CasProjectPinSlot,
};
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput, HashingOutput,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeView, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use package_host_port::declaration::{
    AliasStatementRecord, DistTagName, INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier,
    PackageAliasKey, PackageIntegrityDigest, PackageIntegrityDigestConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleRootParams, MerkleCodecKind,
    MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct, MerkleRootView,
    MerkleVerifiedSliceProduct,
};
use storage_port::call::{StorageCallParams, call_storage};
use storage_port::declaration::{
    MAX_TRANSACTION_OPERATIONS_U16, StorageIdentifier, StoragePlanParams,
    StoragePlanParamsConstructorParams, StorageSchemaVersion, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView,
    StorageTransactionFencingView, StorageTransactionForm, StorageTransactionMode,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, TransactionalMetadataRecordView,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StoragePayload, StorageTransactionInvocationInputs,
    StorageTransactionInvocationInputsParts,
};

use super::interface::{
    NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA, NpmPackageHostAdapter, NpmResolutionIndexEntry,
};
use super::resolution_index::encode_resolution_index_entry;
use super::test_support_harness::test_stage_key;

/// Builds a valid POSIX USTAR tar archive containing `package/package.json` for zero-metadata-store packument synthesis tests (`PR-09`).
pub(super) fn build_ustar_tarball_with_package_json(package_json: &[u8]) -> Vec<u8> {
    let mut header = [0_u8; 512];
    let name = b"package/package.json";
    header[..name.len()].copy_from_slice(name);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_octal = format!("{:011o}\0", package_json.len());
    header[124..136].copy_from_slice(size_octal.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let checksum_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(checksum_str.as_bytes());

    let mut out = Vec::new();
    out.extend_from_slice(&header);
    out.extend_from_slice(package_json);
    let rem = package_json.len() % 512;
    if rem != 0 {
        out.resize(out.len().saturating_add(512_usize.saturating_sub(rem)), 0);
    }
    out.resize(out.len().saturating_add(1024), 0);
    out
}

pub(super) struct ComputedTarballCommitment {
    pub(super) root: CtMerkle512Root,
    pub(super) root_product: MerkleRootProduct,
    pub(super) outboard: MerkleOutboardProduct,
    pub(super) slice: MerkleVerifiedSliceProduct,
}

pub(super) fn compute_tarball_commitment(
    hashing_deps: &HashingCallDeps,
    tarball_bytes: &[u8],
) -> ComputedTarballCommitment {
    let stage_key = test_stage_key(0x70);
    let byte_len_u32 = u32::try_from(tarball_bytes.len()).unwrap_or(1);
    let byte_product =
        match HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: HashingByteInputRole::AsServedPlaintext,
                max_payload_bytes: byte_len_u32.max(1),
            },
            view: HashingByteInputView {
                input_role: HashingByteInputRole::AsServedPlaintext,
                payload_bytes: tarball_bytes.to_vec(),
            },
        }) {
            Ok(p) => p,
            Err(err) => {
                assert!(err.to_string().is_empty(), "byte input failed: {err}");
                unreachable!()
            }
        };

    let root_form = MerkleRootForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let commit_out = match call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_product.clone(),
                verification_secret: None,
            }),
        },
    ) {
        Ok(HashingOutput::CommitMerkle {
            root,
            outboard: Some(outboard),
        }) => (root, outboard),
        other => {
            assert!(other.is_ok(), "CommitMerkle failed: {other:?}");
            unreachable!()
        }
    };

    let decoded_root = match commit_out.0.decode_receipt(DecodeMerkleRootParams {
        accepted_form: root_form,
    }) {
        Ok(d) => d,
        Err(err) => {
            assert!(err.to_string().is_empty(), "decode root failed: {err}");
            unreachable!()
        }
    };
    let MerkleRootView::PlaintextPublic { root: merkle_root } = decoded_root.view else {
        unreachable!("expected PlaintextPublic root");
    };
    let ct_root = match CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: *merkle_root.as_bytes(),
    }) {
        Ok(r) => r,
        Err(err) => {
            assert!(err.to_string().is_empty(), "CtMerkle512Root failed: {err}");
            unreachable!()
        }
    };

    let slice_range =
        match HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: byte_len_u32.max(1),
            },
            view: HashingSliceRangeView {
                slice_start: 0,
                slice_byte_length: byte_len_u32,
            },
        }) {
            Ok(r) => r,
            Err(err) => {
                assert!(err.to_string().is_empty(), "slice range failed: {err}");
                unreachable!()
            }
        };

    let slice = match call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: byte_len_u32.max(1),
            },
        },
        HashingPortPayload {
            idempotency_key: stage_key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: byte_product,
                outboard: commit_out.1.clone(),
                slice_range,
                verification_secret: None,
            }),
        },
    ) {
        Ok(HashingOutput::ExtractVerifiedSlice { verified_slice }) => verified_slice,
        other => {
            assert!(other.is_ok(), "ExtractVerifiedSlice failed: {other:?}");
            unreachable!()
        }
    };

    ComputedTarballCommitment {
        root: ct_root,
        root_product: commit_out.0,
        outboard: commit_out.1,
        slice,
    }
}

pub(super) async fn seed_tarball_and_resolution(
    adapter: &NpmPackageHostAdapter,
    alias_key: PackageAliasKey,
    tarball_bytes: &[u8],
    dist_tags: BTreeSet<DistTagName>,
    seed_byte: u8,
) -> NpmResolutionIndexEntry {
    let commitment = compute_tarball_commitment(&adapter.inner_deps.hashing_deps, tarball_bytes);
    let commit_key = test_stage_key(seed_byte);
    let finalize_key = test_stage_key(seed_byte.wrapping_add(1));

    let commit_plan = CasStagePlanParams {
        operation: CasOperationKind::CommitArtifact,
        requested_finality: Some(CasFinalityMode::Compensable),
        finalizer_wired: true,
        compensation_wired: true,
        admit_crash_repetition: false,
        quota_form: CasQuotaFormDescriptor::UnboundedRetention,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling: Some(67_108_864),
    };
    let commit_res = call_cas(
        &adapter.inner_deps.cas_deps,
        CasCallParams {
            identifier: CasIdentifier::Filesystem,
            plan_params: commit_plan,
        },
        CasCallPayload {
            idempotency_key: commit_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                    target_root: commitment.root_product.clone(),
                    tarball_outboard: commitment.outboard,
                    tarball_slices: vec![commitment.slice],
                    commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                    pin_slot: CasProjectPinSlot {
                        pin_form: CasPinFormDescriptor::Unpinned,
                        project_pin_id: None,
                    },
                }),
                single_use_ticket: None,
            })),
        },
    )
    .await;
    assert!(
        commit_res.is_ok(),
        "CAS CommitArtifact failed: {commit_res:?}"
    );

    let finalize_plan = CasStagePlanParams {
        operation: CasOperationKind::FinalizeCommit,
        requested_finality: Some(CasFinalityMode::Resumable),
        finalizer_wired: false,
        compensation_wired: false,
        admit_crash_repetition: false,
        quota_form: CasQuotaFormDescriptor::UnboundedRetention,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling: None,
    };
    let fin_key = match StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind: IdempotencyScopeKind::SagaFinalizer,
        correlation_id: [seed_byte; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [seed_byte.wrapping_add(2); STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_100 + u64::from(seed_byte),
    }) {
        Ok(k) => k,
        Err(err) => {
            assert!(err.to_string().is_empty(), "fin key failed: {err}");
            unreachable!()
        }
    };
    let fin_res = call_cas(
        &adapter.inner_deps.cas_deps,
        CasCallParams {
            identifier: CasIdentifier::Filesystem,
            plan_params: finalize_plan,
        },
        CasCallPayload {
            idempotency_key: fin_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                    target_root: commitment.root_product,
                }),
                single_use_ticket: None,
            })),
        },
    )
    .await;
    assert!(fin_res.is_ok(), "CAS FinalizeCommit failed: {fin_res:?}");

    let entry = NpmResolutionIndexEntry {
        alias_key: alias_key.clone(),
        asset_root: commitment.root,
        deployment_id: match DeploymentId::try_new(DeploymentIdConstructorParams {
            form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
            view: DeploymentIdView {
                bytes: [seed_byte.max(1); BYTES64_IDENTIFIER_BYTES],
            },
        }) {
            Ok(d) => d,
            Err(err) => {
                assert!(err.to_string().is_empty(), "DeploymentId failed: {err}");
                unreachable!()
            }
        },
        integrity: match PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
            algorithm: IntegrityAlgorithmIdentifier::Sha512,
            digest_bytes: [seed_byte.wrapping_add(0x20).max(1); INTEGRITY_SHA512_BYTE_LENGTH],
        }) {
            Ok(i) => i,
            Err(err) => {
                assert!(err.to_string().is_empty(), "integrity failed: {err}");
                unreachable!()
            }
        },
        statement: AliasStatementRecord::RecordedAbsence,
        dist_tags,
    };

    let storage_key = match adapter.derive_resolution_storage_key(finalize_key, &alias_key) {
        Ok(k) => k,
        Err(err) => {
            assert!(err.to_string().is_empty(), "derive key failed: {err}");
            unreachable!()
        }
    };
    let encoded = match encode_resolution_index_entry(&entry) {
        Ok(b) => b,
        Err(err) => {
            assert!(err.to_string().is_empty(), "encode entry failed: {err}");
            unreachable!()
        }
    };
    let tx_form = StorageTransactionForm::AtomicWrite {
        table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
    };
    let fp = match InputFingerprint::try_new(InputFingerprintConstructorParams {
        digest: KeyedDigest {
            bytes: [seed_byte.max(1); 64],
        },
    }) {
        Ok(f) => f,
        Err(err) => {
            assert!(err.to_string().is_empty(), "fp failed: {err}");
            unreachable!()
        }
    };
    let req = match StorageTransactionRequestProduct::try_new(
        StorageTransactionRequestConstructorParams {
            form: tx_form,
            view: StorageTransactionRequestView {
                fencing: StorageTransactionFencingView::StageIdempotent {
                    idempotency_key: finalize_key,
                    input_fingerprint: fp,
                },
                operations: vec![StorageTableOperationView::UpsertRecord {
                    key: StorageTableKeyView::Bytes64Key(storage_key),
                    record: StorageTableRecordView::TransactionalMetadata(Box::new(
                        TransactionalMetadataRecordView {
                            record_schema_version: StorageSchemaVersion::V1,
                            settlement_tier: None,
                            stage_idempotency_key: None,
                            updated_at_unix_millis: 1_700_000_000_500,
                            canonical_data_bytes: encoded,
                        },
                    )),
                }],
            },
        },
    ) {
        Ok(r) => r,
        Err(err) => {
            assert!(err.to_string().is_empty(), "storage req failed: {err}");
            unreachable!()
        }
    };
    let plan = match StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
        operation_plan: StorageStageOperationPlan::Transaction {
            expected_table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
            required_mode: StorageTransactionMode::ReadWriteAtomic,
            requires_fencing_token: false,
            max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
        },
    }) {
        Ok(p) => p,
        Err(err) => {
            assert!(err.to_string().is_empty(), "storage plan failed: {err}");
            unreachable!()
        }
    };
    let write_res = call_storage(
        &adapter.inner_deps.storage_deps,
        StorageCallParams {
            identifier: StorageIdentifier::Redb,
            plan_params: plan,
        },
        StoragePayload {
            idempotency_key: finalize_key,
            fencing_token: None,
            input_fingerprint: Some(fp),
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request: req,
                        attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                ),
            )),
        },
    )
    .await;
    assert!(write_res.is_ok(), "storage upsert failed: {write_res:?}");

    entry
}
