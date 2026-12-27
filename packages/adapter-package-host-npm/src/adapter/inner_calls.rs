//! Instrumented inner-family call helpers (`call_hashing`, `call_storage`, `call_cas`), `Resolutions` `V1` storage lookups, and `CtMerkle512_4kV1`-verified tarball fetches for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use cas_port::call::{CasCallParams, call_cas};
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasHitAccessBoundaryForm,
    CasOperationKind, CasQuotaFormDescriptor, CasStagePlanParams, CasSymlinkPolicyForm,
};
use cas_port::port::{
    CasCallPayload, CasInput, CasInvocationEnvelope, CasOperationInput, CasOutput, CasServeHitInput,
};
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingInput, HashingOperationKind, HashingOutput,
    HashingStagePlanParams,
};
use package_host_port::declaration::{
    MAX_TARBALL_RESPONSE_BYTES, PackageAliasKey, PackageHostDeclarationError, PackageName,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleRootParams,
    DecodeMerkleVerifiedSliceParams, MerkleCodecKind, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
    MerkleVerifiedSliceForm,
};
use storage_port::call::{StorageCallParams, call_storage};
use storage_port::declaration::{
    DecodeStorageTransactionResponseParams, MAX_TRANSACTION_OPERATIONS_U16, STORAGE_BYTES64_WIDTH,
    StoragePlanParams, StoragePlanParamsConstructorParams, StorageStageOperationPlan,
    StorageTableKeyView, StorageTableOperationView, StorageTableRecordView,
    StorageTransactionFencingView, StorageTransactionMode,
    StorageTransactionRequestConstructorParams, StorageTransactionRequestProduct,
    StorageTransactionRequestView, StorageTransactionResponseView, StorageTransactionResultForm,
};
use storage_port::error::{EmptyStorageUnconsumedInputsParams, StorageUnconsumedInputs};
use storage_port::port::{
    StorageInput, StorageInvocationEnvelope, StorageOutput, StoragePayload,
    StorageTransactionInvocationInputs, StorageTransactionInvocationInputsParts,
};
use subtle::ConstantTimeEq as _;
use tracing::Instrument as _;

use crate::declaration::NPM_PACKAGE_HOST_MEMBER_IDENTIFIER;
use crate::error::{
    LocalNpmPackageHostErrorParams, NpmPackageHostError, NpmPackageHostInnerFamily,
    NpmPackageHostLocalCause, map_cas_disposition, map_hashing_disposition,
    map_storage_disposition,
};

use super::interface::{
    NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA, NPM_PACKAGE_HOST_RESOLUTION_TX_FORM,
    NPM_PACKAGE_HOST_TRACE_TARGET, NpmPackageHostAdapter, NpmPackageHostOutcomeKind,
    NpmResolutionIndexEntry, RESOLUTION_STORAGE_KEY_DOMAIN_TAG,
};
use super::resolution_index::decode_resolution_index_entry;

const PLAINTEXT_PUBLIC_FIELD_FRAME_ROOT_FORM: MerkleRootForm = MerkleRootForm::PlaintextPublic {
    codec_kind: MerkleCodecKind::FieldFrame,
};

const PLAINTEXT_PUBLIC_FIELD_FRAME_SLICE_FORM: MerkleVerifiedSliceForm =
    MerkleVerifiedSliceForm::PlaintextPublic {
        codec_kind: MerkleCodecKind::FieldFrame,
    };

fn port_decl_error(err: PackageHostDeclarationError) -> NpmPackageHostError {
    NpmPackageHostError::from_local(LocalNpmPackageHostErrorParams {
        cause: NpmPackageHostLocalCause::PortDeclaration(err),
        misrouted_single_use_inputs: BTreeMap::new(),
    })
}

fn non_zero_prefix_32(root: &CtMerkle512Root) -> [u8; 32] {
    let mut prefix = [0_u8; 32];
    prefix.copy_from_slice(&root.as_bytes()[..32]);
    if prefix.iter().all(|&b| b == 0) {
        prefix[0] = 1_u8;
    }
    prefix
}

impl NpmPackageHostAdapter {
    /// Computes an Option C1 `CtMerkle512_4kV1` public plaintext root over `bytes` via `call_hashing` inside `package_host.inner_call` (`PR-01`, `PR-02`, `RO-04`, `RO-05@v2`).
    pub(super) fn commit_plaintext_root(
        &self,
        stage_key: StageIdempotencyKey,
        bytes: &[u8],
    ) -> Result<CtMerkle512Root, NpmPackageHostError> {
        let max_payload_bytes = u32::try_from(bytes.len().max(1)).map_err(|_| {
            port_decl_error(PackageHostDeclarationError::InvalidTarballPayloadLength {
                actual_bytes: bytes.len(),
                max_bytes: MAX_TARBALL_RESPONSE_BYTES,
            })
        })?;
        let byte_product =
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form: HashingByteInputForm {
                    input_role: HashingByteInputRole::AsServedPlaintext,
                    max_payload_bytes,
                },
                view: HashingByteInputView {
                    input_role: HashingByteInputRole::AsServedPlaintext,
                    payload_bytes: bytes.to_vec(),
                },
            })
            .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;

        let call_params = HashingCallParams {
            identifier: self.inner_deps.hashing_identifier,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: PLAINTEXT_PUBLIC_FIELD_FRAME_ROOT_FORM,
                emit_outboard: false,
            },
        };
        let payload = hashing_port::port::HashingPortPayload {
            idempotency_key: stage_key,
            envelope: hashing_port::port::HashingInvocationEnvelope::Fresh(
                HashingInput::CommitMerkle {
                    payload_bytes: byte_product,
                    verification_secret: None,
                },
            ),
        };

        let span = tracing::info_span!(
            target: NPM_PACKAGE_HOST_TRACE_TARGET,
            "package_host.inner_call",
            member = NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            inner_family = NpmPackageHostInnerFamily::Hashing.name(),
            operation = HashingOperationKind::CommitMerkle.name(),
        );
        let result = span.in_scope(|| {
            let res = call_hashing(&self.inner_deps.hashing_deps, call_params, payload);
            match &res {
                Ok(_) => {
                    tracing::info!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Hashing.name(),
                        outcome = NpmPackageHostOutcomeKind::Succeeded.name(),
                        "package_host_inner_call_outcome",
                    );
                }
                Err(err) => {
                    let mapped = map_hashing_disposition(err.disposition());
                    tracing::warn!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Hashing.name(),
                        outcome = NpmPackageHostOutcomeKind::Refused.name(),
                        disposition = mapped.name(),
                        "package_host_inner_call_outcome",
                    );
                }
            }
            res
        });

        let output = result.map_err(NpmPackageHostError::from_hashing_error)?;
        let HashingOutput::CommitMerkle { root, .. } = output else {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        };
        let decoded = root
            .decode_receipt(DecodeMerkleRootParams {
                accepted_form: PLAINTEXT_PUBLIC_FIELD_FRAME_ROOT_FORM,
            })
            .map_err(|err| port_decl_error(PackageHostDeclarationError::MerkleCommitment(err)))?;
        let MerkleRootView::PlaintextPublic { root: merkle_root } = decoded.view else {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        };
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
            bytes: *merkle_root.as_bytes(),
        })
        .map_err(|err| port_decl_error(PackageHostDeclarationError::MerkleCommitment(err)))
    }

    /// Derives a deterministic non-zero `64`-byte `Resolutions` `V1` table lookup key `[package_prefix_32, alias_suffix_32]` (`PR-02`, `PR-09`).
    pub(super) fn derive_resolution_storage_key(
        &self,
        stage_key: StageIdempotencyKey,
        alias_key: &PackageAliasKey,
    ) -> Result<[u8; STORAGE_BYTES64_WIDTH], NpmPackageHostError> {
        let pkg_input = [
            RESOLUTION_STORAGE_KEY_DOMAIN_TAG,
            b"\0pkg\0",
            alias_key.package_name().as_str().as_bytes(),
        ]
        .concat();
        let pkg_root = self.commit_plaintext_root(stage_key, &pkg_input)?;
        let alias_spec = alias_key.opaque_key_string();
        let alias_input = [
            RESOLUTION_STORAGE_KEY_DOMAIN_TAG,
            b"\0alias\0",
            alias_spec.as_bytes(),
        ]
        .concat();
        let alias_root = self.commit_plaintext_root(stage_key, &alias_input)?;

        let mut key = [0_u8; STORAGE_BYTES64_WIDTH];
        key[..32].copy_from_slice(&non_zero_prefix_32(&pkg_root));
        key[32..].copy_from_slice(&alias_root.as_bytes()[..32]);
        Ok(key)
    }

    /// Derives inclusive `[start, end]` `64`-byte `Resolutions` `V1` range-scan bounds for all versions of `package_name`.
    pub(super) fn derive_package_range_keys(
        &self,
        stage_key: StageIdempotencyKey,
        package_name: &PackageName,
    ) -> Result<([u8; STORAGE_BYTES64_WIDTH], [u8; STORAGE_BYTES64_WIDTH]), NpmPackageHostError>
    {
        let pkg_input = [
            RESOLUTION_STORAGE_KEY_DOMAIN_TAG,
            b"\0pkg\0",
            package_name.as_str().as_bytes(),
        ]
        .concat();
        let pkg_root = self.commit_plaintext_root(stage_key, &pkg_input)?;
        let prefix = non_zero_prefix_32(&pkg_root);

        let mut start = [0x00_u8; STORAGE_BYTES64_WIDTH];
        start[..32].copy_from_slice(&prefix);
        let mut end = [0xFF_u8; STORAGE_BYTES64_WIDTH];
        end[..32].copy_from_slice(&prefix);
        Ok((start, end))
    }

    async fn execute_resolutions_snapshot(
        &self,
        stage_key: StageIdempotencyKey,
        operation: StorageTableOperationView,
    ) -> Result<Vec<NpmResolutionIndexEntry>, NpmPackageHostError> {
        let plan_params = StoragePlanParams::try_new(StoragePlanParamsConstructorParams {
            operation_plan: StorageStageOperationPlan::Transaction {
                expected_table_schema: NPM_PACKAGE_HOST_RESOLUTION_TABLE_SCHEMA,
                required_mode: StorageTransactionMode::ReadOnlySnapshot,
                requires_fencing_token: false,
                max_batch_operations: MAX_TRANSACTION_OPERATIONS_U16,
            },
        })
        .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;

        let request =
            StorageTransactionRequestProduct::try_new(StorageTransactionRequestConstructorParams {
                form: NPM_PACKAGE_HOST_RESOLUTION_TX_FORM,
                view: StorageTransactionRequestView {
                    fencing: StorageTransactionFencingView::ReadOnly,
                    operations: vec![operation],
                },
            })
            .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;

        let payload = StoragePayload {
            idempotency_key: stage_key,
            fencing_token: None,
            input_fingerprint: None,
            envelope: StorageInvocationEnvelope::Fresh(StorageInput::Transaction(
                StorageTransactionInvocationInputs::from_parts(
                    StorageTransactionInvocationInputsParts {
                        request,
                        attached_single_use_inputs: StorageUnconsumedInputs::from_empty(
                            EmptyStorageUnconsumedInputsParams,
                        ),
                    },
                ),
            )),
        };

        let span = tracing::info_span!(
            target: NPM_PACKAGE_HOST_TRACE_TARGET,
            "package_host.inner_call",
            member = NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            inner_family = NpmPackageHostInnerFamily::Storage.name(),
            operation = NPM_PACKAGE_HOST_RESOLUTION_TX_FORM.name(),
        );
        let storage_res = async {
            let res = call_storage(
                &self.inner_deps.storage_deps,
                StorageCallParams {
                    identifier: self.inner_deps.storage_identifier,
                    plan_params,
                },
                payload,
            )
            .await;
            match &res {
                Ok(_) => {
                    tracing::info!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Storage.name(),
                        outcome = NpmPackageHostOutcomeKind::Succeeded.name(),
                        "package_host_inner_call_outcome",
                    );
                }
                Err(err) => {
                    let mapped = map_storage_disposition(err.disposition());
                    tracing::warn!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Storage.name(),
                        outcome = NpmPackageHostOutcomeKind::Refused.name(),
                        disposition = mapped.name(),
                        "package_host_inner_call_outcome",
                    );
                }
            }
            res
        }
        .instrument(span)
        .await;

        let output = storage_res.map_err(NpmPackageHostError::from_storage_error)?;
        let StorageOutput::Transaction(response_product) = output else {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        };
        let res_form =
            StorageTransactionResultForm::from_request_form(NPM_PACKAGE_HOST_RESOLUTION_TX_FORM);
        let decoded = response_product
            .decode_receipt(DecodeStorageTransactionResponseParams {
                accepted_form: res_form,
                expected_request_form: Some(NPM_PACKAGE_HOST_RESOLUTION_TX_FORM),
            })
            .map_err(|_| port_decl_error(PackageHostDeclarationError::MalformedCanonicalFrame))?;
        let StorageTransactionResponseView::SnapshotRecords { records } = decoded.view else {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        };

        let mut entries = Vec::with_capacity(records.len());
        for entry in records {
            if let StorageTableRecordView::TransactionalMetadata(meta) = entry.record {
                entries.push(decode_resolution_index_entry(&meta.canonical_data_bytes)?);
            }
        }
        Ok(entries)
    }

    /// Queries `Resolutions` `V1` via `call_storage` (`GetByKey`) for a single registered alias entry (`PR-01`, `PR-02`).
    pub(super) async fn lookup_resolution_entry(
        &self,
        stage_key: StageIdempotencyKey,
        alias_key: &PackageAliasKey,
    ) -> Result<Option<NpmResolutionIndexEntry>, NpmPackageHostError> {
        let storage_key = self.derive_resolution_storage_key(stage_key, alias_key)?;
        let entries = self
            .execute_resolutions_snapshot(
                stage_key,
                StorageTableOperationView::GetByKey {
                    key: StorageTableKeyView::Bytes64Key(storage_key),
                },
            )
            .await?;
        Ok(entries
            .into_iter()
            .find(|entry| &entry.alias_key == alias_key))
    }

    /// Scans `Resolutions` `V1` via `call_storage` (`RangeScan`) for all registered versions of `package_name` (`PR-09`).
    pub(super) async fn scan_package_resolution_entries(
        &self,
        stage_key: StageIdempotencyKey,
        package_name: &PackageName,
    ) -> Result<Vec<NpmResolutionIndexEntry>, NpmPackageHostError> {
        let (start_key, end_key) = self.derive_package_range_keys(stage_key, package_name)?;
        let entries = self
            .execute_resolutions_snapshot(
                stage_key,
                StorageTableOperationView::RangeScan {
                    start_key_inclusive: StorageTableKeyView::Bytes64Key(start_key),
                    end_key_inclusive: StorageTableKeyView::Bytes64Key(end_key),
                    max_records: MAX_TRANSACTION_OPERATIONS_U16,
                },
            )
            .await?;
        Ok(entries
            .into_iter()
            .filter(|entry| entry.alias_key.package_name() == package_name)
            .collect())
    }

    /// Fetches `CasServedTarball` via `call_cas` (`ServeHit`) and verifies its `CtMerkle512_4kV1` commitment via `call_hashing` and `subtle::ConstantTimeEq` (`PR-01`, `PR-02`, `PR-06`).
    pub(super) async fn fetch_and_verify_tarball(
        &self,
        stage_key: StageIdempotencyKey,
        alias_key: &PackageAliasKey,
        expected_root: CtMerkle512Root,
    ) -> Result<Vec<u8>, NpmPackageHostError> {
        let merkle_root = MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            bytes: *expected_root.as_bytes(),
        })
        .map_err(|err| port_decl_error(PackageHostDeclarationError::MerkleCommitment(err)))?;
        let target_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
            form: PLAINTEXT_PUBLIC_FIELD_FRAME_ROOT_FORM,
            view: MerkleRootView::PlaintextPublic { root: merkle_root },
        })
        .map_err(|err| port_decl_error(PackageHostDeclarationError::MerkleCommitment(err)))?;

        let cas_params = CasCallParams {
            identifier: self.inner_deps.cas_identifier,
            plan_params: CasStagePlanParams {
                operation: CasOperationKind::ServeHit,
                requested_finality: None,
                finalizer_wired: false,
                compensation_wired: false,
                admit_crash_repetition: false,
                quota_form: CasQuotaFormDescriptor::UnboundedRetention,
                eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
                ciphertext_isolation:
                    CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
                hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
                declared_tarball_byte_ceiling: None,
            },
        };
        let cas_payload = CasCallPayload {
            idempotency_key: stage_key,
            recovery_fencing_token: None,
            envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                operation_input: CasOperationInput::ServeHit(CasServeHitInput { target_root }),
                single_use_ticket: None,
            })),
        };

        let span = tracing::info_span!(
            target: NPM_PACKAGE_HOST_TRACE_TARGET,
            "package_host.inner_call",
            member = NPM_PACKAGE_HOST_MEMBER_IDENTIFIER.name(),
            inner_family = NpmPackageHostInnerFamily::Cas.name(),
            operation = CasOperationKind::ServeHit.name(),
        );
        let cas_res = async {
            let res = call_cas(&self.inner_deps.cas_deps, cas_params, cas_payload).await;
            match &res {
                Ok(_) => {
                    tracing::info!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Cas.name(),
                        outcome = NpmPackageHostOutcomeKind::Succeeded.name(),
                        "package_host_inner_call_outcome",
                    );
                }
                Err(err) => {
                    let mapped = map_cas_disposition(err.disposition());
                    tracing::warn!(
                        target: NPM_PACKAGE_HOST_TRACE_TARGET,
                        inner_family = NpmPackageHostInnerFamily::Cas.name(),
                        outcome = NpmPackageHostOutcomeKind::Refused.name(),
                        disposition = mapped.name(),
                        "package_host_inner_call_outcome",
                    );
                }
            }
            res
        }
        .instrument(span)
        .await;

        let cas_output = cas_res.map_err(NpmPackageHostError::from_cas_error)?;
        let CasOutput::ServeHit(serve_hit) = cas_output else {
            return Err(port_decl_error(
                PackageHostDeclarationError::MalformedCanonicalFrame,
            ));
        };

        let mut tarball_bytes = Vec::new();
        for slice_product in &serve_hit.served_tarball.tarball_slices {
            let decoded_slice = slice_product
                .decode_receipt(DecodeMerkleVerifiedSliceParams {
                    accepted_form: PLAINTEXT_PUBLIC_FIELD_FRAME_SLICE_FORM,
                })
                .map_err(|err| {
                    port_decl_error(PackageHostDeclarationError::MerkleCommitment(err))
                })?;
            let next_len = tarball_bytes
                .len()
                .checked_add(decoded_slice.view.slice_bytes.len())
                .ok_or_else(|| {
                    port_decl_error(PackageHostDeclarationError::InvalidTarballPayloadLength {
                        actual_bytes: usize::MAX,
                        max_bytes: MAX_TARBALL_RESPONSE_BYTES,
                    })
                })?;
            if next_len > MAX_TARBALL_RESPONSE_BYTES {
                return Err(port_decl_error(
                    PackageHostDeclarationError::InvalidTarballPayloadLength {
                        actual_bytes: next_len,
                        max_bytes: MAX_TARBALL_RESPONSE_BYTES,
                    },
                ));
            }
            tarball_bytes.extend_from_slice(&decoded_slice.view.slice_bytes);
        }
        if tarball_bytes.is_empty() {
            return Err(port_decl_error(
                PackageHostDeclarationError::InvalidTarballPayloadLength {
                    actual_bytes: 0,
                    max_bytes: MAX_TARBALL_RESPONSE_BYTES,
                },
            ));
        }

        let computed_root = self.commit_plaintext_root(stage_key, &tarball_bytes)?;
        if !bool::from(computed_root.as_bytes().ct_eq(expected_root.as_bytes())) {
            return Err(NpmPackageHostError::from_local(
                LocalNpmPackageHostErrorParams {
                    cause: NpmPackageHostLocalCause::VerifiedTarballMismatch {
                        alias_key: alias_key.clone(),
                    },
                    misrouted_single_use_inputs: BTreeMap::new(),
                },
            ));
        }
        Ok(tarball_bytes)
    }
}
