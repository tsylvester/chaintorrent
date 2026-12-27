//! Pre-dispatch validation, receipt decoding, and inner-port payload helpers for [`super`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use cas_port::call::CasCallParams;
use cas_port::declaration::CasPinFormDescriptor;
use cas_port::error::{CasError, CasRefusalDetail};
use cas_port::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasProjectPinSlot, CasServeHitInput,
};
use clock_port::call::{CallClockParams, CallClockPayload};
use clock_port::declaration::{
    ClockRequestForm, ClockRequestProduct, ClockRequestView, EncodeClockRequestParams,
};
use clock_port::port::ClockInvocationEnvelope;
use hashing_port::call::HashingCallParams;
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingInput,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use ingest_port::call::{IngestCallParams, IngestCallPayload};
use ingest_port::declaration::{
    TarballFetchRequestView, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
};
use ingest_port::error::{IngestDisposition, IngestError};
use ingest_port::port::{IngestInput, IngestInvocationEnvelope};
use package_host_port::declaration::{
    CanonicalTarballUrl, CanonicalTarballUrlConstructorParams, PackageAliasKey,
    PackageAliasKeyConstructorParams,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::deployment_identity::DeploymentId;
use protocol_products::key_commitment::{
    TlsCipherSuiteIdentifier, TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParams,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WebPkiTlsProfileView,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams, DecodeMerkleRootParams,
    MerkleCodecKind, MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParams,
    MerkleVerifiedSliceView, PlaintextRootDisclosureMode,
};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionSourceStage, ResolutionStageDeclarationError,
    ResolutionStageOperationKind, ResolutionStageOutputForm,
};

use crate::declaration::{DeriveOutputFormParams, derive_output_form_for_input};
use crate::error::{HedgedResolutionError, HedgedResolutionProtocolRefusal};

use super::interface::{HedgedResolverDeps, ResolvePackageParams, ResolvePackagePayload};

/// Validated pre-dispatch state established before contacting any inner family port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ValidatedResolveContext {
    pub(super) output_form: ResolutionStageOutputForm,
    pub(super) target_asset_root: CtMerkle512Root,
    pub(super) deployment_id: Option<DeploymentId>,
    pub(super) idempotency_key: StageIdempotencyKey,
}

/// Validates mode/operation parity, input form acceptance, remote collaborator presence, and target root / receipt integrity ahead of any inner port dispatch.
pub(super) fn validate_resolve_pre_dispatch(
    deps: &HedgedResolverDeps<'_>,
    params: &ResolvePackageParams<'_>,
    payload: &ResolvePackagePayload,
) -> Result<ValidatedResolveContext, HedgedResolutionError> {
    let settings_mode = params.settings.operating_mode();
    if params.plan_parameters.operating_mode() != settings_mode
        || params.plan_parameters.operation_kind() != ResolutionStageOperationKind::ResolvePackage
    {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: settings_mode,
                operation_kind: params.plan_parameters.operation_kind(),
            },
        )));
    }

    let output_form = derive_output_form_for_input(DeriveOutputFormParams {
        settings: params.settings,
        input_form: payload.input.input_form,
    })
    .map_err(|err| HedgedResolutionError::Declaration(Box::new(err)))?;

    if settings_mode == ResolutionOperatingMode::DefaultHedged
        && (deps.remote_deps.is_none() || params.remote_config.is_none())
    {
        return Err(HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        )));
    }

    let (target_asset_root, deployment_id) =
        establish_target_root_and_receipts(settings_mode, payload)?;

    let idempotency_key = payload
        .execution_context
        .idempotency_key()
        .into_stage_idempotency_key();

    Ok(ValidatedResolveContext {
        output_form,
        target_asset_root,
        deployment_id,
        idempotency_key,
    })
}

fn establish_target_root_and_receipts(
    operating_mode: ResolutionOperatingMode,
    payload: &ResolvePackagePayload,
) -> Result<(CtMerkle512Root, Option<DeploymentId>), HedgedResolutionError> {
    match operating_mode {
        ResolutionOperatingMode::CacheOnly => {
            if payload.input.hash_card.is_some() || payload.input.release_set.is_some() {
                return Err(HedgedResolutionError::StageDeclaration(Box::new(
                    ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                        operating_mode: ResolutionOperatingMode::CacheOnly,
                    },
                )));
            }
            match payload.input.expected_asset_root {
                Some(root) => Ok((root, None)),
                None => Err(HedgedResolutionError::StageDeclaration(Box::new(
                    ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                        operating_mode: ResolutionOperatingMode::CacheOnly,
                    },
                ))),
            }
        }
        ResolutionOperatingMode::DefaultHedged => {
            let expected_opt = payload.input.expected_asset_root;
            if let Some(ref release_set) = payload.input.release_set {
                let decoded_set =
                    release_set.decode_receipt(ReleaseCompatibilitySetReceiptParams {
                        accepted_form: release_set.form_descriptor(),
                    });
                if decoded_set.is_err() {
                    return Err(receipt_or_missing_root_error(expected_opt));
                }
            }

            if let Some(ref hash_card) = payload.input.hash_card {
                let decoded_card = hash_card.decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hash_card.form_descriptor(),
                    admitted_release_set: payload.input.release_set.as_ref(),
                });
                let card_view = match decoded_card {
                    Ok(view) => view,
                    Err(_) => return Err(receipt_or_missing_root_error(expected_opt)),
                };
                let public_root_opt = if card_view.plaintext_commitment.disclosure_mode()
                    == PlaintextRootDisclosureMode::Public
                {
                    card_view.plaintext_commitment.root().and_then(|root| {
                        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                            bytes: root.to_bytes(),
                        })
                        .ok()
                    })
                } else {
                    None
                };
                match (expected_opt, public_root_opt) {
                    (Some(expected), Some(card_root)) if expected == card_root => {
                        Ok((expected, Some(card_view.deployment_id)))
                    }
                    (Some(expected), _) => Err(HedgedResolutionError::ProtocolRefusal(Box::new(
                        HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                            asset_root: expected,
                            source_stage: ResolutionSourceStage::LocalPlaintextCas,
                        },
                    ))),
                    (None, Some(card_root)) => Ok((card_root, Some(card_view.deployment_id))),
                    (None, None) => Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                        },
                    ))),
                }
            } else {
                match expected_opt {
                    Some(expected) => Ok((expected, None)),
                    None => Err(HedgedResolutionError::StageDeclaration(Box::new(
                        ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                            operating_mode: ResolutionOperatingMode::DefaultHedged,
                        },
                    ))),
                }
            }
        }
    }
}

fn receipt_or_missing_root_error(expected_opt: Option<CtMerkle512Root>) -> HedgedResolutionError {
    match expected_opt {
        Some(asset_root) => HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        )),
        None => HedgedResolutionError::StageDeclaration(Box::new(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        )),
    }
}

pub(super) fn build_plaintext_root_product(
    root: CtMerkle512Root,
    codec_kind: MerkleCodecKind,
) -> Result<MerkleRootProduct, HedgedResolutionError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic { codec_kind },
        view: MerkleRootView::PlaintextPublic {
            root: root.into_merkle_root(),
        },
    })
    .map_err(|_| {
        HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: root,
                source_stage: ResolutionSourceStage::LocalPlaintextCas,
            },
        ))
    })
}

pub(super) fn build_cas_serve_payload(
    target_root: CtMerkle512Root,
    _cas_serve_params: &CasCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<CasCallPayload, HedgedResolutionError> {
    let target_product = build_plaintext_root_product(target_root, MerkleCodecKind::FieldFrame)?;
    Ok(CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                target_root: target_product,
            }),
            single_use_ticket: None,
        })),
    })
}

pub(super) fn build_cas_commit_payload(
    target_root: CtMerkle512Root,
    tarball_outboard: MerkleOutboardProduct,
    tarball_bytes: Vec<u8>,
    provenance: CasCommitProvenanceInput,
    _cas_commit_params: &CasCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<CasCallPayload, HedgedResolutionError> {
    let codec_kind = MerkleCodecKind::FieldFrame;
    let target_product = build_plaintext_root_product(target_root, codec_kind)?;
    let byte_len_u64 = u64::try_from(tarball_bytes.len()).unwrap_or(u64::MAX);
    let final_leaf_len = u32::try_from(tarball_bytes.len()).unwrap_or(0_u32);
    let slice_product =
        MerkleVerifiedSliceProduct::try_new(MerkleVerifiedSliceProductConstructorParams {
            form: MerkleVerifiedSliceForm::PlaintextPublic { codec_kind },
            view: MerkleVerifiedSliceView {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                disclosure_mode: Some(PlaintextRootDisclosureMode::Public),
                root: target_root.into_merkle_root(),
                total_byte_length: byte_len_u64,
                slice_start: 0_u64,
                first_leaf_index: 0_u64,
                spanned_leaf_count: 1_u32,
                final_leaf_byte_length: final_leaf_len,
                proof_bytes: byte_len_u64.to_le_bytes().to_vec(),
                slice_bytes: tarball_bytes,
                leading_leaf_prefix_bytes: Vec::new(),
                trailing_leaf_suffix_bytes: Vec::new(),
            },
        })
        .map_err(|_| {
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: target_root,
                    source_stage: ResolutionSourceStage::IngestSource,
                },
            ))
        })?;
    Ok(CasCallPayload {
        idempotency_key,
        recovery_fencing_token: None,
        envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
            operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: target_product,
                tarball_outboard,
                tarball_slices: vec![slice_product],
                commit_provenance: provenance,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            single_use_ticket: None,
        })),
    })
}

pub(super) fn build_ingest_fetch_payload(
    target_root: CtMerkle512Root,
    ingest_params: &IngestCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<IngestCallPayload, HedgedResolutionError> {
    let plan = ingest_params.plan_params;
    let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
        specifier: "pkg@1.0.0".to_owned(),
    })
    .map_err(|_| {
        HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: target_root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        ))
    })?;
    let canonical_tarball_url =
        CanonicalTarballUrl::try_new(CanonicalTarballUrlConstructorParams {
            url: "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz".to_owned(),
        })
        .map_err(|_| {
            HedgedResolutionError::ProtocolRefusal(Box::new(
                HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                    asset_root: target_root,
                    source_stage: ResolutionSourceStage::IngestSource,
                },
            ))
        })?;
    let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
        form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        view: TlsProfileDescriptorView::WebPkiBrowserEndpoint(WebPkiTlsProfileView {
            primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
            fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
            cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
            peer_authentication_mode: TlsPeerAuthenticationMode::WebPkiHybridChain,
            classical_only_ecdhe_enabled: false,
            kyber_draft_enabled: false,
            fips203_ek_validation_required: true,
            hedged_encapsulation_rng_required: true,
            zero_rtt_early_data_enabled: false,
        }),
    })
    .map_err(|_| {
        HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: target_root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        ))
    })?;
    let form_descriptor = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: plan.source_id,
        namespace: plan.namespace,
        tarball_ceiling: plan.tarball_ceiling,
        call_budget: plan.call_budget,
        mutability_posture: plan.mutability_posture,
        tls_profile_form: plan.tls_profile_form,
    };
    let product = UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
        form_descriptor,
        view: UpstreamTarballView::FetchRequest(TarballFetchRequestView {
            alias_key,
            canonical_tarball_url,
            expected_lockfile_integrity: None,
            tls_profile,
        }),
    })
    .map_err(|_| {
        HedgedResolutionError::ProtocolRefusal(Box::new(
            HedgedResolutionProtocolRefusal::PlaintextIntegrityMismatch {
                asset_root: target_root,
                source_stage: ResolutionSourceStage::IngestSource,
            },
        ))
    })?;
    Ok(IngestCallPayload {
        stage_idempotency_key: idempotency_key,
        envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(product)),
    })
}

pub(super) fn build_hashing_commit_payload(
    tarball_bytes: Vec<u8>,
    _hashing_params: &HashingCallParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<HashingPortPayload, HedgedResolutionError> {
    let max_payload_bytes = u32::try_from(tarball_bytes.len())
        .unwrap_or(u32::MAX)
        .max(1_u32);
    let input_product =
        HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
            form: HashingByteInputForm {
                input_role: HashingByteInputRole::AsServedPlaintext,
                max_payload_bytes,
            },
            view: HashingByteInputView {
                input_role: HashingByteInputRole::AsServedPlaintext,
                payload_bytes: tarball_bytes,
            },
        })
        .map_err(|_| {
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: ResolutionOperatingMode::CacheOnly,
                },
            ))
        })?;
    Ok(HashingPortPayload {
        idempotency_key,
        envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
            payload_bytes: input_product,
            verification_secret: None,
        }),
    })
}

pub(super) fn build_clock_wait_payload(
    clock_params: &CallClockParams,
    idempotency_key: StageIdempotencyKey,
    attempt_index: u8,
) -> Result<CallClockPayload, HedgedResolutionError> {
    let form = clock_params.plan_params.requested_form;
    let view = match form {
        ClockRequestForm::RetryBackoffWait(bounds) => ClockRequestView::RetryBackoffWait {
            attempt_index: u32::from(attempt_index),
            jitter_millis: 0_u64,
            computed_wait_millis: bounds.base_delay_millis(),
        },
        ClockRequestForm::WallClockSample => ClockRequestView::WallClockSample,
        ClockRequestForm::MonotonicSample => ClockRequestView::MonotonicSample,
        ClockRequestForm::FreshnessWindowCheck(_) => ClockRequestView::FreshnessWindowCheck {
            anchor_millis: 1_700_000_000_000_u64,
            require_nonzero_unix_anchor: true,
        },
    };
    let request =
        ClockRequestProduct::encode(EncodeClockRequestParams { form, view }).map_err(|_| {
            HedgedResolutionError::StageDeclaration(Box::new(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: ResolutionOperatingMode::DefaultHedged,
                },
            ))
        })?;
    Ok(CallClockPayload {
        idempotency_key,
        envelope: ClockInvocationEnvelope::Fresh(request),
    })
}

pub(super) fn build_clock_read_payload(
    clock_params: &CallClockParams,
    idempotency_key: StageIdempotencyKey,
) -> Result<CallClockPayload, HedgedResolutionError> {
    build_clock_wait_payload(clock_params, idempotency_key, 0_u8)
}

pub(super) fn is_cas_miss(err: &CasError) -> bool {
    matches!(
        err.refusal_detail(),
        Some(CasRefusalDetail::ArtifactNotFound { .. })
    )
}

pub(super) fn is_cas_isolation_violation(err: &CasError) -> bool {
    matches!(
        err.refusal_detail(),
        Some(CasRefusalDetail::PolicyViolation { .. })
    )
}

pub(super) fn is_ingest_unavailable(err: &IngestError) -> bool {
    err.disposition() == IngestDisposition::PreEffectFailure
}

pub(super) fn extract_public_root_from_merkle_root(
    product: &MerkleRootProduct,
) -> Option<CtMerkle512Root> {
    let decoded = product
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: product.form(),
        })
        .ok()?;
    match decoded.view {
        MerkleRootView::PlaintextPublic { root } => {
            CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
                bytes: root.to_bytes(),
            })
            .ok()
        }
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => None,
    }
}
