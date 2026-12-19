//! Synchronous `proptest` `ValueTree` drawing along async-safe shrink decision paths, deterministic ChaCha seed
//! derivation, monotonic call-metadata cursor, and multi-input single-use recovery builders for [`super`].

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, CompositeInputFingerprintParams, FencingToken,
    IdempotencyScopeKind, InputFingerprint, STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use proptest::prelude::BoxedStrategy;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdViewOverrides,
    SingleUseDeploymentIdConstructorParamsOverrides, build_deployment_id_view,
};

use crate::acceptance::ADMITTED_STORAGE_IDEMPOTENCY_SCOPES;
use crate::declaration::{
    MIN_STORAGE_UNIX_MILLIS, STORAGE_BYTES64_WIDTH, STORAGE_PRESENCE_NONCE_BYTES,
    SingleUseCheckpointTicketView, SingleUseStorageCheckpointTicket,
    SingleUseStorageCheckpointTicketConstructorParams, StorageCheckpointForm,
    StorageRootIdentifier, StorageSchemaVersion, StorageTransactionForm,
    arb_malformed_single_use_storage_checkpoint_ticket_for_form,
    arb_malformed_storage_checkpoint_request_for_form,
    arb_malformed_storage_transaction_request_for_form,
    arb_single_use_storage_checkpoint_ticket_for_form, arb_storage_checkpoint_request_for_form,
    arb_storage_transaction_request_for_form,
};
use crate::error::{
    StorageSingleUseInput, StorageUnconsumedInputs, StorageUnconsumedInputsConstructorParams,
    build_deployment_id_single_use_input,
};

use super::interface_contract::{
    ContractCallCursor, InternalCpProductDrawReturn, InternalFencingTokenDrawReturn,
    InternalFingerprintDrawReturn, InternalOptionalDrawReturn, InternalSingleUseVecDrawReturn,
    InternalStageKeyDrawReturn, InternalTicketDrawReturn, InternalTxProductDrawReturn,
    InternalUnconsumedDrawReturn,
};

pub(super) const MAX_ASYNC_SHRINK_STEPS: usize = 24;
const DEFAULT_TIMESTAMP_BASE: u64 = 1_700_000_000_000;

pub(super) fn derive_sample_seed(
    base_seed: u64,
    domain_salt: u64,
    wire_code: u8,
    case_index: u32,
) -> u64 {
    base_seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_u64)
        .wrapping_add(domain_salt.wrapping_mul(0xBF58_476D_1CE4_E5B9_u64))
        .wrapping_add(u64::from(wire_code).wrapping_mul(0x94D0_49BB_1331_11EB_u64))
        .wrapping_add(u64::from(case_index))
}

fn expand_chacha_seed(sample_seed: u64, case_index: u32, sub_salt: u8) -> [u8; 32] {
    let mut seed = [0_u8; 32];
    let s0 = sample_seed.to_be_bytes();
    let s1 = u64::from(case_index)
        .wrapping_mul(0xD6E8_FEB8_6659_FD93_u64)
        .to_be_bytes();
    let s2 = (sample_seed ^ u64::from(sub_salt)).to_le_bytes();
    let s3 = sample_seed
        .rotate_left(17)
        .wrapping_add(u64::from(sub_salt))
        .to_be_bytes();
    seed[0..8].copy_from_slice(&s0);
    seed[8..16].copy_from_slice(&s1);
    seed[16..24].copy_from_slice(&s2);
    seed[24..32].copy_from_slice(&s3);
    seed[31] |= 1_u8;
    seed
}

fn draw_along_shrink_decisions<T: std::fmt::Debug>(
    strategy: BoxedStrategy<T>,
    sample_seed: u64,
    case_index: u32,
    sub_salt: u8,
    decisions: &[bool],
) -> InternalOptionalDrawReturn<T> {
    let chacha_seed = expand_chacha_seed(sample_seed, case_index, sub_salt);
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 1,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &chacha_seed),
    );
    let mut tree = strategy
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest strategy failed to build value tree: {reason}"))?;
    for &step_failed in decisions {
        let moved = if step_failed {
            tree.simplify()
        } else {
            tree.complicate()
        };
        if !moved {
            return Ok(None);
        }
    }
    Ok(Some(tree.current()))
}

pub(super) fn draw_valid_tx_request_at_path(
    form: StorageTransactionForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalTxProductDrawReturn {
    match draw_along_shrink_decisions(
        arb_storage_transaction_request_for_form(form),
        sample_seed,
        case_index,
        1_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(String::from("shrink path exhausted")),
    }
}

pub(super) fn draw_malformed_tx_request_at_path(
    form: StorageTransactionForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalTxProductDrawReturn {
    match draw_along_shrink_decisions(
        arb_malformed_storage_transaction_request_for_form(form),
        sample_seed,
        case_index,
        2_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(String::from("shrink path exhausted")),
    }
}

pub(super) fn draw_valid_cp_request_at_path(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalCpProductDrawReturn {
    match draw_along_shrink_decisions(
        arb_storage_checkpoint_request_for_form(form),
        sample_seed,
        case_index,
        3_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(String::from("shrink path exhausted")),
    }
}

pub(super) fn draw_malformed_cp_request_at_path(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalCpProductDrawReturn {
    match draw_along_shrink_decisions(
        arb_malformed_storage_checkpoint_request_for_form(form),
        sample_seed,
        case_index,
        4_u8,
        decisions,
    )? {
        Some(product) => Ok(product),
        None => Err(String::from("shrink path exhausted")),
    }
}

pub(super) fn draw_valid_ticket_at_path(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalTicketDrawReturn {
    match draw_along_shrink_decisions(
        arb_single_use_storage_checkpoint_ticket_for_form(form),
        sample_seed,
        case_index,
        5_u8,
        decisions,
    )? {
        Some(ticket) => Ok(ticket),
        None => Err(String::from("shrink path exhausted")),
    }
}

pub(super) fn draw_malformed_ticket_at_path(
    form: StorageCheckpointForm,
    sample_seed: u64,
    case_index: u32,
    decisions: &[bool],
) -> InternalTicketDrawReturn {
    match draw_along_shrink_decisions(
        arb_malformed_single_use_storage_checkpoint_ticket_for_form(form),
        sample_seed,
        case_index,
        6_u8,
        decisions,
    )? {
        Some(ticket) => Ok(ticket),
        None => Err(String::from("shrink path exhausted")),
    }
}

impl ContractCallCursor {
    pub(super) fn new(base_seed: u64) -> Self {
        Self {
            base_seed,
            next_call_ordinal: 1,
            next_checkpoint_ordinal: 1,
            current_fencing_token: FencingToken::initial(),
        }
    }

    pub(super) fn next_admitted_stage_key(&mut self) -> InternalStageKeyDrawReturn {
        let ordinal = self.next_call_ordinal;
        self.next_call_ordinal = self.next_call_ordinal.saturating_add(1);
        let scope_idx = usize::try_from(ordinal & 3_u64).unwrap_or(0_usize);
        let scope_kind: IdempotencyScopeKind = ADMITTED_STORAGE_IDEMPOTENCY_SCOPES[scope_idx];
        let mut correlation_id = [0_u8; CORRELATION_ID_BYTE_LENGTH];
        correlation_id[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        correlation_id[8..16].copy_from_slice(&ordinal.to_be_bytes());
        correlation_id[31] = 0xA5_u8;
        let mut stage_identity_digest = [0_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH];
        stage_identity_digest[0..8].copy_from_slice(&ordinal.to_be_bytes());
        stage_identity_digest[8..16].copy_from_slice(&self.base_seed.rotate_left(13).to_be_bytes());
        stage_identity_digest[63] = 0x5A_u8;
        let issued_at_unix_millis = DEFAULT_TIMESTAMP_BASE
            .saturating_add(ordinal)
            .max(MIN_STORAGE_UNIX_MILLIS);
        StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id,
            stage_identity_digest,
            issued_at_unix_millis,
        })
        .map_err(|err| format!("admitted StageIdempotencyKey::try_new failed: {err}"))
    }

    pub(super) fn next_fencing_token(&mut self) -> InternalFencingTokenDrawReturn {
        let next = self
            .current_fencing_token
            .advance()
            .map_err(|err| format!("FencingToken::advance failed: {err}"))?;
        self.current_fencing_token = next;
        Ok(next)
    }

    pub(super) fn next_fingerprint(&mut self, tag_byte: u8) -> InternalFingerprintDrawReturn {
        let ordinal = self.next_call_ordinal;
        self.next_call_ordinal = self.next_call_ordinal.saturating_add(1);
        let mut transcript = [0_u8; 24];
        transcript[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        transcript[8..16].copy_from_slice(&ordinal.to_be_bytes());
        transcript[16] = tag_byte;
        InputFingerprint::from_components(CompositeInputFingerprintParams {
            digest_key: &[0x4D_u8; 32],
            customization: b"chaintorrent.storage-port.contract-runner.v1",
            public_input_bytes: &transcript,
            secret_digests: &[],
        })
        .map_err(|err| format!("InputFingerprint::from_components failed: {err}"))
    }

    pub(super) fn next_checkpoint_id(&mut self) -> [u8; STORAGE_BYTES64_WIDTH] {
        let ordinal = self.next_checkpoint_ordinal;
        self.next_checkpoint_ordinal = self.next_checkpoint_ordinal.saturating_add(1);
        let mut out = [0_u8; STORAGE_BYTES64_WIDTH];
        out[0..8].copy_from_slice(&self.base_seed.to_be_bytes());
        out[8..16].copy_from_slice(&ordinal.to_be_bytes());
        out[63] = 0xC3_u8;
        out
    }
}

const fn non_zero_fill(candidate: u8, fallback: u8) -> u8 {
    if candidate == 0 { fallback } else { candidate }
}

pub(super) fn build_non_secret_multi_input_single_use_vec(
    tag: u8,
) -> InternalSingleUseVecDrawReturn {
    let deployment_fill = non_zero_fill(tag, 0x37_u8);
    let nonce_fill = non_zero_fill(deployment_fill ^ 0x2B_u8, 0x5A_u8);
    let commitment_fill = non_zero_fill(deployment_fill ^ 0x4D_u8, 0x6C_u8);
    let public_fill = non_zero_fill(deployment_fill ^ 0x19_u8, 0x7E_u8);
    let deployment_input =
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([deployment_fill; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..SingleUseDeploymentIdConstructorParamsOverrides::default()
        });
    let ticket = SingleUseStorageCheckpointTicket::try_new(
        SingleUseStorageCheckpointTicketConstructorParams {
            checkpoint_form: StorageCheckpointForm::PrepareMigration {
                store_root: StorageRootIdentifier::JobStore,
                source_version: StorageSchemaVersion::V1,
                target_version: StorageSchemaVersion::V1,
            },
            view: SingleUseCheckpointTicketView {
                presence_nonce: [nonce_fill; STORAGE_PRESENCE_NONCE_BYTES],
                migration_target_commitment: [commitment_fill; STORAGE_BYTES64_WIDTH],
                issued_at_unix_millis: MIN_STORAGE_UNIX_MILLIS,
            },
        },
    )
    .map_err(|err| format!("SingleUseStorageCheckpointTicket::try_new failed: {err}"))?;
    let public_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        material: SingleUseMaterial::Public(vec![public_fill; 32]),
    })
    .map_err(|err| format!("PublicUnscoped SingleUseWrapper::try_new failed: {err}"))?;
    let inputs = vec![
        deployment_input,
        StorageSingleUseInput::CheckpointTicket(ticket),
        StorageSingleUseInput::BoundaryWrapper(public_wrapper),
    ];
    if inputs.iter().any(|input| input.secret_form().is_some()) {
        return Err(String::from(
            "non-secret single-use combination unexpectedly carried secret_form",
        ));
    }
    Ok(inputs)
}

pub(super) fn build_non_secret_multi_input_unconsumed(tag: u8) -> InternalUnconsumedDrawReturn {
    let inputs = build_non_secret_multi_input_single_use_vec(tag)?;
    StorageUnconsumedInputs::try_new(StorageUnconsumedInputsConstructorParams { inputs })
        .map_err(|err| format!("StorageUnconsumedInputs::try_new failed: {err}"))
}

pub(super) fn build_secret_bearing_single_use_vec(tag: u8) -> InternalSingleUseVecDrawReturn {
    let fill = non_zero_fill(tag, 0x37_u8);
    let secret_fill = non_zero_fill(fill ^ 0x19_u8, 0x4E_u8);
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        secret_bytes: Some(vec![secret_fill; 32]),
        ..SecretWrapperConstructorParamsOverrides::default()
    });
    let secret_form = secret.form_descriptor();
    let secret_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::AssetScoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(|err| format!("secret-backed SingleUseWrapper::try_new failed: {err}"))?;
    let inputs = vec![
        build_deployment_id_single_use_input(SingleUseDeploymentIdConstructorParamsOverrides {
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([fill; BYTES64_IDENTIFIER_BYTES]),
            })),
            ..SingleUseDeploymentIdConstructorParamsOverrides::default()
        }),
        StorageSingleUseInput::BoundaryWrapper(secret_wrapper),
    ];
    if !inputs.iter().any(|input| input.secret_form().is_some()) {
        return Err(String::from(
            "secret-bearing single-use vector lacked secret_form",
        ));
    }
    Ok(inputs)
}
