//! Reusable `test-support` builders for [`super`] bounds and associated-data context types.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
    StageIdempotencyKey, build_fencing_token, build_input_fingerprint, build_stage_idempotency_key,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};
use protocol_products::envelope_and_pop_forms::{
    AES_256_GCM_NONCE_BYTES, EnvelopeAlgebraIdentifier,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides,
    InitialPqKeyCommitmentViewOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor, PqKeyCommitmentView,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
    build_initial_pq_key_commitment_view, build_pq_key_commitment,
};

use super::interface::{
    AT_REST_AES_256_KEY_BYTES, AtRestAssociatedDataContext, AtRestCipherEncodingVersion,
    AtRestContextConstructorParams, AtRestContextFormDescriptor, AtRestContextReceiptParams,
    AtRestContextView, AtRestCustodyPurpose, DeviceCustodyRole, HolderKeyringContextView,
    InFlightLeaseContextView, PairwiseReaderSyncContextView, PlaintextByteBounds,
    SettledOutcomeSlotContextView,
};

pub(super) const DEFAULT_WRAPPING_KEY_SLOT_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x41_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_CIPHERTEXT_CUSTODY_ID: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x52_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_AAD_COMMITMENT_DIGEST: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x63_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_PAIRING_TRANSCRIPT_DIGEST: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x74_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_ADMISSION_TX_DIGEST: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x85_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_ROOT_COMMITMENT_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x29_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_READER_COMMITMENT_BYTES: [u8; BYTES64_IDENTIFIER_BYTES] =
    [0x3B_u8; BYTES64_IDENTIFIER_BYTES];
pub(super) const DEFAULT_AEAD_NONCE: [u8; AES_256_GCM_NONCE_BYTES] =
    [0x96_u8; AES_256_GCM_NONCE_BYTES];

pub(super) fn build_principal_for_form(form: PrincipalIdFormDescriptor) -> PrincipalId {
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            PrincipalIdView::EvmBytes20(build_evm_bytes20_principal_view(Default::default()))
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(Default::default()),
        ),
    };
    build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(form),
        view: Some(view),
    })
}

pub(super) fn build_mldsa87_handshake_commitment(
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> HandshakeKeyCommitment {
    build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some(commitment),
            },
        )),
    })
}

pub(super) fn build_root_pq_anchor(commitment: [u8; BYTES64_IDENTIFIER_BYTES]) -> PqKeyCommitment {
    build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
        form_descriptor: Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor),
        view: Some(PqKeyCommitmentView::InitialAnchor(
            build_initial_pq_key_commitment_view(InitialPqKeyCommitmentViewOverrides {
                scheme_id: Some(SignatureSchemeId::MlDsa87),
                commitment: Some(commitment),
            }),
        )),
    })
}

/// Optional field overrides for [`build_plaintext_byte_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PlaintextByteBoundsOverrides {
    /// Optional replacement `min_bytes`.
    pub min_bytes: Option<usize>,
    /// Optional replacement `max_bytes`.
    pub max_bytes: Option<usize>,
}

/// Builds a valid [`PlaintextByteBounds`] instance with `32`-byte defaults.
#[must_use]
pub fn build_plaintext_byte_bounds(overrides: PlaintextByteBoundsOverrides) -> PlaintextByteBounds {
    let min_bytes = overrides.min_bytes.unwrap_or(AT_REST_AES_256_KEY_BYTES);
    let max_bytes = overrides.max_bytes.unwrap_or(min_bytes);
    PlaintextByteBounds {
        min_bytes,
        max_bytes,
    }
}

/// Optional field overrides for [`build_holder_keyring_context_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HolderKeyringContextViewOverrides {
    /// Optional replacement `holder_principal`.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement `device_role`.
    pub device_role: Option<DeviceCustodyRole>,
    /// Optional replacement `pq_anchor_commitment`.
    pub pq_anchor_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `device_signer_commitment`.
    pub device_signer_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `wrapping_key_slot_id`.
    pub wrapping_key_slot_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `keyring_blob_version`.
    pub keyring_blob_version: Option<u32>,
}

/// Builds a valid [`HolderKeyringContextView`] defaulting to `HolderKeyringRootEvm`.
#[must_use]
pub fn build_holder_keyring_context_view(
    overrides: HolderKeyringContextViewOverrides,
) -> HolderKeyringContextView {
    HolderKeyringContextView {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        device_role: overrides.device_role.unwrap_or(DeviceCustodyRole::Root),
        pq_anchor_commitment: overrides
            .pq_anchor_commitment
            .unwrap_or_else(|| build_root_pq_anchor(DEFAULT_ROOT_COMMITMENT_BYTES)),
        device_signer_commitment: overrides
            .device_signer_commitment
            .unwrap_or_else(|| build_mldsa87_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTES)),
        wrapping_key_slot_id: overrides
            .wrapping_key_slot_id
            .unwrap_or(DEFAULT_WRAPPING_KEY_SLOT_ID),
        keyring_blob_version: overrides.keyring_blob_version.unwrap_or(1),
    }
}

/// Optional field overrides for [`build_in_flight_lease_context_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InFlightLeaseContextViewOverrides {
    /// Optional replacement `holder_principal`.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement `idempotency_key`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `input_fingerprint`.
    pub input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement `custody_slot_index`.
    pub custody_slot_index: Option<u16>,
}

/// Builds a valid [`InFlightLeaseContextView`] defaulting to `InFlightLeaseEvm`.
#[must_use]
pub fn build_in_flight_lease_context_view(
    overrides: InFlightLeaseContextViewOverrides,
) -> InFlightLeaseContextView {
    InFlightLeaseContextView {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        input_fingerprint: overrides
            .input_fingerprint
            .unwrap_or_else(|| build_input_fingerprint(Default::default())),
        custody_slot_index: overrides.custody_slot_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_settled_outcome_slot_context_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettledOutcomeSlotContextViewOverrides {
    /// Optional replacement `holder_principal`.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement `idempotency_key`.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `fencing_token`.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement `record_version`.
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement `custody_mode`.
    pub custody_mode: Option<OutputSlotCustodyMode>,
    /// Optional replacement `slot_index`.
    pub slot_index: Option<u16>,
}

/// Builds a valid [`SettledOutcomeSlotContextView`] defaulting to `SettledOutcomeMultiUseEvm`.
#[must_use]
pub fn build_settled_outcome_slot_context_view(
    overrides: SettledOutcomeSlotContextViewOverrides,
) -> SettledOutcomeSlotContextView {
    SettledOutcomeSlotContextView {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        fencing_token: overrides
            .fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        custody_mode: overrides
            .custody_mode
            .unwrap_or(OutputSlotCustodyMode::EncryptedMultiUse),
        slot_index: overrides.slot_index.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_pairwise_reader_sync_context_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct PairwiseReaderSyncContextViewOverrides {
    /// Optional replacement `pairwise_algebra`.
    pub pairwise_algebra: Option<EnvelopeAlgebraIdentifier>,
    /// Optional replacement `holder_principal`.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement `target_role`.
    pub target_role: Option<DeviceCustodyRole>,
    /// Optional replacement `root_pq_commitment`.
    pub root_pq_commitment: Option<PqKeyCommitment>,
    /// Optional replacement `reader_device_commitment`.
    pub reader_device_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement `pairing_transcript_digest`.
    pub pairing_transcript_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `admission_transaction_digest`.
    pub admission_transaction_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Builds a valid [`PairwiseReaderSyncContextView`] defaulting to `PairwiseMlKem1024ReaderEvm`.
#[must_use]
pub fn build_pairwise_reader_sync_context_view(
    overrides: PairwiseReaderSyncContextViewOverrides,
) -> PairwiseReaderSyncContextView {
    PairwiseReaderSyncContextView {
        pairwise_algebra: overrides
            .pairwise_algebra
            .unwrap_or(EnvelopeAlgebraIdentifier::MlKem1024Pairwise),
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_for_form(PrincipalIdFormDescriptor::EvmBytes20)),
        target_role: overrides.target_role.unwrap_or(DeviceCustodyRole::Reader),
        root_pq_commitment: overrides
            .root_pq_commitment
            .unwrap_or_else(|| build_root_pq_anchor(DEFAULT_ROOT_COMMITMENT_BYTES)),
        reader_device_commitment: overrides
            .reader_device_commitment
            .unwrap_or_else(|| build_mldsa87_handshake_commitment(DEFAULT_READER_COMMITMENT_BYTES)),
        pairing_transcript_digest: overrides
            .pairing_transcript_digest
            .unwrap_or(DEFAULT_PAIRING_TRANSCRIPT_DIGEST),
        admission_transaction_digest: overrides
            .admission_transaction_digest
            .unwrap_or(DEFAULT_ADMISSION_TX_DIGEST),
    }
}

pub(super) fn build_default_context_view_for_form(
    form: AtRestContextFormDescriptor,
) -> AtRestContextView {
    let principal = build_principal_for_form(form.principal_form());
    match form.purpose() {
        AtRestCustodyPurpose::HolderKeyring => AtRestContextView::HolderKeyring(
            build_holder_keyring_context_view(HolderKeyringContextViewOverrides {
                holder_principal: Some(principal),
                device_role: form.device_role(),
                ..Default::default()
            }),
        ),
        AtRestCustodyPurpose::InFlightLease => AtRestContextView::InFlightLease(
            build_in_flight_lease_context_view(InFlightLeaseContextViewOverrides {
                holder_principal: Some(principal),
                ..Default::default()
            }),
        ),
        AtRestCustodyPurpose::SettledOutcomeSlot => AtRestContextView::SettledOutcomeSlot(
            build_settled_outcome_slot_context_view(SettledOutcomeSlotContextViewOverrides {
                holder_principal: Some(principal),
                custody_mode: form.outcome_custody_mode(),
                ..Default::default()
            }),
        ),
        AtRestCustodyPurpose::PairwiseReaderSync => AtRestContextView::PairwiseReaderSync(
            build_pairwise_reader_sync_context_view(PairwiseReaderSyncContextViewOverrides {
                pairwise_algebra: form.pairwise_algebra(),
                holder_principal: Some(principal),
                ..Default::default()
            }),
        ),
    }
}

/// Optional field overrides for [`build_at_rest_context_constructor_params`] and [`build_at_rest_associated_data_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestContextConstructorParamsOverrides {
    /// Optional replacement `form_descriptor`.
    pub form_descriptor: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `view`.
    pub view: Option<AtRestContextView>,
}

/// Builds a valid [`AtRestContextConstructorParams`] instance with aligned form descriptor and view defaults.
#[must_use]
pub fn build_at_rest_context_constructor_params(
    overrides: AtRestContextConstructorParamsOverrides,
) -> AtRestContextConstructorParams {
    let form_descriptor = match (overrides.form_descriptor, overrides.view.as_ref()) {
        (Some(explicit_form), _) => explicit_form,
        (None, Some(view)) => view.form_descriptor(),
        (None, None) => AtRestContextFormDescriptor::HolderKeyringRootEvm,
    };
    let view = overrides
        .view
        .unwrap_or_else(|| build_default_context_view_for_form(form_descriptor));
    AtRestContextConstructorParams {
        form_descriptor,
        view,
    }
}

fn fallback_settled_outcome_evm_context() -> AtRestAssociatedDataContext {
    let mut encoding = Vec::with_capacity(139);
    encoding.push(AtRestCipherEncodingVersion::V1.wire_code());
    encoding.push(AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm.wire_code());
    encoding.extend_from_slice(&[0x11_u8; EVM_PRINCIPAL_ID_BYTES]);
    encoding.push(2_u8);
    encoding.extend_from_slice(&[0x11_u8; 32]);
    encoding.extend_from_slice(&[0x22_u8; 64]);
    encoding.extend_from_slice(&1_700_000_000_000_u64.to_be_bytes());
    encoding.extend_from_slice(&1_u64.to_be_bytes());
    encoding.push(1_u8);
    encoding.push(2_u8);
    encoding.extend_from_slice(&0_u16.to_be_bytes());
    AtRestAssociatedDataContext {
        form_descriptor: AtRestContextFormDescriptor::SettledOutcomeMultiUseEvm,
        encoding,
    }
}

/// Builds a valid [`AtRestAssociatedDataContext`] product instance through [`AtRestAssociatedDataContext::try_new`].
#[must_use]
pub fn build_at_rest_associated_data_context(
    overrides: AtRestContextConstructorParamsOverrides,
) -> AtRestAssociatedDataContext {
    let params = build_at_rest_context_constructor_params(overrides);
    let fallback_form = params.form_descriptor;
    match AtRestAssociatedDataContext::try_new(params) {
        Ok(product) => product,
        Err(_) => match AtRestAssociatedDataContext::try_new(AtRestContextConstructorParams {
            form_descriptor: fallback_form,
            view: build_default_context_view_for_form(fallback_form),
        }) {
            Ok(product) => product,
            Err(_) => fallback_settled_outcome_evm_context(),
        },
    }
}

/// Optional field overrides for [`build_at_rest_context_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestContextReceiptParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<AtRestContextFormDescriptor>,
}

/// Builds a valid [`AtRestContextReceiptParams`] defaulting to `HolderKeyringRootEvm`.
#[must_use]
pub fn build_at_rest_context_receipt_params(
    overrides: AtRestContextReceiptParamsOverrides,
) -> AtRestContextReceiptParams {
    AtRestContextReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm),
    }
}

/// Optional field overrides for [`build_corrupted_at_rest_associated_data_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AtRestCorruptedContextOverrides {
    /// Optional replacement `form_descriptor` (defaults to [`AtRestContextFormDescriptor::HolderKeyringRootEvm`]).
    pub form_descriptor: Option<AtRestContextFormDescriptor>,
    /// Optional replacement `corrupted_encoding` frame bytes (defaults to `vec![0_u8]`).
    pub corrupted_encoding: Option<Vec<u8>>,
}

/// Wraps an arbitrary or malformed byte frame directly inside [`AtRestAssociatedDataContext`] without invoking [`AtRestAssociatedDataContext::try_new`] (`CR-07@v3`, `IW-05@v3`).
#[must_use]
pub fn build_corrupted_at_rest_associated_data_context(
    overrides: AtRestCorruptedContextOverrides,
) -> AtRestAssociatedDataContext {
    let form_descriptor = overrides
        .form_descriptor
        .unwrap_or(AtRestContextFormDescriptor::HolderKeyringRootEvm);
    let encoding = overrides.corrupted_encoding.unwrap_or_else(|| vec![0_u8]);
    AtRestAssociatedDataContext {
        form_descriptor,
        encoding,
    }
}
