//! `#[cfg(any(test, feature = "test-support"))]` deterministic four-slot call-sample materialization and `proptest` related-input form generators (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use proptest::prelude::Strategy;
use proptest::prop_oneof;
use proptest::strategy::Union;
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyView, SingleUsePieceGroupKeyProduct,
    SingleUsePieceGroupKeyProductConstructorParams,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIv, PayloadCipherIvConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_96_32_MAX_ADDRESSABLE_BYTES, AddressableExtent,
    AddressableExtentConstructorParams, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
    MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParams, PieceGeometryForm, PieceGeometryProduct, PieceGeometryView,
    PieceGroupSize, PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherCounterWindow, CipherIdentifier, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvProduct, CipherIvProductConstructorParams, CipherIvView,
    CipherKeyCustodyMode, CipherOperation, CipherPlanParams, CipherSliceFormDescriptor,
    CipherSliceProduct, CipherSliceProductConstructorParams, CipherSliceView,
    ResolveCipherCounterWindowParams, SingleUseCipherIvProduct,
    SingleUseCipherIvProductConstructorParams,
};
use crate::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortPayload,
};

use super::interface::{
    CipherCallParams, RelatedCipherCallSample, RelatedCipherCallSampleSpec,
    RelatedCipherCallSampleSpecStrategy, RelatedCipherCallSampleStrategy,
};

const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const SPLITMIX_MUL_A: u64 = 0xBF58_476D_1CE4_E5B9;
const SPLITMIX_MUL_B: u64 = 0x94D0_49BB_1331_11EB;

pub(super) fn mix_u64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(SPLITMIX_GAMMA);
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL_A);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL_B);
    z ^ (z >> 31)
}

pub(super) fn derive_key_secret_wrapper(
    sample_seed: u64,
    group_index: GroupIndex,
) -> SecretWrapper {
    let mut secret_bytes = Vec::with_capacity(AES_256_PIECE_GROUP_KEY_BYTES);
    for word_idx in 0_u64..4_u64 {
        let mixed = mix_u64(
            sample_seed
                ^ group_index.index().rotate_left(17)
                ^ word_idx.wrapping_mul(SPLITMIX_GAMMA),
        );
        secret_bytes.extend_from_slice(&mixed.to_be_bytes());
    }
    if secret_bytes.iter().all(|&byte| byte == 0) {
        secret_bytes[0] = 0xA5;
    }
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
        },
        secret_bytes,
    })
    .expect("32-byte non-zero PieceGroupKey secret wrapper satisfies invariants")
}

pub(super) fn derive_stream_slice_bytes(
    sample_seed: u64,
    starting_block_index: u64,
    slice_byte_length: u32,
) -> Vec<u8> {
    let len = usize::try_from(slice_byte_length).expect("u32 slice_byte_length fits in usize");
    let stream_start = u128::from(starting_block_index) * u128::from(CIPHER_BLOCK_BYTES);
    let mut out = Vec::with_capacity(len);
    for idx in 0..len {
        let pos = stream_start + u128::from(u64::try_from(idx).expect("usize fits in u64"));
        let low = u64::try_from(pos & u128::from(u64::MAX)).expect("masked low 64 bits");
        let high = u64::try_from(pos >> 64).expect("shifted high 64 bits");
        let word = mix_u64(sample_seed ^ (low >> 3) ^ high.rotate_left(29));
        let shift = u32::try_from((low & 7) * 8).expect("shift in 0..=56");
        let byte = u8::try_from((word >> shift) & 0xFF).expect("masked byte");
        out.push(byte);
    }
    out
}

pub(super) fn build_iv_slot_from_spec(spec: &RelatedCipherCallSampleSpec) -> CipherIvSlotInput {
    let iv_form =
        CipherIvFormDescriptor::from_counter_layout(spec.initialization_vector.counter_layout());
    let view = CipherIvView {
        deployment_id: spec.deployment_id.clone(),
        initialization_vector: spec.initialization_vector,
    };
    match spec.plan_params.iv_custody_mode {
        CipherIvCustodyMode::MultiUseDeployment => CipherIvSlotInput::MultiUseDeployment(
            CipherIvProduct::try_new(CipherIvProductConstructorParams {
                form_descriptor: iv_form,
                view,
            })
            .expect("valid spec CipherIvView encodes cleanly into CipherIvProduct"),
        ),
        CipherIvCustodyMode::SingleUseAllocation => CipherIvSlotInput::SingleUseAllocation(
            SingleUseCipherIvProduct::try_new(SingleUseCipherIvProductConstructorParams {
                form_descriptor: iv_form,
                view,
            })
            .expect("valid spec CipherIvView encodes cleanly into SingleUseCipherIvProduct"),
        ),
    }
}

pub(super) fn build_key_slot_from_spec(spec: &RelatedCipherCallSampleSpec) -> CipherKeySlotInput {
    let key_form =
        PieceGroupKeyFormDescriptor::from_counter_layout(spec.plan_params.counter_layout);
    let view = PieceGroupKeyView {
        deployment_id: spec.deployment_id.clone(),
        group_index: spec.group_index,
        counter_layout: spec.plan_params.counter_layout,
        key_material: derive_key_secret_wrapper(spec.sample_seed, spec.group_index),
    };
    match spec.plan_params.key_custody_mode {
        CipherKeyCustodyMode::MultiUseInMemory => CipherKeySlotInput::MultiUseInMemory(
            PieceGroupKeyProduct::try_new(PieceGroupKeyProductConstructorParams {
                form_descriptor: key_form,
                view,
            })
            .expect("valid spec PieceGroupKeyView encodes cleanly into PieceGroupKeyProduct"),
        ),
        CipherKeyCustodyMode::SingleUseMoveOnly => CipherKeySlotInput::SingleUseMoveOnly(
            SingleUsePieceGroupKeyProduct::try_new(
                SingleUsePieceGroupKeyProductConstructorParams {
                    form_descriptor: key_form,
                    view,
                },
            )
            .expect(
                "valid spec PieceGroupKeyView encodes cleanly into SingleUsePieceGroupKeyProduct",
            ),
        ),
    }
}

pub(super) fn build_slice_from_spec(spec: &RelatedCipherCallSampleSpec) -> CipherSliceProduct {
    let payload_kind = spec.plan_params.operation.input_slice_kind();
    let slice_form =
        CipherSliceFormDescriptor::resolve(payload_kind, spec.plan_params.counter_layout);
    let slice_bytes = derive_stream_slice_bytes(
        spec.sample_seed,
        spec.starting_block_index,
        spec.slice_byte_length,
    );
    CipherSliceProduct::try_new(CipherSliceProductConstructorParams {
        form_descriptor: slice_form,
        view: CipherSliceView {
            payload_kind,
            counter_layout: spec.plan_params.counter_layout,
            deployment_id: spec.deployment_id.clone(),
            group_index: spec.group_index,
            group_byte_offset: spec.group_byte_offset,
            starting_block_index: spec.starting_block_index,
            is_final_deployment_slice: spec.is_final_deployment_slice,
            slice_bytes,
        },
    })
    .expect("valid spec CipherSliceView encodes cleanly into CipherSliceProduct")
}

pub(super) fn materialize_fresh_cipher_input(spec: &RelatedCipherCallSampleSpec) -> CipherInput {
    let piece_geometry = PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: spec.piece_geometry_form,
        view: PieceGeometryView {
            geometry: spec.piece_geometry,
        },
    })
    .expect("valid RelatedCipherCallSampleSpec encodes PieceGeometryProduct cleanly");
    let initialization_vector = build_iv_slot_from_spec(spec);
    let piece_group_key = build_key_slot_from_spec(spec);
    let input_slice = build_slice_from_spec(spec);
    CipherInput {
        piece_geometry,
        initialization_vector,
        piece_group_key,
        input_slice,
    }
}

pub(super) fn materialize_related_cipher_call_sample(
    spec: &RelatedCipherCallSampleSpec,
) -> RelatedCipherCallSample {
    let counter_window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &spec.piece_geometry,
        initialization_vector: spec.initialization_vector,
        group_index: spec.group_index,
        group_byte_offset: spec.group_byte_offset,
        slice_byte_length: spec.slice_byte_length,
    })
    .expect("valid RelatedCipherCallSampleSpec resolves CipherCounterWindow cleanly");
    let fresh_input = materialize_fresh_cipher_input(spec);

    RelatedCipherCallSample {
        spec: spec.clone(),
        params: CipherCallParams {
            identifier: spec.identifier,
            plan_params: spec.plan_params,
        },
        payload: CipherPortPayload {
            idempotency_key: spec.idempotency_key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(fresh_input)),
        },
        counter_window,
    }
}

pub(super) fn admitted_plan_params_for_identifier(
    identifier: CipherIdentifier,
) -> Vec<CipherPlanParams> {
    let declaration = identifier.declaration();
    let counter_layout = declaration.counter_layout();
    let mut plans = Vec::with_capacity(6);
    for operation in CipherOperation::ALL {
        for iv_custody_mode in CipherIvCustodyMode::ALL {
            if !operation.admits_iv_custody_mode(iv_custody_mode) {
                continue;
            }
            for key_custody_mode in CipherKeyCustodyMode::ALL {
                plans.push(CipherPlanParams {
                    operation,
                    counter_layout,
                    iv_custody_mode,
                    key_custody_mode,
                });
            }
        }
    }
    plans
}

fn make_piece_geometry_strict(
    counter_layout: CounterLayout,
    piece_bytes: u32,
    group_bytes: u32,
    total_bytes: u128,
) -> PieceGeometry {
    let piece_size = PieceSize::try_new(PieceSizeConstructorParams { bytes: piece_bytes })
        .expect("power-of-two piece_bytes satisfies PieceSize::try_new");
    let piece_group_size =
        PieceGroupSize::try_new(PieceGroupSizeConstructorParams { bytes: group_bytes })
            .expect("aligned group_bytes satisfies PieceGroupSize::try_new");
    let addressable_extent = AddressableExtent::try_new(AddressableExtentConstructorParams {
        counter_layout,
        total_bytes,
    })
    .expect("total_bytes within counter_layout ceiling satisfies AddressableExtent::try_new");
    PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size,
        piece_group_size,
        addressable_extent,
    })
    .expect("group_bytes multiple of piece_bytes satisfies PieceGeometry::try_new")
}

fn make_deployment_id_from_seed(seed_byte: u8, idx: usize) -> DeploymentId {
    let mut bytes = [0_u8; BYTES64_IDENTIFIER_BYTES];
    bytes[idx % BYTES64_IDENTIFIER_BYTES] = seed_byte.max(1);
    bytes[(idx + 31) % BYTES64_IDENTIFIER_BYTES] = seed_byte.rotate_left(3).max(1);
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView { bytes },
    })
    .expect("non-zero 64-byte DeploymentIdView satisfies DeploymentId::try_new")
}

fn make_payload_iv_from_seed(counter_layout: CounterLayout, iv_seed: u64) -> PayloadCipherIv {
    let iv_len = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let mixed = mix_u64(iv_seed);
    let mut bytes = vec![0_u8; iv_len];
    for (idx, slot) in bytes.iter_mut().enumerate() {
        let shift = u32::try_from((idx % 8) * 8).expect("shift in 0..=56");
        *slot = u8::try_from((mixed >> shift) & 0xFF)
            .expect("masked byte")
            .wrapping_add(u8::try_from(idx).unwrap_or(0));
    }
    if bytes.iter().all(|&b| b == 0) {
        bytes[0] = 1_u8;
    }
    PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout,
        bytes: &bytes,
    })
    .expect("non-zero layout-sized IV bytes satisfy PayloadCipherIv::try_new")
}

fn make_idempotency_key_from_seed(seed: u64) -> StageIdempotencyKey {
    let corr_fill = u8::try_from((mix_u64(seed) & 0xFE) + 1).expect("1..=255 fits in u8");
    let stage_fill = u8::try_from((mix_u64(seed ^ 0x55AA) & 0xFE) + 1).expect("1..=255 fits in u8");
    let scope_kind = match seed % 5 {
        0 => IdempotencyScopeKind::SagaRun,
        1 => IdempotencyScopeKind::StageExecution,
        2 => IdempotencyScopeKind::InnerFamilyCall,
        3 => IdempotencyScopeKind::SagaCompensation,
        _ => IdempotencyScopeKind::SagaFinalizer,
    };
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [corr_fill; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [stage_fill; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000_u64.saturating_add(seed & 0xFFFF_FFFF),
    })
    .expect("non-zero correlation/stage digests and positive timestamp satisfy StageIdempotencyKey::try_new")
}

struct AssembleSpecInput {
    identifier: CipherIdentifier,
    plan_params: CipherPlanParams,
    piece_geometry_form: PieceGeometryForm,
    piece_geometry: PieceGeometry,
    dep_byte: u8,
    dep_idx: usize,
    group_index_raw: u64,
    group_byte_offset: u32,
    slice_byte_length: u32,
    sample_seed: u64,
}

fn assemble_spec(input: AssembleSpecInput) -> RelatedCipherCallSampleSpec {
    let deployment_id = make_deployment_id_from_seed(input.dep_byte, input.dep_idx);
    let initialization_vector =
        make_payload_iv_from_seed(input.plan_params.counter_layout, input.sample_seed);
    let group_index = GroupIndex::try_new(GroupIndexConstructorParams {
        index: input.group_index_raw,
    })
    .expect("group_index_raw within MAX_GROUP_INDEX satisfies GroupIndex::try_new");
    let window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &input.piece_geometry,
        initialization_vector,
        group_index,
        group_byte_offset: input.group_byte_offset,
        slice_byte_length: input.slice_byte_length,
    })
    .expect("proptest window parameters satisfy CipherCounterWindow::resolve");
    RelatedCipherCallSampleSpec {
        identifier: input.identifier,
        plan_params: input.plan_params,
        piece_geometry_form: input.piece_geometry_form,
        piece_geometry: input.piece_geometry,
        deployment_id,
        initialization_vector,
        group_index,
        group_byte_offset: input.group_byte_offset,
        starting_block_index: window.starting_block_index(),
        is_final_deployment_slice: window.is_final_deployment_slice(),
        slice_byte_length: input.slice_byte_length,
        sample_seed: input.sample_seed,
        idempotency_key: make_idempotency_key_from_seed(input.sample_seed),
    }
}

fn accepted_geometry_forms_for_layout(counter_layout: CounterLayout) -> Vec<PieceGeometryForm> {
    PieceGeometryForm::ALL
        .into_iter()
        .filter(|form| form.counter_layout() == counter_layout)
        .collect()
}

#[derive(Clone, Debug)]
struct GeometryWindowChoice {
    piece_geometry_form: PieceGeometryForm,
    piece_geometry: PieceGeometry,
    group_index_raw: u64,
    group_byte_offset: u32,
    slice_byte_length: u32,
}

/// Emits cross-slot consistent [`RelatedCipherCallSampleSpec`] values for an explicit `(identifier, plan_params)` [`CipherCallParams`] across all accepted [`PieceGeometryForm`] variants, boundary extremes, and seeded interior ranges (`CR-01`).
pub fn arb_related_cipher_call_sample_spec_for_plan(
    params: CipherCallParams,
) -> RelatedCipherCallSampleSpecStrategy {
    let identifier = params.identifier;
    let plan_params = params.plan_params;
    let layout = plan_params.counter_layout;
    let forms = accepted_geometry_forms_for_layout(layout);
    let two_fifty_six_forms: Vec<PieceGeometryForm> = forms
        .iter()
        .copied()
        .filter(|form| form.extent_width() == ExtentWireWidth::TwoFiftySix)
        .collect();

    let form_strategy = proptest::sample::select(forms);
    let two_fifty_six_form_strategy = proptest::sample::select(two_fifty_six_forms);

    // Boundary 1: 1-byte keystream-truncated final deployment slice.
    let one_byte_final_case =
        form_strategy
            .clone()
            .prop_map(move |piece_geometry_form| GeometryWindowChoice {
                piece_geometry_form,
                piece_geometry: make_piece_geometry_strict(
                    layout,
                    MIN_PIECE_SIZE_BYTES,
                    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    1_u128,
                ),
                group_index_raw: 0,
                group_byte_offset: 0,
                slice_byte_length: 1,
            });

    // Boundary 2: 1..=15-byte keystream-truncated final slice at a multi-piece post-quantum 4 MiB group boundary.
    let pq_truncated_final_case = (
        form_strategy.clone(),
        1_u32..CIPHER_BLOCK_BYTES,
        0_u32..=3_u32,
    )
        .prop_map(move |(piece_geometry_form, partial_rem, full_blocks)| {
            let slice_byte_length = full_blocks * CIPHER_BLOCK_BYTES + partial_rem;
            let total_bytes =
                u128::from(PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES) + u128::from(slice_byte_length);
            GeometryWindowChoice {
                piece_geometry_form,
                piece_geometry: make_piece_geometry_strict(
                    layout,
                    MIN_PIECE_SIZE_BYTES * 4,
                    PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                    total_bytes,
                ),
                group_index_raw: 1,
                group_byte_offset: 0,
                slice_byte_length,
            }
        });

    // Boundary 3: single 16-byte block and full 16 KiB classical group boundary.
    let classical_block_and_group_case = (form_strategy.clone(), proptest::bool::ANY).prop_map(
        move |(piece_geometry_form, full_group)| {
            let piece_geometry = make_piece_geometry_strict(
                layout,
                MIN_PIECE_SIZE_BYTES,
                CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES,
                u128::from(CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES) * 2,
            );
            let (group_index_raw, slice_byte_length) = if full_group {
                (1_u64, CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES)
            } else {
                (0_u64, CIPHER_BLOCK_BYTES)
            };
            GeometryWindowChoice {
                piece_geometry_form,
                piece_geometry,
                group_index_raw,
                group_byte_offset: 0,
                slice_byte_length,
            }
        },
    );

    // Boundary 4: u64::MAX (SixtyFourIvSixtyFour 2^68-byte) or u32::MAX (NinetySixIvThirtyTwo 2^36-byte) maximum-valid counter.
    let max_counter_case = two_fifty_six_form_strategy.prop_map(move |piece_geometry_form| {
        let max_bytes = match layout {
            CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_64_MAX_ADDRESSABLE_BYTES,
            CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_32_MAX_ADDRESSABLE_BYTES,
        };
        let piece_geometry = make_piece_geometry_strict(
            layout,
            MAX_PIECE_SIZE_BYTES,
            MAX_PIECE_SIZE_BYTES,
            max_bytes,
        );
        GeometryWindowChoice {
            piece_geometry_form,
            piece_geometry,
            group_index_raw: piece_geometry.group_count() - 1,
            group_byte_offset: MAX_PIECE_SIZE_BYTES - CIPHER_BLOCK_BYTES,
            slice_byte_length: CIPHER_BLOCK_BYTES,
        }
    });

    // Seeded interior ranges across multi-group deployments.
    let interior_case = (
        form_strategy,
        1_u32..=4_u32,
        0_u64..4_u64,
        0_u32..16_u32,
        1_u32..=8_u32,
    )
        .prop_map(
            move |(
                piece_geometry_form,
                pieces_per_group,
                group_index_raw,
                offset_blocks,
                len_blocks,
            )| {
                let group_bytes = MIN_PIECE_SIZE_BYTES * pieces_per_group;
                GeometryWindowChoice {
                    piece_geometry_form,
                    piece_geometry: make_piece_geometry_strict(
                        layout,
                        MIN_PIECE_SIZE_BYTES,
                        group_bytes,
                        u128::from(group_bytes) * 5,
                    ),
                    group_index_raw,
                    group_byte_offset: offset_blocks * CIPHER_BLOCK_BYTES,
                    slice_byte_length: len_blocks * CIPHER_BLOCK_BYTES,
                }
            },
        );

    let window_choice_strategy = prop_oneof![
        one_byte_final_case,
        pq_truncated_final_case,
        classical_block_and_group_case,
        max_counter_case,
        interior_case,
    ];

    (
        window_choice_strategy,
        1_u8..=u8::MAX,
        0_usize..BYTES64_IDENTIFIER_BYTES,
        0_u64..=u64::MAX,
    )
        .prop_map(move |(choice, dep_byte, dep_idx, sample_seed)| {
            assemble_spec(AssembleSpecInput {
                identifier,
                plan_params,
                piece_geometry_form: choice.piece_geometry_form,
                piece_geometry: choice.piece_geometry,
                dep_byte,
                dep_idx,
                group_index_raw: choice.group_index_raw,
                group_byte_offset: choice.group_byte_offset,
                slice_byte_length: choice.slice_byte_length,
                sample_seed,
            })
        })
        .boxed()
}

/// Emits cross-slot consistent [`RelatedCipherCallSampleSpec`] values spanning every admitted `(CipherOperation, CipherIvCustodyMode, CipherKeyCustodyMode)` plan combination and accepted [`PieceGeometryForm`] for `identifier` (`CR-01`).
pub fn arb_related_cipher_call_sample_spec(
    identifier: CipherIdentifier,
) -> RelatedCipherCallSampleSpecStrategy {
    let arms: Vec<RelatedCipherCallSampleSpecStrategy> =
        admitted_plan_params_for_identifier(identifier)
            .into_iter()
            .map(|plan_params| {
                arb_related_cipher_call_sample_spec_for_plan(CipherCallParams {
                    identifier,
                    plan_params,
                })
            })
            .collect();
    Union::new(arms).boxed()
}

/// Emits move-only [`RelatedCipherCallSample`] instances for an explicit `(identifier, plan_params)` [`CipherCallParams`] (`CR-01`).
pub fn arb_related_cipher_call_sample_for_plan(
    params: CipherCallParams,
) -> RelatedCipherCallSampleStrategy {
    arb_related_cipher_call_sample_spec_for_plan(params)
        .prop_map(|spec| materialize_related_cipher_call_sample(&spec))
        .boxed()
}

/// Emits move-only [`RelatedCipherCallSample`] instances spanning every admitted plan combination and accepted [`PieceGeometryForm`] for `identifier` (`CR-01`).
pub fn arb_related_cipher_call_sample(
    identifier: CipherIdentifier,
) -> RelatedCipherCallSampleStrategy {
    arb_related_cipher_call_sample_spec(identifier)
        .prop_map(|spec| materialize_related_cipher_call_sample(&spec))
        .boxed()
}
