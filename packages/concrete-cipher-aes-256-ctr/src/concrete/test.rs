//! Unit tests proving `Aes256CtrConcrete` construction, accessors, `CipherPortHandle` coercion,
//! NIST SP 800-38A F.5.5 `AES-256-CTR` bit-for-bit conformance, random-access interior sub-slice
//! consistency, `1..=15`-byte keystream truncation, piece-group boundaries, and exact `u64::MAX`
//! `2^68`-byte maximum-valid counter acceptance for [`super`] (`CR-01`, `CR-07`).

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use cipher_port::declaration::{
    CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvProduct,
    CipherIvProductConstructorParams, CipherIvView, CipherKeyCustodyMode, CipherOperation,
    CipherPlanParams, CipherSliceFormDescriptor, CipherSlicePayloadKind, CipherSliceProduct,
    CipherSliceProductConstructorParams, CipherSliceReceiptParams, CipherSliceView,
};
use cipher_port::port::{
    CipherInput, CipherInvocationEnvelope, CipherIvSlotInput, CipherKeySlotInput, CipherPortParams,
    CipherPortPayload, ICipherPort,
};
use protocol_products::capsule_and_key_forms::{
    AES_256_PIECE_GROUP_KEY_BYTES, PieceGroupKeyFormDescriptor, PieceGroupKeyProduct,
    PieceGroupKeyProductConstructorParams, PieceGroupKeyView,
};
use protocol_products::compatibility_suite::{PayloadCipherIv, PayloadCipherIvConstructorParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::piece_geometry::{
    AddressableExtent, AddressableExtentConstructorParams, CounterLayout,
    EncodePieceGeometryParams, ExtentWireWidth, GroupIndex, GroupIndexConstructorParams,
    MAX_PIECE_SIZE_BYTES, MIN_PIECE_SIZE_BYTES, PieceGeometry, PieceGeometryConstructorParams,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryView, PieceGroupSize,
    PieceGroupSizeConstructorParams, PieceSize, PieceSizeConstructorParams,
};

use crate::declaration::{
    AES_256_CTR_MEMBER_IDENTIFIER, Aes256CtrDeclarationOverrides, build_aes_256_ctr_declaration,
};

use super::{
    Aes256CtrConcrete, Aes256CtrConcreteConstructorParams,
    Aes256CtrConcreteConstructorParamsOverrides, Aes256CtrConcreteOverrides,
    build_aes_256_ctr_concrete, build_aes_256_ctr_concrete_constructor_params,
    build_aes_256_ctr_port_handle,
};

pub(super) struct SliceFixtureParams {
    pub(super) payload_kind: CipherSlicePayloadKind,
    pub(super) deployment_id: DeploymentId,
    pub(super) group_index: u64,
    pub(super) group_byte_offset: u32,
    pub(super) starting_block_index: u64,
    pub(super) is_final_deployment_slice: bool,
    pub(super) slice_bytes: Vec<u8>,
}

pub(super) fn make_idempotency_key(
    corr_byte: u8,
    digest_byte: u8,
) -> Result<StageIdempotencyKey, Box<dyn std::error::Error>> {
    Ok(StageIdempotencyKey::try_new(
        StageIdempotencyKeyConstructorParams {
            scope_kind: IdempotencyScopeKind::StageExecution,
            correlation_id: [corr_byte; CORRELATION_ID_BYTE_LENGTH],
            stage_identity_digest: [digest_byte; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
            issued_at_unix_millis: 1_700_000_000_000,
        },
    )?)
}

pub(super) fn make_deployment_id(fill: u8) -> Result<DeploymentId, Box<dyn std::error::Error>> {
    Ok(DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [fill; BYTES64_IDENTIFIER_BYTES],
        },
    })?)
}

pub(super) fn make_geometry_product(
    piece_size_bytes: u32,
    group_size_bytes: u32,
    total_bytes: u128,
    extent_width: ExtentWireWidth,
) -> Result<PieceGeometryProduct, Box<dyn std::error::Error>> {
    let geometry = PieceGeometry::try_new(PieceGeometryConstructorParams {
        piece_size: PieceSize::try_new(PieceSizeConstructorParams {
            bytes: piece_size_bytes,
        })?,
        piece_group_size: PieceGroupSize::try_new(PieceGroupSizeConstructorParams {
            bytes: group_size_bytes,
        })?,
        addressable_extent: AddressableExtent::try_new(AddressableExtentConstructorParams {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            total_bytes,
        })?,
    })?;
    Ok(PieceGeometryProduct::encode(EncodePieceGeometryParams {
        form: PieceGeometryForm::FieldFrame {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width,
        },
        view: PieceGeometryView { geometry },
    })?)
}

pub(super) fn make_iv_view(
    deployment_id: DeploymentId,
    iv_bytes: &[u8],
) -> Result<CipherIvView, Box<dyn std::error::Error>> {
    let initialization_vector = PayloadCipherIv::try_new(PayloadCipherIvConstructorParams {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        bytes: iv_bytes,
    })?;
    Ok(CipherIvView {
        deployment_id,
        initialization_vector,
    })
}

pub(super) fn make_key_product(
    deployment_id: DeploymentId,
    group_index: u64,
    key_bytes: Vec<u8>,
) -> Result<PieceGroupKeyProduct, Box<dyn std::error::Error>> {
    Ok(PieceGroupKeyProduct::try_new(
        PieceGroupKeyProductConstructorParams {
            form_descriptor: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
            view: PieceGroupKeyView {
                deployment_id,
                group_index: GroupIndex::try_new(GroupIndexConstructorParams {
                    index: group_index,
                })?,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                key_material: SecretWrapper::try_new(SecretWrapperConstructorParams {
                    form_descriptor: SecretFormDescriptor::PieceGroupKey {
                        declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                    },
                    secret_bytes: key_bytes,
                })?,
            },
        },
    )?)
}

pub(super) fn make_slice_product(
    params: SliceFixtureParams,
) -> Result<CipherSliceProduct, Box<dyn std::error::Error>> {
    let form_descriptor = CipherSliceFormDescriptor::resolve(
        params.payload_kind,
        CounterLayout::SixtyFourIvSixtyFour,
    );
    Ok(CipherSliceProduct::try_new(
        CipherSliceProductConstructorParams {
            form_descriptor,
            view: CipherSliceView {
                payload_kind: params.payload_kind,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                deployment_id: params.deployment_id,
                group_index: GroupIndex::try_new(GroupIndexConstructorParams {
                    index: params.group_index,
                })?,
                group_byte_offset: params.group_byte_offset,
                starting_block_index: params.starting_block_index,
                is_final_deployment_slice: params.is_final_deployment_slice,
                slice_bytes: params.slice_bytes,
            },
        },
    )?)
}

/// Covers: CR-01, CR-07@v3, BRANCH-CONCRETE-CONSTRUCT, BRANCH-CONCRETE-ACCESSORS-AND-HANDLE
/// Contract: Aes256CtrConcrete::new binds an admitted Aes256CtrDeclaration, exposes settings/member/declaration/into_port_handle, satisfies Send + Sync + 'static + Clone + Eq with secret-free vendor-free Debug, and matches mock builders.
/// Arrange: a validated Aes256CtrDeclaration from build_aes_256_ctr_declaration and mock builders.
/// Act: construct Aes256CtrConcrete via new and mock builders, query settings/member/declaration, format Debug, and coerce into CipherPortHandle.
/// Assert: every accessor matches the bound declaration, Debug contains no vendor crate names, Send + Sync + 'static bounds hold, and built instances equal each other.
#[test]
fn concrete_constructor_accessors_handle_and_traits_preserve_declaration() {
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    fn assert_dyn_port<T: ICipherPort + Send + Sync + 'static>() {}

    // Arrange
    assert_send_sync_static::<Aes256CtrConcreteConstructorParams>();
    assert_send_sync_static::<Aes256CtrConcrete>();
    assert_dyn_port::<Aes256CtrConcrete>();
    let declaration = build_aes_256_ctr_declaration(Aes256CtrDeclarationOverrides::default());
    let params = build_aes_256_ctr_concrete_constructor_params(
        Aes256CtrConcreteConstructorParamsOverrides {
            declaration: Some(declaration.clone()),
        },
    );

    // Act
    let direct = Aes256CtrConcrete::new(params.clone());
    let via_builder = build_aes_256_ctr_concrete(Aes256CtrConcreteOverrides {
        declaration: Some(declaration.clone()),
    });
    let debug_text = format!("{direct:?}");
    let _handle_from_concrete = direct.clone().into_port_handle();
    let _handle_from_builder = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());

    // Assert
    assert_eq!(params.declaration, declaration);
    assert_eq!(direct, via_builder);
    assert_eq!(direct.settings(), declaration.settings());
    assert_eq!(direct.member(), AES_256_CTR_MEMBER_IDENTIFIER);
    assert_eq!(direct.member(), CipherIdentifier::Aes256Ctr);
    assert_eq!(direct.declaration(), &declaration);
    assert!(debug_text.contains("Aes256CtrConcrete"));
    assert!(!debug_text.contains("Ctr64BE"));
    assert!(!debug_text.contains("Aes256 "));
} // concrete_constructor_accessors_handle_and_traits_preserve_declaration

/// Covers: CR-01, CR-07@v3, BRANCH-INVOKE-TRANSFORM-ENCRYPT-OR-DECRYPT-SUCCESS@v2
/// Contract: ICipherPort::invoke reproduces NIST SP 800-38A F.5.5 AES-256-CTR ciphertext and F.5.6 plaintext bit-for-bit across a 2 GiB piece group under disjoint 64-bit IV || 64-bit big-endian counters and transforms random-access interior sub-slices identically from their starting block index alone.
/// Arrange: NIST SP 800-38A F.5.5 256-bit key, 64-bit IV f0f1f2f3f4f5f6f7, starting block index 0xf8f9_fafb_fcfd_feff inside a 2 GiB piece group (group_index 0x1f_1f3f_5f7f, group_byte_offset 0x4fdf_eff0), and 64-byte plaintext/ciphertext vectors.
/// Act: invoke Encrypt on the full 64-byte slice, Decrypt on the emitted ciphertext, and Encrypt on interior sub-slices starting at block +1 (32 bytes) and block +3 (16 bytes).
/// Assert: full Encrypt matches NIST F.5.5 ciphertext bit-for-bit, full Decrypt recovers exact NIST plaintext, and every random-access sub-slice matches the exact corresponding byte slice of the full ciphertext.
#[test]
fn nist_sp_800_38a_f5_5_aes_256_ctr_vector_matches_bit_for_bit_across_2gib_group()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let nist_key: [u8; 32] = [
        0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77,
        0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14,
        0xdf, 0xf4,
    ];
    let nist_iv: [u8; 8] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7];
    let starting_block_index: u64 = 0xf8f9_fafb_fcfd_feff;
    let group_index: u64 = starting_block_index >> 27;
    let group_byte_offset: u32 = u32::try_from(starting_block_index & 0x07ff_ffff)?
        .checked_mul(16)
        .ok_or("group_byte_offset overflow")?;
    let total_bytes: u128 = (u128::from(starting_block_index)
        .checked_add(4)
        .ok_or("block add overflow")?)
    .checked_mul(16)
    .ok_or("extent mul overflow")?;

    let nist_plaintext: Vec<u8> = vec![
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a,
        0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b,
        0xe6, 0x6c, 0x37, 0x10,
    ];
    let nist_ciphertext: Vec<u8> = vec![
        0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2,
        0x28, 0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca,
        0xf5, 0xc5, 0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d,
        0x84, 0x98, 0x8d, 0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08,
        0x45, 0x79, 0x41, 0xa6,
    ];

    let port = build_aes_256_ctr_port_handle(Aes256CtrConcreteOverrides::default());
    let deployment_id = make_deployment_id(0x55)?;
    let geometry = make_geometry_product(
        MIN_PIECE_SIZE_BYTES,
        MAX_PIECE_SIZE_BYTES,
        total_bytes,
        ExtentWireWidth::TwoFiftySix,
    )?;
    let iv_view = make_iv_view(deployment_id.clone(), &nist_iv)?;
    let iv_product = CipherIvProduct::try_new(CipherIvProductConstructorParams {
        form_descriptor: CipherIvFormDescriptor::SixtyFourBit,
        view: iv_view,
    })?;
    let key_product = make_key_product(deployment_id.clone(), group_index, nist_key.to_vec())?;
    let key = make_idempotency_key(0x11, 0x22)?;
    let full_pt = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: deployment_id.clone(),
        group_index,
        group_byte_offset,
        starting_block_index,
        is_final_deployment_slice: true,
        slice_bytes: nist_plaintext.clone(),
    })?;

    // Act
    let encrypted = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key: key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: full_pt,
            })),
        },
    )?;
    let decrypted = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Decrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key: key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: encrypted.output_slice.clone(),
            })),
        },
    )?;

    // Random-access interior sub-slice (blocks 1..3, non-final)
    let interior_pt = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id: deployment_id.clone(),
        group_index,
        group_byte_offset: group_byte_offset
            .checked_add(16)
            .ok_or("interior offset overflow")?,
        starting_block_index: starting_block_index
            .checked_add(1)
            .ok_or("interior block overflow")?,
        is_final_deployment_slice: false,
        slice_bytes: nist_plaintext[16..48].to_vec(),
    })?;
    let interior_ct = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key: key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry.clone(),
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product.clone()),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product.clone()),
                input_slice: interior_pt,
            })),
        },
    )?;

    // Random-access tail block (block 3, final)
    let tail_pt = make_slice_product(SliceFixtureParams {
        payload_kind: CipherSlicePayloadKind::Plaintext,
        deployment_id,
        group_index,
        group_byte_offset: group_byte_offset
            .checked_add(48)
            .ok_or("tail offset overflow")?,
        starting_block_index: starting_block_index
            .checked_add(3)
            .ok_or("tail block overflow")?,
        is_final_deployment_slice: true,
        slice_bytes: nist_plaintext[48..64].to_vec(),
    })?;
    let tail_ct = port.invoke(
        CipherPortParams {
            plan_params: CipherPlanParams {
                operation: CipherOperation::Encrypt,
                counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
                key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
            },
        },
        CipherPortPayload {
            idempotency_key: key,
            envelope: CipherInvocationEnvelope::Fresh(Box::new(CipherInput {
                piece_geometry: geometry,
                initialization_vector: CipherIvSlotInput::MultiUseDeployment(iv_product),
                piece_group_key: CipherKeySlotInput::MultiUseInMemory(key_product),
                input_slice: tail_pt,
            })),
        },
    )?;

    // Assert
    let ct_view = encrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?;
    let pt_view = decrypted
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
        })?;
    let interior_view = interior_ct
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?;
    let tail_view = tail_ct
        .output_slice
        .decode_receipt(CipherSliceReceiptParams {
            accepted_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
        })?;
    assert_eq!(ct_view.slice_bytes, nist_ciphertext);
    assert_eq!(pt_view.slice_bytes, nist_plaintext);
    assert_eq!(interior_view.slice_bytes, nist_ciphertext[16..48]);
    assert_eq!(tail_view.slice_bytes, nist_ciphertext[48..64]);
    assert!(encrypted.committed_cipher_iv.is_none());
    assert!(encrypted.piece_group_key_commit_receipt.is_none());
    assert!(encrypted.initialization_vector_commit_receipt.is_none());
    Ok(())
} // nist_sp_800_38a_f5_5_aes_256_ctr_vector_matches_bit_for_bit_across_2gib_group
