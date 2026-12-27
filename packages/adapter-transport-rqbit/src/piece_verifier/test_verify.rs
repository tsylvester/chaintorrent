//! Unit tests for [`super::verify_transport_piece`] pre-dispatch alignment, declaration,
//! receipt/root, and geometry/span refusal branches plus shared concrete-hashing test helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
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
use hashing_port::call::{HashingCallDeps, HashingCallMember, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput,
    HashingMemberDeclarationConstructorParamsOverrides, HashingOutput, HashingSliceRangeForm,
    HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams, HashingSliceRangeView,
    HashingStagePlanParams, build_hashing_member_declaration, build_hashing_output,
};
use hashing_port::port::{
    HashingInvocationEnvelope, HashingPortParams, HashingPortPayload, HashingPortReturn,
    IHashingPort,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleObjectRole,
    MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootProductConstructorParamsOverrides,
    MerkleRootView, MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, arb_malformed_merkle_root_product,
    build_merkle_root, build_merkle_root_product, build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, MIN_PIECE_SIZE_BYTES, PieceGeometry,
    PieceGeometryConstructorParamsOverrides, PieceIndexConstructorParamsOverrides,
    build_addressable_extent, build_piece_geometry, build_piece_index,
};

use crate::declaration::RqbitTransportDeclarationError;
use crate::error::RqbitVerificationDefectKind;

use super::{
    PieceVerificationTarget, PieceVerifierError, RqbitVerifiedObjectRole, VerifyPieceDeps,
    VerifyPieceParams, VerifyPiecePayload, verify_transport_piece,
};

pub(super) struct CountingStubPort {
    pub(super) calls: Arc<AtomicUsize>,
    pub(super) response: HashingOutput,
}

impl IHashingPort for CountingStubPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.response.clone())
    }
}

pub(super) fn build_real_hashing_deps() -> Result<HashingCallDeps, Box<dyn std::error::Error>> {
    let ct_settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
        raw_settings: serde_json::json!({}),
    })?;
    let ct_decl = CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: Some(ct_settings),
    })?;
    let ct_member_decl = ct_decl.member_declaration().clone();
    let ct_port = CtMerkleHashingConcrete::new(CtMerkleHashingConcreteConstructorParams {
        settings: ct_settings,
        declaration: ct_decl,
    });

    let bao_settings = admit_blake3_bao_settings(
        &AdmitBlake3BaoSettingsDeps {},
        AdmitBlake3BaoSettingsParams {},
        serde_json::json!({}),
    )?
    .settings;
    let bao_member = construct_blake3_bao_hashing(
        &ConstructBlake3BaoHashingDeps {},
        ConstructBlake3BaoHashingParams {},
        ConstructBlake3BaoHashingPayload {
            settings: bao_settings,
        },
    )?
    .member;

    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: ct_member_decl,
            port: Arc::new(ct_port),
        },
    );
    members.insert(HashingIdentifier::Blake3Bao, bao_member);
    Ok(HashingCallDeps { members })
}

pub(super) fn commit_and_extract_slice(
    hashing_deps: &HashingCallDeps,
    role: RqbitVerifiedObjectRole,
    scheme_id: CommitmentSchemeId,
    object_bytes: &[u8],
    slice_start: u64,
    slice_byte_length: u32,
) -> Result<(MerkleRootProduct, MerkleVerifiedSliceProduct), Box<dyn std::error::Error>> {
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let identifier = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => HashingIdentifier::CtMerkle,
        CommitmentSchemeId::Blake3Bao1k => HashingIdentifier::Blake3Bao,
    };
    let (input_role, root_form) = match role {
        RqbitVerifiedObjectRole::Ciphertext => (
            HashingByteInputRole::EncryptedPayload,
            MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
        RqbitVerifiedObjectRole::Sidecar => (
            HashingByteInputRole::HeaderSidecar,
            MerkleRootForm::Sidecar {
                scheme_id,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
        ),
    };
    let max_payload_bytes = u32::try_from(object_bytes.len())?;
    let byte_input = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role,
            max_payload_bytes,
        },
        view: HashingByteInputView {
            input_role,
            payload_bytes: object_bytes.to_vec(),
        },
    })?;
    let commit_out = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: root_form,
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_input.clone(),
                verification_secret: None,
            }),
        },
    )?;
    let HashingOutput::CommitMerkle {
        root,
        outboard: Some(outboard),
    } = commit_out
    else {
        return Err("expected CommitMerkle output with outboard".into());
    };
    let slice_range =
        HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: slice_byte_length,
            },
            view: HashingSliceRangeView {
                slice_start,
                slice_byte_length,
            },
        })?;
    let extract_out = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier,
            plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                max_slice_bytes: slice_byte_length,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                object_bytes: byte_input,
                outboard,
                slice_range,
                verification_secret: None,
            }),
        },
    )?;
    let HashingOutput::ExtractVerifiedSlice { verified_slice } = extract_out else {
        return Err("expected ExtractVerifiedSlice output".into());
    };
    Ok((root, verified_slice))
}

pub(super) fn build_geometry_for_total(total_bytes: u128) -> PieceGeometry {
    build_piece_geometry(PieceGeometryConstructorParamsOverrides {
        piece_size: None,
        piece_group_size: None,
        addressable_extent: Some(build_addressable_extent(
            AddressableExtentConstructorParamsOverrides {
                counter_layout: None,
                total_bytes: Some(total_bytes),
            },
        )),
    })
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-VERIFY-FORM-ROLE-OR-SCHEME-ALIGNMENT-REFUSED
/// Contract: verify_transport_piece refuses non-Ciphertext/Sidecar forms and role or scheme disagreements with SchemeAlignmentBroken without invoking call_hashing.
/// Arrange: a counting stub port wired under HashingIdentifier::CtMerkle, plus PlaintextPublic root, ClaimSet root, PlaintextPublic slice, Ciphertext-vs-Sidecar role mismatch, and CtMerkle-vs-Blake3Bao scheme mismatch payloads.
/// Act: invoke verify_transport_piece for each misaligned payload.
/// Assert: every call returns SchemeAlignmentBroken with the target offending_piece_index and leaves stub call count at 0.
#[test]
fn verify_refuses_role_or_scheme_misalignment_before_hashing() {
    // Arrange
    let calls = Arc::new(AtomicUsize::new(0));
    let stub: Arc<dyn IHashingPort> = Arc::new(CountingStubPort {
        calls: Arc::clone(&calls),
        response: build_hashing_output(Default::default()),
    });
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: build_hashing_member_declaration(Default::default()),
            port: stub,
        },
    );
    let deps = VerifyPieceDeps {
        hashing_deps: HashingCallDeps { members },
    };
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let params = VerifyPieceParams {
        piece_geometry: build_geometry_for_total(u128::from(MIN_PIECE_SIZE_BYTES)),
        target: PieceVerificationTarget::IndexedPiece {
            piece_index: piece_zero,
        },
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let ct_cipher_root = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        view: None,
    });
    let ct_cipher_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        });
    let cases = [
        (
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            }),
            ct_cipher_slice.clone(),
        ),
        (
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::ClaimSet {
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            }),
            ct_cipher_slice.clone(),
        ),
        (
            ct_cipher_root.clone(),
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            ),
        ),
        (
            ct_cipher_root.clone(),
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            ),
        ),
        (
            ct_cipher_root,
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::Blake3Bao1k,
                        codec_kind: MerkleCodecKind::FieldFrame,
                    }),
                    view: None,
                },
            ),
        ),
    ];

    // Act & Assert
    for (expected_root, candidate_slice) in cases {
        let res = verify_transport_piece(
            &deps,
            params.clone(),
            VerifyPiecePayload {
                idempotency_key: key,
                expected_root,
                candidate_slice,
            },
        );
        assert_eq!(
            res,
            Err(PieceVerifierError::VerificationDefect {
                defect: RqbitVerificationDefectKind::SchemeAlignmentBroken,
                offending_piece_index: Some(0_u64),
            })
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-VERIFY-INNER-HASHING-DECLARATION-REFUSED
/// Contract: verify_transport_piece refuses a wired inner hashing-port member whose declaration fails RqbitInnerHashingSelection::fixed_v1().accepts_hashing_member, preserving RqbitTransportDeclarationError unchanged without invoking call_hashing.
/// Arrange: a CountingStubPort wired under HashingIdentifier::CtMerkle with a declaration omitting MerkleObjectRole::Sidecar.
/// Act: invoke verify_transport_piece with aligned Ciphertext/CtMerkle512_4kV1 inputs.
/// Assert: returns Err(PieceVerifierError::Declaration(HashingRoleMissing { missing_role: Sidecar })) and stub call count remains 0.
#[test]
fn verify_refuses_incompatible_inner_hashing_declaration() {
    // Arrange
    let calls = Arc::new(AtomicUsize::new(0));
    let bad_decl =
        build_hashing_member_declaration(HashingMemberDeclarationConstructorParamsOverrides {
            accepted_object_roles: Some(BTreeSet::from([MerkleObjectRole::Ciphertext])),
            ..Default::default()
        });
    let mut members = BTreeMap::new();
    members.insert(
        HashingIdentifier::CtMerkle,
        HashingCallMember {
            declaration: bad_decl,
            port: Arc::new(CountingStubPort {
                calls: Arc::clone(&calls),
                response: build_hashing_output(Default::default()),
            }),
        },
    );
    let deps = VerifyPieceDeps {
        hashing_deps: HashingCallDeps { members },
    };
    let params = VerifyPieceParams {
        piece_geometry: build_geometry_for_total(u128::from(MIN_PIECE_SIZE_BYTES)),
        target: PieceVerificationTarget::IndexedPiece {
            piece_index: build_piece_index(PieceIndexConstructorParamsOverrides::default()),
        },
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let payload = VerifyPiecePayload {
        idempotency_key: key,
        expected_root: build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        }),
        candidate_slice: build_merkle_verified_slice_product(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: Some(MerkleVerifiedSliceForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::FieldFrame,
                }),
                view: None,
            },
        ),
    };

    // Act
    let res = verify_transport_piece(&deps, params, payload);

    // Assert
    assert_eq!(
        res,
        Err(PieceVerifierError::Declaration(
            RqbitTransportDeclarationError::HashingRoleMissing {
                missing_role: MerkleObjectRole::Sidecar,
            }
        ))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// Covers: SW-01@v3, EC-02@v3, BRANCH-VERIFY-RECEIPT-DECODE-OR-ROOT-DISAGREEMENT-REFUSED
/// Contract: verify_transport_piece refuses malformed MerkleRootProduct receipts and root disagreements between expected_root and candidate_slice with OutboardHeaderDisagreement without invoking call_hashing.
/// Arrange: real hashing deps, a malformed Ciphertext MerkleRootProduct from arb_malformed_merkle_root_product, and a valid expected_root carrying different bytes than candidate_slice.
/// Act: invoke verify_transport_piece on both defective payloads.
/// Assert: both return Err(VerificationDefect { defect: OutboardHeaderDisagreement, offending_piece_index: Some(0) }).
#[test]
fn verify_refuses_malformed_receipt_or_root_disagreement() -> Result<(), Box<dyn std::error::Error>>
{
    // Arrange
    let hashing_deps = build_real_hashing_deps()?;
    let deps = VerifyPieceDeps { hashing_deps };
    let piece_zero = build_piece_index(PieceIndexConstructorParamsOverrides { index: Some(0) });
    let params = VerifyPieceParams {
        piece_geometry: build_geometry_for_total(u128::from(MIN_PIECE_SIZE_BYTES)),
        target: PieceVerificationTarget::IndexedPiece {
            piece_index: piece_zero,
        },
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let root_form = MerkleRootForm::Ciphertext {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let mut runner = TestRunner::deterministic();
    let malformed_root = arb_malformed_merkle_root_product(root_form)
        .new_tree(&mut runner)
        .map_err(|reason| format!("proptest tree error: {reason}"))?
        .current();
    let slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: None,
        });
    let other_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form,
        view: MerkleRootView::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            root: build_merkle_root(MerkleRootConstructorParamsOverrides {
                scheme_id: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                bytes: Some([0xEE_u8; MERKLE_ROOT_BYTE_LENGTH]),
            }),
        },
    })?;

    // Act
    let malformed_res = verify_transport_piece(
        &deps,
        params.clone(),
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: malformed_root,
            candidate_slice: slice.clone(),
        },
    );
    let mismatch_res = verify_transport_piece(
        &deps,
        params,
        VerifyPiecePayload {
            idempotency_key: key,
            expected_root: other_root,
            candidate_slice: slice,
        },
    );

    // Assert
    let expected = Err(PieceVerifierError::VerificationDefect {
        defect: RqbitVerificationDefectKind::OutboardHeaderDisagreement,
        offending_piece_index: Some(0_u64),
    });
    assert_eq!(malformed_res, expected);
    assert_eq!(mismatch_res, expected);
    Ok(())
}
