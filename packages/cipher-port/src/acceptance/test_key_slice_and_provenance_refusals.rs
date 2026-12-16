//! Unit tests for `accept_cipher_forms` piece-group key slot, secret/single-use wrapper, input-slice, and cross-slot DAG provenance refusals (`IC-05`, `CR-01`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    AES_256_KEY_BYTES, CipherCrossSlotRelation, CipherIdentifier, CipherInputSlot,
    CipherKeyCustodyMode, CipherKeySlotFormDescriptor,
    CipherMemberDeclarationConstructorParamsOverrides, CipherOperation, CipherPlanParamsOverrides,
    CipherSliceFormDescriptor, CipherSlicePayloadKind, build_cipher_member_declaration,
    build_cipher_plan_params,
};

use super::{
    AcceptCipherFormsDeps, AcceptCipherFormsDepsOverrides, AcceptCipherFormsParams,
    AcceptCipherFormsParamsOverrides, AcceptCipherFormsPayload, AcceptCipherFormsPayloadOverrides,
    AcceptCipherFormsReturn, CipherCompositionRefusal, CipherDagProvenanceOverrides,
    CipherProvenanceIdOverrides, accept_cipher_forms, build_accept_cipher_forms_deps,
    build_accept_cipher_forms_params, build_accept_cipher_forms_payload,
    build_cipher_dag_provenance, build_cipher_provenance_id,
};

struct KeySliceProvenanceRefusalCase {
    name: &'static str,
    branch: &'static str,
    params: AcceptCipherFormsParams,
    payload: AcceptCipherFormsPayload,
    expected: CipherCompositionRefusal,
}

struct KeySliceProvenanceRefusalOutcome {
    name: &'static str,
    branch: &'static str,
    actual: AcceptCipherFormsReturn,
    expected: CipherCompositionRefusal,
}

fn run_key_slice_provenance_refusal_cases(
    deps: &AcceptCipherFormsDeps,
    cases: Vec<KeySliceProvenanceRefusalCase>,
) -> Vec<KeySliceProvenanceRefusalOutcome> {
    cases
        .into_iter()
        .map(|case| KeySliceProvenanceRefusalOutcome {
            name: case.name,
            branch: case.branch,
            actual: accept_cipher_forms(deps, case.params, case.payload),
            expected: case.expected,
        })
        .collect()
}

fn assert_key_slice_provenance_refusal_outcomes(outcomes: &[KeySliceProvenanceRefusalOutcome]) {
    for outcome in outcomes {
        assert_eq!(
            outcome.actual,
            Err(outcome.expected),
            "refusal case `{}` ({}) produced unexpected outcome",
            outcome.name,
            outcome.branch
        );
    }
}

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-KEY-SLOT-DESCRIPTOR-DISAGREEMENT, BRANCH-ACCEPT-KEY-COUNTER-LAYOUT-CONFLICT, BRANCH-ACCEPT-KEY-CUSTODY-CONFLICT, BRANCH-ACCEPT-KEY-SLOT-FORM-UNACCEPTED, BRANCH-ACCEPT-KEY-SECRET-FORM-MISMATCH, BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-KEY-WRAPPER, BRANCH-ACCEPT-KEY-SINGLE-USE-FORM-MISMATCH
/// Contract: `accept_cipher_forms` refuses `key_slot_form`/`piece_group_key_form` disagreements, key counter-layout and custody conflicts, member-excluded key-slot forms, non-`PieceGroupKey` or wrong-width secret wrappers, unexpected single-use key wrappers under `MultiUseInMemory`, and mis-scoped single-use key wrappers under `SingleUseMoveOnly`.
/// Arrange: table of 8 cases covering every piece-group key slot and wrapper refusal condition.
/// Act: invoke `accept_cipher_forms` once per row.
/// Assert: each row returns `Err` matching its exact `CipherCompositionRefusal` variant.
#[test]
fn accept_cipher_forms_refuses_key_slot_and_key_wrapper_conflicts() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let expected_key_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    let custody_protected_secret = SecretFormDescriptor::WrappingKey {
        declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
    };
    let wrong_width_key_secret = SecretFormDescriptor::PieceGroupKey {
        declared_byte_length: AES_256_KEY_BYTES,
    };
    let expected_key_su = SingleUseFormDescriptor::Unscoped {
        secret_form: expected_key_secret,
    };
    let asset_scoped_key_su = SingleUseFormDescriptor::AssetScoped {
        secret_form: expected_key_secret,
    };

    let cases = vec![
        KeySliceProvenanceRefusalCase {
            name: "key_slot_64_disagrees_with_96_32_piece_group_key_form",
            branch: "BRANCH-ACCEPT-KEY-SLOT-DESCRIPTOR-DISAGREEMENT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                key_slot_form: Some(CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour),
                piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::KeySlotDescriptorDisagreement {
                slot: CipherInputSlot::PieceGroupKey,
                key_slot_form: CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                piece_group_key_form: PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "key_96_32_pair_conflicts_with_64_64_plan_layout",
            branch: "BRANCH-ACCEPT-KEY-COUNTER-LAYOUT-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                key_slot_form: Some(CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo),
                piece_group_key_form: Some(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::SlotCounterLayoutConflict {
                slot: CipherInputSlot::PieceGroupKey,
                relation: CipherCrossSlotRelation::UniformCounterLayout,
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "single_use_key_slot_conflicts_with_multi_use_key_plan",
            branch: "BRANCH-ACCEPT-KEY-CUSTODY-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::KeyCustodyConflict {
                slot: CipherInputSlot::PieceGroupKey,
                relation: CipherCrossSlotRelation::KeyCustodyMatchesPlan,
                expected_custody: CipherKeyCustodyMode::MultiUseInMemory,
                actual_custody: CipherKeyCustodyMode::SingleUseMoveOnly,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "member_excluding_single_use_key_slot_refuses_single_use_form",
            branch: "BRANCH-ACCEPT-KEY-SLOT-FORM-UNACCEPTED",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                declaration: Some(build_cipher_member_declaration(
                    CipherMemberDeclarationConstructorParamsOverrides {
                        accepted_key_slot_forms: Some(BTreeSet::from([
                            CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                        ])),
                        ..CipherMemberDeclarationConstructorParamsOverrides::default()
                    },
                )),
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::UnacceptedKeySlotForm {
                member: CipherIdentifier::Aes256Ctr,
                slot: CipherInputSlot::PieceGroupKey,
                actual_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "custody_protected_wrapping_key_secret_form_refused",
            branch: "BRANCH-ACCEPT-KEY-SECRET-FORM-MISMATCH",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                declared_key_secret_form: Some(Some(custody_protected_secret)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::KeySecretWrapperFormMismatch {
                slot: CipherInputSlot::PieceGroupKey,
                expected_secret_form: expected_key_secret,
                actual_secret_form: custody_protected_secret,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "unencoded_32_byte_piece_group_key_secret_form_refused",
            branch: "BRANCH-ACCEPT-KEY-SECRET-FORM-MISMATCH",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                declared_key_secret_form: Some(Some(wrong_width_key_secret)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::KeySecretWrapperFormMismatch {
                slot: CipherInputSlot::PieceGroupKey,
                expected_secret_form: expected_key_secret,
                actual_secret_form: wrong_width_key_secret,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "multi_use_key_plan_refuses_declared_single_use_key_wrapper",
            branch: "BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-KEY-WRAPPER",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                declared_key_single_use_form: Some(Some(expected_key_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::UnexpectedSingleUseKeyWrapper {
                slot: CipherInputSlot::PieceGroupKey,
                custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
                actual_single_use_form: expected_key_su,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "single_use_key_plan_refuses_asset_scoped_single_use_wrapper",
            branch: "BRANCH-ACCEPT-KEY-SINGLE-USE-FORM-MISMATCH",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
                declared_key_single_use_form: Some(Some(asset_scoped_key_su)),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::KeySingleUseWrapperFormMismatch {
                slot: CipherInputSlot::PieceGroupKey,
                expected_single_use_form: expected_key_su,
                actual_single_use_form: asset_scoped_key_su,
            },
        },
    ];

    // Act
    let outcomes = run_key_slice_provenance_refusal_cases(&deps, cases);

    // Assert
    assert_key_slice_provenance_refusal_outcomes(&outcomes);
} // accept_cipher_forms_refuses_key_slot_and_key_wrapper_conflicts

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-SLICE-COUNTER-LAYOUT-CONFLICT, BRANCH-ACCEPT-SLICE-PAYLOAD-KIND-CONFLICT, BRANCH-ACCEPT-DEPLOYMENT-PROVENANCE-CONFLICT, BRANCH-ACCEPT-GROUP-INDEX-PROVENANCE-CONFLICT, BRANCH-ACCEPT-GEOMETRY-WINDOW-PROVENANCE-CONFLICT
/// Contract: `accept_cipher_forms` refuses `InputSlice` counter-layout and operation payload-kind conflicts and refuses cross-slot `DeploymentId`, `GroupIndex`, and `PieceGeometry` window provenance mismatches during DAG fold validation.
/// Arrange: table of 7 cases covering `InputSlice` `96/32` layout, `Ciphertext` on `Encrypt`, `Plaintext` on `Decrypt`, `iv != key` and `key != slice` deployment lineage conflicts, `key != slice` group-index lineage conflicts, and `slice_window != piece_geometry` lineage conflicts.
/// Act: invoke `accept_cipher_forms` once per row.
/// Assert: each row returns `Err` matching its exact `CipherCompositionRefusal` variant.
#[test]
fn accept_cipher_forms_refuses_input_slice_and_cross_slot_dag_provenance_conflicts() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let default_geometry = PieceGeometryForm::FieldFrame {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::SixtyFour,
    };
    let p1 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(1) });
    let p2 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(2) });
    let p3 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(3) });
    let p99 = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(99) });

    let cases = vec![
        KeySliceProvenanceRefusalCase {
            name: "slice_96_32_conflicts_with_64_64_plan_layout",
            branch: "BRANCH-ACCEPT-SLICE-COUNTER-LAYOUT-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                input_slice_form: Some(CipherSliceFormDescriptor::PlaintextNinetySixIvThirtyTwo),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::SlotCounterLayoutConflict {
                slot: CipherInputSlot::InputSlice,
                relation: CipherCrossSlotRelation::UniformCounterLayout,
                expected_layout: CounterLayout::SixtyFourIvSixtyFour,
                actual_layout: CounterLayout::NinetySixIvThirtyTwo,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "encrypt_refuses_ciphertext_input_slice",
            branch: "BRANCH-ACCEPT-SLICE-PAYLOAD-KIND-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                input_slice_form: Some(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::InputSlicePayloadKindConflict {
                operation: CipherOperation::Encrypt,
                slot: CipherInputSlot::InputSlice,
                relation: CipherCrossSlotRelation::InputSliceKindMatchesOperation,
                expected_kind: CipherSlicePayloadKind::Plaintext,
                actual_kind: CipherSlicePayloadKind::Ciphertext,
                actual_form: CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "decrypt_refuses_plaintext_input_slice",
            branch: "BRANCH-ACCEPT-SLICE-PAYLOAD-KIND-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
                plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
                    operation: Some(CipherOperation::Decrypt),
                    ..CipherPlanParamsOverrides::default()
                })),
                ..AcceptCipherFormsParamsOverrides::default()
            }),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                input_slice_form: Some(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::InputSlicePayloadKindConflict {
                operation: CipherOperation::Decrypt,
                slot: CipherInputSlot::InputSlice,
                relation: CipherCrossSlotRelation::InputSliceKindMatchesOperation,
                expected_kind: CipherSlicePayloadKind::Ciphertext,
                actual_kind: CipherSlicePayloadKind::Plaintext,
                actual_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "iv_deployment_source_differs_from_key_deployment_source",
            branch: "BRANCH-ACCEPT-DEPLOYMENT-PROVENANCE-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                dag_provenance: Some(Some(build_cipher_dag_provenance(
                    CipherDagProvenanceOverrides {
                        iv_deployment_source: Some(p99),
                        ..CipherDagProvenanceOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::DeploymentProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingDeploymentIdentity,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                iv_source: p99,
                key_source: p1,
                slice_source: p1,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "slice_deployment_source_differs_from_key_deployment_source",
            branch: "BRANCH-ACCEPT-DEPLOYMENT-PROVENANCE-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                dag_provenance: Some(Some(build_cipher_dag_provenance(
                    CipherDagProvenanceOverrides {
                        slice_deployment_source: Some(p99),
                        ..CipherDagProvenanceOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::DeploymentProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingDeploymentIdentity,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                iv_source: p1,
                key_source: p1,
                slice_source: p99,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "key_group_index_source_differs_from_slice_group_index_source",
            branch: "BRANCH-ACCEPT-GROUP-INDEX-PROVENANCE-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                dag_provenance: Some(Some(build_cipher_dag_provenance(
                    CipherDagProvenanceOverrides {
                        group_index_form: Some(GroupIndexForm::EvmAbi),
                        slice_group_index_source: Some(p99),
                        ..CipherDagProvenanceOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::GroupIndexProvenanceConflict {
                relation: CipherCrossSlotRelation::MatchingPieceGroupIndex,
                group_index_form: GroupIndexForm::EvmAbi,
                key_group_source: p2,
                slice_group_source: p99,
            },
        },
        KeySliceProvenanceRefusalCase {
            name: "slice_geometry_window_source_differs_from_piece_geometry_source",
            branch: "BRANCH-ACCEPT-GEOMETRY-WINDOW-PROVENANCE-CONFLICT",
            params: build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
            payload: build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
                dag_provenance: Some(Some(build_cipher_dag_provenance(
                    CipherDagProvenanceOverrides {
                        slice_geometry_window_source: Some(p99),
                        ..CipherDagProvenanceOverrides::default()
                    },
                ))),
                ..AcceptCipherFormsPayloadOverrides::default()
            }),
            expected: CipherCompositionRefusal::GeometryWindowProvenanceConflict {
                relation: CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds,
                piece_geometry_form: default_geometry,
                geometry_slot_source: p3,
                slice_window_source: p99,
            },
        },
    ];

    // Act
    let outcomes = run_key_slice_provenance_refusal_cases(&deps, cases);

    // Assert
    assert_key_slice_provenance_refusal_outcomes(&outcomes);
} // accept_cipher_forms_refuses_input_slice_and_cross_slot_dag_provenance_conflicts
