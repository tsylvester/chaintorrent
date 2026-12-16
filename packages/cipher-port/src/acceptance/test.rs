//! Unit tests for `accept_cipher_forms` success paths (`IC-05`, `CR-01`).

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::capsule_and_key_forms::PIECE_GROUP_KEY_ENCODED_BYTES;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier,
    SuitePayloadCipherIdentifier,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::piece_geometry::{
    AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, AES_CTR_64_64_MAX_BLOCKS, CounterLayout, ExtentWireWidth,
    GroupIndexForm, PieceGeometryForm,
};

use crate::declaration::{
    AES_256_KEY_BYTES, AES_CTR_64_64_MAX_COUNTER_VALUE, CIPHER_BLOCK_BYTES,
    CIPHER_IV_64_ENCODED_BYTES, CipherInheritedProperty, CipherInputSlot, CipherIvCustodyMode,
    CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeyCustodyMode,
    CipherKeySlotFormDescriptor, CipherOperation, CipherOutputInheritanceRule, CipherOutputSlot,
    CipherPlanParamsOverrides, CipherSliceFormDescriptor, MAX_CIPHER_SLICE_BYTES,
    build_cipher_plan_params,
};

use super::{
    AcceptCipherFormsDepsOverrides, AcceptCipherFormsFn, AcceptCipherFormsParamsOverrides,
    AcceptCipherFormsPayloadOverrides, CipherAcceptedOutputFormsOverrides,
    CipherCommittedIvProvenanceOverrides, CipherDagProvenanceOverrides,
    CipherOutputSliceProvenanceOverrides, CipherProvenanceIdOverrides,
    CipherSuiteExpectationsOverrides, accept_cipher_forms, build_accept_cipher_forms_deps,
    build_accept_cipher_forms_params, build_accept_cipher_forms_payload,
    build_cipher_accepted_output_forms, build_cipher_committed_iv_provenance,
    build_cipher_dag_provenance, build_cipher_output_slice_provenance, build_cipher_provenance_id,
    build_cipher_suite_expectations, mock_accept_cipher_forms,
};

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-MULTI-USE-IV-MULTI-USE-KEY-SUCCESS
/// Contract: `accept_cipher_forms` admits `MultiUseDeployment` IV custody with `MultiUseInMemory` key custody across `Encrypt` (in DAG fold with `Some` suite expectations and provenance) and `Decrypt` (on receipt with `None` suite expectations, `None` secret wrapper descriptor, and `None` provenance), projecting `64/64` `2^68`-byte bounds and `OutputSlice` inheritance rules.
/// Arrange: default `Encrypt` `MultiUseDeployment` `MultiUseInMemory` fold inputs, plus `Decrypt` `MultiUseDeployment` `MultiUseInMemory` receipt inputs (`EvmAbi` `TwoFiftySix` geometry, `CiphertextSixtyFourIvSixtyFour` input slice, `None` suite/provenance/wrapper forms).
/// Act: invoke `accept_cipher_forms` on both `Encrypt` fold inputs and `Decrypt` receipt inputs.
/// Assert: `Encrypt` returns the exact default `CipherAcceptedOutputForms` with `CiphertextSixtyFourIvSixtyFour` output and `Some(emitted_output_provenance)`; `Decrypt` returns `PlaintextSixtyFourIvSixtyFour` output, `consumes_single_use_initialization_vector == false`, `consumes_single_use_piece_group_key == false`, `emitted_committed_iv_form == None`, and `emitted_output_provenance == None`.
#[test]
fn accept_cipher_forms_admits_multi_use_iv_and_multi_use_key_across_fold_and_receipt() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let encrypt_params =
        build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default());
    let encrypt_payload =
        build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default());
    let expected_encrypt =
        build_cipher_accepted_output_forms(CipherAcceptedOutputFormsOverrides::default());

    let decrypt_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let decrypt_params = build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
        declaration: None,
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Decrypt),
            counter_layout: Some(CounterLayout::SixtyFourIvSixtyFour),
            iv_custody_mode: Some(CipherIvCustodyMode::MultiUseDeployment),
            key_custody_mode: Some(CipherKeyCustodyMode::MultiUseInMemory),
        })),
        suite_expectations: Some(None),
    });
    let decrypt_payload = build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
        piece_geometry_form: Some(decrypt_geometry),
        declared_key_secret_form: Some(None),
        input_slice_form: Some(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        dag_provenance: Some(None),
        ..AcceptCipherFormsPayloadOverrides::default()
    });
    let expected_decrypt = build_cipher_accepted_output_forms(CipherAcceptedOutputFormsOverrides {
        operation: Some(CipherOperation::Decrypt),
        accepted_piece_geometry_form: Some(decrypt_geometry),
        accepted_input_slice_form: Some(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        emitted_output_slice_form: Some(CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour),
        emitted_output_provenance: Some(None),
        ..CipherAcceptedOutputFormsOverrides::default()
    });

    // Act
    let actual_encrypt = accept_cipher_forms(&deps, encrypt_params, encrypt_payload);
    let actual_decrypt = accept_cipher_forms(&deps, decrypt_params, decrypt_payload);

    // Assert
    assert_eq!(actual_encrypt, Ok(expected_encrypt));
    assert_eq!(actual_decrypt, Ok(expected_decrypt));
    assert_eq!(
        expected_encrypt.suite_payload_cipher,
        SuitePayloadCipherIdentifier::Aes256Ctr
    );
    assert_eq!(
        expected_encrypt.accepted_iv_byte_length,
        AES_CTR_64_IV_BYTES
    );
    assert_eq!(expected_encrypt.accepted_key_byte_length, AES_256_KEY_BYTES);
    assert_eq!(expected_encrypt.block_byte_length, CIPHER_BLOCK_BYTES);
    assert_eq!(expected_encrypt.max_blocks, AES_CTR_64_64_MAX_BLOCKS);
    assert_eq!(
        expected_encrypt.max_counter_value,
        AES_CTR_64_64_MAX_COUNTER_VALUE
    );
    assert_eq!(
        expected_encrypt.max_addressable_bytes,
        AES_CTR_64_64_MAX_ADDRESSABLE_BYTES
    );
    assert_eq!(
        expected_encrypt.max_slice_payload_bytes,
        MAX_CIPHER_SLICE_BYTES
    );
} // accept_cipher_forms_admits_multi_use_iv_and_multi_use_key_across_fold_and_receipt

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-MULTI-USE-IV-SINGLE-USE-KEY-SUCCESS
/// Contract: `accept_cipher_forms` admits `MultiUseDeployment` IV custody with `SingleUseMoveOnly` key custody across `Encrypt` (with explicit `Unscoped` `161`-byte `SingleUseFormDescriptor`) and `Decrypt` (on receipt with `declared_key_single_use_form == None`), setting `consumes_single_use_piece_group_key == true` and `accepted_key_single_use_form == Some(Unscoped { PieceGroupKey { 161 } })`.
/// Arrange: `SingleUseMoveOnly` plan parameters for `Encrypt` (fold) and `Decrypt` (receipt).
/// Act: invoke `accept_cipher_forms` on both invocations.
/// Assert: both return `Ok(CipherAcceptedOutputForms)` with `consumes_single_use_initialization_vector == false`, `emitted_committed_iv_form == None`, `consumes_single_use_piece_group_key == true`, and `accepted_key_single_use_form == Some(Unscoped { PieceGroupKey { 161 } })`.
#[test]
fn accept_cipher_forms_admits_multi_use_iv_and_single_use_key_across_fold_and_receipt() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let expected_key_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };
    let encrypt_params = build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Encrypt),
            key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
            ..CipherPlanParamsOverrides::default()
        })),
        ..AcceptCipherFormsParamsOverrides::default()
    });
    let encrypt_payload = build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
        key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
        declared_key_single_use_form: Some(Some(expected_key_su)),
        ..AcceptCipherFormsPayloadOverrides::default()
    });
    let decrypt_params = build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Decrypt),
            key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
            ..CipherPlanParamsOverrides::default()
        })),
        suite_expectations: Some(None),
        ..AcceptCipherFormsParamsOverrides::default()
    });
    let decrypt_payload = build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
        key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
        declared_key_secret_form: Some(None),
        declared_key_single_use_form: Some(None),
        input_slice_form: Some(CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour),
        dag_provenance: Some(None),
        ..AcceptCipherFormsPayloadOverrides::default()
    });

    // Act
    let encrypt_result = accept_cipher_forms(&deps, encrypt_params, encrypt_payload);
    let decrypt_result = accept_cipher_forms(&deps, decrypt_params, decrypt_payload);

    // Assert
    assert_eq!(
        encrypt_result,
        Ok(build_cipher_accepted_output_forms(
            CipherAcceptedOutputFormsOverrides {
                key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                accepted_key_slot_form: Some(
                    CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
                ),
                accepted_key_single_use_form: Some(Some(expected_key_su)),
                consumes_single_use_piece_group_key: Some(true),
                ..CipherAcceptedOutputFormsOverrides::default()
            }
        ))
    );
    assert_eq!(
        decrypt_result,
        Ok(build_cipher_accepted_output_forms(
            CipherAcceptedOutputFormsOverrides {
                operation: Some(CipherOperation::Decrypt),
                key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                accepted_key_slot_form: Some(
                    CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
                ),
                accepted_key_single_use_form: Some(Some(expected_key_su)),
                consumes_single_use_piece_group_key: Some(true),
                accepted_input_slice_form: Some(
                    CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour
                ),
                emitted_output_slice_form: Some(
                    CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour
                ),
                emitted_output_provenance: Some(None),
                ..CipherAcceptedOutputFormsOverrides::default()
            }
        ))
    );
} // accept_cipher_forms_admits_multi_use_iv_and_single_use_key_across_fold_and_receipt

/// Covers: IC-05, CR-01, BRANCH-ACCEPT-SINGLE-USE-IV-ENCRYPT-SUCCESS
/// Contract: `accept_cipher_forms` admits `CipherOperation::Encrypt` with `CipherIvCustodyMode::SingleUseAllocation` across both `MultiUseInMemory` and `SingleUseMoveOnly` key custodies, projecting `emitted_committed_iv_form`, `committed_iv_inheritance_rules`, and `emitted_committed_iv_provenance`, and `mock_accept_cipher_forms` satisfies `AcceptCipherFormsFn`.
/// Arrange: `Encrypt` + `SingleUseAllocation` inputs with `MultiUseInMemory` (`dag_provenance: Some` with custom lineage IDs) and with `SingleUseMoveOnly` (`dag_provenance: None`), plus `mock_accept_cipher_forms` bound to `AcceptCipherFormsFn`.
/// Act: invoke `accept_cipher_forms` on both single-use IV configurations and invoke `mock_accept_cipher_forms`.
/// Assert: both return `Ok(CipherAcceptedOutputForms)` with `consumes_single_use_initialization_vector == true`, `emitted_committed_iv_form == Some(SixtyFourBit)`, ordered 2-slot `committed_iv_inheritance_rules`, matching `emitted_committed_iv_provenance` (`Some` vs `None`), and `mock_accept_cipher_forms` returns the built default `Ok` record.
#[test]
fn accept_cipher_forms_admits_single_use_iv_allocation_on_encrypt_across_key_custodies() {
    // Arrange
    let deps = build_accept_cipher_forms_deps(AcceptCipherFormsDepsOverrides::default());
    let expected_iv_su = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
        declared_byte_length: CIPHER_IV_64_ENCODED_BYTES,
    };
    let expected_committed_rules = [
        CipherOutputInheritanceRule {
            output_slot: CipherOutputSlot::CommittedInitializationVector,
            property: CipherInheritedProperty::CounterLayout,
            source_input_slot: CipherInputSlot::InitializationVector,
        },
        CipherOutputInheritanceRule {
            output_slot: CipherOutputSlot::CommittedInitializationVector,
            property: CipherInheritedProperty::DeploymentIdentity,
            source_input_slot: CipherInputSlot::InitializationVector,
        },
    ];
    let deploy_src = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(41) });
    let group_src = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(42) });
    let geom_src = build_cipher_provenance_id(CipherProvenanceIdOverrides { raw_id: Some(43) });
    let provenance = build_cipher_dag_provenance(CipherDagProvenanceOverrides {
        deployment_id_form: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
        group_index_form: Some(GroupIndexForm::EvmAbi),
        piece_geometry_source: Some(geom_src),
        iv_deployment_source: Some(deploy_src),
        key_deployment_source: Some(deploy_src),
        slice_deployment_source: Some(deploy_src),
        key_group_index_source: Some(group_src),
        slice_group_index_source: Some(group_src),
        slice_geometry_window_source: Some(geom_src),
    });

    let multi_key_params = build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Encrypt),
            iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
            key_custody_mode: Some(CipherKeyCustodyMode::MultiUseInMemory),
            ..CipherPlanParamsOverrides::default()
        })),
        suite_expectations: Some(Some(build_cipher_suite_expectations(
            CipherSuiteExpectationsOverrides {
                geometry_codec: Some(SuiteCanonicalCodecIdentifier::EvmAbi),
                geometry_extent_width: Some(SuiteExtentWireWidthIdentifier::TwoFiftySix),
                ..CipherSuiteExpectationsOverrides::default()
            },
        ))),
        ..AcceptCipherFormsParamsOverrides::default()
    });
    let evm_geometry = PieceGeometryForm::EvmAbi {
        counter_layout: CounterLayout::SixtyFourIvSixtyFour,
        extent_width: ExtentWireWidth::TwoFiftySix,
    };
    let multi_key_payload = build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
        piece_geometry_form: Some(evm_geometry),
        iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
        declared_iv_single_use_form: Some(Some(expected_iv_su)),
        dag_provenance: Some(Some(provenance)),
        ..AcceptCipherFormsPayloadOverrides::default()
    });

    let expected_key_su = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
    };
    let single_key_params = build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides {
        plan_params: Some(build_cipher_plan_params(CipherPlanParamsOverrides {
            operation: Some(CipherOperation::Encrypt),
            iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
            key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
            ..CipherPlanParamsOverrides::default()
        })),
        suite_expectations: Some(None),
        ..AcceptCipherFormsParamsOverrides::default()
    });
    let single_key_payload = build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides {
        iv_slot_form: Some(CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
        declared_iv_single_use_form: Some(Some(expected_iv_su)),
        key_slot_form: Some(CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour),
        declared_key_single_use_form: Some(Some(expected_key_su)),
        dag_provenance: Some(None),
        ..AcceptCipherFormsPayloadOverrides::default()
    });
    let mock_fn: AcceptCipherFormsFn = mock_accept_cipher_forms;

    // Act
    let multi_key_result = accept_cipher_forms(&deps, multi_key_params, multi_key_payload);
    let single_key_result = accept_cipher_forms(&deps, single_key_params, single_key_payload);
    let mocked_result = mock_fn(
        &deps,
        build_accept_cipher_forms_params(AcceptCipherFormsParamsOverrides::default()),
        build_accept_cipher_forms_payload(AcceptCipherFormsPayloadOverrides::default()),
    );

    // Assert
    assert_eq!(
        multi_key_result,
        Ok(build_cipher_accepted_output_forms(
            CipherAcceptedOutputFormsOverrides {
                iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                accepted_piece_geometry_form: Some(evm_geometry),
                accepted_iv_slot_form: Some(
                    CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
                ),
                accepted_iv_single_use_form: Some(Some(expected_iv_su)),
                consumes_single_use_initialization_vector: Some(true),
                emitted_committed_iv_form: Some(Some(CipherIvFormDescriptor::SixtyFourBit)),
                committed_iv_inheritance_rules: Some(Some(expected_committed_rules)),
                emitted_output_provenance: Some(Some(build_cipher_output_slice_provenance(
                    CipherOutputSliceProvenanceOverrides {
                        group_index_form: Some(GroupIndexForm::EvmAbi),
                        deployment_source: Some(deploy_src),
                        group_index_source: Some(group_src),
                        geometry_window_source: Some(geom_src),
                        ..CipherOutputSliceProvenanceOverrides::default()
                    }
                ))),
                emitted_committed_iv_provenance: Some(Some(build_cipher_committed_iv_provenance(
                    CipherCommittedIvProvenanceOverrides {
                        deployment_source: Some(deploy_src),
                        ..CipherCommittedIvProvenanceOverrides::default()
                    }
                ))),
                ..CipherAcceptedOutputFormsOverrides::default()
            }
        ))
    );
    assert_eq!(
        single_key_result,
        Ok(build_cipher_accepted_output_forms(
            CipherAcceptedOutputFormsOverrides {
                iv_custody_mode: Some(CipherIvCustodyMode::SingleUseAllocation),
                key_custody_mode: Some(CipherKeyCustodyMode::SingleUseMoveOnly),
                accepted_iv_slot_form: Some(
                    CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
                ),
                accepted_iv_single_use_form: Some(Some(expected_iv_su)),
                consumes_single_use_initialization_vector: Some(true),
                accepted_key_slot_form: Some(
                    CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour
                ),
                accepted_key_single_use_form: Some(Some(expected_key_su)),
                consumes_single_use_piece_group_key: Some(true),
                emitted_committed_iv_form: Some(Some(CipherIvFormDescriptor::SixtyFourBit)),
                committed_iv_inheritance_rules: Some(Some(expected_committed_rules)),
                emitted_output_provenance: Some(None),
                emitted_committed_iv_provenance: Some(None),
                ..CipherAcceptedOutputFormsOverrides::default()
            }
        ))
    );
    assert_eq!(
        mocked_result,
        Ok(build_cipher_accepted_output_forms(
            CipherAcceptedOutputFormsOverrides::default()
        ))
    );
} // accept_cipher_forms_admits_single_use_iv_allocation_on_encrypt_across_key_custodies
