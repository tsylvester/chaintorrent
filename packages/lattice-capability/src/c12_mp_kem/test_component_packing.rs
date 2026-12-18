//! Unit tests for [`super::C12MpKemEngine`] canonical public, secret, and single-use boundary-component packing,
//! unpacking, and borrow inspection.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParams, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, SingleUseWrapperError,
    build_public_single_use_wrapper,
};
use protocol_products::capsule_and_key_forms::{
    MAX_C12_MP_CAPSULE_C_A_BYTES, MIN_C12_MP_CAPSULE_C_A_BYTES,
};
use protocol_products::credential_forms::{
    CredentialFormsError, MAX_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_MATRIX_A_BYTES,
};

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::mp12_trapdoor::{
    Mp12TrapdoorEngineConstructorParamsOverrides, Mp12TrapdoorError, build_mp12_trapdoor_engine,
};
use crate::ntt_ring::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

use super::{
    C12MpCapsuleConstructorParamsOverrides, C12MpComponentKind,
    C12MpKemEngineConstructorParamsOverrides, C12MpKemError, IC12MpKemCapability,
    InspectSingleUseCredentialERestParamsOverrides,
    InspectSingleUseCredentialERestPayloadOverrides, InspectSingleUseIssuanceSecretParamsOverrides,
    InspectSingleUseIssuanceSecretPayloadOverrides, PackCapsuleParamsOverrides,
    PackCapsulePayloadOverrides, PackCredentialERestParamsOverrides,
    PackCredentialERestPayloadOverrides, PackIssuanceSecretParamsOverrides,
    PackIssuanceSecretPayloadOverrides, PackMintWitnessParamsOverrides,
    PackMintWitnessPayloadOverrides, PackPublicParametersParamsOverrides,
    PackPublicParametersPayloadOverrides, PackSingleUseCredentialERestParamsOverrides,
    PackSingleUseCredentialERestPayloadOverrides, PackSingleUseIssuanceSecretParamsOverrides,
    PackSingleUseIssuanceSecretPayloadOverrides, PackTransferWitnessParamsOverrides,
    PackTransferWitnessPayloadOverrides, UnpackCapsuleParamsOverrides,
    UnpackCapsulePayloadOverrides, UnpackCredentialERestParamsOverrides,
    UnpackCredentialERestPayloadOverrides, UnpackIssuanceSecretParamsOverrides,
    UnpackIssuanceSecretPayloadOverrides, UnpackMintWitnessParamsOverrides,
    UnpackMintWitnessPayloadOverrides, UnpackPublicParametersParamsOverrides,
    UnpackPublicParametersPayloadOverrides, UnpackTransferWitnessParamsOverrides,
    UnpackTransferWitnessPayloadOverrides, build_c12_mp_capsule, build_c12_mp_credential,
    build_c12_mp_issuance_secret, build_c12_mp_kem_engine, build_c12_mp_mint_witness,
    build_c12_mp_public_parameters, build_c12_mp_transfer_witness,
    build_inspect_single_use_credential_e_rest_params,
    build_inspect_single_use_credential_e_rest_payload,
    build_inspect_single_use_issuance_secret_params,
    build_inspect_single_use_issuance_secret_payload, build_pack_capsule_params,
    build_pack_capsule_payload, build_pack_credential_e_rest_params,
    build_pack_credential_e_rest_payload, build_pack_issuance_secret_params,
    build_pack_issuance_secret_payload, build_pack_mint_witness_params,
    build_pack_mint_witness_payload, build_pack_public_parameters_params,
    build_pack_public_parameters_payload, build_pack_single_use_credential_e_rest_params,
    build_pack_single_use_credential_e_rest_payload, build_pack_single_use_issuance_secret_params,
    build_pack_single_use_issuance_secret_payload, build_pack_transfer_witness_params,
    build_pack_transfer_witness_payload, build_unpack_capsule_params, build_unpack_capsule_payload,
    build_unpack_credential_e_rest_params, build_unpack_credential_e_rest_payload,
    build_unpack_issuance_secret_params, build_unpack_issuance_secret_payload,
    build_unpack_mint_witness_params, build_unpack_mint_witness_payload,
    build_unpack_public_parameters_params, build_unpack_public_parameters_payload,
    build_unpack_transfer_witness_params, build_unpack_transfer_witness_payload,
};

/// Covers: CR-08, E93, E94, BRANCH-PACK-AND-UNPACK-PUBLIC-COMPONENTS-INVALID, BRANCH-PACK-AND-UNPACK-PUBLIC-COMPONENTS-VALID, BRANCH-PACK-UNPACK-AND-INSPECT-SECRET-COMPONENTS-INVALID, BRANCH-PACK-UNPACK-AND-INSPECT-SECRET-COMPONENTS-VALID
/// Contract: public, secret, and single-use boundary-component pack/unpack/inspect methods losslessly round-trip all C12-MP artifacts (leaving borrowed SingleUseWrappers unconsumed) and reject short/zero slices, corrupted headers, kernel-relation failures, and mismatched SecretMaterialKind or SingleUseFormDescriptor wrappers.
/// Arrange: valid built public parameters, capsule, issuance secret, credential, mint witness, and transfer witness plus short/zero/bad-magic public slices, corrupted hint bytes breaking A * z_pub == 0 (mod p), wrong-material SecretWrappers, and Public SingleUseWrappers.
/// Act: pack and unpack/inspect every component and evaluate all malformed public, secret, and single-use cases.
/// Assert: every valid component round-trips identically, borrowed SingleUseWrappers still commit cleanly afterward, and every malformed input returns its exact typed C12MpKemError without consuming SingleUseWrappers.
#[test]
fn boundary_component_packing_unpacking_and_single_use_inspection_round_trip_and_reject_malformed()
{
    // Arrange
    let ring = build_lattice_ring_engine(LatticeRingEngineConstructorParamsOverrides);
    let gaussian = build_discrete_gaussian_engine(DiscreteGaussianEngineConstructorParamsOverrides);
    let trapdoor = build_mp12_trapdoor_engine(
        ring,
        gaussian,
        Mp12TrapdoorEngineConstructorParamsOverrides::default(),
    );
    let engine = build_c12_mp_kem_engine(
        ring,
        gaussian,
        trapdoor,
        C12MpKemEngineConstructorParamsOverrides::default(),
    );
    let pp = build_c12_mp_public_parameters(
        super::C12MpPublicParametersConstructorParamsOverrides::default(),
    );
    let cap = build_c12_mp_capsule(C12MpCapsuleConstructorParamsOverrides::default());
    let iss = build_c12_mp_issuance_secret(
        super::C12MpIssuanceSecretConstructorParamsOverrides::default(),
    );
    let cred = build_c12_mp_credential(super::C12MpCredentialConstructorParamsOverrides::default());
    let mw =
        build_c12_mp_mint_witness(super::C12MpMintWitnessFromCredentialParamsOverrides::default());
    let tw = build_c12_mp_transfer_witness(
        super::C12MpTransferWitnessConstructorParamsOverrides::default(),
    );

    // Act
    let packed_pp = engine
        .pack_public_parameters(
            build_pack_public_parameters_params(PackPublicParametersParamsOverrides),
            build_pack_public_parameters_payload(&pp, PackPublicParametersPayloadOverrides),
        )
        .expect("pack_public_parameters valid")
        .packed;
    let unpacked_pp = engine
        .unpack_public_parameters(
            build_unpack_public_parameters_params(UnpackPublicParametersParamsOverrides::default()),
            build_unpack_public_parameters_payload(
                &packed_pp.matrix_a_bytes,
                &packed_pp.target_syndrome_u_bytes,
                &packed_pp.public_hint_z_pub_bytes,
                UnpackPublicParametersPayloadOverrides,
            ),
        )
        .expect("unpack_public_parameters valid")
        .public_parameters;

    let packed_cap = engine
        .pack_capsule(
            build_pack_capsule_params(PackCapsuleParamsOverrides),
            build_pack_capsule_payload(&cap, PackCapsulePayloadOverrides),
        )
        .expect("pack_capsule valid")
        .packed;
    let unpacked_cap = engine
        .unpack_capsule(
            build_unpack_capsule_params(UnpackCapsuleParamsOverrides::default()),
            build_unpack_capsule_payload(
                &packed_cap.c_a_bytes,
                &packed_cap.c_u_bytes,
                UnpackCapsulePayloadOverrides,
            ),
        )
        .expect("unpack_capsule valid")
        .capsule;

    let packed_iss = engine
        .pack_issuance_secret(
            build_pack_issuance_secret_params(PackIssuanceSecretParamsOverrides),
            build_pack_issuance_secret_payload(&iss, PackIssuanceSecretPayloadOverrides),
        )
        .expect("pack_issuance_secret valid")
        .secret_wrapper;
    let unpacked_iss = engine
        .unpack_issuance_secret(
            build_unpack_issuance_secret_params(UnpackIssuanceSecretParamsOverrides::default()),
            build_unpack_issuance_secret_payload(&packed_iss, UnpackIssuanceSecretPayloadOverrides),
        )
        .expect("unpack_issuance_secret valid")
        .issuance_secret;
    let su_iss = engine
        .pack_single_use_issuance_secret(
            build_pack_single_use_issuance_secret_params(
                PackSingleUseIssuanceSecretParamsOverrides,
            ),
            build_pack_single_use_issuance_secret_payload(
                &iss,
                PackSingleUseIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("pack_single_use_issuance_secret valid")
        .single_use_wrapper;
    let inspected_iss = engine
        .inspect_single_use_issuance_secret(
            build_inspect_single_use_issuance_secret_params(
                InspectSingleUseIssuanceSecretParamsOverrides::default(),
            ),
            build_inspect_single_use_issuance_secret_payload(
                &su_iss,
                InspectSingleUseIssuanceSecretPayloadOverrides,
            ),
        )
        .expect("inspect_single_use_issuance_secret valid")
        .issuance_secret;
    let su_iss_receipt = su_iss
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("borrowed su_iss remains unconsumed");

    let packed_cred = engine
        .pack_credential_e_rest(
            build_pack_credential_e_rest_params(PackCredentialERestParamsOverrides),
            build_pack_credential_e_rest_payload(&cred, PackCredentialERestPayloadOverrides),
        )
        .expect("pack_credential_e_rest valid")
        .secret_wrapper;
    let unpacked_cred = engine
        .unpack_credential_e_rest(
            build_unpack_credential_e_rest_params(UnpackCredentialERestParamsOverrides::default()),
            build_unpack_credential_e_rest_payload(
                &packed_cred,
                UnpackCredentialERestPayloadOverrides,
            ),
        )
        .expect("unpack_credential_e_rest valid")
        .credential;
    let su_cred = engine
        .pack_single_use_credential_e_rest(
            build_pack_single_use_credential_e_rest_params(
                PackSingleUseCredentialERestParamsOverrides,
            ),
            build_pack_single_use_credential_e_rest_payload(
                &cred,
                PackSingleUseCredentialERestPayloadOverrides,
            ),
        )
        .expect("pack_single_use_credential_e_rest valid")
        .single_use_wrapper;
    let inspected_cred = engine
        .inspect_single_use_credential_e_rest(
            build_inspect_single_use_credential_e_rest_params(
                InspectSingleUseCredentialERestParamsOverrides::default(),
            ),
            build_inspect_single_use_credential_e_rest_payload(
                &su_cred,
                InspectSingleUseCredentialERestPayloadOverrides,
            ),
        )
        .expect("inspect_single_use_credential_e_rest valid")
        .credential;
    let su_cred_receipt = su_cred
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::OutputEmission,
        })
        .expect("borrowed su_cred remains unconsumed");

    let packed_mw = engine
        .pack_mint_witness(
            build_pack_mint_witness_params(PackMintWitnessParamsOverrides),
            build_pack_mint_witness_payload(&mw, PackMintWitnessPayloadOverrides),
        )
        .expect("pack_mint_witness valid")
        .credential_e_rest;
    let unpacked_mw = engine
        .unpack_mint_witness(
            build_unpack_mint_witness_params(UnpackMintWitnessParamsOverrides::default()),
            build_unpack_mint_witness_payload(&packed_mw, UnpackMintWitnessPayloadOverrides),
        )
        .expect("unpack_mint_witness valid")
        .mint_witness;
    let packed_tw = engine
        .pack_transfer_witness(
            build_pack_transfer_witness_params(PackTransferWitnessParamsOverrides),
            build_pack_transfer_witness_payload(&tw, PackTransferWitnessPayloadOverrides),
        )
        .expect("pack_transfer_witness valid");
    let unpacked_tw = engine
        .unpack_transfer_witness(
            build_unpack_transfer_witness_params(UnpackTransferWitnessParamsOverrides::default()),
            build_unpack_transfer_witness_payload(
                &packed_tw.credential_e_rest,
                &packed_tw.coset_perturbation_r,
                UnpackTransferWitnessPayloadOverrides,
            ),
        )
        .expect("unpack_transfer_witness valid")
        .transfer_witness;

    let mut bad_magic_mat = packed_pp.matrix_a_bytes.clone();
    bad_magic_mat[0] ^= 0xFF;
    let mut bad_kernel_hint = packed_pp.public_hint_z_pub_bytes.clone();
    bad_kernel_hint[53] ^= 0x01;
    let err_short_mat = engine.unpack_public_parameters(
        build_unpack_public_parameters_params(UnpackPublicParametersParamsOverrides::default()),
        build_unpack_public_parameters_payload(
            &[1_u8; 32],
            &packed_pp.target_syndrome_u_bytes,
            &packed_pp.public_hint_z_pub_bytes,
            UnpackPublicParametersPayloadOverrides,
        ),
    );
    let err_zero_mat = engine.unpack_public_parameters(
        build_unpack_public_parameters_params(UnpackPublicParametersParamsOverrides::default()),
        build_unpack_public_parameters_payload(
            &vec![0_u8; packed_pp.matrix_a_bytes.len()],
            &packed_pp.target_syndrome_u_bytes,
            &packed_pp.public_hint_z_pub_bytes,
            UnpackPublicParametersPayloadOverrides,
        ),
    );
    let err_bad_magic = engine.unpack_public_parameters(
        build_unpack_public_parameters_params(UnpackPublicParametersParamsOverrides::default()),
        build_unpack_public_parameters_payload(
            &bad_magic_mat,
            &packed_pp.target_syndrome_u_bytes,
            &packed_pp.public_hint_z_pub_bytes,
            UnpackPublicParametersPayloadOverrides,
        ),
    );
    let err_bad_kernel = engine.unpack_public_parameters(
        build_unpack_public_parameters_params(UnpackPublicParametersParamsOverrides::default()),
        build_unpack_public_parameters_payload(
            &packed_pp.matrix_a_bytes,
            &packed_pp.target_syndrome_u_bytes,
            &bad_kernel_hint,
            UnpackPublicParametersPayloadOverrides,
        ),
    );
    let err_short_cap = engine.unpack_capsule(
        build_unpack_capsule_params(UnpackCapsuleParamsOverrides::default()),
        build_unpack_capsule_payload(
            &[1_u8; 32],
            &packed_cap.c_u_bytes,
            UnpackCapsulePayloadOverrides,
        ),
    );

    let wrong_mat_cred = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
        }),
        secret_bytes: Some(vec![0x33_u8; MIN_C12_MP_CREDENTIAL_E_REST_BYTES]),
    });
    let err_wrong_cred_kind = engine.unpack_credential_e_rest(
        build_unpack_credential_e_rest_params(UnpackCredentialERestParamsOverrides::default()),
        build_unpack_credential_e_rest_payload(
            &wrong_mat_cred,
            UnpackCredentialERestPayloadOverrides,
        ),
    );
    let err_wrong_mw_kind = engine.unpack_mint_witness(
        build_unpack_mint_witness_params(UnpackMintWitnessParamsOverrides::default()),
        build_unpack_mint_witness_payload(&packed_cred, UnpackMintWitnessPayloadOverrides),
    );
    let pub_su =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let pub_su_form = pub_su.form_descriptor();
    let expected_su_cred_form = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 14_720,
        },
    };
    let err_inspect_pub = engine.inspect_single_use_credential_e_rest(
        build_inspect_single_use_credential_e_rest_params(
            InspectSingleUseCredentialERestParamsOverrides::default(),
        ),
        build_inspect_single_use_credential_e_rest_payload(
            &pub_su,
            InspectSingleUseCredentialERestPayloadOverrides,
        ),
    );
    let pub_su_receipt = pub_su
        .commit(SingleUseCommitParams {
            mode: SingleUseCommitMode::DurableStoreCustody,
        })
        .expect("refused inspect leaves pub_su unconsumed");

    // Assert
    assert_eq!(unpacked_pp, pp);
    assert_eq!(unpacked_cap, cap);
    assert_eq!(unpacked_iss, iss);
    assert_eq!(inspected_iss, iss);
    assert_eq!(unpacked_cred, cred);
    assert_eq!(inspected_cred, cred);
    assert_eq!(unpacked_mw, mw);
    assert_eq!(unpacked_tw, tw);
    assert_eq!(
        su_iss_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        su_cred_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    assert_eq!(
        pub_su_receipt.commit_mode,
        SingleUseCommitMode::DurableStoreCustody
    );
    assert_eq!(
        err_short_mat,
        Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component: C12MpComponentKind::MatrixA,
            min_bytes: MIN_C12_MP_MATRIX_A_BYTES,
            max_bytes: MAX_C12_MP_MATRIX_A_BYTES,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        err_zero_mat,
        Err(C12MpKemError::ZeroComponentMaterial {
            component: C12MpComponentKind::MatrixA,
        })
    );
    assert_eq!(
        err_bad_magic,
        Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        })
    );
    assert_eq!(
        err_bad_kernel,
        Err(C12MpKemError::Mp12Trapdoor(
            Mp12TrapdoorError::HintKernelRelationInvalid { row_index: 0 }
        ))
    );
    assert_eq!(
        err_short_cap,
        Err(C12MpKemError::ComponentByteLengthOutOfBounds {
            component: C12MpComponentKind::CapsuleCA,
            min_bytes: MIN_C12_MP_CAPSULE_C_A_BYTES,
            max_bytes: MAX_C12_MP_CAPSULE_C_A_BYTES,
            actual_bytes: 32,
        })
    );
    assert_eq!(
        err_wrong_cred_kind,
        Err(C12MpKemError::CredentialForms(
            CredentialFormsError::CredentialMaterialMismatch {
                expected_kind: SecretMaterialKind::DecryptedCredential,
                actual_kind: SecretMaterialKind::WrappingKey,
            }
        ))
    );
    assert_eq!(
        err_wrong_mw_kind,
        Err(C12MpKemError::CredentialForms(
            CredentialFormsError::ReissueWitnessMaterialMismatch {
                expected_kind: SecretMaterialKind::ProtocolWitness,
                actual_kind: SecretMaterialKind::DecryptedCredential,
            }
        ))
    );
    assert_eq!(
        err_inspect_pub,
        Err(C12MpKemError::SingleUseWrapper(
            SingleUseWrapperError::ReceiptFormMismatch {
                expected_form: expected_su_cred_form,
                actual_form: pub_su_form,
            }
        ))
    );
} // boundary_component_packing_unpacking_and_single_use_inspection_round_trip_and_reject_malformed
