//! Laws 4..7 (`CD-08` grant gating, `0`-byte `FO` cross-holder agreement & tamper rejection, pre-effect move
//! recovery, and boundary-component packing & redaction) for [`super::mock_conformance::run_c12_mp_kem_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper,
};
use protocol_products::credential_forms::IdentityScope;

use super::interface::{
    C12MpCredential, C12MpIssuanceSecret, C12MpKemError, C12MpMintWitness, C12MpPublicParameters,
    C12MpReissuePurpose, C12MpTransferWitness,
};
use super::interface_ops::{
    CheckCapsuleParams, CheckCapsulePayload, DecapsulateC12MpParams, DecapsulateC12MpPayload,
    EncapsulateC12MpParams, EncapsulateC12MpPayload, IC12MpKemCapability,
    InspectSingleUseCredentialERestParams, InspectSingleUseCredentialERestPayload,
    InspectSingleUseIssuanceSecretParams, InspectSingleUseIssuanceSecretPayload, PackCapsuleParams,
    PackCapsulePayload, PackCredentialERestParams, PackCredentialERestPayload,
    PackIssuanceSecretParams, PackIssuanceSecretPayload, PackMintWitnessParams,
    PackMintWitnessPayload, PackPublicParametersParams, PackPublicParametersPayload,
    PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
    PackSingleUseIssuanceSecretParams, PackSingleUseIssuanceSecretPayload,
    PackTransferWitnessParams, PackTransferWitnessPayload, ReissueSingleUseCredentialParams,
    ReissueSingleUseCredentialPayload, UnpackCapsuleParams, UnpackCapsulePayload,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackIssuanceSecretParams,
    UnpackIssuanceSecretPayload, UnpackMintWitnessParams, UnpackMintWitnessPayload,
    UnpackPublicParametersParams, UnpackPublicParametersPayload, UnpackTransferWitnessParams,
    UnpackTransferWitnessPayload,
};
use super::mock_conformance::{
    C12MpKemConformanceCheck, C12MpKemConformanceError, C12MpKemConformanceRegressionCase,
};
use super::mock_conformance_laws::{derive_coin_from_case, law_err, op_err, refusal_err};

pub(super) struct ConformanceCaseArtifacts<'a> {
    pub(super) public_parameters: &'a C12MpPublicParameters,
    pub(super) issuance_secret: &'a C12MpIssuanceSecret,
    pub(super) issued_credential: &'a C12MpCredential,
    pub(super) mint_witness: &'a C12MpMintWitness,
    pub(super) hop1_credential: &'a C12MpCredential,
    pub(super) hop2_credential: &'a C12MpCredential,
    pub(super) hop2_transfer_witness: &'a C12MpTransferWitness,
}

pub(super) fn verify_cd08_and_remaining_laws<C: IC12MpKemCapability>(
    capability: &C,
    case: &C12MpKemConformanceRegressionCase,
    sample_index: u64,
    art: &ConformanceCaseArtifacts<'_>,
) -> Result<(), C12MpKemConformanceError> {
    let descriptor = &case.descriptor;
    let scope = art.public_parameters.identity_scope();

    // Law 4: Cd08EntitlementGrantRefusalAndAssetAdmission
    let check4 = C12MpKemConformanceCheck::Cd08EntitlementGrantRefusalAndAssetAdmission;
    let su_cred = capability
        .pack_single_use_credential_e_rest(
            PackSingleUseCredentialERestParams,
            PackSingleUseCredentialERestPayload {
                credential: art.issued_credential,
            },
        )
        .map_err(|e| op_err(check4, descriptor, sample_index, e))?
        .single_use_wrapper;
    let grant_coin = derive_coin_from_case(&case.seed, b"grant", 4);
    let grant_res = capability.reissue_single_use_credential(
        ReissueSingleUseCredentialParams {
            identity_scope: scope,
            purpose: C12MpReissuePurpose::HolderAssistedGrant,
        },
        ReissueSingleUseCredentialPayload {
            public_parameters: art.public_parameters,
            single_use_credential: su_cred,
            reissue_coin: grant_coin,
            domain_tag: &case.domain_tag,
            transcript_context: &case.transcript_context,
        },
    );
    match scope {
        IdentityScope::Asset => {
            let ok_grant = grant_res
                .map_err(|e| op_err(check4, descriptor, sample_index, e.reason().clone()))?;
            if ok_grant.credential_commit_receipt.commit_mode
                != SingleUseCommitMode::HolderAssistedGrantEmission
                || ok_grant.coin_commit_receipt.commit_mode != SingleUseCommitMode::OutputEmission
            {
                return Err(law_err(check4, descriptor, sample_index));
            }
        }
        IdentityScope::Entitlement => match grant_res {
            Ok(_) => return Err(refusal_err(check4, descriptor, sample_index, None)),
            Err(rec_err) => {
                if *rec_err.reason()
                    != (C12MpKemError::HolderAssistedGrantRefusedForScope {
                        scope: IdentityScope::Entitlement,
                    })
                {
                    return Err(refusal_err(
                        check4,
                        descriptor,
                        sample_index,
                        Some(rec_err.reason().clone()),
                    ));
                }
                let recovered = rec_err.into_unconsumed();
                let fallback = capability
                    .reissue_single_use_credential(
                        ReissueSingleUseCredentialParams {
                            identity_scope: scope,
                            purpose: C12MpReissuePurpose::TransferOrResale,
                        },
                        ReissueSingleUseCredentialPayload {
                            public_parameters: art.public_parameters,
                            single_use_credential: recovered.single_use_credential,
                            reissue_coin: recovered.reissue_coin,
                            domain_tag: &case.domain_tag,
                            transcript_context: &case.transcript_context,
                        },
                    )
                    .map_err(|e| op_err(check4, descriptor, sample_index, e.reason().clone()))?;
                if fallback.credential_commit_receipt.commit_mode
                    != SingleUseCommitMode::OutputEmission
                {
                    return Err(law_err(check4, descriptor, sample_index));
                }
            }
        },
    }

    // Law 5: FoCrossHolderSharedKeyAgreementAndTamperRejection
    let check5 = C12MpKemConformanceCheck::FoCrossHolderSharedKeyAgreementAndTamperRejection;
    let encaps = capability
        .encapsulate(
            EncapsulateC12MpParams,
            EncapsulateC12MpPayload {
                public_parameters: art.public_parameters,
                encapsulation_coin: derive_coin_from_case(&case.seed, b"encaps", 5),
                domain_tag: &case.domain_tag,
                capsule_context: &case.capsule_context,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e.reason().clone()))?;
    let cap_checked = capability
        .check_capsule(
            CheckCapsuleParams,
            CheckCapsulePayload {
                public_parameters: art.public_parameters,
                credential: art.hop2_credential,
                capsule: &encaps.capsule,
                capsule_context: &case.capsule_context,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e))?;
    let dec0 = capability
        .decapsulate(
            DecapsulateC12MpParams,
            DecapsulateC12MpPayload {
                public_parameters: art.public_parameters,
                credential: art.issued_credential,
                capsule: &encaps.capsule,
                capsule_context: &case.capsule_context,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e))?;
    let dec1 = capability
        .decapsulate(
            DecapsulateC12MpParams,
            DecapsulateC12MpPayload {
                public_parameters: art.public_parameters,
                credential: art.hop1_credential,
                capsule: &encaps.capsule,
                capsule_context: &case.capsule_context,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e))?;
    let dec2 = capability
        .decapsulate(
            DecapsulateC12MpParams,
            DecapsulateC12MpPayload {
                public_parameters: art.public_parameters,
                credential: art.hop2_credential,
                capsule: &encaps.capsule,
                capsule_context: &case.capsule_context,
            },
        )
        .map_err(|e| op_err(check5, descriptor, sample_index, e))?;
    let expected_cap_bytes = encaps
        .capsule
        .c_a_bytes()
        .len()
        .saturating_add(encaps.capsule.c_u_bytes().len());
    if cap_checked.verified_capsule_bytes != expected_cap_bytes
        || dec0.encapsulated_key != encaps.encapsulated_key
        || dec1.encapsulated_key != encaps.encapsulated_key
        || dec2.encapsulated_key != encaps.encapsulated_key
    {
        return Err(law_err(check5, descriptor, sample_index));
    }
    let wrong_ctx_res = capability.decapsulate(
        DecapsulateC12MpParams,
        DecapsulateC12MpPayload {
            public_parameters: art.public_parameters,
            credential: art.issued_credential,
            capsule: &encaps.capsule,
            capsule_context: b"tampered-fo-capsule-context",
        },
    );
    if wrong_ctx_res != Err(C12MpKemError::FoCapsuleCheckFailed) {
        return Err(refusal_err(
            check5,
            descriptor,
            sample_index,
            wrong_ctx_res.err(),
        ));
    }

    // Law 6: SingleUsePreEffectMoveRecoveryAndCommit
    let check6 = C12MpKemConformanceCheck::SingleUsePreEffectMoveRecoveryAndCommit;
    let public_coin =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default());
    let pub_coin_refusal = capability.encapsulate(
        EncapsulateC12MpParams,
        EncapsulateC12MpPayload {
            public_parameters: art.public_parameters,
            encapsulation_coin: public_coin,
            domain_tag: &case.domain_tag,
            capsule_context: &case.capsule_context,
        },
    );
    match pub_coin_refusal {
        Ok(_) => return Err(refusal_err(check6, descriptor, sample_index, None)),
        Err(coin_err) => {
            let recovered_pub = coin_err.into_unconsumed_coin();
            if recovered_pub.form_descriptor().declared_byte_length() == 0 {
                return Err(law_err(check6, descriptor, sample_index));
            }
        }
    }

    // Law 7: BoundaryComponentPackingAndRedactionSafety
    let check7 = C12MpKemConformanceCheck::BoundaryComponentPackingAndRedactionSafety;
    let packed_pp = capability
        .pack_public_parameters(
            PackPublicParametersParams,
            PackPublicParametersPayload {
                public_parameters: art.public_parameters,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .packed;
    let unpacked_pp = capability
        .unpack_public_parameters(
            UnpackPublicParametersParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackPublicParametersPayload {
                matrix_a_bytes: &packed_pp.matrix_a_bytes,
                target_syndrome_u_bytes: &packed_pp.target_syndrome_u_bytes,
                public_hint_z_pub_bytes: &packed_pp.public_hint_z_pub_bytes,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .public_parameters;
    let packed_cap = capability
        .pack_capsule(
            PackCapsuleParams,
            PackCapsulePayload {
                capsule: &encaps.capsule,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .packed;
    let unpacked_cap = capability
        .unpack_capsule(
            UnpackCapsuleParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackCapsulePayload {
                c_a_bytes: &packed_cap.c_a_bytes,
                c_u_bytes: &packed_cap.c_u_bytes,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .capsule;
    let packed_iss = capability
        .pack_issuance_secret(
            PackIssuanceSecretParams,
            PackIssuanceSecretPayload {
                issuance_secret: art.issuance_secret,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .secret_wrapper;
    let unpacked_iss = capability
        .unpack_issuance_secret(
            UnpackIssuanceSecretParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackIssuanceSecretPayload {
                secret_wrapper: &packed_iss,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .issuance_secret;
    let su_iss = capability
        .pack_single_use_issuance_secret(
            PackSingleUseIssuanceSecretParams,
            PackSingleUseIssuanceSecretPayload {
                issuance_secret: art.issuance_secret,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .single_use_wrapper;
    let inspected_iss = capability
        .inspect_single_use_issuance_secret(
            InspectSingleUseIssuanceSecretParams {
                expected_descriptor: descriptor.clone(),
            },
            InspectSingleUseIssuanceSecretPayload {
                single_use_wrapper: &su_iss,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .issuance_secret;
    let packed_cred = capability
        .pack_credential_e_rest(
            PackCredentialERestParams,
            PackCredentialERestPayload {
                credential: art.issued_credential,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .secret_wrapper;
    let unpacked_cred = capability
        .unpack_credential_e_rest(
            UnpackCredentialERestParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackCredentialERestPayload {
                secret_wrapper: &packed_cred,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .credential;
    let su_cred_inspect = capability
        .pack_single_use_credential_e_rest(
            PackSingleUseCredentialERestParams,
            PackSingleUseCredentialERestPayload {
                credential: art.issued_credential,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .single_use_wrapper;
    let inspected_cred = capability
        .inspect_single_use_credential_e_rest(
            InspectSingleUseCredentialERestParams {
                expected_descriptor: descriptor.clone(),
            },
            InspectSingleUseCredentialERestPayload {
                single_use_wrapper: &su_cred_inspect,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .credential;
    let packed_mw = capability
        .pack_mint_witness(
            PackMintWitnessParams,
            PackMintWitnessPayload {
                mint_witness: art.mint_witness,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .credential_e_rest;
    let unpacked_mw = capability
        .unpack_mint_witness(
            UnpackMintWitnessParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackMintWitnessPayload {
                credential_e_rest: &packed_mw,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .mint_witness;
    let packed_tw = capability
        .pack_transfer_witness(
            PackTransferWitnessParams,
            PackTransferWitnessPayload {
                transfer_witness: art.hop2_transfer_witness,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?;
    let unpacked_tw = capability
        .unpack_transfer_witness(
            UnpackTransferWitnessParams {
                expected_descriptor: descriptor.clone(),
            },
            UnpackTransferWitnessPayload {
                credential_e_rest: &packed_tw.credential_e_rest,
                coset_perturbation_r: &packed_tw.coset_perturbation_r,
            },
        )
        .map_err(|e| op_err(check7, descriptor, sample_index, e))?
        .transfer_witness;

    let cred_dbg = format!("{:?}", art.issued_credential);
    let key_dbg = format!("{:?}", encaps.encapsulated_key);
    if &unpacked_pp != art.public_parameters
        || unpacked_cap != encaps.capsule
        || &unpacked_iss != art.issuance_secret
        || &inspected_iss != art.issuance_secret
        || &unpacked_cred != art.issued_credential
        || &inspected_cred != art.issued_credential
        || &unpacked_mw != art.mint_witness
        || &unpacked_tw != art.hop2_transfer_witness
        || cred_dbg.contains("coefficients")
        || key_dbg.contains("secret_bytes")
    {
        return Err(law_err(check7, descriptor, sample_index));
    }

    Ok(())
}
