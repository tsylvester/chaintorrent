//! Conformance runner unit tests proving [`super::run_c12_mp_kem_conformance`] passes across verified `E93`, `E94`,
//! and `Alternative D` descriptors (`BRANCH-CONFORMANCE-SUCCESS`) and halts on law violations
//! (`BRANCH-CONFORMANCE-VIOLATION`).

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::capsule_and_key_forms::C12_MP_ENCAPSULATED_KEY_BYTES;

use crate::discrete_gaussian::{
    DiscreteGaussianEngineConstructorParamsOverrides, build_discrete_gaussian_engine,
};
use crate::mp12_trapdoor::{
    Mp12TrapdoorEngineConstructorParamsOverrides, build_mp12_trapdoor_engine,
};
use crate::ntt_ring::{LatticeRingEngineConstructorParamsOverrides, build_lattice_ring_engine};

use super::{
    C12MpEncapsulatedKeyConstructorParamsOverrides, C12MpKemConformanceCheck,
    C12MpKemConformanceDepsOverrides, C12MpKemConformanceError, C12MpKemConformanceParamsOverrides,
    C12MpKemConformancePayloadOverrides, C12MpKemEngineConstructorParamsOverrides,
    CheckCapsuleParams, CheckCapsulePayload, CheckCapsuleReturn, CheckCredentialParams,
    CheckCredentialPayload, CheckCredentialReturn, DecapsulateC12MpParams, DecapsulateC12MpPayload,
    DecapsulateC12MpReturn, DecapsulateC12MpSuccessReturn, EncapsulateC12MpParams,
    EncapsulateC12MpPayload, EncapsulateC12MpReturn, IC12MpKemCapability,
    InspectSingleUseCredentialERestParams, InspectSingleUseCredentialERestPayload,
    InspectSingleUseCredentialERestReturn, InspectSingleUseIssuanceSecretParams,
    InspectSingleUseIssuanceSecretPayload, InspectSingleUseIssuanceSecretReturn,
    IssueCredentialParams, IssueCredentialPayload, IssueCredentialReturn, PackCapsuleParams,
    PackCapsulePayload, PackCapsuleReturn, PackCredentialERestParams, PackCredentialERestPayload,
    PackCredentialERestReturn, PackIssuanceSecretParams, PackIssuanceSecretPayload,
    PackIssuanceSecretReturn, PackMintWitnessParams, PackMintWitnessPayload, PackMintWitnessReturn,
    PackPublicParametersParams, PackPublicParametersPayload, PackPublicParametersReturn,
    PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
    PackSingleUseCredentialERestReturn, PackSingleUseIssuanceSecretParams,
    PackSingleUseIssuanceSecretPayload, PackSingleUseIssuanceSecretReturn,
    PackTransferWitnessParams, PackTransferWitnessPayload, PackTransferWitnessReturn,
    ReconstructAHeadParams, ReconstructAHeadPayload, ReconstructAHeadReturn,
    ReissueCredentialParams, ReissueCredentialPayload, ReissueCredentialReturn,
    ReissueSingleUseCredentialParams, ReissueSingleUseCredentialPayload,
    ReissueSingleUseCredentialReturn, SetupC12MpParams, SetupC12MpPayload, SetupC12MpReturn,
    UnpackCapsuleParams, UnpackCapsulePayload, UnpackCapsuleReturn, UnpackCredentialERestParams,
    UnpackCredentialERestPayload, UnpackCredentialERestReturn, UnpackIssuanceSecretParams,
    UnpackIssuanceSecretPayload, UnpackIssuanceSecretReturn, UnpackMintWitnessParams,
    UnpackMintWitnessPayload, UnpackMintWitnessReturn, UnpackPublicParametersParams,
    UnpackPublicParametersPayload, UnpackPublicParametersReturn, UnpackTransferWitnessParams,
    UnpackTransferWitnessPayload, UnpackTransferWitnessReturn, build_c12_mp_encapsulated_key,
    build_c12_mp_kem_conformance_deps, build_c12_mp_kem_conformance_params,
    build_c12_mp_kem_conformance_payload, build_c12_mp_kem_engine, run_c12_mp_kem_conformance,
};

struct FaultyDecapsulateKemCapability<C> {
    inner: C,
}

impl<C: IC12MpKemCapability> IC12MpKemCapability for FaultyDecapsulateKemCapability<C> {
    fn setup(&self, params: SetupC12MpParams, payload: SetupC12MpPayload<'_>) -> SetupC12MpReturn {
        self.inner.setup(params, payload)
    }
    fn reconstruct_a_head(
        &self,
        params: ReconstructAHeadParams,
        payload: ReconstructAHeadPayload<'_>,
    ) -> ReconstructAHeadReturn {
        self.inner.reconstruct_a_head(params, payload)
    }
    fn check_credential(
        &self,
        params: CheckCredentialParams,
        payload: CheckCredentialPayload<'_>,
    ) -> CheckCredentialReturn {
        self.inner.check_credential(params, payload)
    }
    fn issue(
        &self,
        params: IssueCredentialParams,
        payload: IssueCredentialPayload<'_>,
    ) -> IssueCredentialReturn {
        self.inner.issue(params, payload)
    }
    fn reissue(
        &self,
        params: ReissueCredentialParams,
        payload: ReissueCredentialPayload<'_>,
    ) -> ReissueCredentialReturn {
        self.inner.reissue(params, payload)
    }
    fn reissue_single_use_credential(
        &self,
        params: ReissueSingleUseCredentialParams,
        payload: ReissueSingleUseCredentialPayload<'_>,
    ) -> ReissueSingleUseCredentialReturn {
        self.inner.reissue_single_use_credential(params, payload)
    }
    fn encapsulate(
        &self,
        params: EncapsulateC12MpParams,
        payload: EncapsulateC12MpPayload<'_>,
    ) -> EncapsulateC12MpReturn {
        self.inner.encapsulate(params, payload)
    }
    fn check_capsule(
        &self,
        params: CheckCapsuleParams,
        payload: CheckCapsulePayload<'_>,
    ) -> CheckCapsuleReturn {
        self.inner.check_capsule(params, payload)
    }
    fn decapsulate(
        &self,
        _params: DecapsulateC12MpParams,
        payload: DecapsulateC12MpPayload<'_>,
    ) -> DecapsulateC12MpReturn {
        let wrong_key =
            build_c12_mp_encapsulated_key(C12MpEncapsulatedKeyConstructorParamsOverrides {
                descriptor: Some(payload.public_parameters.descriptor().clone()),
                key_material: Some(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
                            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
                        }),
                        secret_bytes: Some(vec![0xFE_u8; C12_MP_ENCAPSULATED_KEY_BYTES]),
                    },
                )),
            });
        Ok(DecapsulateC12MpSuccessReturn {
            encapsulated_key: wrong_key,
        })
    }
    fn pack_public_parameters(
        &self,
        params: PackPublicParametersParams,
        payload: PackPublicParametersPayload<'_>,
    ) -> PackPublicParametersReturn {
        self.inner.pack_public_parameters(params, payload)
    }
    fn unpack_public_parameters(
        &self,
        params: UnpackPublicParametersParams,
        payload: UnpackPublicParametersPayload<'_>,
    ) -> UnpackPublicParametersReturn {
        self.inner.unpack_public_parameters(params, payload)
    }
    fn pack_capsule(
        &self,
        params: PackCapsuleParams,
        payload: PackCapsulePayload<'_>,
    ) -> PackCapsuleReturn {
        self.inner.pack_capsule(params, payload)
    }
    fn unpack_capsule(
        &self,
        params: UnpackCapsuleParams,
        payload: UnpackCapsulePayload<'_>,
    ) -> UnpackCapsuleReturn {
        self.inner.unpack_capsule(params, payload)
    }
    fn pack_issuance_secret(
        &self,
        params: PackIssuanceSecretParams,
        payload: PackIssuanceSecretPayload<'_>,
    ) -> PackIssuanceSecretReturn {
        self.inner.pack_issuance_secret(params, payload)
    }
    fn unpack_issuance_secret(
        &self,
        params: UnpackIssuanceSecretParams,
        payload: UnpackIssuanceSecretPayload<'_>,
    ) -> UnpackIssuanceSecretReturn {
        self.inner.unpack_issuance_secret(params, payload)
    }
    fn pack_single_use_issuance_secret(
        &self,
        params: PackSingleUseIssuanceSecretParams,
        payload: PackSingleUseIssuanceSecretPayload<'_>,
    ) -> PackSingleUseIssuanceSecretReturn {
        self.inner.pack_single_use_issuance_secret(params, payload)
    }
    fn inspect_single_use_issuance_secret(
        &self,
        params: InspectSingleUseIssuanceSecretParams,
        payload: InspectSingleUseIssuanceSecretPayload<'_>,
    ) -> InspectSingleUseIssuanceSecretReturn {
        self.inner
            .inspect_single_use_issuance_secret(params, payload)
    }
    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        self.inner.pack_credential_e_rest(params, payload)
    }
    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        self.inner.unpack_credential_e_rest(params, payload)
    }
    fn pack_single_use_credential_e_rest(
        &self,
        params: PackSingleUseCredentialERestParams,
        payload: PackSingleUseCredentialERestPayload<'_>,
    ) -> PackSingleUseCredentialERestReturn {
        self.inner
            .pack_single_use_credential_e_rest(params, payload)
    }
    fn inspect_single_use_credential_e_rest(
        &self,
        params: InspectSingleUseCredentialERestParams,
        payload: InspectSingleUseCredentialERestPayload<'_>,
    ) -> InspectSingleUseCredentialERestReturn {
        self.inner
            .inspect_single_use_credential_e_rest(params, payload)
    }
    fn pack_mint_witness(
        &self,
        params: PackMintWitnessParams,
        payload: PackMintWitnessPayload<'_>,
    ) -> PackMintWitnessReturn {
        self.inner.pack_mint_witness(params, payload)
    }
    fn unpack_mint_witness(
        &self,
        params: UnpackMintWitnessParams,
        payload: UnpackMintWitnessPayload<'_>,
    ) -> UnpackMintWitnessReturn {
        self.inner.unpack_mint_witness(params, payload)
    }
    fn pack_transfer_witness(
        &self,
        params: PackTransferWitnessParams,
        payload: PackTransferWitnessPayload<'_>,
    ) -> PackTransferWitnessReturn {
        self.inner.pack_transfer_witness(params, payload)
    }
    fn unpack_transfer_witness(
        &self,
        params: UnpackTransferWitnessParams,
        payload: UnpackTransferWitnessPayload<'_>,
    ) -> UnpackTransferWitnessReturn {
        self.inner.unpack_transfer_witness(params, payload)
    }
}

/// Covers: CD-08, CR-08, E93, E94, R09, BRANCH-CONFORMANCE-SUCCESS, BRANCH-CONFORMANCE-VIOLATION
/// Contract: run_c12_mp_kem_conformance verifies all 7 C12MpKemConformanceCheck laws across persisted regression cases and seeded E93/E94/Alternative-D descriptors on C12MpKemEngine and halts with LawViolated when a faulty double breaks FO cross-holder key agreement.
/// Arrange: real C12MpKemEngine and FaultyDecapsulateKemCapability double alongside built conformance deps, params (sample_count = 1), and payload (1 regression case + 3 descriptors).
/// Act: invoke run_c12_mp_kem_conformance against C12MpKemEngine and against FaultyDecapsulateKemCapability.
/// Assert: C12MpKemEngine returns Ok(cases_verified == 28) and FaultyDecapsulateKemCapability returns Err(LawViolated) naming FoCrossHolderSharedKeyAgreementAndTamperRejection at sample_index 0.
#[test]
fn conformance_runner_verifies_c12_mp_kem_engine_and_detects_fo_law_violation() {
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
    let faulty = FaultyDecapsulateKemCapability { inner: engine };
    let params = build_c12_mp_kem_conformance_params(C12MpKemConformanceParamsOverrides::default());
    let payload =
        build_c12_mp_kem_conformance_payload(C12MpKemConformancePayloadOverrides::default());
    let reg_desc = payload.regression_cases[0].descriptor.clone();

    // Act
    let ok_res = run_c12_mp_kem_conformance(
        &build_c12_mp_kem_conformance_deps(&engine, C12MpKemConformanceDepsOverrides::default()),
        params,
        payload.clone(),
    );
    let err_res = run_c12_mp_kem_conformance(
        &build_c12_mp_kem_conformance_deps(&faulty, C12MpKemConformanceDepsOverrides::default()),
        params,
        payload,
    );

    // Assert
    assert_eq!(
        ok_res,
        Ok(super::C12MpKemConformanceSuccessReturn { cases_verified: 28 })
    );
    assert_eq!(
        err_res,
        Err(C12MpKemConformanceError::LawViolated {
            check: C12MpKemConformanceCheck::FoCrossHolderSharedKeyAgreementAndTamperRejection,
            credential_form: reg_desc.credential_form(),
            hint_kind: reg_desc.hint_kind(),
            modulus: reg_desc.gadget_descriptor().ring().modulus(),
            module_rank: reg_desc.gadget_descriptor().module_rank(),
            sample_index: 0,
        })
    );
} // conformance_runner_verifies_c12_mp_kem_engine_and_detects_fo_law_violation
