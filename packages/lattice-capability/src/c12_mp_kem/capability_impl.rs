//! [`super::IC12MpKemCapability`] trait implementation delegating all `25` fixed 3-arity methods on
//! [`super::C12MpKemEngine`].

use crate::discrete_gaussian::IDiscreteGaussianCapability;
use crate::mp12_trapdoor::IMp12TrapdoorCapability;
use crate::ntt_ring::ILatticeRingCapability;

use super::interface_ops::{
    C12MpKemEngine, CheckCapsuleParams, CheckCapsulePayload, CheckCapsuleReturn,
    CheckCredentialParams, CheckCredentialPayload, CheckCredentialReturn, DecapsulateC12MpParams,
    DecapsulateC12MpPayload, DecapsulateC12MpReturn, EncapsulateC12MpParams,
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
    UnpackTransferWitnessPayload, UnpackTransferWitnessReturn,
};

impl<R, G, T> IC12MpKemCapability for C12MpKemEngine<R, G, T>
where
    R: ILatticeRingCapability,
    G: IDiscreteGaussianCapability,
    T: IMp12TrapdoorCapability,
{
    fn setup(&self, params: SetupC12MpParams, payload: SetupC12MpPayload<'_>) -> SetupC12MpReturn {
        self.setup_impl(params, payload)
    }

    fn reconstruct_a_head(
        &self,
        params: ReconstructAHeadParams,
        payload: ReconstructAHeadPayload<'_>,
    ) -> ReconstructAHeadReturn {
        self.reconstruct_a_head_impl(params, payload)
    }

    fn check_credential(
        &self,
        params: CheckCredentialParams,
        payload: CheckCredentialPayload<'_>,
    ) -> CheckCredentialReturn {
        self.check_credential_impl(params, payload)
    }

    fn issue(
        &self,
        params: IssueCredentialParams,
        payload: IssueCredentialPayload<'_>,
    ) -> IssueCredentialReturn {
        self.issue_impl(params, payload)
    }

    fn reissue(
        &self,
        params: ReissueCredentialParams,
        payload: ReissueCredentialPayload<'_>,
    ) -> ReissueCredentialReturn {
        self.reissue_impl(params, payload)
    }

    fn reissue_single_use_credential(
        &self,
        params: ReissueSingleUseCredentialParams,
        payload: ReissueSingleUseCredentialPayload<'_>,
    ) -> ReissueSingleUseCredentialReturn {
        self.reissue_single_use_credential_impl(params, payload)
    }

    fn encapsulate(
        &self,
        params: EncapsulateC12MpParams,
        payload: EncapsulateC12MpPayload<'_>,
    ) -> EncapsulateC12MpReturn {
        self.encapsulate_impl(params, payload)
    }

    fn check_capsule(
        &self,
        params: CheckCapsuleParams,
        payload: CheckCapsulePayload<'_>,
    ) -> CheckCapsuleReturn {
        self.check_capsule_impl(params, payload)
    }

    fn decapsulate(
        &self,
        params: DecapsulateC12MpParams,
        payload: DecapsulateC12MpPayload<'_>,
    ) -> DecapsulateC12MpReturn {
        self.decapsulate_impl(params, payload)
    }

    fn pack_public_parameters(
        &self,
        params: PackPublicParametersParams,
        payload: PackPublicParametersPayload<'_>,
    ) -> PackPublicParametersReturn {
        self.pack_public_parameters_impl(params, payload)
    }

    fn unpack_public_parameters(
        &self,
        params: UnpackPublicParametersParams,
        payload: UnpackPublicParametersPayload<'_>,
    ) -> UnpackPublicParametersReturn {
        self.unpack_public_parameters_impl(params, payload)
    }

    fn pack_capsule(
        &self,
        params: PackCapsuleParams,
        payload: PackCapsulePayload<'_>,
    ) -> PackCapsuleReturn {
        self.pack_capsule_impl(params, payload)
    }

    fn unpack_capsule(
        &self,
        params: UnpackCapsuleParams,
        payload: UnpackCapsulePayload<'_>,
    ) -> UnpackCapsuleReturn {
        self.unpack_capsule_impl(params, payload)
    }

    fn pack_issuance_secret(
        &self,
        params: PackIssuanceSecretParams,
        payload: PackIssuanceSecretPayload<'_>,
    ) -> PackIssuanceSecretReturn {
        self.pack_issuance_secret_impl(params, payload)
    }

    fn unpack_issuance_secret(
        &self,
        params: UnpackIssuanceSecretParams,
        payload: UnpackIssuanceSecretPayload<'_>,
    ) -> UnpackIssuanceSecretReturn {
        self.unpack_issuance_secret_impl(params, payload)
    }

    fn pack_single_use_issuance_secret(
        &self,
        params: PackSingleUseIssuanceSecretParams,
        payload: PackSingleUseIssuanceSecretPayload<'_>,
    ) -> PackSingleUseIssuanceSecretReturn {
        self.pack_single_use_issuance_secret_impl(params, payload)
    }

    fn inspect_single_use_issuance_secret(
        &self,
        params: InspectSingleUseIssuanceSecretParams,
        payload: InspectSingleUseIssuanceSecretPayload<'_>,
    ) -> InspectSingleUseIssuanceSecretReturn {
        self.inspect_single_use_issuance_secret_impl(params, payload)
    }

    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn {
        self.pack_credential_e_rest_impl(params, payload)
    }

    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn {
        self.unpack_credential_e_rest_impl(params, payload)
    }

    fn pack_single_use_credential_e_rest(
        &self,
        params: PackSingleUseCredentialERestParams,
        payload: PackSingleUseCredentialERestPayload<'_>,
    ) -> PackSingleUseCredentialERestReturn {
        self.pack_single_use_credential_e_rest_impl(params, payload)
    }

    fn inspect_single_use_credential_e_rest(
        &self,
        params: InspectSingleUseCredentialERestParams,
        payload: InspectSingleUseCredentialERestPayload<'_>,
    ) -> InspectSingleUseCredentialERestReturn {
        self.inspect_single_use_credential_e_rest_impl(params, payload)
    }

    fn pack_mint_witness(
        &self,
        params: PackMintWitnessParams,
        payload: PackMintWitnessPayload<'_>,
    ) -> PackMintWitnessReturn {
        self.pack_mint_witness_impl(params, payload)
    }

    fn unpack_mint_witness(
        &self,
        params: UnpackMintWitnessParams,
        payload: UnpackMintWitnessPayload<'_>,
    ) -> UnpackMintWitnessReturn {
        self.unpack_mint_witness_impl(params, payload)
    }

    fn pack_transfer_witness(
        &self,
        params: PackTransferWitnessParams,
        payload: PackTransferWitnessPayload<'_>,
    ) -> PackTransferWitnessReturn {
        self.pack_transfer_witness_impl(params, payload)
    }

    fn unpack_transfer_witness(
        &self,
        params: UnpackTransferWitnessParams,
        payload: UnpackTransferWitnessPayload<'_>,
    ) -> UnpackTransferWitnessReturn {
        self.unpack_transfer_witness_impl(params, payload)
    }
}
