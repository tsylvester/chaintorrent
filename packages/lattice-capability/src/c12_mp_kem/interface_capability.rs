//! Cohesive [`IC12MpKemCapability`] algebraic-capability trait declaration for [`super`].

#[cfg(doc)]
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;

use super::interface_ops::{
    CheckCapsuleParams, CheckCapsulePayload, CheckCapsuleReturn, CheckCredentialParams,
    CheckCredentialPayload, CheckCredentialReturn, DecapsulateC12MpParams, DecapsulateC12MpPayload,
    DecapsulateC12MpReturn, EncapsulateC12MpParams, EncapsulateC12MpPayload,
    EncapsulateC12MpReturn, InspectSingleUseCredentialERestParams,
    InspectSingleUseCredentialERestPayload, InspectSingleUseCredentialERestReturn,
    InspectSingleUseIssuanceSecretParams, InspectSingleUseIssuanceSecretPayload,
    InspectSingleUseIssuanceSecretReturn, IssueCredentialParams, IssueCredentialPayload,
    IssueCredentialReturn, PackCapsuleParams, PackCapsulePayload, PackCapsuleReturn,
    PackCredentialERestParams, PackCredentialERestPayload, PackCredentialERestReturn,
    PackIssuanceSecretParams, PackIssuanceSecretPayload, PackIssuanceSecretReturn,
    PackMintWitnessParams, PackMintWitnessPayload, PackMintWitnessReturn,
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

/// Cohesive thread-safe algebraic-capability trait for `[MP12]` `C12-MP` parameter-set setup, `I_ν` `a_head`
/// reconstruction, credential checks, issuance, `∞`-hop 1D coset reissuance, `SHAKE256` `G_FO` encapsulation,
/// `0`-byte `FO` capsule checks, `512`-bit `KMAC256` decapsulation, and canonical boundary-component packing.
pub trait IC12MpKemCapability: Send + Sync {
    /// Generates public parameters `(A_0, A_1, z_pub, u)` (erasing `R_Z` / `z_{rand}`) and issuance secret `T_0`.
    fn setup(&self, params: SetupC12MpParams, payload: SetupC12MpPayload<'_>) -> SetupC12MpReturn;

    /// Reconstructs `a_head = (u - A_{rest} * e_{rest}) mod^± p ∈ R^ν` and evaluates exact `∞`-hop `Z`-invariants.
    fn reconstruct_a_head(
        &self,
        params: ReconstructAHeadParams,
        payload: ReconstructAHeadPayload<'_>,
    ) -> ReconstructAHeadReturn;

    /// Verifies `reconstruct_a_head`, `A * e ≡ u (mod p)` across `0..ν`, and full-credential and `∞`-hop invariant bounds.
    fn check_credential(
        &self,
        params: CheckCredentialParams,
        payload: CheckCredentialPayload<'_>,
    ) -> CheckCredentialReturn;

    /// Samples a fresh short `I_ν`-omitted credential `e_rest` and `WitnessOrigin::MintIssuance` witness using `T_0`.
    fn issue(
        &self,
        params: IssueCredentialParams,
        payload: IssueCredentialPayload<'_>,
    ) -> IssueCredentialReturn;

    /// Rerandomizes `e_rest` memorylessly along the 1D integer coset while preserving exact `Z`-invariants across `∞` hops.
    fn reissue(
        &self,
        params: ReissueCredentialParams,
        payload: ReissueCredentialPayload<'_>,
    ) -> ReissueCredentialReturn;

    /// Non-consumingly inspects a single-use credential, enforces `CD-08` grant gating, reissues, and commits both wrappers.
    fn reissue_single_use_credential(
        &self,
        params: ReissueSingleUseCredentialParams,
        payload: ReissueSingleUseCredentialPayload<'_>,
    ) -> ReissueSingleUseCredentialReturn;

    /// Derandomizes `O(1)` supply-independent `FO` capsule `(c_a, c_u)` via `G_FO` and derives `64`-byte `KMAC256` key `K`.
    fn encapsulate(
        &self,
        params: EncapsulateC12MpParams,
        payload: EncapsulateC12MpPayload<'_>,
    ) -> EncapsulateC12MpReturn;

    /// Verifies `0`-byte Fujisaki–Okamoto capsule well-formedness in constant time without deriving or exposing `K`.
    fn check_capsule(
        &self,
        params: CheckCapsuleParams,
        payload: CheckCapsulePayload<'_>,
    ) -> CheckCapsuleReturn;

    /// Verifies `0`-byte `FO` capsule well-formedness in constant time and derives `64`-byte `KMAC256` encapsulated key `K`.
    fn decapsulate(
        &self,
        params: DecapsulateC12MpParams,
        payload: DecapsulateC12MpPayload<'_>,
    ) -> DecapsulateC12MpReturn;

    /// Serializes `(matrix_a_bytes, target_syndrome_u_bytes, public_hint_z_pub_bytes)` from validated public parameters.
    fn pack_public_parameters(
        &self,
        params: PackPublicParametersParams,
        payload: PackPublicParametersPayload<'_>,
    ) -> PackPublicParametersReturn;

    /// Validates headers, byte bounds, non-zero slices, and `A * z_pub ≡ 0 (mod p)` to reconstruct `C12MpPublicParameters`.
    fn unpack_public_parameters(
        &self,
        params: UnpackPublicParametersParams,
        payload: UnpackPublicParametersPayload<'_>,
    ) -> UnpackPublicParametersReturn;

    /// Serializes canonical bit-packed `(c_a_bytes, c_u_bytes)` from a validated `O(1)` public capsule.
    fn pack_capsule(
        &self,
        params: PackCapsuleParams,
        payload: PackCapsulePayload<'_>,
    ) -> PackCapsuleReturn;

    /// Validates non-zero bit-packed `(c_a_bytes, c_u_bytes)` and decompresses `C12MpCapsule`.
    fn unpack_capsule(
        &self,
        params: UnpackCapsuleParams,
        payload: UnpackCapsulePayload<'_>,
    ) -> UnpackCapsuleReturn;

    /// Packs `T_0` into a custody-protected `IssuanceSecret` [`boundary_wrappers::secret_wrapper::SecretWrapper`].
    fn pack_issuance_secret(
        &self,
        params: PackIssuanceSecretParams,
        payload: PackIssuanceSecretPayload<'_>,
    ) -> PackIssuanceSecretReturn;

    /// Unpacks `C12MpIssuanceSecret` (`T_0`) from a custody-protected `IssuanceSecret` `SecretWrapper`.
    fn unpack_issuance_secret(
        &self,
        params: UnpackIssuanceSecretParams,
        payload: UnpackIssuanceSecretPayload<'_>,
    ) -> UnpackIssuanceSecretReturn;

    /// Packs `T_0` into a scoped move-only `IssuanceSecret` [`SingleUseWrapper`].
    fn pack_single_use_issuance_secret(
        &self,
        params: PackSingleUseIssuanceSecretParams,
        payload: PackSingleUseIssuanceSecretPayload<'_>,
    ) -> PackSingleUseIssuanceSecretReturn;

    /// Non-consumingly borrow-inspects `C12MpIssuanceSecret` (`T_0`) from a scoped `SingleUseWrapper`.
    fn inspect_single_use_issuance_secret(
        &self,
        params: InspectSingleUseIssuanceSecretParams,
        payload: InspectSingleUseIssuanceSecretPayload<'_>,
    ) -> InspectSingleUseIssuanceSecretReturn;

    /// Packs compact `e_rest` into a memory-only `DecryptedCredential` `SecretWrapper`.
    fn pack_credential_e_rest(
        &self,
        params: PackCredentialERestParams,
        payload: PackCredentialERestPayload<'_>,
    ) -> PackCredentialERestReturn;

    /// Unpacks compact `C12MpCredential` (`e_rest`) from a `DecryptedCredential` `SecretWrapper`.
    fn unpack_credential_e_rest(
        &self,
        params: UnpackCredentialERestParams,
        payload: UnpackCredentialERestPayload<'_>,
    ) -> UnpackCredentialERestReturn;

    /// Packs compact `e_rest` into a scoped move-only `DecryptedCredential` `SingleUseWrapper`.
    fn pack_single_use_credential_e_rest(
        &self,
        params: PackSingleUseCredentialERestParams,
        payload: PackSingleUseCredentialERestPayload<'_>,
    ) -> PackSingleUseCredentialERestReturn;

    /// Non-consumingly borrow-inspects compact `C12MpCredential` (`e_rest`) from a scoped `SingleUseWrapper`.
    fn inspect_single_use_credential_e_rest(
        &self,
        params: InspectSingleUseCredentialERestParams,
        payload: InspectSingleUseCredentialERestPayload<'_>,
    ) -> InspectSingleUseCredentialERestReturn;

    /// Packs a mint witness into a memory-only `ProtocolWitness` `SecretWrapper` (`e_rest`).
    fn pack_mint_witness(
        &self,
        params: PackMintWitnessParams,
        payload: PackMintWitnessPayload<'_>,
    ) -> PackMintWitnessReturn;

    /// Unpacks `C12MpMintWitness` from a memory-only `ProtocolWitness` `SecretWrapper`.
    fn unpack_mint_witness(
        &self,
        params: UnpackMintWitnessParams,
        payload: UnpackMintWitnessPayload<'_>,
    ) -> UnpackMintWitnessReturn;

    /// Packs a transfer witness into two memory-only `ProtocolWitness` `SecretWrapper`s (`e'_rest` and `r`).
    fn pack_transfer_witness(
        &self,
        params: PackTransferWitnessParams,
        payload: PackTransferWitnessPayload<'_>,
    ) -> PackTransferWitnessReturn;

    /// Unpacks `C12MpTransferWitness` from `ProtocolWitness` `SecretWrapper`s (`e'_rest` and `r`).
    fn unpack_transfer_witness(
        &self,
        params: UnpackTransferWitnessParams,
        payload: UnpackTransferWitnessPayload<'_>,
    ) -> UnpackTransferWitnessReturn;
}
