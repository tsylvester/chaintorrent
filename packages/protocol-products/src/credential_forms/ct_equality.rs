//! `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq` implementations across secret/single-use products, secret-bearing views, and `*CommitError` types.

use subtle::{Choice, ConstantTimeEq};

use crate::deployment_identity::ParameterSetDigest;

use super::interface_products::{
    AlternativeDCredentialMaterialView, AlternativeDIssuanceSecretMaterialView,
    BonehBoyenBls12_381CredentialMaterialView, BonehBoyenBn254CredentialMaterialView,
    BonehBoyenIssuanceSecretMaterialView, C12MpCredentialMaterialView,
    C12MpIssuanceSecretMaterialView, CredentialProduct, CredentialView, IssuanceSecretCommitError,
    IssuanceSecretProduct, IssuanceSecretView, SingleUseCredentialCommitError,
    SingleUseCredentialProduct,
};
use super::interface_witness_and_error::{
    AlternativeDMintWitnessMaterialView, AlternativeDTransferWitnessMaterialView,
    BonehBoyenMintWitnessMaterialView, BonehBoyenTransferWitnessMaterialView,
    C12MpMintWitnessMaterialView, C12MpTransferWitnessMaterialView, ReissueWitnessCommitError,
    ReissueWitnessProduct, ReissueWitnessView,
};

fn digest_eq_choice(left: &ParameterSetDigest, right: &ParameterSetDigest) -> Choice {
    Choice::from(u8::from(left == right))
}

impl ConstantTimeEq for IssuanceSecretProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for IssuanceSecretProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IssuanceSecretProduct {}

impl ConstantTimeEq for CredentialProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for CredentialProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CredentialProduct {}

impl ConstantTimeEq for SingleUseCredentialProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for SingleUseCredentialProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUseCredentialProduct {}

impl ConstantTimeEq for ReissueWitnessProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code());
        let encoding_choice = self.encoding.ct_eq(&other.encoding);
        form_choice & encoding_choice
    }
}

impl PartialEq for ReissueWitnessProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ReissueWitnessProduct {}

impl ConstantTimeEq for IssuanceSecretCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.ct_eq(&other.unconsumed);
        reason_choice & unconsumed_choice
    }
}

impl PartialEq for IssuanceSecretCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IssuanceSecretCommitError {}

impl ConstantTimeEq for SingleUseCredentialCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.ct_eq(&other.unconsumed);
        reason_choice & unconsumed_choice
    }
}

impl PartialEq for SingleUseCredentialCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for SingleUseCredentialCommitError {}

impl ConstantTimeEq for ReissueWitnessCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.ct_eq(&other.unconsumed);
        reason_choice & unconsumed_choice
    }
}

impl PartialEq for ReissueWitnessCommitError {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ReissueWitnessCommitError {}

impl ConstantTimeEq for C12MpIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.trapdoor_t0.ct_eq(&other.trapdoor_t0)
    }
}

impl PartialEq for C12MpIssuanceSecretMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for C12MpIssuanceSecretMaterialView {}

impl ConstantTimeEq for BonehBoyenIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
    }
}

impl PartialEq for BonehBoyenIssuanceSecretMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BonehBoyenIssuanceSecretMaterialView {}

impl ConstantTimeEq for AlternativeDIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.trapdoor_t0.ct_eq(&other.trapdoor_t0)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
    }
}

impl PartialEq for AlternativeDIssuanceSecretMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDIssuanceSecretMaterialView {}

impl ConstantTimeEq for IssuanceSecretView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match (self, other) {
            (Self::C12MpAsset(a), Self::C12MpAsset(b)) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBls12_381Asset(a)
                | Self::BonehBoyenBls12_381Entitlement(a)
                | Self::BonehBoyenBn254Asset(a)
                | Self::BonehBoyenBn254Entitlement(a),
                Self::BonehBoyenBls12_381Asset(b)
                | Self::BonehBoyenBls12_381Entitlement(b)
                | Self::BonehBoyenBn254Asset(b)
                | Self::BonehBoyenBn254Entitlement(b),
            ) => form_choice & a.ct_eq(b),
            (Self::AlternativeDDualEntitlement(a), Self::AlternativeDDualEntitlement(b)) => {
                form_choice & a.ct_eq(b)
            }
            _ => Choice::from(0_u8),
        }
    }
}

impl PartialEq for IssuanceSecretView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for IssuanceSecretView {}

impl ConstantTimeEq for C12MpCredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.e_rest.ct_eq(&other.e_rest)
    }
}

impl PartialEq for C12MpCredentialMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for C12MpCredentialMaterialView {}

impl ConstantTimeEq for BonehBoyenBls12_381CredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl PartialEq for BonehBoyenBls12_381CredentialMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BonehBoyenBls12_381CredentialMaterialView {}

impl ConstantTimeEq for BonehBoyenBn254CredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl PartialEq for BonehBoyenBn254CredentialMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BonehBoyenBn254CredentialMaterialView {}

impl ConstantTimeEq for AlternativeDCredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.e_rest.ct_eq(&other.e_rest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl PartialEq for AlternativeDCredentialMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDCredentialMaterialView {}

impl ConstantTimeEq for CredentialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match (self, other) {
            (Self::C12MpAsset(a), Self::C12MpAsset(b)) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBls12_381Asset(a) | Self::BonehBoyenBls12_381Entitlement(a),
                Self::BonehBoyenBls12_381Asset(b) | Self::BonehBoyenBls12_381Entitlement(b),
            ) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBn254Asset(a) | Self::BonehBoyenBn254Entitlement(a),
                Self::BonehBoyenBn254Asset(b) | Self::BonehBoyenBn254Entitlement(b),
            ) => form_choice & a.ct_eq(b),
            (Self::AlternativeDDualEntitlement(a), Self::AlternativeDDualEntitlement(b)) => {
                form_choice & a.ct_eq(b)
            }
            _ => Choice::from(0_u8),
        }
    }
}

impl PartialEq for CredentialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CredentialView {}

impl ConstantTimeEq for C12MpMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
    }
}

impl PartialEq for C12MpMintWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for C12MpMintWitnessMaterialView {}

impl ConstantTimeEq for C12MpTransferWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
            & self.coset_perturbation_r.ct_eq(&other.coset_perturbation_r)
    }
}

impl PartialEq for C12MpTransferWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for C12MpTransferWitnessMaterialView {}

impl ConstantTimeEq for BonehBoyenMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
            & self.issuance_scalar_r.ct_eq(&other.issuance_scalar_r)
    }
}

impl PartialEq for BonehBoyenMintWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BonehBoyenMintWitnessMaterialView {}

impl ConstantTimeEq for BonehBoyenTransferWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self
                .rerandomization_scalar_s
                .ct_eq(&other.rerandomization_scalar_s)
    }
}

impl PartialEq for BonehBoyenTransferWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for BonehBoyenTransferWitnessMaterialView {}

impl ConstantTimeEq for AlternativeDMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
            & self.issuance_scalar_r.ct_eq(&other.issuance_scalar_r)
    }
}

impl PartialEq for AlternativeDMintWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDMintWitnessMaterialView {}

impl ConstantTimeEq for AlternativeDTransferWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
            & self.coset_perturbation_r.ct_eq(&other.coset_perturbation_r)
            & self
                .rerandomization_scalar_s
                .ct_eq(&other.rerandomization_scalar_s)
    }
}

impl PartialEq for AlternativeDTransferWitnessMaterialView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for AlternativeDTransferWitnessMaterialView {}

impl ConstantTimeEq for ReissueWitnessView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match (self, other) {
            (Self::C12MpAssetMint(a), Self::C12MpAssetMint(b)) => form_choice & a.ct_eq(b),
            (Self::C12MpAssetTransfer(a), Self::C12MpAssetTransfer(b)) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBls12_381AssetMint(a)
                | Self::BonehBoyenBls12_381EntitlementMint(a)
                | Self::BonehBoyenBn254AssetMint(a)
                | Self::BonehBoyenBn254EntitlementMint(a),
                Self::BonehBoyenBls12_381AssetMint(b)
                | Self::BonehBoyenBls12_381EntitlementMint(b)
                | Self::BonehBoyenBn254AssetMint(b)
                | Self::BonehBoyenBn254EntitlementMint(b),
            ) => form_choice & a.ct_eq(b),
            (
                Self::BonehBoyenBls12_381AssetTransfer(a)
                | Self::BonehBoyenBls12_381EntitlementTransfer(a)
                | Self::BonehBoyenBn254AssetTransfer(a)
                | Self::BonehBoyenBn254EntitlementTransfer(a),
                Self::BonehBoyenBls12_381AssetTransfer(b)
                | Self::BonehBoyenBls12_381EntitlementTransfer(b)
                | Self::BonehBoyenBn254AssetTransfer(b)
                | Self::BonehBoyenBn254EntitlementTransfer(b),
            ) => form_choice & a.ct_eq(b),
            (
                Self::AlternativeDDualEntitlementMint(a),
                Self::AlternativeDDualEntitlementMint(b),
            ) => form_choice & a.ct_eq(b),
            (
                Self::AlternativeDDualEntitlementTransfer(a),
                Self::AlternativeDDualEntitlementTransfer(b),
            ) => form_choice & a.ct_eq(b),
            _ => Choice::from(0_u8),
        }
    }
}

impl PartialEq for ReissueWitnessView {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for ReissueWitnessView {}
