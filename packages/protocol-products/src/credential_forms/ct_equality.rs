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

macro_rules! impl_ct_partial_eq {
    ($($ty:ty),* $(,)?) => {
        $(
            impl PartialEq for $ty {
                fn eq(&self, other: &Self) -> bool {
                    bool::from(self.ct_eq(other))
                }
            }

            impl Eq for $ty {}
        )*
    };
}

impl_ct_partial_eq!(
    IssuanceSecretProduct,
    CredentialProduct,
    SingleUseCredentialProduct,
    ReissueWitnessProduct,
    IssuanceSecretCommitError,
    SingleUseCredentialCommitError,
    ReissueWitnessCommitError,
    C12MpIssuanceSecretMaterialView,
    BonehBoyenIssuanceSecretMaterialView,
    AlternativeDIssuanceSecretMaterialView,
    IssuanceSecretView,
    C12MpCredentialMaterialView,
    BonehBoyenBls12_381CredentialMaterialView,
    BonehBoyenBn254CredentialMaterialView,
    AlternativeDCredentialMaterialView,
    CredentialView,
    C12MpMintWitnessMaterialView,
    C12MpTransferWitnessMaterialView,
    BonehBoyenMintWitnessMaterialView,
    BonehBoyenTransferWitnessMaterialView,
    AlternativeDMintWitnessMaterialView,
    AlternativeDTransferWitnessMaterialView,
    ReissueWitnessView,
);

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

impl ConstantTimeEq for IssuanceSecretCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_choice & unconsumed_choice
    }
}

impl ConstantTimeEq for SingleUseCredentialCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_choice & unconsumed_choice
    }
}

impl ConstantTimeEq for ReissueWitnessCommitError {
    fn ct_eq(&self, other: &Self) -> Choice {
        let reason_choice = Choice::from(u8::from(self.reason == other.reason));
        let unconsumed_choice = self.unconsumed.as_ref().ct_eq(other.unconsumed.as_ref());
        reason_choice & unconsumed_choice
    }
}

impl ConstantTimeEq for C12MpIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.trapdoor_t0.ct_eq(&other.trapdoor_t0)
    }
}

impl ConstantTimeEq for BonehBoyenIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
    }
}

impl ConstantTimeEq for AlternativeDIssuanceSecretMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.trapdoor_t0.ct_eq(&other.trapdoor_t0)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
    }
}

impl ConstantTimeEq for IssuanceSecretView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match self {
            Self::C12MpCat5Asset(a) | Self::C12MpCat3Asset(a) => match other {
                Self::C12MpCat5Asset(b) | Self::C12MpCat3Asset(b) => form_choice & a.ct_eq(b),
                Self::BonehBoyenBls12_381Asset(_)
                | Self::BonehBoyenBls12_381Entitlement(_)
                | Self::BonehBoyenBn254Asset(_)
                | Self::BonehBoyenBn254Entitlement(_)
                | Self::AlternativeDDualEntitlement(_) => Choice::from(0_u8),
            },
            Self::BonehBoyenBls12_381Asset(a)
            | Self::BonehBoyenBls12_381Entitlement(a)
            | Self::BonehBoyenBn254Asset(a)
            | Self::BonehBoyenBn254Entitlement(a) => match other {
                Self::BonehBoyenBls12_381Asset(b)
                | Self::BonehBoyenBls12_381Entitlement(b)
                | Self::BonehBoyenBn254Asset(b)
                | Self::BonehBoyenBn254Entitlement(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5Asset(_)
                | Self::C12MpCat3Asset(_)
                | Self::AlternativeDDualEntitlement(_) => Choice::from(0_u8),
            },
            Self::AlternativeDDualEntitlement(a) => match other {
                Self::AlternativeDDualEntitlement(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5Asset(_)
                | Self::C12MpCat3Asset(_)
                | Self::BonehBoyenBls12_381Asset(_)
                | Self::BonehBoyenBls12_381Entitlement(_)
                | Self::BonehBoyenBn254Asset(_)
                | Self::BonehBoyenBn254Entitlement(_) => Choice::from(0_u8),
            },
        }
    }
}

impl ConstantTimeEq for C12MpCredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.e_rest.ct_eq(&other.e_rest)
    }
}

impl ConstantTimeEq for BonehBoyenBls12_381CredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl ConstantTimeEq for BonehBoyenBn254CredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl ConstantTimeEq for AlternativeDCredentialMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.e_rest.ct_eq(&other.e_rest)
            & self.point_a_g1.ct_eq(&other.point_a_g1)
            & self.point_b_g2.ct_eq(&other.point_b_g2)
    }
}

impl ConstantTimeEq for CredentialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match self {
            Self::C12MpCat5Asset(a) | Self::C12MpCat3Asset(a) => match other {
                Self::C12MpCat5Asset(b) | Self::C12MpCat3Asset(b) => form_choice & a.ct_eq(b),
                Self::BonehBoyenBls12_381Asset(_)
                | Self::BonehBoyenBls12_381Entitlement(_)
                | Self::BonehBoyenBn254Asset(_)
                | Self::BonehBoyenBn254Entitlement(_)
                | Self::AlternativeDDualEntitlement(_) => Choice::from(0_u8),
            },
            Self::BonehBoyenBls12_381Asset(a) | Self::BonehBoyenBls12_381Entitlement(a) => {
                match other {
                    Self::BonehBoyenBls12_381Asset(b) | Self::BonehBoyenBls12_381Entitlement(b) => {
                        form_choice & a.ct_eq(b)
                    }
                    Self::C12MpCat5Asset(_)
                    | Self::C12MpCat3Asset(_)
                    | Self::BonehBoyenBn254Asset(_)
                    | Self::BonehBoyenBn254Entitlement(_)
                    | Self::AlternativeDDualEntitlement(_) => Choice::from(0_u8),
                }
            }
            Self::BonehBoyenBn254Asset(a) | Self::BonehBoyenBn254Entitlement(a) => match other {
                Self::BonehBoyenBn254Asset(b) | Self::BonehBoyenBn254Entitlement(b) => {
                    form_choice & a.ct_eq(b)
                }
                Self::C12MpCat5Asset(_)
                | Self::C12MpCat3Asset(_)
                | Self::BonehBoyenBls12_381Asset(_)
                | Self::BonehBoyenBls12_381Entitlement(_)
                | Self::AlternativeDDualEntitlement(_) => Choice::from(0_u8),
            },
            Self::AlternativeDDualEntitlement(a) => match other {
                Self::AlternativeDDualEntitlement(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5Asset(_)
                | Self::C12MpCat3Asset(_)
                | Self::BonehBoyenBls12_381Asset(_)
                | Self::BonehBoyenBls12_381Entitlement(_)
                | Self::BonehBoyenBn254Asset(_)
                | Self::BonehBoyenBn254Entitlement(_) => Choice::from(0_u8),
            },
        }
    }
}

impl ConstantTimeEq for C12MpMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
    }
}

impl ConstantTimeEq for C12MpTransferWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
            & self.coset_perturbation_r.ct_eq(&other.coset_perturbation_r)
    }
}

impl ConstantTimeEq for BonehBoyenMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
            & self.issuance_scalar_r.ct_eq(&other.issuance_scalar_r)
    }
}

impl ConstantTimeEq for BonehBoyenTransferWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self
                .rerandomization_scalar_s
                .ct_eq(&other.rerandomization_scalar_s)
    }
}

impl ConstantTimeEq for AlternativeDMintWitnessMaterialView {
    fn ct_eq(&self, other: &Self) -> Choice {
        digest_eq_choice(&self.parameter_set_digest, &other.parameter_set_digest)
            & self.credential_e_rest.ct_eq(&other.credential_e_rest)
            & self.master_scalar_alpha.ct_eq(&other.master_scalar_alpha)
            & self.issuance_scalar_r.ct_eq(&other.issuance_scalar_r)
    }
}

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

impl ConstantTimeEq for ReissueWitnessView {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_choice = self
            .form_descriptor()
            .wire_code()
            .ct_eq(&other.form_descriptor().wire_code());
        match self {
            Self::C12MpCat5AssetMint(a) | Self::C12MpCat3AssetMint(a) => match other {
                Self::C12MpCat5AssetMint(b) | Self::C12MpCat3AssetMint(b) => {
                    form_choice & a.ct_eq(b)
                }
                Self::C12MpCat5AssetTransfer(_)
                | Self::C12MpCat3AssetTransfer(_)
                | Self::BonehBoyenBls12_381AssetMint(_)
                | Self::BonehBoyenBls12_381AssetTransfer(_)
                | Self::BonehBoyenBls12_381EntitlementMint(_)
                | Self::BonehBoyenBls12_381EntitlementTransfer(_)
                | Self::BonehBoyenBn254AssetMint(_)
                | Self::BonehBoyenBn254AssetTransfer(_)
                | Self::BonehBoyenBn254EntitlementMint(_)
                | Self::BonehBoyenBn254EntitlementTransfer(_)
                | Self::AlternativeDDualEntitlementMint(_)
                | Self::AlternativeDDualEntitlementTransfer(_) => Choice::from(0_u8),
            },
            Self::C12MpCat5AssetTransfer(a) | Self::C12MpCat3AssetTransfer(a) => match other {
                Self::C12MpCat5AssetTransfer(b) | Self::C12MpCat3AssetTransfer(b) => {
                    form_choice & a.ct_eq(b)
                }
                Self::C12MpCat5AssetMint(_)
                | Self::C12MpCat3AssetMint(_)
                | Self::BonehBoyenBls12_381AssetMint(_)
                | Self::BonehBoyenBls12_381AssetTransfer(_)
                | Self::BonehBoyenBls12_381EntitlementMint(_)
                | Self::BonehBoyenBls12_381EntitlementTransfer(_)
                | Self::BonehBoyenBn254AssetMint(_)
                | Self::BonehBoyenBn254AssetTransfer(_)
                | Self::BonehBoyenBn254EntitlementMint(_)
                | Self::BonehBoyenBn254EntitlementTransfer(_)
                | Self::AlternativeDDualEntitlementMint(_)
                | Self::AlternativeDDualEntitlementTransfer(_) => Choice::from(0_u8),
            },
            Self::BonehBoyenBls12_381AssetMint(a)
            | Self::BonehBoyenBls12_381EntitlementMint(a)
            | Self::BonehBoyenBn254AssetMint(a)
            | Self::BonehBoyenBn254EntitlementMint(a) => match other {
                Self::BonehBoyenBls12_381AssetMint(b)
                | Self::BonehBoyenBls12_381EntitlementMint(b)
                | Self::BonehBoyenBn254AssetMint(b)
                | Self::BonehBoyenBn254EntitlementMint(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5AssetMint(_)
                | Self::C12MpCat5AssetTransfer(_)
                | Self::C12MpCat3AssetMint(_)
                | Self::C12MpCat3AssetTransfer(_)
                | Self::BonehBoyenBls12_381AssetTransfer(_)
                | Self::BonehBoyenBls12_381EntitlementTransfer(_)
                | Self::BonehBoyenBn254AssetTransfer(_)
                | Self::BonehBoyenBn254EntitlementTransfer(_)
                | Self::AlternativeDDualEntitlementMint(_)
                | Self::AlternativeDDualEntitlementTransfer(_) => Choice::from(0_u8),
            },
            Self::BonehBoyenBls12_381AssetTransfer(a)
            | Self::BonehBoyenBls12_381EntitlementTransfer(a)
            | Self::BonehBoyenBn254AssetTransfer(a)
            | Self::BonehBoyenBn254EntitlementTransfer(a) => match other {
                Self::BonehBoyenBls12_381AssetTransfer(b)
                | Self::BonehBoyenBls12_381EntitlementTransfer(b)
                | Self::BonehBoyenBn254AssetTransfer(b)
                | Self::BonehBoyenBn254EntitlementTransfer(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5AssetMint(_)
                | Self::C12MpCat5AssetTransfer(_)
                | Self::C12MpCat3AssetMint(_)
                | Self::C12MpCat3AssetTransfer(_)
                | Self::BonehBoyenBls12_381AssetMint(_)
                | Self::BonehBoyenBls12_381EntitlementMint(_)
                | Self::BonehBoyenBn254AssetMint(_)
                | Self::BonehBoyenBn254EntitlementMint(_)
                | Self::AlternativeDDualEntitlementMint(_)
                | Self::AlternativeDDualEntitlementTransfer(_) => Choice::from(0_u8),
            },
            Self::AlternativeDDualEntitlementMint(a) => match other {
                Self::AlternativeDDualEntitlementMint(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5AssetMint(_)
                | Self::C12MpCat5AssetTransfer(_)
                | Self::C12MpCat3AssetMint(_)
                | Self::C12MpCat3AssetTransfer(_)
                | Self::BonehBoyenBls12_381AssetMint(_)
                | Self::BonehBoyenBls12_381AssetTransfer(_)
                | Self::BonehBoyenBls12_381EntitlementMint(_)
                | Self::BonehBoyenBls12_381EntitlementTransfer(_)
                | Self::BonehBoyenBn254AssetMint(_)
                | Self::BonehBoyenBn254AssetTransfer(_)
                | Self::BonehBoyenBn254EntitlementMint(_)
                | Self::BonehBoyenBn254EntitlementTransfer(_)
                | Self::AlternativeDDualEntitlementTransfer(_) => Choice::from(0_u8),
            },
            Self::AlternativeDDualEntitlementTransfer(a) => match other {
                Self::AlternativeDDualEntitlementTransfer(b) => form_choice & a.ct_eq(b),
                Self::C12MpCat5AssetMint(_)
                | Self::C12MpCat5AssetTransfer(_)
                | Self::C12MpCat3AssetMint(_)
                | Self::C12MpCat3AssetTransfer(_)
                | Self::BonehBoyenBls12_381AssetMint(_)
                | Self::BonehBoyenBls12_381AssetTransfer(_)
                | Self::BonehBoyenBls12_381EntitlementMint(_)
                | Self::BonehBoyenBls12_381EntitlementTransfer(_)
                | Self::BonehBoyenBn254AssetMint(_)
                | Self::BonehBoyenBn254AssetTransfer(_)
                | Self::BonehBoyenBn254EntitlementMint(_)
                | Self::BonehBoyenBn254EntitlementTransfer(_)
                | Self::AlternativeDDualEntitlementMint(_) => Choice::from(0_u8),
            },
        }
    }
}
