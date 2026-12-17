//! Concrete-independent thread-safe deterministic [`crate::port::IKemPort`] test member and deterministic product encoders for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::credential_forms::{
    AlternativeDCredentialMaterialView, AlternativeDIssuanceSecretMaterialView,
    AlternativeDMintWitnessMaterialView, AlternativeDParameterSetMaterialView,
    AlternativeDTransferWitnessMaterialView, BLS12_381_EIP2537_G1_BYTES,
    BLS12_381_EIP2537_G2_BYTES, BN254_EIP196_G1_BYTES, BN254_EIP197_G2_BYTES,
    BonehBoyenBls12_381CredentialMaterialView, BonehBoyenBls12_381ParameterSetMaterialView,
    BonehBoyenBn254CredentialMaterialView, BonehBoyenBn254ParameterSetMaterialView,
    BonehBoyenIssuanceSecretMaterialView, BonehBoyenMintWitnessMaterialView,
    BonehBoyenTransferWitnessMaterialView, C12MpCredentialMaterialView,
    C12MpIssuanceSecretMaterialView, C12MpMintWitnessMaterialView, C12MpParameterSetMaterialView,
    C12MpTransferWitnessMaterialView, CredentialForm, CredentialProduct,
    CredentialProductConstructorParams, CredentialProductFormDescriptor, CredentialView,
    EIP2537_FP_WORD_BYTES, EIP2537_FP_ZERO_PAD_BYTES, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParams, IssuanceSecretView,
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    MIN_C12_MP_HINT_Z_PUB_BYTES, MIN_C12_MP_MATRIX_A_BYTES, MIN_C12_MP_SYNDROME_U_BYTES,
    MIN_C12_MP_TRAPDOOR_T0_BYTES, PAIRING_SCALAR_BYTES, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParams, ParameterSetView,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessView, SingleUseCredentialProduct, SingleUseCredentialProductConstructorParams,
    WitnessOrigin,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

use crate::declaration::KemIdentifier;

use super::interface::{DeterministicTestKemMember, TestKemFaultMode};

impl DeterministicTestKemMember {
    /// Constructs a healthy concrete-independent deterministic [`crate::port::IKemPort`] test member for `identifier`.
    #[must_use]
    pub const fn new(identifier: KemIdentifier) -> Self {
        Self {
            identifier,
            fault_mode: TestKemFaultMode::Healthy,
        }
    }

    /// Constructs a concrete-independent deterministic [`crate::port::IKemPort`] test member configured with `fault_mode`.
    #[must_use]
    pub const fn with_fault_mode(identifier: KemIdentifier, fault_mode: TestKemFaultMode) -> Self {
        Self {
            identifier,
            fault_mode,
        }
    }

    /// Projects the [`KemIdentifier`] represented by this test member.
    #[must_use]
    pub const fn identifier(&self) -> KemIdentifier {
        self.identifier
    }

    /// Projects the active [`TestKemFaultMode`] configured on this test member.
    #[must_use]
    pub const fn fault_mode(&self) -> TestKemFaultMode {
        self.fault_mode
    }
}

pub(super) const fn non_zero_byte(raw: u8) -> u8 {
    if raw == 0 { 0x5A } else { raw }
}

pub(super) const fn foreign_credential_form(form: CredentialForm) -> CredentialForm {
    match form {
        CredentialForm::C12MpCat5Asset => CredentialForm::BonehBoyenBn254Asset,
        CredentialForm::C12MpCat3Asset
        | CredentialForm::BonehBoyenBls12_381Asset
        | CredentialForm::BonehBoyenBls12_381Entitlement
        | CredentialForm::BonehBoyenBn254Asset
        | CredentialForm::BonehBoyenBn254Entitlement
        | CredentialForm::AlternativeDDualEntitlement => CredentialForm::C12MpCat5Asset,
    }
}

pub(super) fn eip2537_g1(fill: u8) -> [u8; BLS12_381_EIP2537_G1_BYTES] {
    let b = non_zero_byte(fill);
    let mut out = [0_u8; BLS12_381_EIP2537_G1_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(b);
    }
    out
}

pub(super) fn eip2537_g2(fill: u8) -> [u8; BLS12_381_EIP2537_G2_BYTES] {
    let b = non_zero_byte(fill);
    let mut out = [0_u8; BLS12_381_EIP2537_G2_BYTES];
    for word in out.as_chunks_mut::<EIP2537_FP_WORD_BYTES>().0 {
        word[EIP2537_FP_ZERO_PAD_BYTES..].fill(b);
    }
    out
}

fn make_secret(form_descriptor: SecretFormDescriptor, fill: u8) -> SecretWrapper {
    let len = form_descriptor.declared_byte_length();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes: vec![non_zero_byte(fill); len],
    })
    .expect("non-zero secret bytes of declared length construct a valid SecretWrapper")
}

pub(super) fn make_digest_from_tag(seed_byte: u8, mix: &[u8]) -> ParameterSetDigest {
    let mut bytes = [non_zero_byte(seed_byte); BYTES64_IDENTIFIER_BYTES];
    for (idx, &m) in mix.iter().enumerate() {
        let slot = idx.checked_rem(BYTES64_IDENTIFIER_BYTES).unwrap_or(0);
        bytes[slot] = non_zero_byte(bytes[slot] ^ m.wrapping_add(17));
    }
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .expect("non-zero 64-byte array constructs a valid ParameterSetDigest")
}

pub(super) fn make_parameter_set_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> ParameterSetProduct {
    let form_descriptor = ParameterSetFormDescriptor::from_credential_form(credential_form);
    let b = non_zero_byte(tag);
    let view = match credential_form {
        CredentialForm::C12MpCat5Asset => {
            ParameterSetView::C12MpCat5Asset(C12MpParameterSetMaterialView {
                parameter_set_digest: digest,
                matrix_a_bytes: vec![b; MIN_C12_MP_MATRIX_A_BYTES],
                target_syndrome_u_bytes: vec![
                    non_zero_byte(b.wrapping_add(1));
                    MIN_C12_MP_SYNDROME_U_BYTES
                ],
                public_hint_z_pub_bytes: vec![
                    non_zero_byte(b.wrapping_add(2));
                    MIN_C12_MP_HINT_Z_PUB_BYTES
                ],
            })
        }
        CredentialForm::C12MpCat3Asset => {
            ParameterSetView::C12MpCat3Asset(C12MpParameterSetMaterialView {
                parameter_set_digest: digest,
                matrix_a_bytes: vec![b; MIN_C12_MP_MATRIX_A_BYTES],
                target_syndrome_u_bytes: vec![
                    non_zero_byte(b.wrapping_add(1));
                    MIN_C12_MP_SYNDROME_U_BYTES
                ],
                public_hint_z_pub_bytes: vec![
                    non_zero_byte(b.wrapping_add(2));
                    MIN_C12_MP_HINT_Z_PUB_BYTES
                ],
            })
        }
        CredentialForm::BonehBoyenBls12_381Asset => ParameterSetView::BonehBoyenBls12_381Asset(
            BonehBoyenBls12_381ParameterSetMaterialView {
                parameter_set_digest: digest,
                g1: eip2537_g1(b),
                u0: eip2537_g1(b.wrapping_add(1)),
                u1: eip2537_g1(b.wrapping_add(2)),
                g2: eip2537_g2(b.wrapping_add(3)),
                hpub: eip2537_g2(b.wrapping_add(4)),
            },
        ),
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            ParameterSetView::BonehBoyenBls12_381Entitlement(
                BonehBoyenBls12_381ParameterSetMaterialView {
                    parameter_set_digest: digest,
                    g1: eip2537_g1(b),
                    u0: eip2537_g1(b.wrapping_add(1)),
                    u1: eip2537_g1(b.wrapping_add(2)),
                    g2: eip2537_g2(b.wrapping_add(3)),
                    hpub: eip2537_g2(b.wrapping_add(4)),
                },
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            ParameterSetView::BonehBoyenBn254Asset(BonehBoyenBn254ParameterSetMaterialView {
                parameter_set_digest: digest,
                g1: [b; BN254_EIP196_G1_BYTES],
                u0: [non_zero_byte(b.wrapping_add(1)); BN254_EIP196_G1_BYTES],
                u1: [non_zero_byte(b.wrapping_add(2)); BN254_EIP196_G1_BYTES],
                g2: [non_zero_byte(b.wrapping_add(3)); BN254_EIP197_G2_BYTES],
                hpub: [non_zero_byte(b.wrapping_add(4)); BN254_EIP197_G2_BYTES],
            })
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            ParameterSetView::BonehBoyenBn254Entitlement(BonehBoyenBn254ParameterSetMaterialView {
                parameter_set_digest: digest,
                g1: [b; BN254_EIP196_G1_BYTES],
                u0: [non_zero_byte(b.wrapping_add(1)); BN254_EIP196_G1_BYTES],
                u1: [non_zero_byte(b.wrapping_add(2)); BN254_EIP196_G1_BYTES],
                g2: [non_zero_byte(b.wrapping_add(3)); BN254_EIP197_G2_BYTES],
                hpub: [non_zero_byte(b.wrapping_add(4)); BN254_EIP197_G2_BYTES],
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            ParameterSetView::AlternativeDDualEntitlement(AlternativeDParameterSetMaterialView {
                parameter_set_digest: digest,
                matrix_a_bytes: vec![b; MIN_C12_MP_MATRIX_A_BYTES],
                target_syndrome_u_bytes: vec![
                    non_zero_byte(b.wrapping_add(1));
                    MIN_C12_MP_SYNDROME_U_BYTES
                ],
                public_hint_z_pub_bytes: vec![
                    non_zero_byte(b.wrapping_add(2));
                    MIN_C12_MP_HINT_Z_PUB_BYTES
                ],
                g1: eip2537_g1(b.wrapping_add(3)),
                u0: eip2537_g1(b.wrapping_add(4)),
                u1: eip2537_g1(b.wrapping_add(5)),
                g2: eip2537_g2(b.wrapping_add(6)),
                hpub: eip2537_g2(b.wrapping_add(7)),
            })
        }
    };
    ParameterSetProduct::try_new(ParameterSetProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("deterministic ParameterSetProduct encodes validly")
}

pub(super) fn make_issuance_secret_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> IssuanceSecretProduct {
    let form_descriptor = IssuanceSecretFormDescriptor::from_credential_form(credential_form);
    let trapdoor = || {
        make_secret(
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: MIN_C12_MP_TRAPDOOR_T0_BYTES,
            },
            tag,
        )
    };
    let scalar = || {
        make_secret(
            SecretFormDescriptor::IssuanceSecret {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            tag.wrapping_add(3),
        )
    };
    let view = match credential_form {
        CredentialForm::C12MpCat5Asset => {
            IssuanceSecretView::C12MpCat5Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                trapdoor_t0: trapdoor(),
            })
        }
        CredentialForm::C12MpCat3Asset => {
            IssuanceSecretView::C12MpCat3Asset(C12MpIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                trapdoor_t0: trapdoor(),
            })
        }
        CredentialForm::BonehBoyenBls12_381Asset => {
            IssuanceSecretView::BonehBoyenBls12_381Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar(),
            })
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            IssuanceSecretView::BonehBoyenBls12_381Entitlement(
                BonehBoyenIssuanceSecretMaterialView {
                    parameter_set_digest: digest,
                    master_scalar_alpha: scalar(),
                },
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            IssuanceSecretView::BonehBoyenBn254Asset(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar(),
            })
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            IssuanceSecretView::BonehBoyenBn254Entitlement(BonehBoyenIssuanceSecretMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar(),
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            IssuanceSecretView::AlternativeDDualEntitlement(
                AlternativeDIssuanceSecretMaterialView {
                    parameter_set_digest: digest,
                    trapdoor_t0: trapdoor(),
                    master_scalar_alpha: scalar(),
                },
            )
        }
    };
    IssuanceSecretProduct::try_new(IssuanceSecretProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("deterministic IssuanceSecretProduct encodes validly")
}

fn make_credential_view_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> CredentialView {
    let e_rest = || {
        make_secret(
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            },
            tag,
        )
    };
    let bls_a = || {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G1_BYTES,
            },
            secret_bytes: eip2537_g1(tag).to_vec(),
        })
        .expect("canonical EIP-2537 G1 credential bytes wrap validly")
    };
    let bls_b = || {
        SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BLS12_381_EIP2537_G2_BYTES,
            },
            secret_bytes: eip2537_g2(tag.wrapping_add(5)).to_vec(),
        })
        .expect("canonical EIP-2537 G2 credential bytes wrap validly")
    };
    let bn_a = || {
        make_secret(
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BN254_EIP196_G1_BYTES,
            },
            tag,
        )
    };
    let bn_b = || {
        make_secret(
            SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: BN254_EIP197_G2_BYTES,
            },
            tag.wrapping_add(5),
        )
    };
    match credential_form {
        CredentialForm::C12MpCat5Asset => {
            CredentialView::C12MpCat5Asset(C12MpCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: e_rest(),
            })
        }
        CredentialForm::C12MpCat3Asset => {
            CredentialView::C12MpCat3Asset(C12MpCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: e_rest(),
            })
        }
        CredentialForm::BonehBoyenBls12_381Asset => {
            CredentialView::BonehBoyenBls12_381Asset(BonehBoyenBls12_381CredentialMaterialView {
                parameter_set_digest: digest,
                point_a_g1: bls_a(),
                point_b_g2: bls_b(),
            })
        }
        CredentialForm::BonehBoyenBls12_381Entitlement => {
            CredentialView::BonehBoyenBls12_381Entitlement(
                BonehBoyenBls12_381CredentialMaterialView {
                    parameter_set_digest: digest,
                    point_a_g1: bls_a(),
                    point_b_g2: bls_b(),
                },
            )
        }
        CredentialForm::BonehBoyenBn254Asset => {
            CredentialView::BonehBoyenBn254Asset(BonehBoyenBn254CredentialMaterialView {
                parameter_set_digest: digest,
                point_a_g1: bn_a(),
                point_b_g2: bn_b(),
            })
        }
        CredentialForm::BonehBoyenBn254Entitlement => {
            CredentialView::BonehBoyenBn254Entitlement(BonehBoyenBn254CredentialMaterialView {
                parameter_set_digest: digest,
                point_a_g1: bn_a(),
                point_b_g2: bn_b(),
            })
        }
        CredentialForm::AlternativeDDualEntitlement => {
            CredentialView::AlternativeDDualEntitlement(AlternativeDCredentialMaterialView {
                parameter_set_digest: digest,
                e_rest: e_rest(),
                point_a_g1: bls_a(),
                point_b_g2: bls_b(),
            })
        }
    }
}

pub(super) fn make_credential_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> CredentialProduct {
    CredentialProduct::try_new(CredentialProductConstructorParams {
        form_descriptor: CredentialProductFormDescriptor::from_credential_form(credential_form),
        view: make_credential_view_for_form(credential_form, digest, tag),
    })
    .expect("deterministic CredentialProduct encodes validly")
}

pub(super) fn make_single_use_credential_for_form(
    credential_form: CredentialForm,
    digest: ParameterSetDigest,
    tag: u8,
) -> SingleUseCredentialProduct {
    SingleUseCredentialProduct::try_new(SingleUseCredentialProductConstructorParams {
        form_descriptor: CredentialProductFormDescriptor::from_credential_form(credential_form),
        view: make_credential_view_for_form(credential_form, digest, tag),
    })
    .expect("deterministic SingleUseCredentialProduct encodes validly")
}

pub(super) fn make_witness_for_form(
    credential_form: CredentialForm,
    origin: WitnessOrigin,
    digest: ParameterSetDigest,
    tag: u8,
) -> ReissueWitnessProduct {
    let form_descriptor = ReissueWitnessFormDescriptor::resolve(credential_form, origin);
    let e_rest = || {
        make_secret(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
            },
            tag,
        )
    };
    let coset = || {
        make_secret(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: MIN_C12_MP_COSET_PERTURBATION_R_BYTES,
            },
            tag.wrapping_add(1),
        )
    };
    let scalar_a = || {
        make_secret(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            tag.wrapping_add(2),
        )
    };
    let scalar_b = || {
        make_secret(
            SecretFormDescriptor::ProtocolWitness {
                declared_byte_length: PAIRING_SCALAR_BYTES,
            },
            tag.wrapping_add(3),
        )
    };
    let view = match form_descriptor {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint => {
            ReissueWitnessView::C12MpCat5AssetMint(C12MpMintWitnessMaterialView {
                parameter_set_digest: digest,
                credential_e_rest: e_rest(),
            })
        }
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer => {
            ReissueWitnessView::C12MpCat5AssetTransfer(C12MpTransferWitnessMaterialView {
                parameter_set_digest: digest,
                credential_e_rest: e_rest(),
                coset_perturbation_r: coset(),
            })
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetMint => {
            ReissueWitnessView::C12MpCat3AssetMint(C12MpMintWitnessMaterialView {
                parameter_set_digest: digest,
                credential_e_rest: e_rest(),
            })
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
            ReissueWitnessView::C12MpCat3AssetTransfer(C12MpTransferWitnessMaterialView {
                parameter_set_digest: digest,
                credential_e_rest: e_rest(),
                coset_perturbation_r: coset(),
            })
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(BonehBoyenMintWitnessMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar_a(),
                issuance_scalar_r: scalar_b(),
            })
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(
                BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    rerandomization_scalar_s: scalar_a(),
                },
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(
                BonehBoyenMintWitnessMaterialView {
                    parameter_set_digest: digest,
                    master_scalar_alpha: scalar_a(),
                    issuance_scalar_r: scalar_b(),
                },
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(
                BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    rerandomization_scalar_s: scalar_a(),
                },
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
            ReissueWitnessView::BonehBoyenBn254AssetMint(BonehBoyenMintWitnessMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar_a(),
                issuance_scalar_r: scalar_b(),
            })
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
            ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    rerandomization_scalar_s: scalar_a(),
                },
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
            ReissueWitnessView::BonehBoyenBn254EntitlementMint(BonehBoyenMintWitnessMaterialView {
                parameter_set_digest: digest,
                master_scalar_alpha: scalar_a(),
                issuance_scalar_r: scalar_b(),
            })
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
                BonehBoyenTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    rerandomization_scalar_s: scalar_a(),
                },
            )
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
            ReissueWitnessView::AlternativeDDualEntitlementMint(
                AlternativeDMintWitnessMaterialView {
                    parameter_set_digest: digest,
                    credential_e_rest: e_rest(),
                    master_scalar_alpha: scalar_a(),
                    issuance_scalar_r: scalar_b(),
                },
            )
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                AlternativeDTransferWitnessMaterialView {
                    parameter_set_digest: digest,
                    credential_e_rest: e_rest(),
                    coset_perturbation_r: coset(),
                    rerandomization_scalar_s: scalar_a(),
                },
            )
        }
    };
    ReissueWitnessProduct::try_new(ReissueWitnessProductConstructorParams {
        form_descriptor,
        view,
    })
    .expect("deterministic ReissueWitnessProduct encodes validly")
}
