//! Non-present `MerkleRootProduct` and secret/non-presence `SingleUseWrapper` fixture generators for [`super::contract_consumer_probes`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind, MerkleRoot,
    MerkleRootConstructorParams, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParams, MerkleRootView,
};

use crate::declaration::RedirectIdentifier;

use super::contract_core::violation;
use super::interface_contract::{RedirectContractCheck, RedirectContractViolation};

pub(super) fn non_present_root_products(
    codec_kind: MerkleCodecKind,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<Vec<(&'static str, MerkleRootProduct)>, RedirectContractViolation> {
    let scheme_id = CommitmentSchemeId::CtMerkle512_4kV1;
    let make_root = |fill: u8| {
        MerkleRoot::try_new(MerkleRootConstructorParams {
            scheme_id,
            bytes: [fill; MERKLE_ROOT_BYTE_LENGTH],
        })
        .map_err(|err| violation(check, member, format!("failed to build MerkleRoot: {err}")))
    };
    let absent = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextAbsent { codec_kind },
        view: MerkleRootView::PlaintextAbsent,
    })
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build PlaintextAbsent: {err}"),
        )
    })?;
    let ciphertext = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Ciphertext {
            scheme_id,
            codec_kind,
        },
        view: MerkleRootView::Ciphertext {
            scheme_id,
            root: make_root(0x22_u8)?,
        },
    })
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build Ciphertext root: {err}"),
        )
    })?;
    let sidecar = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::Sidecar {
            scheme_id,
            codec_kind,
        },
        view: MerkleRootView::Sidecar {
            scheme_id,
            root: make_root(0x33_u8)?,
        },
    })
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build Sidecar root: {err}"),
        )
    })?;
    let claim_set = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::ClaimSet { codec_kind },
        view: MerkleRootView::ClaimSet {
            root: make_root(0x44_u8)?,
        },
    })
    .map_err(|err| {
        violation(
            check,
            member,
            format!("failed to build ClaimSet root: {err}"),
        )
    })?;
    Ok(vec![
        ("plaintext_absent_root", absent),
        ("ciphertext_root", ciphertext),
        ("sidecar_root", sidecar),
        ("claim_set_root", claim_set),
    ])
}

pub(super) fn build_disallowed_single_use_wrappers(
    byte_length: usize,
    check: RedirectContractCheck,
    member: RedirectIdentifier,
) -> Result<Vec<(&'static str, SingleUseWrapper, SingleUseWrapper)>, RedirectContractViolation> {
    let secret_form = SecretFormDescriptor::ProtocolWitness {
        declared_byte_length: byte_length,
    };
    let secret_descriptors = [
        (
            "secret_unscoped_single_use",
            SingleUseFormDescriptor::Unscoped { secret_form },
        ),
        (
            "secret_asset_scoped_single_use",
            SingleUseFormDescriptor::AssetScoped { secret_form },
        ),
        (
            "secret_entitlement_scoped_single_use",
            SingleUseFormDescriptor::EntitlementScoped { secret_form },
        ),
    ];
    let mut wrappers = Vec::new();
    for (idx, (label, descriptor)) in secret_descriptors.into_iter().enumerate() {
        let fill = u8::try_from(idx.saturating_add(0x61)).unwrap_or(0x61_u8);
        let make_one = || {
            let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![fill; byte_length],
            })
            .map_err(|err| violation(check, member, format!("secret wrapper failed: {err}")))?;
            SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: descriptor,
                material: SingleUseMaterial::Secret(secret),
            })
            .map_err(|err| violation(check, member, format!("single-use wrapper failed: {err}")))
        };
        wrappers.push((label, make_one()?, make_one()?));
    }
    let public_kinds = [
        (
            "public_deployment_id",
            PublicSingleUseMaterialKind::DeploymentId,
        ),
        (
            "public_cipher_iv",
            PublicSingleUseMaterialKind::PayloadCipherIv,
        ),
        (
            "public_signed_intent",
            PublicSingleUseMaterialKind::SignedIntent,
        ),
        (
            "public_claim_voucher",
            PublicSingleUseMaterialKind::ClaimVoucher,
        ),
    ];
    for (idx, (label, material_kind)) in public_kinds.into_iter().enumerate() {
        let fill = u8::try_from(idx.saturating_add(0x71)).unwrap_or(0x71_u8);
        let descriptor = SingleUseFormDescriptor::PublicUnscoped {
            material_kind,
            declared_byte_length: byte_length,
        };
        let make_one = || {
            SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
                form_descriptor: descriptor,
                material: SingleUseMaterial::Public(vec![fill; byte_length]),
            })
            .map_err(|err| violation(check, member, format!("single-use wrapper failed: {err}")))
        };
        wrappers.push((label, make_one()?, make_one()?));
    }
    Ok(wrappers)
}
