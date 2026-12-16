//! Unit tests for closed bounded `*FormDescriptor` boundary admission and typed `*View` projections (`CD-08@v2`, `CR-08@v3`, `XA-01@v3`).

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::{
    AlgebraicCapabilityChoice, BonehBoyenBls12_381CredentialMaterialViewOverrides,
    BonehBoyenBls12_381ParameterSetMaterialViewOverrides,
    BonehBoyenIssuanceSecretMaterialViewOverrides, BonehBoyenMintWitnessMaterialViewOverrides,
    BonehBoyenTransferWitnessMaterialViewOverrides, C12MpCredentialMaterialViewOverrides,
    C12MpIssuanceSecretMaterialViewOverrides, C12MpMintWitnessMaterialViewOverrides,
    C12MpParameterSetMaterialViewOverrides, CredentialForm, CredentialFormsDomain,
    CredentialFormsError, CredentialProductFormDescriptor, CredentialView, IdentityScope,
    IssuanceSecretFormDescriptor, IssuanceSecretView, ParameterSetFormDescriptor, ParameterSetView,
    ReissueWitnessFormDescriptor, ReissueWitnessView, WitnessOrigin,
    build_boneh_boyen_bls12_381_credential_material_view,
    build_boneh_boyen_bls12_381_parameter_set_material_view,
    build_boneh_boyen_issuance_secret_material_view, build_boneh_boyen_mint_witness_material_view,
    build_boneh_boyen_transfer_witness_material_view, build_c12_mp_credential_material_view,
    build_c12_mp_issuance_secret_material_view, build_c12_mp_mint_witness_material_view,
    build_c12_mp_parameter_set_material_view,
};
use crate::deployment_identity::{
    ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

/// Covers: CD-08@v2, CR-08@v3, XA-01@v3, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS@v2, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN@v2
/// Contract: all four *FormDescriptor types and *View types expose canonical spellings, nonzero wire codes, exact credential_form/capability_choice/identity_scope/witness_origin/parameter_set_digest projections across Category 5 and Category 3 forms, admit known names and wire codes, and refuse unknown boundary inputs.
/// Arrange: ALL variants of ParameterSetFormDescriptor (7), IssuanceSecretFormDescriptor (7), CredentialProductFormDescriptor (7), ReissueWitnessFormDescriptor (14), and built *View instances (including C12MpCat5Asset* and C12MpCat3Asset*) carrying an explicit ParameterSetDigest.
/// Act: evaluate name, wire_code, try_from_name, try_from_wire_code, from_credential_form, resolve, and *View projections across all descriptors and views, plus unknown boundary names and wire codes.
/// Assert: every descriptor round-trips its name and wire code, matches CredentialForm/WitnessOrigin projections, every view projects its exact form_descriptor and &ParameterSetDigest, and unknown names/codes fail with domain-specific errors.
#[test]
fn form_descriptors_and_views_expose_projections_and_enforce_boundary_admission() {
    // Arrange
    let digest =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let param_cat5_view = ParameterSetView::C12MpCat5Asset(
        build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpParameterSetMaterialViewOverrides::default()
        }),
    );
    let param_cat3_view = ParameterSetView::C12MpCat3Asset(
        build_c12_mp_parameter_set_material_view(C12MpParameterSetMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpParameterSetMaterialViewOverrides::default()
        }),
    );
    let param_bls_ent_view = ParameterSetView::BonehBoyenBls12_381Entitlement(
        build_boneh_boyen_bls12_381_parameter_set_material_view(
            BonehBoyenBls12_381ParameterSetMaterialViewOverrides {
                parameter_set_digest: Some(digest.clone()),
                ..BonehBoyenBls12_381ParameterSetMaterialViewOverrides::default()
            },
        ),
    );
    let sec_cat5_view = IssuanceSecretView::C12MpCat5Asset(
        build_c12_mp_issuance_secret_material_view(C12MpIssuanceSecretMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpIssuanceSecretMaterialViewOverrides::default()
        }),
    );
    let sec_cat3_view = IssuanceSecretView::C12MpCat3Asset(
        build_c12_mp_issuance_secret_material_view(C12MpIssuanceSecretMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpIssuanceSecretMaterialViewOverrides::default()
        }),
    );
    let sec_bb_view = IssuanceSecretView::BonehBoyenBn254Entitlement(
        build_boneh_boyen_issuance_secret_material_view(
            BonehBoyenIssuanceSecretMaterialViewOverrides {
                parameter_set_digest: Some(digest.clone()),
                ..BonehBoyenIssuanceSecretMaterialViewOverrides::default()
            },
        ),
    );
    let cred_cat5_view = CredentialView::C12MpCat5Asset(build_c12_mp_credential_material_view(
        C12MpCredentialMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpCredentialMaterialViewOverrides::default()
        },
    ));
    let cred_cat3_view = CredentialView::C12MpCat3Asset(build_c12_mp_credential_material_view(
        C12MpCredentialMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpCredentialMaterialViewOverrides::default()
        },
    ));
    let cred_bls_view = CredentialView::BonehBoyenBls12_381Asset(
        build_boneh_boyen_bls12_381_credential_material_view(
            BonehBoyenBls12_381CredentialMaterialViewOverrides {
                parameter_set_digest: Some(digest.clone()),
                ..BonehBoyenBls12_381CredentialMaterialViewOverrides::default()
            },
        ),
    );
    let wit_mint_cat5_view = ReissueWitnessView::C12MpCat5AssetMint(
        build_c12_mp_mint_witness_material_view(C12MpMintWitnessMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpMintWitnessMaterialViewOverrides::default()
        }),
    );
    let wit_mint_cat3_view = ReissueWitnessView::C12MpCat3AssetMint(
        build_c12_mp_mint_witness_material_view(C12MpMintWitnessMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..C12MpMintWitnessMaterialViewOverrides::default()
        }),
    );
    let wit_transfer_view = ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(
        build_boneh_boyen_transfer_witness_material_view(
            BonehBoyenTransferWitnessMaterialViewOverrides {
                parameter_set_digest: Some(digest.clone()),
                ..BonehBoyenTransferWitnessMaterialViewOverrides::default()
            },
        ),
    );
    let wit_bb_mint_view = ReissueWitnessView::BonehBoyenBn254AssetMint(
        build_boneh_boyen_mint_witness_material_view(BonehBoyenMintWitnessMaterialViewOverrides {
            parameter_set_digest: Some(digest.clone()),
            ..BonehBoyenMintWitnessMaterialViewOverrides::default()
        }),
    );

    // Act
    let bad_param_name = ParameterSetFormDescriptor::try_from_name("parameter_set_unknown");
    let bad_param_code = ParameterSetFormDescriptor::try_from_wire_code(0);
    let bad_sec_name = IssuanceSecretFormDescriptor::try_from("issuance_secret_unknown");
    let bad_sec_code = IssuanceSecretFormDescriptor::try_from(8_u8);
    let bad_cred_name = CredentialProductFormDescriptor::try_from_name("credential_unknown");
    let bad_cred_code = CredentialProductFormDescriptor::try_from_wire_code(99);
    let bad_wit_name = ReissueWitnessFormDescriptor::try_from("reissue_witness_unknown");
    let bad_wit_code = ReissueWitnessFormDescriptor::try_from(15_u8);

    // Assert
    for cf in CredentialForm::ALL {
        let pf = ParameterSetFormDescriptor::from_credential_form(cf);
        assert!(pf.name().starts_with("parameter_set_"));
        assert_eq!(pf.wire_code(), cf.wire_code());
        assert_eq!(pf.credential_form(), cf);
        assert_eq!(pf.capability_choice(), cf.capability_choice());
        assert_eq!(pf.identity_scope(), cf.identity_scope());
        assert_eq!(ParameterSetFormDescriptor::try_from_name(pf.name()), Ok(pf));
        assert_eq!(ParameterSetFormDescriptor::try_from(pf.wire_code()), Ok(pf));

        let isf = IssuanceSecretFormDescriptor::from_credential_form(cf);
        assert!(isf.name().starts_with("issuance_secret_"));
        assert_eq!(isf.wire_code(), cf.wire_code());
        assert_eq!(isf.credential_form(), cf);
        assert_eq!(isf.capability_choice(), cf.capability_choice());
        assert_eq!(isf.identity_scope(), cf.identity_scope());
        assert_eq!(IssuanceSecretFormDescriptor::try_from(isf.name()), Ok(isf));
        assert_eq!(
            IssuanceSecretFormDescriptor::try_from_wire_code(isf.wire_code()),
            Ok(isf)
        );

        let cpf = CredentialProductFormDescriptor::from_credential_form(cf);
        assert!(cpf.name().starts_with("credential_"));
        assert_eq!(cpf.wire_code(), cf.wire_code());
        assert_eq!(cpf.credential_form(), cf);
        assert_eq!(cpf.capability_choice(), cf.capability_choice());
        assert_eq!(cpf.identity_scope(), cf.identity_scope());
        assert_eq!(
            CredentialProductFormDescriptor::try_from_name(cpf.name()),
            Ok(cpf)
        );
        assert_eq!(
            CredentialProductFormDescriptor::try_from(cpf.wire_code()),
            Ok(cpf)
        );

        for origin in WitnessOrigin::ALL {
            let rwf = ReissueWitnessFormDescriptor::resolve(cf, origin);
            assert!(rwf.name().starts_with("reissue_witness_"));
            assert_eq!(rwf.credential_form(), cf);
            assert_eq!(rwf.witness_origin(), origin);
            assert_eq!(rwf.capability_choice(), cf.capability_choice());
            assert_eq!(rwf.identity_scope(), cf.identity_scope());
            assert_eq!(
                ReissueWitnessFormDescriptor::try_from_name(rwf.name()),
                Ok(rwf)
            );
            assert_eq!(
                ReissueWitnessFormDescriptor::try_from_wire_code(rwf.wire_code()),
                Ok(rwf)
            );
        }
    }
    assert_eq!(
        ReissueWitnessFormDescriptor::ALL.map(ReissueWitnessFormDescriptor::wire_code),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
    );

    assert_eq!(
        param_cat5_view.form_descriptor(),
        ParameterSetFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(
        param_cat5_view.credential_form(),
        CredentialForm::C12MpCat5Asset
    );
    assert_eq!(
        param_cat5_view.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat5
    );
    assert_eq!(param_cat5_view.identity_scope(), IdentityScope::Asset);
    assert_eq!(param_cat5_view.parameter_set_digest(), &digest);
    assert_eq!(
        param_cat3_view.form_descriptor(),
        ParameterSetFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(
        param_cat3_view.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat3
    );
    assert_eq!(param_cat3_view.parameter_set_digest(), &digest);
    assert_eq!(
        param_bls_ent_view.identity_scope(),
        IdentityScope::Entitlement
    );
    assert_eq!(param_bls_ent_view.parameter_set_digest(), &digest);

    assert_eq!(
        sec_cat5_view.form_descriptor(),
        IssuanceSecretFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(sec_cat5_view.parameter_set_digest(), &digest);
    assert_eq!(
        sec_cat3_view.form_descriptor(),
        IssuanceSecretFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(sec_cat3_view.parameter_set_digest(), &digest);
    assert_eq!(
        sec_bb_view.capability_choice(),
        AlgebraicCapabilityChoice::Bn254
    );
    assert_eq!(sec_bb_view.parameter_set_digest(), &digest);

    assert_eq!(
        cred_cat5_view.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat5Asset
    );
    assert_eq!(cred_cat5_view.parameter_set_digest(), &digest);
    assert_eq!(
        cred_cat3_view.form_descriptor(),
        CredentialProductFormDescriptor::C12MpCat3Asset
    );
    assert_eq!(cred_cat3_view.parameter_set_digest(), &digest);
    assert_eq!(
        cred_bls_view.credential_form(),
        CredentialForm::BonehBoyenBls12_381Asset
    );
    assert_eq!(cred_bls_view.parameter_set_digest(), &digest);

    assert_eq!(
        wit_mint_cat5_view.form_descriptor(),
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint
    );
    assert_eq!(
        wit_mint_cat5_view.witness_origin(),
        WitnessOrigin::MintIssuance
    );
    assert_eq!(wit_mint_cat5_view.parameter_set_digest(), &digest);
    assert_eq!(
        wit_mint_cat3_view.form_descriptor(),
        ReissueWitnessFormDescriptor::C12MpCat3AssetMint
    );
    assert_eq!(
        wit_mint_cat3_view.capability_choice(),
        AlgebraicCapabilityChoice::ModuleLweCat3
    );
    assert_eq!(wit_mint_cat3_view.parameter_set_digest(), &digest);
    assert_eq!(
        wit_transfer_view.witness_origin(),
        WitnessOrigin::TransferReissue
    );
    assert_eq!(
        wit_transfer_view.identity_scope(),
        IdentityScope::Entitlement
    );
    assert_eq!(wit_transfer_view.parameter_set_digest(), &digest);
    assert_eq!(
        wit_bb_mint_view.capability_choice(),
        AlgebraicCapabilityChoice::Bn254
    );
    assert_eq!(wit_bb_mint_view.parameter_set_digest(), &digest);

    assert_eq!(
        bad_param_name,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::ParameterSetForm,
            unrecognized_name: "parameter_set_unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_param_code,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::ParameterSetForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_sec_name,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::IssuanceSecretForm,
            unrecognized_name: "issuance_secret_unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_sec_code,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::IssuanceSecretForm,
            wire_code: 8,
        })
    );
    assert_eq!(
        bad_cred_name,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::CredentialProductForm,
            unrecognized_name: "credential_unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_cred_code,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::CredentialProductForm,
            wire_code: 99,
        })
    );
    assert_eq!(
        bad_wit_name,
        Err(CredentialFormsError::UnknownIdentifierName {
            domain: CredentialFormsDomain::ReissueWitnessForm,
            unrecognized_name: "reissue_witness_unknown".to_owned(),
        })
    );
    assert_eq!(
        bad_wit_code,
        Err(CredentialFormsError::UnknownWireCode {
            domain: CredentialFormsDomain::ReissueWitnessForm,
            wire_code: 15,
        })
    );
} // form_descriptors_and_views_expose_projections_and_enforce_boundary_admission
