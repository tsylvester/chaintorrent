//! Unit tests for escrow KEM and self-grant delivery input slot form constructor in [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, EncapsulatedKeyFormDescriptor, SidecarEntryFormDescriptor,
    SidecarWrapSuiteIdentifier, WrappedPieceGroupKeyFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IdentityScope, IssuanceSecretFormDescriptor,
    ParameterSetFormDescriptor, ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::IntervalIndexFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor, WrapCoinsFormDescriptor,
};

use super::interface::{EscrowKemAndDeliveryInputForm, FirstFinderStageDeclarationError};
use super::mock::{
    EscrowKemAndDeliveryInputFormConstructorParamsOverrides,
    build_escrow_kem_and_delivery_input_form_constructor_params,
};

/// Covers: FF-04, FF-06, FF-07, CR-05, BRANCH-ESCROW-KEM-NON-ASSET-SCOPE, BRANCH-ESCROW-KEM-ISSUANCE-CUSTODY-REFUSED, BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH, BRANCH-ESCROW-KEM-VALID
/// Contract: EscrowKemAndDeliveryInputForm::try_new enforces asset-scoped KEM, CustodyProtected AssetScoped issuance secret, suite/wrap alignment, and genesis-zero Mint self-grant delivery alignment.
/// Arrange: valid C12MpCat5Asset params plus failing params for every error variant of EscrowKemAndDeliveryInputForm::try_new.
/// Act: invoke EscrowKemAndDeliveryInputForm::try_new on valid and failing parameter fixtures.
/// Assert: valid params return Ok matching accessors; every invalid case returns its exact FirstFinderStageDeclarationError variant.
#[test]
fn escrow_kem_and_delivery_input_form_validates_scope_custody_and_self_grant() {
    // Arrange
    let valid_params = build_escrow_kem_and_delivery_input_form_constructor_params(
        EscrowKemAndDeliveryInputFormConstructorParamsOverrides::default(),
    );
    let unscoped_custody = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::IssuanceSecret {
            declared_byte_length: 64,
        },
    };
    let memory_only_custody = SingleUseFormDescriptor::AssetScoped {
        secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: 32,
        },
    };
    let error_cases = [
        (
            "non_asset_parameter_set_scope",
            "BRANCH-ESCROW-KEM-NON-ASSET-SCOPE",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    parameter_set_form: Some(
                        ParameterSetFormDescriptor::AlternativeDDualEntitlement,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonAssetEscrowIdentityScope {
                actual_scope: IdentityScope::Entitlement,
            },
        ),
        (
            "unscoped_issuance_secret_custody",
            "BRANCH-ESCROW-KEM-ISSUANCE-CUSTODY-REFUSED",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    issuance_secret_custody_form: Some(unscoped_custody),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonCustodyProtectedIssuanceSecret {
                actual_form: unscoped_custody,
            },
        ),
        (
            "memory_only_issuance_secret_custody",
            "BRANCH-ESCROW-KEM-ISSUANCE-CUSTODY-REFUSED",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    issuance_secret_custody_form: Some(memory_only_custody),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonCustodyProtectedIssuanceSecret {
                actual_form: memory_only_custody,
            },
        ),
        (
            "issuance_secret_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    issuance_secret_form: Some(IssuanceSecretFormDescriptor::C12MpCat3Asset),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "credential_product_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    credential_product_form: Some(CredentialProductFormDescriptor::C12MpCat3Asset),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "reissue_witness_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    reissue_witness_form: Some(ReissueWitnessFormDescriptor::C12MpCat3AssetMint),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "capsule_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::BonehBoyenBls12_381Asset,
            },
        ),
        (
            "encapsulated_key_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    encapsulated_key_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "sidecar_entry_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    sidecar_entry_form: Some(SidecarEntryFormDescriptor::C12MpCat3AssetKmac256),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "self_grant_statement_credential_form_mismatch",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    self_grant_statement_form: Some(
                        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::EscrowCredentialFormDisagreement {
                parameter_set_form: CredentialForm::C12MpCat5Asset,
                mismatched_form: CredentialForm::C12MpCat3Asset,
            },
        ),
        (
            "non_mint_witness_origin",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    reissue_witness_form: Some(
                        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonMintWitnessOrigin {
                actual_origin: WitnessOrigin::TransferReissue,
            },
        ),
        (
            "incompatible_sidecar_wrap_suite",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    wrapped_piece_group_key_form: Some(
                        WrappedPieceGroupKeyFormDescriptor::Blake3KeyedSixtyFourIvSixtyFour,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatibleSidecarWrapSuite {
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            "incompatible_finder_envelope_public_key",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    finder_envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatibleFinderEnvelopePublicKeyForm {
                expected_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                actual_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            },
        ),
        (
            "incompatible_self_grant_envelope_form",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    self_grant_envelope_form: Some(
                        EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatibleSelfGrantEnvelopeForm {
                expected_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                actual_form: EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe,
            },
        ),
        (
            "incompatible_self_grant_wrap_coins",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    self_grant_wrap_coins_form: Some(WrapCoinsFormDescriptor::C12MpCat3AssetMlwe),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatibleEnvelopeOrWrapCoinsForm {
                envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
                wrap_coins_form: WrapCoinsFormDescriptor::C12MpCat3AssetMlwe,
            },
        ),
        (
            "self_grant_statement_refuses_mint",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    parameter_set_form: Some(ParameterSetFormDescriptor::BonehBoyenBls12_381Asset),
                    issuance_secret_form: Some(
                        IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    credential_product_form: Some(
                        CredentialProductFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    reissue_witness_form: Some(
                        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint,
                    ),
                    capsule_form: Some(CapsuleFormDescriptor::BonehBoyenBls12_381Asset),
                    encapsulated_key_form: Some(
                        EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset,
                    ),
                    sidecar_entry_form: Some(
                        SidecarEntryFormDescriptor::BonehBoyenBls12_381AssetKmac256,
                    ),
                    finder_envelope_public_key_form: Some(
                        EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
                    ),
                    self_grant_envelope_form: Some(
                        EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    ),
                    self_grant_wrap_coins_form: Some(
                        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                    ),
                    self_grant_statement_form: Some(
                        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
                    ),
                    self_grant_proof_form: Some(
                        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::SelfGrantStatementRefusesMint {
                statement_form:
                    DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer,
            },
        ),
        (
            "incompatible_self_grant_delivery_proof",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    self_grant_proof_form: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::IncompatibleSelfGrantDeliveryForm {
                expected_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB,
                actual_proof_form: DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA,
            },
        ),
        (
            "non_genesis_self_grant_interval",
            "BRANCH-ESCROW-KEM-SELF-GRANT-MISMATCH",
            build_escrow_kem_and_delivery_input_form_constructor_params(
                EscrowKemAndDeliveryInputFormConstructorParamsOverrides {
                    self_grant_interval_form: Some(
                        IntervalIndexFormDescriptor::PostGenesisPositive,
                    ),
                    ..Default::default()
                },
            ),
            FirstFinderStageDeclarationError::NonGenesisSelfGrantIntervalForm {
                actual_form: IntervalIndexFormDescriptor::PostGenesisPositive,
            },
        ),
    ];

    // Act
    let built = EscrowKemAndDeliveryInputForm::try_new(valid_params);
    let error_results: Vec<_> = error_cases
        .into_iter()
        .map(|(case_name, branch_tag, params, expected_err)| {
            (
                case_name,
                branch_tag,
                EscrowKemAndDeliveryInputForm::try_new(params),
                expected_err,
            )
        })
        .collect();

    // Assert
    let form = built.expect("valid escrow KEM form must succeed");
    assert_eq!(form.parameter_set_form(), valid_params.parameter_set_form);
    assert_eq!(
        form.issuance_secret_form(),
        valid_params.issuance_secret_form
    );
    assert_eq!(
        form.issuance_secret_custody_form(),
        valid_params.issuance_secret_custody_form
    );
    assert_eq!(
        form.credential_product_form(),
        valid_params.credential_product_form
    );
    assert_eq!(
        form.reissue_witness_form(),
        valid_params.reissue_witness_form
    );
    assert_eq!(form.capsule_form(), valid_params.capsule_form);
    assert_eq!(
        form.encapsulated_key_form(),
        valid_params.encapsulated_key_form
    );
    assert_eq!(
        form.wrapped_piece_group_key_form(),
        valid_params.wrapped_piece_group_key_form
    );
    assert_eq!(form.sidecar_entry_form(), valid_params.sidecar_entry_form);
    assert_eq!(
        form.finder_envelope_public_key_form(),
        valid_params.finder_envelope_public_key_form
    );
    assert_eq!(
        form.self_grant_envelope_form(),
        valid_params.self_grant_envelope_form
    );
    assert_eq!(
        form.self_grant_wrap_coins_form(),
        valid_params.self_grant_wrap_coins_form
    );
    assert_eq!(
        form.self_grant_statement_form(),
        valid_params.self_grant_statement_form
    );
    assert_eq!(
        form.self_grant_proof_form(),
        valid_params.self_grant_proof_form
    );
    assert_eq!(
        form.self_grant_interval_form(),
        IntervalIndexFormDescriptor::GenesisZero
    );
    for (case_name, branch_tag, actual, expected_err) in error_results {
        assert_eq!(actual, Err(expected_err), "{case_name} ({branch_tag})");
    }
} // escrow_kem_and_delivery_input_form_validates_scope_custody_and_self_grant
