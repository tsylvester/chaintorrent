//! Unit tests for invariant-guarded fresh-input constructors, [`IdentityStageFreshInput`] form projections, and pre-effect single-use input extraction in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProductConstructorParamsOverrides, WrapCoinsFormDescriptor,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_secret_key_product,
    build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use subtle::ConstantTimeEq;

use super::interface::{
    CoordinateQ17gPairingFreshInput, IdentityStageDeclarationError, IdentityStageFreshInput,
    IdentityStageInputFormBundle, IdentityStageOperationKind, IdentityStageUnconsumedInputs,
    MAX_REVOCATION_VIEW_AGE_SECONDS, MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInput,
    RotateAuthorityFreshInput, UpgradeCustodyInPlaceFreshInput,
};
use super::mock::{
    BindIdentityFreshInputOverrides, CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    DeviceMutationFreshInputOverrides, PurgeRevokedDeviceFreshInputConstructorParamsOverrides,
    RecoverIdentityFreshInputOverrides, RegisterEnvelopeKeysFreshInputOverrides,
    RotateAuthorityFreshInputConstructorParamsOverrides, RotatePqKeyCommitmentFreshInputOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides, build_bind_identity_fresh_input,
    build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_fresh_input_constructor_params,
    build_device_mutation_fresh_input, build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_fresh_input_constructor_params, build_recover_identity_fresh_input,
    build_register_envelope_keys_fresh_input, build_rotate_authority_fresh_input,
    build_rotate_authority_fresh_input_constructor_params,
    build_rotate_pq_key_commitment_fresh_input, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_fresh_input_constructor_params,
};

/// Covers: IW-05, X33, BRANCH-FRESH-Q17G-PAIRING-INVALID, BRANCH-FRESH-Q17G-PAIRING-VALID
/// Contract: CoordinateQ17gPairingFreshInput::try_new refuses non-recipient envelope secrets, non-pairwise wrap coins, and non-PresenceConfirmationNonce single-use tokens, and constructs valid inputs with matching getters.
/// Arrange: three invalid Q17g fresh-input parameter records and one valid record.
/// Act: invoke CoordinateQ17gPairingFreshInput::try_new on all four records.
/// Assert: exact typed errors for each refusal and matching form descriptors on the valid input.
#[test]
fn coordinate_q17g_pairing_fresh_input_enforces_secret_coins_and_presence_forms() {
    // Arrange
    let non_recipient_secret = build_coordinate_q17g_pairing_fresh_input_constructor_params(
        CoordinateQ17gPairingFreshInputConstructorParamsOverrides {
            recipient_envelope_secret: Some(build_envelope_secret_key_product(
                EnvelopeSecretKeyProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                    ),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let non_pairwise_coins = build_coordinate_q17g_pairing_fresh_input_constructor_params(
        CoordinateQ17gPairingFreshInputConstructorParamsOverrides {
            pairwise_wrap_coins: Some(build_wrap_coins_product(
                WrapCoinsProductConstructorParamsOverrides {
                    form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let wrong_presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 32,
    };
    let non_presence_token = build_coordinate_q17g_pairing_fresh_input_constructor_params(
        CoordinateQ17gPairingFreshInputConstructorParamsOverrides {
            presence_confirmation: Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(wrong_presence_form),
                    material: None,
                },
            )),
            ..Default::default()
        },
    );
    let valid_params = build_coordinate_q17g_pairing_fresh_input_constructor_params(
        CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
    );

    // Act
    let res_non_recipient = CoordinateQ17gPairingFreshInput::try_new(non_recipient_secret);
    let res_non_pairwise = CoordinateQ17gPairingFreshInput::try_new(non_pairwise_coins);
    let res_non_presence = CoordinateQ17gPairingFreshInput::try_new(non_presence_token);
    let res_valid = CoordinateQ17gPairingFreshInput::try_new(valid_params);

    // Assert
    assert_eq!(
        res_non_recipient,
        Err(IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        })
    );
    assert_eq!(
        res_non_pairwise,
        Err(
            IdentityStageDeclarationError::InvalidPairwiseWrapCoinsForm {
                actual_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
            }
        )
    );
    assert_eq!(
        res_non_presence,
        Err(
            IdentityStageDeclarationError::InvalidPresenceConfirmationForm {
                actual_form: wrong_presence_form,
            }
        )
    );
    let valid = res_valid.expect("valid Q17g fresh input succeeds");
    assert_eq!(
        valid.recipient_envelope_secret().form_descriptor(),
        EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
    );
    assert_eq!(
        valid.pairwise_wrap_coins().form_descriptor(),
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync
    );
    assert!(matches!(
        valid.presence_confirmation().form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            ..
        }
    ));
} // coordinate_q17g_pairing_fresh_input_enforces_secret_coins_and_presence_forms

/// Covers: EC-04, IW-02, IW-04, IW-06, BRANCH-FRESH-PURGE-AGE-OUT-OF-BOUNDS, BRANCH-FRESH-PURGE-VALID, BRANCH-FRESH-CUSTODY-UPGRADE-INVALID, BRANCH-FRESH-CUSTODY-UPGRADE-VALID, BRANCH-FRESH-AUTHORITY-ROTATION-UNCHANGED, BRANCH-FRESH-AUTHORITY-ROTATION-VALID
/// Contract: PurgeRevokedDeviceFreshInput, UpgradeCustodyInPlaceFreshInput, and RotateAuthorityFreshInput refuse out-of-bounds ages, zero adapter versions, zero wrapping-key/derivation digests, MemoryOnly secrets, and identical authority principals while admitting valid inputs.
/// Arrange: invalid and boundary-valid constructor parameters for purge, custody upgrade, and authority rotation fresh inputs.
/// Act: invoke try_new on every invalid and valid parameter record.
/// Assert: exact typed errors on every violation and exact getters on every valid constructed input.
#[test]
fn purge_custody_upgrade_and_authority_rotation_fresh_inputs_enforce_invariants() {
    // Arrange
    let purge_too_old = build_purge_revoked_device_fresh_input_constructor_params(
        PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
            revocation_view_age_seconds: Some(MAX_REVOCATION_VIEW_AGE_SECONDS + 1),
            ..Default::default()
        },
    );
    let purge_zero_age_ok = build_purge_revoked_device_fresh_input_constructor_params(
        PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
            revocation_view_age_seconds: Some(0),
            ..Default::default()
        },
    );
    let upgrade_zero_ver = build_upgrade_custody_in_place_fresh_input_constructor_params(
        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
            previous_adapter_version: Some(0),
            ..Default::default()
        },
    );
    let upgrade_zero_key_id = build_upgrade_custody_in_place_fresh_input_constructor_params(
        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
            wrapping_key_id: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let upgrade_zero_deriv = build_upgrade_custody_in_place_fresh_input_constructor_params(
        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
            derivation_params_digest: Some([0_u8; BYTES64_IDENTIFIER_BYTES]),
            ..Default::default()
        },
    );
    let upgrade_memory_only = build_upgrade_custody_in_place_fresh_input_constructor_params(
        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
            custody_secret: Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SecretFormDescriptor::DecryptedCredential {
                        declared_byte_length: 32,
                    }),
                    secret_bytes: None,
                },
            )),
            ..Default::default()
        },
    );
    let upgrade_valid_params = build_upgrade_custody_in_place_fresh_input_constructor_params(
        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default(),
    );
    let same_principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let rotate_same = build_rotate_authority_fresh_input_constructor_params(
        RotateAuthorityFreshInputConstructorParamsOverrides {
            current_authority: Some(same_principal.clone()),
            successor_authority: Some(same_principal),
            ..Default::default()
        },
    );
    let rotate_valid_params = build_rotate_authority_fresh_input_constructor_params(
        RotateAuthorityFreshInputConstructorParamsOverrides::default(),
    );

    // Act
    let res_purge_too_old = PurgeRevokedDeviceFreshInput::try_new(purge_too_old);
    let res_purge_ok = PurgeRevokedDeviceFreshInput::try_new(purge_zero_age_ok);
    let res_upgrade_zero_ver = UpgradeCustodyInPlaceFreshInput::try_new(upgrade_zero_ver);
    let res_upgrade_zero_key_id = UpgradeCustodyInPlaceFreshInput::try_new(upgrade_zero_key_id);
    let res_upgrade_zero_deriv = UpgradeCustodyInPlaceFreshInput::try_new(upgrade_zero_deriv);
    let res_upgrade_memory_only = UpgradeCustodyInPlaceFreshInput::try_new(upgrade_memory_only);
    let res_upgrade_ok = UpgradeCustodyInPlaceFreshInput::try_new(upgrade_valid_params);
    let res_rotate_same = RotateAuthorityFreshInput::try_new(rotate_same);
    let res_rotate_ok = RotateAuthorityFreshInput::try_new(rotate_valid_params);

    // Assert
    assert_eq!(
        res_purge_too_old,
        Err(
            IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
                actual_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS + 1,
                max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
            }
        )
    );
    let purge_ok = res_purge_ok.expect("0-second revocation view age is valid");
    assert_eq!(purge_ok.revocation_view_age_seconds(), 0);

    assert_eq!(
        res_upgrade_zero_ver,
        Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion)
    );
    assert_eq!(
        res_upgrade_zero_key_id,
        Err(IdentityStageDeclarationError::ZeroCustodyWrappingKeyId)
    );
    assert_eq!(
        res_upgrade_zero_deriv,
        Err(IdentityStageDeclarationError::ZeroCustodyDerivationParamsDigest)
    );
    assert_eq!(
        res_upgrade_memory_only,
        Err(
            IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }
        )
    );
    let upgrade_ok = res_upgrade_ok.expect("valid custody upgrade fresh input succeeds");
    assert_eq!(
        upgrade_ok.previous_adapter_version(),
        MIN_CUSTODY_ADAPTER_VERSION
    );
    assert_ne!(
        upgrade_ok.wrapping_key_id(),
        &[0_u8; BYTES64_IDENTIFIER_BYTES]
    );
    assert_ne!(
        upgrade_ok.derivation_params_digest(),
        &[0_u8; BYTES64_IDENTIFIER_BYTES]
    );

    assert_eq!(
        res_rotate_same,
        Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal)
    );
    let rotate_ok = res_rotate_ok.expect("distinct authority principals succeed");
    assert_ne!(
        rotate_ok.current_authority(),
        rotate_ok.successor_authority()
    );
} // purge_custody_upgrade_and_authority_rotation_fresh_inputs_enforce_invariants

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, EC-04, LC-13, X33, BRANCH-FRESH-INPUT-FORM-PROJECTION, BRANCH-FRESH-INPUT-EXTRACT-SINGLE-USE-INTENT, BRANCH-FRESH-INPUT-EXTRACT-PAIRWISE-SINGLE-USE, BRANCH-FRESH-INPUT-EXTRACT-NO-SINGLE-USE
/// Contract: All 11 IdentityStageFreshInput variants project their exact operation_kind and IdentityStageInputFormBundle and extract single-use inputs unchanged (7 SignedIntent, 1 PairwisePairing, 3 None).
/// Arrange: one fresh input instance for each of the 11 IdentityStageFreshInput variants paired with its exact expected recovered IdentityStageUnconsumedInputs.
/// Act: inspect operation_kind and input_form_bundle, then consume via into_unconsumed_single_use_inputs and check is_empty and ConstantTimeEq equality.
/// Assert: exact matching operation_kind and bundle variant for all 11 arms, exact constant-time value equality with expected SignedIntent (non-empty) on the 7 intent arms, PairwisePairing (non-empty) on CoordinateQ17gPairing, and None (empty) on the 3 non-single-use arms.
#[test]
fn fresh_input_projects_forms_and_extracts_single_use_recovery_across_all_eleven_arms() {
    // Arrange
    let expected_pairwise = IdentityStageUnconsumedInputs::PairwisePairing {
        pairwise_wrap_coins: Box::new(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            },
        )),
        presence_confirmation: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 32,
                }),
                material: None,
            },
        ),
    };
    let cases = [
        (
            IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
                BindIdentityFreshInputOverrides::default(),
            )),
            IdentityStageOperationKind::BindIdentity,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::RegisterEnvelopeKeys(
                build_register_envelope_keys_fresh_input(
                    RegisterEnvelopeKeysFreshInputOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_fresh_input(
                    RotatePqKeyCommitmentFreshInputOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::RotatePqKeyCommitment,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_fresh_input(
                    CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::CoordinateQ17gPairing,
            expected_pairwise,
            false,
        ),
        (
            IdentityStageFreshInput::AdmitDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOperationKind::AdmitDevice,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::RescopeDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOperationKind::RescopeDevice,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::RevokeDevice(build_device_mutation_fresh_input(
                DeviceMutationFreshInputOverrides::default(),
            )),
            IdentityStageOperationKind::RevokeDevice,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
        (
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageUnconsumedInputs::None,
            true,
        ),
        (
            IdentityStageFreshInput::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_fresh_input(
                    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default(),
                ),
            ),
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageUnconsumedInputs::None,
            true,
        ),
        (
            IdentityStageFreshInput::RecoverIdentity(build_recover_identity_fresh_input(
                RecoverIdentityFreshInputOverrides::default(),
            )),
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageUnconsumedInputs::None,
            true,
        ),
        (
            IdentityStageFreshInput::RotateAuthority(build_rotate_authority_fresh_input(
                RotateAuthorityFreshInputConstructorParamsOverrides::default(),
            )),
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageUnconsumedInputs::SignedIntent(Box::new(build_signed_intent_product(
                SignedIntentConstructorParamsOverrides::default(),
            ))),
            false,
        ),
    ];

    // Act
    let evaluated: Vec<_> = cases
        .into_iter()
        .map(|(fresh, expected_op, expected_recovered, expected_empty)| {
            let projected_op = fresh.operation_kind();
            let bundle: IdentityStageInputFormBundle = fresh.input_form_bundle();
            let recovered = fresh.into_unconsumed_single_use_inputs();
            let ct_matches = bool::from(recovered.ct_eq(&expected_recovered));
            let is_empty = recovered.is_empty();
            (
                expected_op,
                projected_op,
                bundle,
                recovered,
                expected_recovered,
                ct_matches,
                is_empty,
                expected_empty,
            )
        })
        .collect();

    // Assert
    for (
        expected_op,
        projected_op,
        bundle,
        recovered,
        expected_recovered,
        ct_matches,
        is_empty,
        expected_empty,
    ) in evaluated
    {
        assert_eq!(projected_op, expected_op);
        assert_eq!(bundle.operation_kind(), expected_op);
        assert_eq!(recovered, expected_recovered);
        assert!(ct_matches);
        assert_eq!(is_empty, expected_empty);
    }
} // fresh_input_projects_forms_and_extracts_single_use_recovery_across_all_eleven_arms
