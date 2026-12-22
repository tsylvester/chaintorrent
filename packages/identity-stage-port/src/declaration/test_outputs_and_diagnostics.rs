//! Unit tests for invariant-guarded outputs, [`IdentityStageOutput`] projections, secret-free `Debug`/`Display`, [`IdentityStageDeclarationError`] `Display`/`source`, and `test-support` constant-time `ConstantTimeEq`/`PartialEq`/`Eq` in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::deployment_identity::{
    PrincipalIdConstructorParamsOverrides, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductConstructorParamsOverrides,
    EnvelopeProductFormDescriptor, WrapCoinsFormDescriptor, build_envelope_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use subtle::ConstantTimeEq;

use super::interface::{
    IdentityDevicePermission, IdentityDeviceRole, IdentityLocalPurgeTarget, IdentitySigningOrigin,
    IdentityStageDeclarationDomain, IdentityStageDeclarationError, IdentityStageDeclarationSetKind,
    IdentityStageFreshInput, IdentityStageInvocationEnvelope, IdentityStageOperationKind,
    IdentityStageOutput, IdentityStageOutputFormDescriptor, IdentityStagePayload,
    IdentityStageUnconsumedInputs, MAX_REVOCATION_VIEW_AGE_SECONDS, MIN_CUSTODY_ADAPTER_VERSION,
    PairedReaderEnvelopeSyncOutput, PurgedRevokedDeviceOutput, RotatedAuthorityOutput,
    UpgradedCustodyOutput,
};
use super::mock::{
    BindIdentityFreshInputOverrides, BoundIdentityOutputOverrides,
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    DeviceRegistryMutationOutputOverrides, IdentityStageOutputFormBundleConstructorParamsOverrides,
    IdentityStagePayloadOverrides, PairedReaderEnvelopeSyncOutputConstructorParamsOverrides,
    PurgedRevokedDeviceOutputConstructorParamsOverrides, RecoveredIdentityOutputOverrides,
    RegisteredEnvelopeKeysOutputOverrides, RevokedDeviceOutputOverrides,
    RotatedAuthorityOutputConstructorParamsOverrides, RotatedPqKeyCommitmentOutputOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradedCustodyOutputConstructorParamsOverrides, build_bind_identity_fresh_input,
    build_bound_identity_output, build_coordinate_q17g_pairing_fresh_input,
    build_device_registry_mutation_output, build_identity_stage_output_form_bundle,
    build_identity_stage_payload, build_paired_reader_envelope_sync_output,
    build_paired_reader_envelope_sync_output_constructor_params,
    build_purged_revoked_device_output, build_purged_revoked_device_output_constructor_params,
    build_recovered_identity_output, build_registered_envelope_keys_output,
    build_revoked_device_output, build_rotated_authority_output,
    build_rotated_authority_output_constructor_params, build_rotated_pq_key_commitment_output,
    build_upgrade_custody_in_place_fresh_input, build_upgraded_custody_output,
    build_upgraded_custody_output_constructor_params,
};

/// Covers: IW-02, IW-05, IW-06, EC-04, BRANCH-OUTPUT-PAIRWISE-SYNC-INVALID, BRANCH-OUTPUT-PAIRWISE-SYNC-VALID, BRANCH-OUTPUT-PURGE-INCOMPLETE, BRANCH-OUTPUT-PURGE-VALID, BRANCH-OUTPUT-CUSTODY-UPGRADE-INVALID, BRANCH-OUTPUT-CUSTODY-UPGRADE-VALID, BRANCH-OUTPUT-AUTHORITY-ROTATION-UNCHANGED, BRANCH-OUTPUT-AUTHORITY-ROTATION-VALID, BRANCH-OUTPUT-PROJECTIONS
/// Contract: Invariant-guarded output constructors refuse non-pairwise sync envelopes, incomplete purge targets, zero or non-advancing custody adapter versions, and unchanged authority principals; all 11 IdentityStageOutput variants project exact form_descriptor and output_form_bundle.
/// Arrange: invalid and valid constructor parameter records for the 4 guarded outputs plus all 11 IdentityStageOutput variants.
/// Act: invoke try_new on guarded outputs and inspect form_descriptor and output_form_bundle across all 11 variants.
/// Assert: exact typed errors on each refusal, matching getters on valid guarded outputs, and exact descriptors on all 11 IdentityStageOutput arms.
#[test]
fn output_constructors_and_projections_enforce_invariants_across_all_eleven_arms() {
    // Arrange
    let non_pairwise_env = build_paired_reader_envelope_sync_output_constructor_params(
        PairedReaderEnvelopeSyncOutputConstructorParamsOverrides {
            pairwise_envelope: Some(build_envelope_product(
                EnvelopeProductConstructorParamsOverrides {
                    form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                    view: None,
                },
            )),
            ..Default::default()
        },
    );
    let incomplete_purge = build_purged_revoked_device_output_constructor_params(
        PurgedRevokedDeviceOutputConstructorParamsOverrides {
            purged_targets: Some(BTreeSet::from([
                IdentityLocalPurgeTarget::RecipientEnvelopeSecrets,
            ])),
            ..Default::default()
        },
    );
    let zero_retired_upgrade = build_upgraded_custody_output_constructor_params(
        UpgradedCustodyOutputConstructorParamsOverrides {
            retired_previous_adapter_version: Some(0),
            active_adapter_version: Some(1),
            ..Default::default()
        },
    );
    let non_advancing_upgrade = build_upgraded_custody_output_constructor_params(
        UpgradedCustodyOutputConstructorParamsOverrides {
            retired_previous_adapter_version: Some(3),
            active_adapter_version: Some(3),
            ..Default::default()
        },
    );
    let same_principal = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let unchanged_authority = build_rotated_authority_output_constructor_params(
        RotatedAuthorityOutputConstructorParamsOverrides {
            previous_authority: Some(same_principal.clone()),
            successor_authority: Some(same_principal),
            ..Default::default()
        },
    );

    let paired_ok = build_paired_reader_envelope_sync_output(
        PairedReaderEnvelopeSyncOutputConstructorParamsOverrides::default(),
    );
    let purged_ok = build_purged_revoked_device_output(
        PurgedRevokedDeviceOutputConstructorParamsOverrides::default(),
    );
    let upgraded_ok =
        build_upgraded_custody_output(UpgradedCustodyOutputConstructorParamsOverrides::default());
    let rotated_auth_ok =
        build_rotated_authority_output(RotatedAuthorityOutputConstructorParamsOverrides::default());
    let rescoped_output =
        build_device_registry_mutation_output(DeviceRegistryMutationOutputOverrides {
            output_form_bundle: Some(build_identity_stage_output_form_bundle(
                IdentityStageOutputFormBundleConstructorParamsOverrides {
                    operation_kind: Some(IdentityStageOperationKind::RescopeDevice),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let all_outputs = [
        (
            IdentityStageOutput::BoundIdentity(build_bound_identity_output(
                BoundIdentityOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::BoundIdentity,
        ),
        (
            IdentityStageOutput::RegisteredEnvelopeKeys(build_registered_envelope_keys_output(
                RegisteredEnvelopeKeysOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RegisteredEnvelopeKeys,
        ),
        (
            IdentityStageOutput::RotatedPqKeyCommitment(build_rotated_pq_key_commitment_output(
                RotatedPqKeyCommitmentOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RotatedPqKeyCommitment,
        ),
        (
            IdentityStageOutput::PairedReaderEnvelopeSync(paired_ok.clone()),
            IdentityStageOutputFormDescriptor::PairedReaderEnvelopeSync,
        ),
        (
            IdentityStageOutput::AdmittedDevice(build_device_registry_mutation_output(
                DeviceRegistryMutationOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::AdmittedDevice,
        ),
        (
            IdentityStageOutput::RescopedDevice(rescoped_output),
            IdentityStageOutputFormDescriptor::RescopedDevice,
        ),
        (
            IdentityStageOutput::RevokedDevice(build_revoked_device_output(
                RevokedDeviceOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RevokedDevice,
        ),
        (
            IdentityStageOutput::PurgedRevokedDevice(purged_ok.clone()),
            IdentityStageOutputFormDescriptor::PurgedRevokedDevice,
        ),
        (
            IdentityStageOutput::UpgradedCustody(upgraded_ok.clone()),
            IdentityStageOutputFormDescriptor::UpgradedCustody,
        ),
        (
            IdentityStageOutput::RecoveredIdentity(build_recovered_identity_output(
                RecoveredIdentityOutputOverrides::default(),
            )),
            IdentityStageOutputFormDescriptor::RecoveredIdentity,
        ),
        (
            IdentityStageOutput::RotatedAuthority(rotated_auth_ok.clone()),
            IdentityStageOutputFormDescriptor::RotatedAuthority,
        ),
    ];

    // Act
    let res_non_pairwise_env = PairedReaderEnvelopeSyncOutput::try_new(non_pairwise_env);
    let res_incomplete_purge = PurgedRevokedDeviceOutput::try_new(incomplete_purge);
    let res_zero_retired = UpgradedCustodyOutput::try_new(zero_retired_upgrade);
    let res_non_advancing = UpgradedCustodyOutput::try_new(non_advancing_upgrade);
    let res_unchanged_authority = RotatedAuthorityOutput::try_new(unchanged_authority);
    let projected_outputs: Vec<_> = all_outputs
        .iter()
        .map(|(output, expected_desc)| {
            (
                output.form_descriptor(),
                output.output_form_bundle().output_form(),
                *expected_desc,
            )
        })
        .collect();

    // Assert
    assert_eq!(
        res_non_pairwise_env,
        Err(IdentityStageDeclarationError::NonPairwiseSyncEnvelopeForm {
            actual_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        })
    );
    assert_eq!(
        res_incomplete_purge,
        Err(IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets)
    );
    assert_eq!(
        res_zero_retired,
        Err(IdentityStageDeclarationError::ZeroCustodyAdapterVersion)
    );
    assert_eq!(
        res_non_advancing,
        Err(
            IdentityStageDeclarationError::CustodyUpgradeVersionDidNotAdvance {
                previous_version: 3,
                active_version: 3,
            }
        )
    );
    assert_eq!(
        res_unchanged_authority,
        Err(IdentityStageDeclarationError::UnchangedAuthorityPrincipal)
    );
    assert_eq!(
        paired_ok.pairwise_envelope().form_descriptor(),
        EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync
    );
    assert!(
        purged_ok
            .purged_targets()
            .contains(&IdentityLocalPurgeTarget::PersistedEnvelopes)
    );
    assert_eq!(
        upgraded_ok.retired_previous_adapter_version(),
        MIN_CUSTODY_ADAPTER_VERSION
    );
    assert!(upgraded_ok.active_adapter_version() > upgraded_ok.retired_previous_adapter_version());
    assert_ne!(
        rotated_auth_ok.previous_authority(),
        rotated_auth_ok.successor_authority()
    );
    for (actual_desc, bundle_desc, expected_desc) in projected_outputs {
        assert_eq!(actual_desc, expected_desc);
        assert_eq!(bundle_desc, expected_desc);
    }
} // output_constructors_and_projections_enforce_invariants_across_all_eleven_arms

/// Covers: IW-04, IW-05, BRANCH-RUNTIME-FORM-ONLY-DIAGNOSTICS
/// Contract: Debug and Display on IdentityStageFreshInput, IdentityStageUnconsumedInputs, IdentityStageInvocationEnvelope, and IdentityStagePayload render only closed form descriptors and non-secret metadata without leaking secret bytes, and test-support constant-time equality distinguishes identical vs differing runtime values.
/// Arrange: UpgradeCustodyInPlaceFreshInput embedding a unique canary secret byte pattern, CoordinateQ17gPairing recovery values, Fresh and ResumeByKey envelopes, and IdentityStagePayload values.
/// Act: format all runtime containers via Debug and Display, and compare identical vs differing instances via ConstantTimeEq and PartialEq.
/// Assert: formatted outputs contain closed operation/form metadata, never contain the canary secret string, and ConstantTimeEq/PartialEq return true for identical instances and false for differing arms or secret bytes.
#[test]
fn runtime_containers_render_secret_free_diagnostics_and_support_ct_equality() {
    // Arrange
    let secret_canary = b"SECRET_CANARY_MUST_NOT_APPEAR_32";
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: secret_canary.len(),
        }),
        secret_bytes: Some(secret_canary.to_vec()),
    });
    let secret_a_copy = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: secret_canary.len(),
        }),
        secret_bytes: Some(secret_canary.to_vec()),
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length: secret_canary.len(),
        }),
        secret_bytes: Some(vec![0xEF_u8; secret_canary.len()]),
    });

    let fresh_a =
        IdentityStageFreshInput::UpgradeCustodyInPlace(build_upgrade_custody_in_place_fresh_input(
            UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                custody_secret: Some(secret_a),
                ..Default::default()
            },
        ));
    let fresh_a_copy =
        IdentityStageFreshInput::UpgradeCustodyInPlace(build_upgrade_custody_in_place_fresh_input(
            UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                custody_secret: Some(secret_a_copy),
                ..Default::default()
            },
        ));
    let fresh_b =
        IdentityStageFreshInput::UpgradeCustodyInPlace(build_upgrade_custody_in_place_fresh_input(
            UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                custody_secret: Some(secret_b),
                ..Default::default()
            },
        ));
    let fresh_other_arm = IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
        BindIdentityFreshInputOverrides::default(),
    ));

    let pairing_rec_a =
        IdentityStageFreshInput::CoordinateQ17gPairing(build_coordinate_q17g_pairing_fresh_input(
            CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
        ))
        .into_unconsumed_single_use_inputs();
    let pairing_rec_b =
        IdentityStageFreshInput::CoordinateQ17gPairing(build_coordinate_q17g_pairing_fresh_input(
            CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
        ))
        .into_unconsumed_single_use_inputs();
    let intent_rec = IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
        BindIdentityFreshInputOverrides::default(),
    ))
    .into_unconsumed_single_use_inputs();
    let none_rec = IdentityStageUnconsumedInputs::None;

    let payload_fresh_a = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(fresh_a))),
        ..Default::default()
    });
    let payload_fresh_a_copy = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            fresh_a_copy,
        ))),
        ..Default::default()
    });
    let payload_fresh_b = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(fresh_b))),
        ..Default::default()
    });
    let payload_resume = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
        ..Default::default()
    });

    // Act
    let dbg_payload = format!("{payload_fresh_a:?}");
    let disp_payload = format!("{payload_fresh_a}");
    let dbg_resume = format!("{payload_resume:?}");
    let disp_resume = format!("{payload_resume}");
    let dbg_rec = format!("{pairing_rec_a:?}");
    let disp_rec = format!("{pairing_rec_a}");
    let dbg_intent_rec = format!("{intent_rec:?}");
    let disp_intent_rec = format!("{intent_rec}");
    let dbg_none_rec = format!("{none_rec:?}");
    let disp_none_rec = format!("{none_rec}");
    let dbg_other = format!("{fresh_other_arm:?}");
    let disp_other = format!("{fresh_other_arm}");
    let ct_payload_same = bool::from(payload_fresh_a.ct_eq(&payload_fresh_a_copy));
    let ct_payload_diff = bool::from(payload_fresh_a.ct_eq(&payload_fresh_b));
    let ct_payload_resume = bool::from(payload_fresh_a.ct_eq(&payload_resume));
    let ct_pairing_same = bool::from(pairing_rec_a.ct_eq(&pairing_rec_b));
    let ct_pairing_none = bool::from(pairing_rec_a.ct_eq(&none_rec));

    // Assert
    for rendered in [&dbg_payload, &disp_payload] {
        assert!(rendered.contains("upgrade_custody_in_place"));
        assert!(!rendered.contains("SECRET_CANARY_MUST_NOT_APPEAR_32"));
    }
    assert!(dbg_resume.contains("ResumeByKey"));
    assert!(disp_resume.contains("resume_by_key"));
    assert!(dbg_rec.contains("PairwisePairing"));
    assert!(disp_rec.contains("pairwise_pairing"));
    assert!(dbg_intent_rec.contains("SignedIntent"));
    assert!(disp_intent_rec.contains("signed_intent="));
    assert!(dbg_none_rec.contains("None"));
    assert!(disp_none_rec.contains("none"));
    assert!(dbg_other.contains("bind_identity"));
    assert!(disp_other.contains("bind_identity"));

    assert_eq!(payload_fresh_a, payload_fresh_a_copy);
    assert!(ct_payload_same);
    assert_ne!(payload_fresh_a, payload_fresh_b);
    assert!(!ct_payload_diff);
    assert_ne!(payload_fresh_a, payload_resume);
    assert!(!ct_payload_resume);
    assert_eq!(pairing_rec_a, pairing_rec_b);
    assert!(ct_pairing_same);
    assert_ne!(pairing_rec_a, none_rec);
    assert!(!ct_pairing_none);
    let _payload_type_check: IdentityStagePayload = payload_resume;
} // runtime_containers_render_secret_free_diagnostics_and_support_ct_equality

fn expected_display_token(err: &IdentityStageDeclarationError) -> &'static str {
    match err {
        IdentityStageDeclarationError::UnknownIdentifierName { .. } => "bogus_op",
        IdentityStageDeclarationError::EmptyDeclarationSet { set_kind } => set_kind.name(),
        IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
            envelope_algebra,
        }
        | IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
            envelope_algebra,
        }
        | IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra { envelope_algebra }
        | IdentityStageDeclarationError::NonPairwisePairingAlgebra { envelope_algebra } => {
            envelope_algebra.name()
        }
        IdentityStageDeclarationError::OperationSideEffectKeySetMismatch { operation }
        | IdentityStageDeclarationError::RootDeviceRoleRequired { operation } => operation.name(),
        IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms {
            actual_namespace,
            ..
        } => actual_namespace.name(),
        IdentityStageDeclarationError::SigningOriginDisallowsIntentForm {
            signing_origin, ..
        } => signing_origin.name(),
        IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities => {
            "required_custody_capabilities"
        }
        IdentityStageDeclarationError::HandshakeFormDisallowedForBinding {
            handshake_form, ..
        } => handshake_form.name(),
        IdentityStageDeclarationError::IncompatibleCredentialFormForEnvelopeAlgebra {
            credential_form,
            ..
        } => credential_form.name(),
        IdentityStageDeclarationError::CapabilityChoiceDisallowedForChainForms {
            capability_choice,
            ..
        } => capability_choice.name(),
        IdentityStageDeclarationError::PairingTargetMustBeReader { target_device_role } => {
            target_device_role.name()
        }
        IdentityStageDeclarationError::DeviceSchemeDisallowed { scheme_id, .. } => scheme_id.name(),
        IdentityStageDeclarationError::EmptyDevicePermissionSet => "device permission set",
        IdentityStageDeclarationError::PermissionDisallowedForDeviceRole { permission, .. } => {
            permission.name()
        }
        IdentityStageDeclarationError::InvalidRevocationViewAgeBound { .. } => "90000s",
        IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets => "persisted_envelopes",
        IdentityStageDeclarationError::ZeroCustodyAdapterVersion => "1",
        IdentityStageDeclarationError::EmptyProtectedSecretKinds => "protected_secret_kinds",
        IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody { material_kind } => {
            material_kind.name()
        }
        IdentityStageDeclarationError::AuthorityRotationRequiresExplicitPublisher {
            actual_posture,
        } => actual_posture.name(),
        IdentityStageDeclarationError::OutputFormOperationMismatch {
            actual_output_form, ..
        } => actual_output_form.name(),
        IdentityStageDeclarationError::EmptyOutputFieldInheritance => "inherited_fields",
        IdentityStageDeclarationError::InvalidPresenceConfirmationForm { .. } => {
            "PresenceConfirmationNonce"
        }
        IdentityStageDeclarationError::InvalidPairwiseWrapCoinsForm { actual_form } => {
            actual_form.name()
        }
        IdentityStageDeclarationError::ZeroCustodyWrappingKeyId => "wrapping_key_id",
        IdentityStageDeclarationError::ZeroCustodyDerivationParamsDigest => {
            "derivation_params_digest"
        }
        IdentityStageDeclarationError::UnchangedAuthorityPrincipal => {
            "distinct current and successor principals"
        }
        IdentityStageDeclarationError::NonPairwiseSyncEnvelopeForm { actual_form } => {
            actual_form.name()
        }
        IdentityStageDeclarationError::CustodyUpgradeVersionDidNotAdvance { .. } => "2",
    }
}

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, LC-13, X33, BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Every IdentityStageDeclarationError variant formats a non-empty secret-free Display message citing closed identifier spellings or bounds and returns None from std::error::Error::source.
/// Arrange: all 33 variants of IdentityStageDeclarationError.
/// Act: format each variant via Display and inspect Error::source.
/// Assert: every Display string is non-empty, distinct, contains its expected canonical spelling or bound token, and every Error::source returns None.
#[test]
fn declaration_error_display_and_source_cover_all_thirty_three_variants() {
    // Arrange
    let all_errors = [
        IdentityStageDeclarationError::UnknownIdentifierName {
            domain: IdentityStageDeclarationDomain::OperationKind,
            unrecognized_name: "bogus_op".to_owned(),
        },
        IdentityStageDeclarationError::EmptyDeclarationSet {
            set_kind: IdentityStageDeclarationSetKind::AcceptedOperations,
        },
        IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        },
        IdentityStageDeclarationError::OperationSideEffectKeySetMismatch {
            operation: IdentityStageOperationKind::BindIdentity,
        },
        IdentityStageDeclarationError::Caip2NamespaceMismatchForChainForms {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            actual_namespace: Caip2ChainNamespace::ChainPq,
        },
        IdentityStageDeclarationError::SigningOriginDisallowsIntentForm {
            signing_origin: IdentitySigningOrigin::ExternalWalletEip1193,
            intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        },
        IdentityStageDeclarationError::EmptyRequiredCustodyCapabilities,
        IdentityStageDeclarationError::RootDeviceRoleRequired {
            operation: IdentityStageOperationKind::AdmitDevice,
        },
        IdentityStageDeclarationError::HandshakeFormDisallowedForBinding {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
        },
        IdentityStageDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        IdentityStageDeclarationError::IncompatibleCredentialFormForEnvelopeAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        },
        IdentityStageDeclarationError::CapabilityChoiceDisallowedForChainForms {
            chain_forms: SuiteChainFormsIdentifier::ChainPq,
            capability_choice: AlgebraicCapabilityChoice::Bls12_381,
        },
        IdentityStageDeclarationError::NonPairwisePairingAlgebra {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
        },
        IdentityStageDeclarationError::PairingTargetMustBeReader {
            target_device_role: IdentityDeviceRole::Root,
        },
        IdentityStageDeclarationError::DeviceSchemeDisallowed {
            chain_forms: SuiteChainFormsIdentifier::Evm,
            scheme_id: SignatureSchemeId::EcdsaP256,
        },
        IdentityStageDeclarationError::EmptyDevicePermissionSet,
        IdentityStageDeclarationError::PermissionDisallowedForDeviceRole {
            role: IdentityDeviceRole::Reader,
            permission: IdentityDevicePermission::ControlBranch,
        },
        IdentityStageDeclarationError::InvalidRevocationViewAgeBound {
            actual_seconds: 90_000,
            max_seconds: MAX_REVOCATION_VIEW_AGE_SECONDS,
        },
        IdentityStageDeclarationError::IncompleteRevokedDevicePurgeTargets,
        IdentityStageDeclarationError::ZeroCustodyAdapterVersion,
        IdentityStageDeclarationError::EmptyProtectedSecretKinds,
        IdentityStageDeclarationError::MemoryOnlySecretKindForbiddenInCustody {
            material_kind: SecretMaterialKind::PieceGroupKey,
        },
        IdentityStageDeclarationError::AuthorityRotationRequiresExplicitPublisher {
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        },
        IdentityStageDeclarationError::OutputFormOperationMismatch {
            expected_operation: IdentityStageOperationKind::BindIdentity,
            actual_output_form: IdentityStageOutputFormDescriptor::RotatedAuthority,
        },
        IdentityStageDeclarationError::EmptyOutputFieldInheritance,
        IdentityStageDeclarationError::InvalidPresenceConfirmationForm {
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
        },
        IdentityStageDeclarationError::InvalidPairwiseWrapCoinsForm {
            actual_form: WrapCoinsFormDescriptor::C12MpCat5AssetMlwe,
        },
        IdentityStageDeclarationError::ZeroCustodyWrappingKeyId,
        IdentityStageDeclarationError::ZeroCustodyDerivationParamsDigest,
        IdentityStageDeclarationError::UnchangedAuthorityPrincipal,
        IdentityStageDeclarationError::NonPairwiseSyncEnvelopeForm {
            actual_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
        },
        IdentityStageDeclarationError::CustodyUpgradeVersionDidNotAdvance {
            previous_version: 2,
            active_version: 2,
        },
    ];

    // Act
    let evaluated: Vec<(String, bool, &'static str)> = all_errors
        .iter()
        .map(|err| {
            (
                err.to_string(),
                err.source().is_none(),
                expected_display_token(err),
            )
        })
        .collect();

    // Assert
    let mut rendered_messages = BTreeSet::new();
    for (message, source_is_none, expected_token) in evaluated {
        assert!(!message.is_empty());
        assert!(message.contains(expected_token));
        assert!(source_is_none);
        assert!(rendered_messages.insert(message));
    }
    assert_eq!(rendered_messages.len(), all_errors.len());
} // declaration_error_display_and_source_cover_all_thirty_three_variants
