//! Plan-level, slot-observation, capability-admission, and output-projection helpers for [`super::accept_custody`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::{
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH,
};
use protocol_products::credential_forms::{CredentialForm, IssuanceSecretFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use crate::declaration::{
    CustodyInputFormDescriptor, CustodyInputSlot, CustodyMemberDeclaration,
    CustodyOperationEffectProfile, CustodyOutputFormDescriptor, CustodyRecordKind,
    CustodyRecoveryMode, CustodyStagePlanParams, IssuanceCustodyOrigin, RecipientEnvelopeAlgebra,
};

use super::interface::{
    CustodyAcceptanceParams, CustodyAcceptancePayload, CustodyAcceptanceReturn,
    CustodyCompositionRefusal, InternalAcceptanceCheckReturn, InternalSlotObservationReturn,
    ValidatedSlotObservations,
};

const fn unexpected_secret_slot_kind(secret_form: SecretFormDescriptor) -> CustodyInputSlot {
    match secret_form.material_kind() {
        SecretMaterialKind::IdentitySigningKey | SecretMaterialKind::PostQuantumAnchorKey => {
            CustodyInputSlot::SigningSecretMaterial
        }
        SecretMaterialKind::HolderSeed
        | SecretMaterialKind::PublisherDerivationSeed
        | SecretMaterialKind::RecipientEnvelopeSecret
        | SecretMaterialKind::IssuanceSecret
        | SecretMaterialKind::WrappingKey
        | SecretMaterialKind::DecryptedCredential
        | SecretMaterialKind::PieceGroupKey
        | SecretMaterialKind::VerificationSecret
        | SecretMaterialKind::CipherState
        | SecretMaterialKind::EphemeralPairingSecret
        | SecretMaterialKind::TrapdoorSetupIntermediate
        | SecretMaterialKind::ProtocolWitness
        | SecretMaterialKind::DerivedKeyMaterial
        | SecretMaterialKind::EntropyDraw => CustodyInputSlot::HolderSeedMaterial,
    }
}

pub(super) fn validate_plan_and_declaration(
    params: &CustodyAcceptanceParams,
    payload: &CustodyAcceptancePayload,
) -> InternalAcceptanceCheckReturn {
    let declaration = &params.declaration;
    let plan_params = &params.plan_params;
    let identifier = declaration.identifier();

    let planned_operation = plan_params.operation_kind();
    if !declaration
        .supported_operations()
        .contains(&planned_operation)
    {
        return Err(CustodyCompositionRefusal::UnsupportedOperation {
            identifier,
            operation: planned_operation,
        });
    }

    let input_operation = payload.input_form.operation_kind();
    if input_operation != planned_operation {
        return Err(CustodyCompositionRefusal::OperationKindMismatch {
            planned_operation,
            input_operation,
        });
    }

    let planned_role = plan_params.device_role();
    if !declaration.supported_device_roles().contains(&planned_role) {
        return Err(CustodyCompositionRefusal::UnsupportedDeviceRole {
            identifier,
            device_role: planned_role,
        });
    }

    let input_role = payload.input_form.required_device_role();
    if input_role != planned_role {
        return Err(CustodyCompositionRefusal::DeviceRoleMismatch {
            planned_role,
            input_role,
        });
    }

    let wrapping_key_protection = plan_params.wrapping_key_protection();
    if !declaration
        .supported_wrapping_protections()
        .contains(&wrapping_key_protection)
    {
        return Err(CustodyCompositionRefusal::UnsupportedWrappingProtection {
            identifier,
            wrapping_key_protection,
        });
    }

    let kdf_profile = plan_params.kdf_profile();
    if !declaration.supported_kdf_profiles().contains(&kdf_profile) {
        return Err(CustodyCompositionRefusal::UnsupportedKdfProfile {
            identifier,
            kdf_profile,
        });
    }

    let user_presence_mode = plan_params.user_presence_mode();
    if !declaration
        .supported_user_presence_modes()
        .contains(&user_presence_mode)
    {
        return Err(CustodyCompositionRefusal::UnsupportedUserPresenceMode {
            identifier,
            user_presence_mode,
        });
    }

    match planned_operation.effect_profile() {
        CustodyOperationEffectProfile::ReadOnlyNoIrreversibleEffect => {
            if plan_params.admits_crash_repetition() {
                return Err(
                    CustodyCompositionRefusal::ReadOnlyForbidsCrashRepetitionAdmission {
                        operation: planned_operation,
                    },
                );
            }
        }
        CustodyOperationEffectProfile::IrreversibleCompensable { .. }
        | CustodyOperationEffectProfile::IrreversibleResumable => {
            let behavior = declaration.crash_repetition_behavior();
            if behavior.requires_explicit_plan_repetition_admission()
                && !plan_params.admits_crash_repetition()
            {
                return Err(CustodyCompositionRefusal::UnadmittedCrashRepetition {
                    identifier,
                    operation: planned_operation,
                    behavior,
                });
            }
        }
    }

    if let Some(actual_scope) = payload.observed_key_scope {
        let expected_scope = plan_params.execution_scope();
        let expected_widened = expected_scope.map(ExecutionIdempotencyScopeKind::into_scope_kind);
        if expected_widened != Some(actual_scope) {
            return Err(CustodyCompositionRefusal::IdempotencyScopeMismatch {
                expected_scope,
                actual_scope,
            });
        }
    }

    let _validated_operation = payload
        .input_form
        .validate_slot_relations()
        .map_err(CustodyCompositionRefusal::Declaration)?;

    Ok(())
}

pub(super) fn validate_slot_observations(
    plan_params: &CustodyStagePlanParams,
    payload: &CustodyAcceptancePayload,
) -> InternalSlotObservationReturn {
    let operation = plan_params.operation_kind();
    let device_role = plan_params.device_role();
    let accepted_slots = operation.accepted_input_slots();

    let accepts_secret_slot = accepted_slots.contains(&CustodyInputSlot::HolderSeedMaterial)
        || accepted_slots.contains(&CustodyInputSlot::SigningSecretMaterial);
    if !accepts_secret_slot && let Some(&first_secret) = payload.secret_slot_forms.first() {
        return Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation,
            slot: unexpected_secret_slot_kind(first_secret),
        });
    }

    if payload.single_use_issuance_form.is_some()
        && !accepted_slots.contains(&CustodyInputSlot::ErasedRzIssuanceSecret)
    {
        return Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation,
            slot: CustodyInputSlot::ErasedRzIssuanceSecret,
        });
    }

    if !payload.envelope_secret_key_forms.is_empty()
        && !accepted_slots.contains(&CustodyInputSlot::RecipientEnvelopeSecret)
    {
        return Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
            operation,
            slot: CustodyInputSlot::RecipientEnvelopeSecret,
        });
    }

    let mut requests_publisher_seed = false;
    for &secret_form in &payload.secret_slot_forms {
        let record_kind = device_role
            .admit_secret_form(secret_form)
            .map_err(CustodyCompositionRefusal::Declaration)?;
        if record_kind == CustodyRecordKind::PublisherDerivationSeed {
            requests_publisher_seed = true;
        }
        let declared_bytes = secret_form.declared_byte_length();
        if !(MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH).contains(&declared_bytes) {
            return Err(CustodyCompositionRefusal::SecretByteLengthOutOfBounds {
                secret_form,
                min_bytes: MIN_SECRET_BYTE_LENGTH,
                max_bytes: MAX_SECRET_BYTE_LENGTH,
            });
        }
    }

    if let Some(single_use_form) = payload.single_use_issuance_form {
        match &payload.input_form {
            CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
                issuance_secret_form,
                ..
            } => {
                let _admitted_secret = CustodyRecordKind::admit_erased_rz_single_use_issuance(
                    device_role,
                    single_use_form,
                    *issuance_secret_form,
                )
                .map_err(CustodyCompositionRefusal::Declaration)?;
                let declared_bytes = single_use_form.declared_byte_length();
                if !(MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH)
                    .contains(&declared_bytes)
                {
                    return Err(CustodyCompositionRefusal::SingleUseByteLengthOutOfBounds {
                        single_use_form,
                        min_bytes: MIN_SINGLE_USE_BYTE_LENGTH,
                        max_bytes: MAX_SINGLE_USE_BYTE_LENGTH,
                    });
                }
            }
            CustodyInputFormDescriptor::ProvisionRootAuthority { .. }
            | CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets { .. }
            | CustodyInputFormDescriptor::PersistEntitlementEnvelope { .. }
            | CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(_)
            | CustodyInputFormDescriptor::FinalizeVerifiedUpgrade { .. }
            | CustodyInputFormDescriptor::RecoverRootFromHolderSeed { .. }
            | CustodyInputFormDescriptor::PurgeRevokedDeviceCustody { .. }
            | CustodyInputFormDescriptor::ReadCustodiedMaterial { .. } => {
                return Err(CustodyCompositionRefusal::UnexpectedSlotDescriptor {
                    operation,
                    slot: CustodyInputSlot::ErasedRzIssuanceSecret,
                });
            }
        }
    }

    let mut envelope_algebras = BTreeSet::new();
    for &secret_key_form in &payload.envelope_secret_key_forms {
        let algebra = RecipientEnvelopeAlgebra::try_from_secret_key_form(secret_key_form)
            .map_err(CustodyCompositionRefusal::Declaration)?;
        envelope_algebras.insert(algebra);
    }

    Ok(ValidatedSlotObservations {
        requests_publisher_seed,
        envelope_algebras,
    })
}

fn require_principal_id_form(
    declaration: &CustodyMemberDeclaration,
    principal_id_form: PrincipalIdFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_principal_id_forms()
        .contains(&principal_id_form)
    {
        return Err(CustodyCompositionRefusal::UnsupportedPrincipalIdForm {
            identifier: declaration.identifier(),
            principal_id_form,
        });
    }
    Ok(())
}

fn require_signing_scheme(
    declaration: &CustodyMemberDeclaration,
    signing_scheme: SignatureSchemeId,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_signing_schemes()
        .contains(&signing_scheme)
    {
        return Err(CustodyCompositionRefusal::UnsupportedSigningScheme {
            identifier: declaration.identifier(),
            signing_scheme,
        });
    }
    Ok(())
}

fn require_handshake_commitment_form(
    declaration: &CustodyMemberDeclaration,
    handshake_commitment_form: HandshakeKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_handshake_commitment_forms()
        .contains(&handshake_commitment_form)
    {
        return Err(
            CustodyCompositionRefusal::UnsupportedHandshakeCommitmentForm {
                identifier: declaration.identifier(),
                handshake_commitment_form,
            },
        );
    }
    Ok(())
}

fn require_pq_anchor_form(
    declaration: &CustodyMemberDeclaration,
    pq_anchor_form: PqKeyCommitmentFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_pq_anchor_forms()
        .contains(&pq_anchor_form)
    {
        return Err(CustodyCompositionRefusal::UnsupportedPqAnchorForm {
            identifier: declaration.identifier(),
            pq_anchor_form,
        });
    }
    Ok(())
}

fn require_recipient_envelope_algebra(
    declaration: &CustodyMemberDeclaration,
    recipient_algebra: RecipientEnvelopeAlgebra,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_recipient_envelope_algebras()
        .contains(&recipient_algebra)
    {
        return Err(
            CustodyCompositionRefusal::UnsupportedRecipientEnvelopeAlgebra {
                identifier: declaration.identifier(),
                recipient_algebra,
            },
        );
    }
    Ok(())
}

fn require_issuance_secret_form(
    declaration: &CustodyMemberDeclaration,
    issuance_secret_form: IssuanceSecretFormDescriptor,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_erased_rz_issuance_forms()
        .contains(&issuance_secret_form)
    {
        return Err(CustodyCompositionRefusal::UnsupportedIssuanceSecretForm {
            identifier: declaration.identifier(),
            issuance_secret_form,
        });
    }
    Ok(())
}

fn require_publisher_seed(declaration: &CustodyMemberDeclaration) -> InternalAcceptanceCheckReturn {
    if !declaration.supports_root_publisher_seed() {
        return Err(CustodyCompositionRefusal::PublisherSeedUnsupported {
            identifier: declaration.identifier(),
        });
    }
    Ok(())
}

fn require_upgrade_verification_suite(
    declaration: &CustodyMemberDeclaration,
    credential_form: CredentialForm,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_upgrade_verification_suites()
        .contains(&credential_form)
    {
        return Err(
            CustodyCompositionRefusal::UnsupportedUpgradeVerificationSuite {
                identifier: declaration.identifier(),
                credential_form,
            },
        );
    }
    Ok(())
}

fn require_recovery_mode(
    declaration: &CustodyMemberDeclaration,
    recovery_mode: CustodyRecoveryMode,
) -> InternalAcceptanceCheckReturn {
    if !declaration
        .supported_recovery_modes()
        .contains(&recovery_mode)
    {
        return Err(CustodyCompositionRefusal::UnsupportedRecoveryMode {
            identifier: declaration.identifier(),
            recovery_mode,
        });
    }
    Ok(())
}

pub(super) fn accept_operation_form(
    params: &CustodyAcceptanceParams,
    input_form: CustodyInputFormDescriptor,
    observations: &ValidatedSlotObservations,
) -> CustodyAcceptanceReturn {
    let declaration = &params.declaration;
    let plan_params = &params.plan_params;
    let emitted_blob_version = declaration.emitted_blob_version();

    match input_form {
        CustodyInputFormDescriptor::ProvisionRootAuthority {
            blob_version: _,
            principal_id_form,
            handshake_commitment_form,
            signing_scheme,
            pq_anchor_form,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            require_signing_scheme(declaration, signing_scheme)?;
            require_handshake_commitment_form(declaration, handshake_commitment_form)?;
            require_pq_anchor_form(declaration, pq_anchor_form)?;
            if observations.requests_publisher_seed {
                require_publisher_seed(declaration)?;
            }
            Ok(CustodyOutputFormDescriptor::ProvisionRootAuthority {
                blob_version: emitted_blob_version,
                principal_id_form,
                handshake_commitment_form,
                pq_anchor_form,
            })
        }
        CustodyInputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
            device_role,
            blob_version: _,
            principal_id_form,
            handshake_commitment_form,
            recipient_envelope_algebra,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            require_signing_scheme(declaration, SignatureSchemeId::MlDsa87)?;
            require_handshake_commitment_form(declaration, handshake_commitment_form)?;
            require_recipient_envelope_algebra(declaration, recipient_envelope_algebra)?;
            for &observed_algebra in &observations.envelope_algebras {
                require_recipient_envelope_algebra(declaration, observed_algebra)?;
            }
            let _public_key_form = recipient_envelope_algebra.public_key_form();
            Ok(
                CustodyOutputFormDescriptor::ProvisionDeviceAndEnvelopeSecrets {
                    device_role,
                    blob_version: emitted_blob_version,
                    principal_id_form,
                    handshake_commitment_form,
                    recipient_envelope_algebra,
                },
            )
        }
        CustodyInputFormDescriptor::StoreErasedRzIssuanceSecret {
            blob_version: _,
            issuance_origin,
            issuance_secret_form,
        } => {
            require_issuance_secret_form(declaration, issuance_secret_form)?;
            match issuance_origin {
                IssuanceCustodyOrigin::PublisherSeedDerived => {
                    require_publisher_seed(declaration)?;
                }
                IssuanceCustodyOrigin::RandomEscrowCustodian => {}
            }
            let _credential_suite = issuance_secret_form.credential_form();
            Ok(CustodyOutputFormDescriptor::StoreErasedRzIssuanceSecret {
                blob_version: emitted_blob_version,
                issuance_secret_form,
            })
        }
        CustodyInputFormDescriptor::PersistEntitlementEnvelope {
            device_role,
            blob_version: _,
            entitlement_id_form,
            interval_index_form,
            envelope_form,
        } => {
            let credential_form =
                RecipientEnvelopeAlgebra::admit_entitlement_envelope_form(envelope_form)
                    .map_err(CustodyCompositionRefusal::Declaration)?;
            let recipient_algebra = RecipientEnvelopeAlgebra::for_credential_form(credential_form);
            require_recipient_envelope_algebra(declaration, recipient_algebra)?;
            require_upgrade_verification_suite(declaration, credential_form)?;
            Ok(CustodyOutputFormDescriptor::PersistEntitlementEnvelope {
                device_role,
                blob_version: emitted_blob_version,
                entitlement_id_form,
                interval_index_form,
                credential_form,
            })
        }
        CustodyInputFormDescriptor::VerifyAndStageInPlaceUpgrade(upgrade_form) => {
            let planned_protection = plan_params.wrapping_key_protection();
            let input_protection = upgrade_form.wrapping_key_protection();
            if input_protection != planned_protection {
                return Err(CustodyCompositionRefusal::WrappingProtectionMismatch {
                    planned_protection,
                    input_protection,
                });
            }
            let planned_kdf_profile = plan_params.kdf_profile();
            let input_kdf_profile = upgrade_form.kdf_profile();
            if input_kdf_profile != planned_kdf_profile {
                return Err(CustodyCompositionRefusal::KdfProfileMismatch {
                    planned_kdf_profile,
                    input_kdf_profile,
                });
            }
            require_principal_id_form(declaration, upgrade_form.principal_id_form())?;
            require_signing_scheme(declaration, upgrade_form.signing_scheme())?;
            require_handshake_commitment_form(
                declaration,
                upgrade_form.handshake_commitment_form(),
            )?;
            if let Some(pq_anchor_form) = upgrade_form.pq_anchor_commitment_form() {
                require_pq_anchor_form(declaration, pq_anchor_form)?;
            }
            for &recipient_algebra in upgrade_form.registered_or_synced_envelope_algebras() {
                require_recipient_envelope_algebra(declaration, recipient_algebra)?;
            }
            for &credential_form in upgrade_form.held_envelope_suites() {
                require_upgrade_verification_suite(declaration, credential_form)?;
            }
            let _upgrade_supported = upgrade_form
                .source_blob_version()
                .supports_upgrade_to(upgrade_form.target_blob_version());
            let verified_suites: BTreeSet<CredentialForm> = upgrade_form
                .held_suite_verification_forms()
                .into_iter()
                .map(|suite_forms| suite_forms.credential_form)
                .collect();
            Ok(CustodyOutputFormDescriptor::VerifyAndStageInPlaceUpgrade {
                device_role: upgrade_form.device_role(),
                target_blob_version: emitted_blob_version,
                principal_id_form: upgrade_form.principal_id_form(),
                verified_suites,
            })
        }
        CustodyInputFormDescriptor::FinalizeVerifiedUpgrade {
            device_role,
            source_blob_version,
            target_blob_version,
            principal_id_form,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            let _upgrade_supported = source_blob_version.supports_upgrade_to(target_blob_version);
            Ok(CustodyOutputFormDescriptor::FinalizeVerifiedUpgrade {
                device_role,
                target_blob_version: emitted_blob_version,
                principal_id_form,
            })
        }
        CustodyInputFormDescriptor::RecoverRootFromHolderSeed {
            blob_version: _,
            principal_id_form,
            recovery_mode,
            handshake_commitment_form,
            signing_scheme,
            pq_anchor_form,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            require_signing_scheme(declaration, signing_scheme)?;
            require_handshake_commitment_form(declaration, handshake_commitment_form)?;
            require_pq_anchor_form(declaration, pq_anchor_form)?;
            if observations.requests_publisher_seed {
                require_publisher_seed(declaration)?;
            }
            require_recovery_mode(declaration, recovery_mode)?;
            Ok(CustodyOutputFormDescriptor::RecoverRootFromHolderSeed {
                blob_version: emitted_blob_version,
                principal_id_form,
                handshake_commitment_form,
                pq_anchor_form,
            })
        }
        CustodyInputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role,
            blob_version: _,
            principal_id_form,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            Ok(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
                device_role,
                principal_id_form,
            })
        }
        CustodyInputFormDescriptor::ReadCustodiedMaterial {
            device_role,
            blob_version: _,
            record_kind,
            principal_id_form,
        } => {
            require_principal_id_form(declaration, principal_id_form)?;
            match record_kind {
                CustodyRecordKind::PublisherDerivationSeed => {
                    require_publisher_seed(declaration)?;
                }
                CustodyRecordKind::DeviceMlDsa87SignerKey => {
                    require_signing_scheme(declaration, SignatureSchemeId::MlDsa87)?;
                }
                CustodyRecordKind::HolderSeed
                | CustodyRecordKind::RootIdentitySigningKey
                | CustodyRecordKind::RootPqAnchorKey
                | CustodyRecordKind::ErasedRzIssuanceSecret
                | CustodyRecordKind::RecipientEnvelopeSecret
                | CustodyRecordKind::EntitlementEnvelopeRecord => {}
            }
            Ok(CustodyOutputFormDescriptor::ReadCustodiedMaterial {
                device_role,
                record_kind,
                principal_id_form,
            })
        }
    }
}
