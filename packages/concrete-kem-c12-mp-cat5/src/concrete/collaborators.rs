//! Private inner collaborator helpers (`entropy-port` and `kdf-port`), exhaustive receipt decoders, canonical digest/context framing, and `lattice-capability` error confinement for [`super::C12MpCat5Kem`].

use boundary_wrappers::idempotency_primitives::{
    ChildIdempotencyKeyParams, IdempotencyScopeKind, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use entropy_port::acceptance::{
    EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload, accept_entropy,
};
use entropy_port::call::{EntropyCallParams, call_entropy};
use entropy_port::declaration::{
    EncodeEntropyRequestParams, EntropyInput, EntropyInputForms, EntropyPlanParams,
    EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
};
use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload};
use kdf_port::acceptance::{
    KdfAcceptanceDeps, KdfAcceptanceParams, KdfAcceptancePayload, accept_kdf,
};
use kdf_port::call::{KdfCallParams, call_kdf};
use kdf_port::declaration::{
    KdfContextFormDescriptor, KdfCustomizationPolicy, KdfDomainProfile, KdfKeyInputFormDescriptor,
    KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor, KdfPlanParams,
    KdfPlanParamsConstructorParams, KdfSlotForms,
};
use kdf_port::port::{
    BoundedPublicTranscriptContext, KdfContextInput, KdfInput, KdfInvocationEnvelope, KdfKeyInput,
    KdfOutput, KdfPayload,
};
use kem_port::declaration::{KemIdentityBindingForm, KemInputSlot, KemOperation, KemOutputSlot};
use kem_port::port::KemIdentityBinding;
use lattice_capability::c12_mp_kem::C12MpKemError;
use protocol_products::capsule_and_key_forms::{
    C12_MP_ENCAPSULATED_KEY_BYTES, CapsuleFormDescriptor, CapsuleProduct,
    CapsuleProductReceiptParams, CapsuleView,
};
use protocol_products::credential_forms::{
    CredentialProduct, CredentialProductFormDescriptor, CredentialProductReceiptParams,
    CredentialView, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductReceiptParams, IssuanceSecretView, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductReceiptParams, ParameterSetView,
    SingleUseCredentialProduct, SingleUseCredentialProductReceiptParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use subtle::ConstantTimeEq;

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::interface::{
    C12MpCat5Kem, DrawEntropyCoinParams, InternalCapsuleViewReturn, InternalChildKeyReturn,
    InternalCoinReturn, InternalCredentialViewReturn, InternalDeploymentBytesReturn,
    InternalIssuanceSecretViewReturn, InternalParameterSetViewReturn, InternalSecretWrapperReturn,
};

pub(super) fn project_identity_binding_form(
    binding: &KemIdentityBinding,
) -> KemIdentityBindingForm {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => KemIdentityBindingForm::AssetDeployment {
            deployment_id_form: asset.deployment_id.form_descriptor(),
        },
        KemIdentityBinding::EntitlementToken(entitlement) => {
            KemIdentityBindingForm::EntitlementToken {
                deployment_id_form: entitlement.deployment_id.form_descriptor(),
                entitlement_id_form: entitlement.entitlement_id.form_descriptor(),
            }
        }
    }
}

pub(super) fn decode_c12_mp_cat5_parameter_set(
    operation: KemOperation,
    product: &ParameterSetProduct,
) -> InternalParameterSetViewReturn {
    let view = product
        .decode_receipt(ParameterSetProductReceiptParams {
            accepted_form: ParameterSetFormDescriptor::C12MpCat5Asset,
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::ParameterSet,
            })
        })?;
    match view {
        ParameterSetView::C12MpCat5Asset(mat) => Ok(mat),
        ParameterSetView::C12MpCat3Asset(_)
        | ParameterSetView::BonehBoyenBls12_381Asset(_)
        | ParameterSetView::BonehBoyenBls12_381Entitlement(_)
        | ParameterSetView::BonehBoyenBn254Asset(_)
        | ParameterSetView::BonehBoyenBn254Entitlement(_)
        | ParameterSetView::AlternativeDDualEntitlement(_) => Err(C12MpCat5Error::from(
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::ParameterSet,
            },
        )),
    }
}

pub(super) fn decode_c12_mp_cat5_issuance_secret(
    operation: KemOperation,
    product: &IssuanceSecretProduct,
) -> InternalIssuanceSecretViewReturn {
    let view = product
        .decode_receipt(IssuanceSecretProductReceiptParams {
            accepted_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::IssuanceSecret,
            })
        })?;
    match view {
        IssuanceSecretView::C12MpCat5Asset(mat) => Ok(mat),
        IssuanceSecretView::C12MpCat3Asset(_)
        | IssuanceSecretView::BonehBoyenBls12_381Asset(_)
        | IssuanceSecretView::BonehBoyenBls12_381Entitlement(_)
        | IssuanceSecretView::BonehBoyenBn254Asset(_)
        | IssuanceSecretView::BonehBoyenBn254Entitlement(_)
        | IssuanceSecretView::AlternativeDDualEntitlement(_) => Err(C12MpCat5Error::from(
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::IssuanceSecret,
            },
        )),
    }
}

fn extract_c12_mp_cat5_credential_view(
    operation: KemOperation,
    slot: KemInputSlot,
    view: CredentialView,
) -> InternalCredentialViewReturn {
    match view {
        CredentialView::C12MpCat5Asset(mat) => Ok(mat),
        CredentialView::C12MpCat3Asset(_)
        | CredentialView::BonehBoyenBls12_381Asset(_)
        | CredentialView::BonehBoyenBls12_381Entitlement(_)
        | CredentialView::BonehBoyenBn254Asset(_)
        | CredentialView::BonehBoyenBn254Entitlement(_)
        | CredentialView::AlternativeDDualEntitlement(_) => Err(C12MpCat5Error::from(
            C12MpCat5RefusalDetail::InputProductReceipt { operation, slot },
        )),
    }
}

pub(super) fn decode_c12_mp_cat5_single_use_credential(
    operation: KemOperation,
    product: &SingleUseCredentialProduct,
) -> InternalCredentialViewReturn {
    let view = product
        .decode_receipt(SingleUseCredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::SourceCredential,
            })
        })?;
    extract_c12_mp_cat5_credential_view(operation, KemInputSlot::SourceCredential, view)
}

pub(super) fn decode_c12_mp_cat5_credential(
    operation: KemOperation,
    product: &CredentialProduct,
) -> InternalCredentialViewReturn {
    let view = product
        .decode_receipt(CredentialProductReceiptParams {
            accepted_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::Credential,
            })
        })?;
    extract_c12_mp_cat5_credential_view(operation, KemInputSlot::Credential, view)
}

pub(super) fn decode_c12_mp_cat5_capsule(
    operation: KemOperation,
    product: &CapsuleProduct,
) -> InternalCapsuleViewReturn {
    let view = product
        .decode_receipt(CapsuleProductReceiptParams {
            accepted_form: CapsuleFormDescriptor::C12MpCat5Asset,
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::Capsule,
            })
        })?;
    match view {
        CapsuleView::C12MpCat5Asset(mat) => Ok(mat),
        CapsuleView::C12MpCat3Asset(_)
        | CapsuleView::BonehBoyenBls12_381Asset(_)
        | CapsuleView::BonehBoyenBls12_381Entitlement(_)
        | CapsuleView::BonehBoyenBn254Asset(_)
        | CapsuleView::BonehBoyenBn254Entitlement(_)
        | CapsuleView::AlternativeDDualEntitlement(_) => Err(C12MpCat5Error::from(
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::Capsule,
            },
        )),
    }
}

pub(super) fn decode_asset_deployment_bytes(
    operation: KemOperation,
    binding: &KemIdentityBinding,
) -> InternalDeploymentBytesReturn {
    match binding {
        KemIdentityBinding::AssetDeployment(asset) => asset
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map(|view| view.bytes)
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt {
                    operation,
                    slot: KemInputSlot::IdentityBinding,
                })
            }),
        KemIdentityBinding::EntitlementToken(_) => Err(C12MpCat5Error::from(
            C12MpCat5RefusalDetail::InputProductReceipt {
                operation,
                slot: KemInputSlot::IdentityBinding,
            },
        )),
    }
}

pub(super) fn decode_digest_bytes(
    operation: KemOperation,
    slot: KemInputSlot,
    digest: &ParameterSetDigest,
) -> InternalDeploymentBytesReturn {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::InputProductReceipt { operation, slot })
        })
}

pub(super) fn digests_ct_eq(
    lhs: &[u8; BYTES64_IDENTIFIER_BYTES],
    rhs: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> bool {
    bool::from(lhs.ct_eq(rhs))
}

pub(super) fn build_capsule_context(
    profile_tag: u8,
    parameter_set_digest_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
    deployment_id_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(
        1_usize
            .saturating_add(BYTES64_IDENTIFIER_BYTES)
            .saturating_add(BYTES64_IDENTIFIER_BYTES),
    );
    ctx.push(profile_tag);
    ctx.extend_from_slice(parameter_set_digest_bytes);
    ctx.extend_from_slice(deployment_id_bytes);
    ctx
}

pub(super) fn build_paramset_digest_message(
    profile_tag: u8,
    matrix_a_bytes: &[u8],
    target_syndrome_u_bytes: &[u8],
    public_hint_z_pub_bytes: &[u8],
) -> Vec<u8> {
    let capacity = 1_usize
        .saturating_add(24)
        .saturating_add(matrix_a_bytes.len())
        .saturating_add(target_syndrome_u_bytes.len())
        .saturating_add(public_hint_z_pub_bytes.len());
    let mut msg = Vec::with_capacity(capacity);
    msg.push(profile_tag);
    msg.extend_from_slice(
        &u64::try_from(matrix_a_bytes.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    msg.extend_from_slice(matrix_a_bytes);
    msg.extend_from_slice(
        &u64::try_from(target_syndrome_u_bytes.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    msg.extend_from_slice(target_syndrome_u_bytes);
    msg.extend_from_slice(
        &u64::try_from(public_hint_z_pub_bytes.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    msg.extend_from_slice(public_hint_z_pub_bytes);
    msg
}

pub(super) fn wrap_secret_coin(
    operation: KemOperation,
    output_slot: KemOutputSlot,
    secret: SecretWrapper,
) -> InternalCoinReturn {
    let secret_form = secret.form_descriptor();
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(secret),
    })
    .map_err(|_| {
        C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
            operation,
            slot: output_slot,
        })
    })
}

pub(super) const fn classify_check_credential_error(
    err: &C12MpKemError,
) -> C12MpCat5AlgebraicReason {
    match err {
        C12MpKemError::CredentialNormBoundExceeded { .. }
        | C12MpKemError::InvariantNormBoundExceeded { .. }
        | C12MpKemError::ReissueInvariantDrift { .. } => {
            C12MpCat5AlgebraicReason::CosetInvariantMismatch
        }
        C12MpKemError::FoCapsuleCheckFailed => {
            C12MpCat5AlgebraicReason::FoCapsuleReencryptionMismatch
        }
        C12MpKemError::UnknownSecurityCategoryName { .. }
        | C12MpKemError::UnknownPresetProfileName { .. }
        | C12MpKemError::UnknownCapsuleNoiseKindName { .. }
        | C12MpKemError::UnknownReissuePurposeName { .. }
        | C12MpKemError::UnknownComponentKindName { .. }
        | C12MpKemError::Primary256DegreeRequired { .. }
        | C12MpKemError::RankOutOfBounds { .. }
        | C12MpKemError::NonLatticeCredentialForm { .. }
        | C12MpKemError::CategoryCredentialFormMismatch { .. }
        | C12MpKemError::HintKindMismatch { .. }
        | C12MpKemError::ReissueWidthMismatch { .. }
        | C12MpKemError::CapsuleBitWidthOutOfBounds { .. }
        | C12MpKemError::ComponentByteLengthOutOfBounds { .. }
        | C12MpKemError::ZeroComponentMaterial { .. }
        | C12MpKemError::InvariantThresholdInvalid
        | C12MpKemError::ParameterDescriptorMismatch
        | C12MpKemError::IdentityScopeMismatch { .. }
        | C12MpKemError::HolderAssistedGrantRefusedForScope { .. }
        | C12MpKemError::SingleUseCoinNotSecret { .. }
        | C12MpKemError::SeedByteLengthOutOfBounds { .. }
        | C12MpKemError::EmptyDomainTag
        | C12MpKemError::DomainTagExceedsMaximum { .. }
        | C12MpKemError::ContextExceedsMaximum { .. }
        | C12MpKemError::PackedHeaderInvalid { .. }
        | C12MpKemError::PolynomialCountMismatch { .. }
        | C12MpKemError::AHeadInfinityBoundExceeded { .. }
        | C12MpKemError::CredentialSyndromeMismatch { .. }
        | C12MpKemError::LatticeRing(_)
        | C12MpKemError::DiscreteGaussian(_)
        | C12MpKemError::Mp12Trapdoor(_)
        | C12MpKemError::CredentialForms(_)
        | C12MpKemError::CapsuleAndKeyForms(_)
        | C12MpKemError::SecretWrapper(_)
        | C12MpKemError::SingleUseWrapper(_) => {
            C12MpCat5AlgebraicReason::CredentialHeadReconstruction
        }
    }
}

impl C12MpCat5Kem {
    pub(super) fn derive_child_key(
        &self,
        parent: &StageIdempotencyKey,
        label: &[u8],
        operation: KemOperation,
        output_slot: KemOutputSlot,
    ) -> InternalChildKeyReturn {
        let _ = &self.declaration;
        parent
            .derive_child(ChildIdempotencyKeyParams {
                child_scope_kind: IdempotencyScopeKind::InnerFamilyCall,
                child_identity_label: label,
                issued_at_unix_millis: parent.issued_at_unix_millis(),
            })
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                    operation,
                    slot: output_slot,
                })
            })
    }

    pub(super) async fn draw_entropy_coin(
        &self,
        params: DrawEntropyCoinParams<'_>,
    ) -> InternalCoinReturn {
        let request_form = EntropyRequestFormDescriptor::FreshDraw {
            draw_byte_length: params.draw_byte_length,
        };
        let plan_params = EntropyPlanParams {
            draw_byte_length: params.draw_byte_length,
        };
        let expected_outputs = accept_entropy(
            &EntropyAcceptanceDeps,
            EntropyAcceptanceParams {
                declaration: self.scoped_entropy_declaration,
                plan_params,
            },
            EntropyAcceptancePayload {
                input_forms: EntropyInputForms {
                    request: request_form,
                },
            },
        )
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::EntropyOutputWidth {
                member: self.inner_selections().entropy_member(),
                expected_bytes: params.draw_byte_length,
                actual_bytes: 0,
            })
        })?;
        let request = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: request_form,
            view: EntropyRequestView {
                draw_byte_length: params.draw_byte_length,
            },
        })
        .map_err(C12MpCat5Error::from)?;
        let child_key = self.derive_child_key(
            params.parent_key,
            params.child_label,
            params.operation,
            params.output_slot,
        )?;
        let output = call_entropy(
            &self.entropy_call_deps,
            EntropyCallParams {
                identifier: self.inner_selections().entropy_member(),
                plan_params,
            },
            EntropyPortPayload {
                idempotency_key: child_key,
                envelope: EntropyInvocationEnvelope::Fresh(EntropyInput { request }),
            },
        )
        .await
        .map_err(C12MpCat5Error::from)?;
        let draw_view = output
            .random_bytes
            .decode_receipt(expected_outputs.random_bytes)
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::EntropyOutputWidth {
                    member: self.inner_selections().entropy_member(),
                    expected_bytes: params.draw_byte_length,
                    actual_bytes: output.output_forms().random_bytes.draw_byte_length(),
                })
            })?;
        let actual_bytes = draw_view.random_bytes.expose_secret_bytes().len();
        if actual_bytes != params.draw_byte_length {
            return Err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::EntropyOutputWidth {
                    member: self.inner_selections().entropy_member(),
                    expected_bytes: params.draw_byte_length,
                    actual_bytes,
                },
            ));
        }
        wrap_secret_coin(params.operation, params.output_slot, draw_view.random_bytes)
    }

    pub(super) fn derive_kdf_encapsulated_key(
        &self,
        parent_key: &StageIdempotencyKey,
        child_label: &[u8],
        single_use_prekey: SingleUseWrapper,
        capsule_context: Vec<u8>,
        operation: KemOperation,
    ) -> InternalSecretWrapperReturn {
        let target_secret_form = SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: C12_MP_ENCAPSULATED_KEY_BYTES,
        };
        let plan_params = KdfPlanParams::try_new(KdfPlanParamsConstructorParams {
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
            customization_policy: KdfCustomizationPolicy::ProtocolDefault,
            output_width: KdfOutputWidthDescriptor::Bits512,
            target_output_form: KdfOutputFormDescriptor::MultiUseSecret {
                secret_form: target_secret_form,
            },
        })
        .map_err(C12MpCat5Error::from)?;
        let slot_forms = KdfSlotForms {
            primary_key: KdfKeyInputFormDescriptor::SingleUseSecret {
                single_use_form: single_use_prekey.form_descriptor(),
            },
            secondary_key: None,
            derivation_context: KdfContextFormDescriptor::BoundedPublicTranscript,
        };
        let _accepted = accept_kdf(
            &KdfAcceptanceDeps,
            KdfAcceptanceParams {
                declaration: self.kdf_declaration.clone(),
                plan_params: plan_params.clone(),
                suite_posture: None,
            },
            KdfAcceptancePayload { slot_forms },
        )
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::KdfOutputForm {
                member: self.inner_selections().kdf_member(),
                operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                actual_bytes: 0,
            })
        })?;
        let child_key = self.derive_child_key(
            parent_key,
            child_label,
            operation,
            KemOutputSlot::EncapsulatedKey,
        )?;
        let kdf_out = call_kdf(
            &self.kdf_call_deps,
            KdfCallParams {
                identifier: self.inner_selections().kdf_member(),
                plan_params,
            },
            KdfPayload {
                stage_key: child_key,
                envelope: KdfInvocationEnvelope::Fresh(Box::new(KdfInput {
                    primary_key: KdfKeyInput::SingleUseSecret(single_use_prekey),
                    secondary_key: None,
                    derivation_context: KdfContextInput::BoundedPublicTranscript(
                        BoundedPublicTranscriptContext {
                            transcript_bytes: capsule_context,
                        },
                    ),
                })),
            },
        )
        .map_err(C12MpCat5Error::from)?;
        match kdf_out {
            KdfOutput::MultiUseSecret(key_material) => {
                let actual_bytes = key_material.expose_secret_bytes().len();
                if actual_bytes != C12_MP_ENCAPSULATED_KEY_BYTES {
                    drop(key_material);
                    return Err(C12MpCat5Error::from(
                        C12MpCat5RefusalDetail::KdfOutputForm {
                            member: self.inner_selections().kdf_member(),
                            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                            domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                            expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                            actual_bytes,
                        },
                    ));
                }
                Ok(key_material)
            }
            KdfOutput::SingleUseSecret(_)
            | KdfOutput::MultiUsePieceGroupKey(_)
            | KdfOutput::SingleUsePieceGroupKey(_)
            | KdfOutput::MultiUseEncapsulatedKey(_)
            | KdfOutput::SingleUseEncapsulatedKey(_) => Err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::KdfOutputForm {
                    member: self.inner_selections().kdf_member(),
                    operation_mode: KdfOperationMode::DomainSeparatedDerivation,
                    domain_profile: KdfDomainProfile::KemEncapsulatedKey,
                    expected_bytes: C12_MP_ENCAPSULATED_KEY_BYTES,
                    actual_bytes: 0,
                },
            )),
        }
    }
}
