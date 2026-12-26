//! Inner `hashing-port` (`ExpandXof` and `DigestBytes64`) collaborator helpers, pre-decode refusal slot classification, and canonical public-parameter digest/geometry verification for [`super::C12MpCat5Kem`].

use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use hashing_port::acceptance::{
    HashingAcceptanceDeps, HashingAcceptanceParams, HashingAcceptancePayload, accept_hashing_forms,
};
use hashing_port::call::{HashingCallParams, call_hashing};
use hashing_port::declaration::{
    BYTES64_DIGEST_BYTE_LENGTH, DecodeHashingBytes64DigestParams,
    DecodeHashingSecretXofOutputParams, HashingByteInputForm, HashingByteInputProduct,
    HashingByteInputProductConstructorParams, HashingByteInputRole, HashingByteInputView,
    HashingBytes64DigestForm, HashingCustomizationMode, HashingDigestOutput,
    HashingDigestSourceForm, HashingDigestSourceInput, HashingDomainTag,
    HashingDomainTagConstructorParams, HashingInput, HashingInputForm, HashingOperationKind,
    HashingOutput, HashingSecretInputForm, HashingSecretInputProduct,
    HashingSecretInputProductConstructorParams, HashingSecretInputView, HashingSecretXofOutputForm,
    HashingSecurityTier, HashingStagePlanParams, HashingXofOutputEnvelope, HashingXofOutputTarget,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use kem_port::acceptance::KemCompositionRefusal;
use kem_port::declaration::{KemInputSlot, KemOutputSlot};
use lattice_capability::c12_mp_kem::{
    IC12MpKemCapability, UnpackPublicParametersParams, UnpackPublicParametersPayload,
};
use protocol_products::credential_forms::C12MpParameterSetMaterialView;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestView,
};

use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};

use super::collaborators::{
    build_paramset_digest_message, decode_digest_bytes, digests_ct_eq, wrap_secret_coin,
};
use super::interface::{
    C12_MP_CAT5_CHILD_HASHING_PARAM_DIGEST_LABEL, C12_MP_CAT5_PARAMSET_DIGEST_DOMAIN_TAG,
    C12MpCat5Kem, CachedPublicParametersEntry, CachedPublicParametersLookupReturn,
    ComputeParamsetDigestParams, ExpandPublisherXofCoinParams, InternalCoinReturn,
    InternalDigestReturn, InternalVerifiedPublicParamsReturn, MAX_VERIFIED_PP_CACHE_ENTRIES,
    SharedPublicParameters, VerifiedPublicParameters, VerifiedPublicParametersInput,
};

pub(super) const fn classify_composition_refusal_slot(
    refusal: &KemCompositionRefusal,
) -> Option<KemInputSlot> {
    match refusal {
        KemCompositionRefusal::InvalidOperationDeliveryPurpose { .. }
        | KemCompositionRefusal::OperationInputSlotsDisagreement { .. }
        | KemCompositionRefusal::Declaration(_)
        | KemCompositionRefusal::HolderAssistedGrantUnderEntitlementScope { .. }
        | KemCompositionRefusal::SuiteKemConstructionMismatch { .. }
        | KemCompositionRefusal::CompatibilityStatementFormMismatch { .. }
        | KemCompositionRefusal::CollaboratorSetMismatch { .. }
        | KemCompositionRefusal::CollaboratorProfileMismatch { .. }
        | KemCompositionRefusal::UnsupportedSuiteKdf { .. }
        | KemCompositionRefusal::UnsupportedSidecarWrapSuite { .. }
        | KemCompositionRefusal::UnsupportedChainForms { .. }
        | KemCompositionRefusal::UnsupportedVerifierForm { .. }
        | KemCompositionRefusal::UnexpectedSingleUseInputForOperation { .. } => None,
        KemCompositionRefusal::ParameterSetSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::IssuanceSecretSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CredentialSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::CapsuleSlotFormMismatch { slot, .. }
        | KemCompositionRefusal::SourceSingleUseScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingScopeMismatch { slot, .. }
        | KemCompositionRefusal::IdentityBindingCapabilityMismatch { slot, .. }
        | KemCompositionRefusal::EntitlementIdChainFormsMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputPayloadKindMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputScopeMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputSecretMaterialMismatch { slot, .. }
        | KemCompositionRefusal::SingleUseInputByteLengthOutOfBounds { slot, .. } => Some(*slot),
    }
}

impl C12MpCat5Kem {
    pub(super) fn expand_publisher_xof_coin(
        &self,
        params: ExpandPublisherXofCoinParams<'_>,
    ) -> InternalCoinReturn {
        if params
            .asset_derivation_seed
            .form_descriptor()
            .material_kind()
            != SecretMaterialKind::PublisherDerivationSeed
        {
            return Err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::InputProductReceipt {
                    operation: params.operation,
                    slot: KemInputSlot::ParameterSet,
                },
            ));
        }
        let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
            customization_mode: HashingCustomizationMode::DomainSeparated,
            tag_bytes: params.domain_tag_bytes.to_vec(),
        })
        .map_err(C12MpCat5Error::from)?;
        let output_secret_form = SecretFormDescriptor::EntropyDraw {
            declared_byte_length: params.output_byte_length,
        };
        let stage_params = HashingStagePlanParams::ExpandXof {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag,
            output_target: HashingXofOutputTarget::SecretMaterial { output_secret_form },
        };
        let max_prefix = u32::try_from(params.public_prefix_bytes.len().max(1)).unwrap_or(u32::MAX);
        let prefix_form = HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: max_prefix,
        };
        let prefix_product =
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form: prefix_form,
                view: HashingByteInputView {
                    input_role: HashingByteInputRole::DomainMessage,
                    payload_bytes: params.public_prefix_bytes,
                },
            })
            .map_err(C12MpCat5Error::from)?;
        let secret_form = HashingSecretInputForm {
            secret_form: params.asset_derivation_seed.form_descriptor(),
        };
        let secret_product =
            HashingSecretInputProduct::try_new(HashingSecretInputProductConstructorParams {
                form: secret_form,
                view: HashingSecretInputView {
                    secret_bytes: params.asset_derivation_seed,
                },
            })
            .map_err(C12MpCat5Error::from)?;
        let _accepted = accept_hashing_forms(
            &HashingAcceptanceDeps,
            HashingAcceptanceParams {
                member_declaration: self.hashing_declaration.clone(),
                stage_params: stage_params.clone(),
            },
            HashingAcceptancePayload {
                input_form: HashingInputForm::ExpandXof {
                    public_prefix: Some(prefix_form),
                    source: HashingDigestSourceForm::SecretMaterial(secret_form),
                },
            },
        )
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::HashingOutputForm {
                member: self.inner_selections().hashing_member(),
                expected_operation: HashingOperationKind::ExpandXof,
                expected_bytes: params.output_byte_length,
                actual_bytes: 0,
            })
        })?;
        let child_key = self.derive_child_key(
            params.parent_key,
            params.child_label,
            params.operation,
            params.output_slot,
        )?;
        let output = call_hashing(
            &self.hashing_call_deps,
            HashingCallParams {
                identifier: self.inner_selections().hashing_member(),
                plan_params: stage_params,
            },
            HashingPortPayload {
                idempotency_key: child_key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExpandXof {
                    public_prefix: Some(prefix_product),
                    source: HashingDigestSourceInput::SecretMaterial(secret_product),
                }),
            },
        )
        .map_err(C12MpCat5Error::from)?;
        let secret_xof = match output {
            HashingOutput::ExpandXof {
                xof_output: HashingXofOutputEnvelope::SecretStream(secret_xof),
            } => secret_xof,
            HashingOutput::ExpandXof {
                xof_output: HashingXofOutputEnvelope::PublicStream(_),
            }
            | HashingOutput::CommitMerkle { .. }
            | HashingOutput::ExtractVerifiedSlice { .. }
            | HashingOutput::VerifySliceProof { .. }
            | HashingOutput::AnswerCustodyChallenge { .. }
            | HashingOutput::AuditCustodyResponse { .. }
            | HashingOutput::DigestBytes64 { .. } => {
                return Err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::HashingOutputForm {
                        member: self.inner_selections().hashing_member(),
                        expected_operation: HashingOperationKind::ExpandXof,
                        expected_bytes: params.output_byte_length,
                        actual_bytes: 0,
                    },
                ));
            }
        };
        let expected_xof_form = HashingSecretXofOutputForm {
            security_tier: HashingSecurityTier::PostQuantumCategory5,
            customization_mode: HashingCustomizationMode::DomainSeparated,
            output_secret_form,
        };
        let decoded = secret_xof
            .decode_receipt(DecodeHashingSecretXofOutputParams {
                accepted_form: expected_xof_form,
            })
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::HashingOutputForm {
                    member: self.inner_selections().hashing_member(),
                    expected_operation: HashingOperationKind::ExpandXof,
                    expected_bytes: params.output_byte_length,
                    actual_bytes: 0,
                })
            })?;
        let actual_bytes = decoded.view.output_secret.expose_secret_bytes().len();
        if actual_bytes != params.output_byte_length {
            return Err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::HashingOutputForm {
                    member: self.inner_selections().hashing_member(),
                    expected_operation: HashingOperationKind::ExpandXof,
                    expected_bytes: params.output_byte_length,
                    actual_bytes,
                },
            ));
        }
        wrap_secret_coin(
            params.operation,
            params.output_slot,
            decoded.view.output_secret,
        )
    }

    pub(super) fn compute_parameter_set_digest(
        &self,
        params: ComputeParamsetDigestParams<'_>,
    ) -> InternalDigestReturn {
        let payload_bytes = build_paramset_digest_message(
            self.parameter_profile.tag(),
            params.matrix_a_bytes,
            params.target_syndrome_u_bytes,
            params.public_hint_z_pub_bytes,
        );
        let max_payload = u32::try_from(payload_bytes.len().max(1)).unwrap_or(u32::MAX);
        let input_form = HashingByteInputForm {
            input_role: HashingByteInputRole::DomainMessage,
            max_payload_bytes: max_payload,
        };
        let input_product =
            HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
                form: input_form,
                view: HashingByteInputView {
                    input_role: HashingByteInputRole::DomainMessage,
                    payload_bytes,
                },
            })
            .map_err(C12MpCat5Error::from)?;
        let domain_tag = HashingDomainTag::try_new(HashingDomainTagConstructorParams {
            customization_mode: HashingCustomizationMode::DomainSeparated,
            tag_bytes: C12_MP_CAT5_PARAMSET_DIGEST_DOMAIN_TAG.to_vec(),
        })
        .map_err(C12MpCat5Error::from)?;
        let stage_params = HashingStagePlanParams::DigestBytes64 {
            expected_security_tier: HashingSecurityTier::PostQuantumCategory5,
            domain_tag,
            secret_output_form: None,
        };
        let _accepted = accept_hashing_forms(
            &HashingAcceptanceDeps,
            HashingAcceptanceParams {
                member_declaration: self.hashing_declaration.clone(),
                stage_params: stage_params.clone(),
            },
            HashingAcceptancePayload {
                input_form: HashingInputForm::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceForm::PublicBytes(input_form),
                },
            },
        )
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::HashingOutputForm {
                member: self.inner_selections().hashing_member(),
                expected_operation: HashingOperationKind::DigestBytes64,
                expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                actual_bytes: 0,
            })
        })?;
        let child_key = self.derive_child_key(
            params.parent_key,
            C12_MP_CAT5_CHILD_HASHING_PARAM_DIGEST_LABEL,
            params.operation,
            params.output_slot,
        )?;
        let output = call_hashing(
            &self.hashing_call_deps,
            HashingCallParams {
                identifier: self.inner_selections().hashing_member(),
                plan_params: stage_params,
            },
            HashingPortPayload {
                idempotency_key: child_key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::DigestBytes64 {
                    public_prefix: None,
                    source: HashingDigestSourceInput::PublicBytes(input_product),
                }),
            },
        )
        .map_err(C12MpCat5Error::from)?;
        let digest_product = match output {
            HashingOutput::DigestBytes64 {
                digest: HashingDigestOutput::PublicDigest(digest_product),
            } => digest_product,
            HashingOutput::DigestBytes64 {
                digest: HashingDigestOutput::SecretDigest(_),
            }
            | HashingOutput::CommitMerkle { .. }
            | HashingOutput::ExtractVerifiedSlice { .. }
            | HashingOutput::VerifySliceProof { .. }
            | HashingOutput::AnswerCustodyChallenge { .. }
            | HashingOutput::AuditCustodyResponse { .. }
            | HashingOutput::ExpandXof { .. } => {
                return Err(C12MpCat5Error::from(
                    C12MpCat5RefusalDetail::HashingOutputForm {
                        member: self.inner_selections().hashing_member(),
                        expected_operation: HashingOperationKind::DigestBytes64,
                        expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                        actual_bytes: 0,
                    },
                ));
            }
        };
        let decoded = digest_product
            .decode_receipt(DecodeHashingBytes64DigestParams {
                accepted_form: HashingBytes64DigestForm {
                    security_tier: HashingSecurityTier::PostQuantumCategory5,
                    customization_mode: HashingCustomizationMode::DomainSeparated,
                },
            })
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::HashingOutputForm {
                    member: self.inner_selections().hashing_member(),
                    expected_operation: HashingOperationKind::DigestBytes64,
                    expected_bytes: BYTES64_DIGEST_BYTE_LENGTH,
                    actual_bytes: 0,
                })
            })?;
        ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
            form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            view: ParameterSetDigestView {
                bytes: decoded.view.digest_bytes,
            },
        })
        .map_err(|_| {
            C12MpCat5Error::from(C12MpCat5RefusalDetail::OutputProductEncoding {
                operation: params.operation,
                slot: params.output_slot,
            })
        })
    }

    pub(super) fn insert_cached_public_parameters(
        &self,
        digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
        public_parameters: SharedPublicParameters,
    ) {
        let Ok(mut guard) = self.verified_pp_cache.lock() else {
            return;
        };
        if guard
            .iter()
            .any(|entry| digests_ct_eq(&entry.digest_bytes, &digest_bytes))
        {
            return;
        }
        if guard.len() >= MAX_VERIFIED_PP_CACHE_ENTRIES {
            guard.remove(0);
        }
        guard.push(CachedPublicParametersEntry {
            digest_bytes,
            public_parameters,
        });
    }

    fn lookup_cached_public_parameters(
        &self,
        digest_bytes: &[u8; BYTES64_IDENTIFIER_BYTES],
        view: &C12MpParameterSetMaterialView,
    ) -> CachedPublicParametersLookupReturn {
        let Ok(guard) = self.verified_pp_cache.lock() else {
            return None;
        };
        for entry in guard.iter() {
            if digests_ct_eq(&entry.digest_bytes, digest_bytes) {
                let packed = entry.public_parameters.packed_components();
                if packed.matrix_a_bytes == view.matrix_a_bytes
                    && packed.target_syndrome_u_bytes == view.target_syndrome_u_bytes
                    && packed.public_hint_z_pub_bytes == view.public_hint_z_pub_bytes
                {
                    return Some(Arc::clone(&entry.public_parameters));
                }
            }
        }
        None
    }

    pub(super) fn verify_public_parameters_and_digest(
        &self,
        input: VerifiedPublicParametersInput<'_>,
    ) -> InternalVerifiedPublicParamsReturn {
        let received_bytes = decode_digest_bytes(
            input.operation,
            KemInputSlot::ParameterSet,
            &input.view.parameter_set_digest,
        )?;
        let computed_digest = self.compute_parameter_set_digest(ComputeParamsetDigestParams {
            parent_key: &input.idempotency_key,
            matrix_a_bytes: &input.view.matrix_a_bytes,
            target_syndrome_u_bytes: &input.view.target_syndrome_u_bytes,
            public_hint_z_pub_bytes: &input.view.public_hint_z_pub_bytes,
            operation: input.operation,
            output_slot: KemOutputSlot::ParameterSetDigest,
        })?;
        let computed_bytes = decode_digest_bytes(
            input.operation,
            KemInputSlot::ParameterSet,
            &computed_digest,
        )?;
        if !digests_ct_eq(&received_bytes, &computed_bytes) {
            return Err(C12MpCat5Error::from(
                C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: input.operation,
                    reason: C12MpCat5AlgebraicReason::ParameterSetGeometry,
                },
            ));
        }
        if let Some(cached) = self.lookup_cached_public_parameters(&received_bytes, input.view) {
            return Ok(VerifiedPublicParameters {
                parameter_set_digest: input.view.parameter_set_digest.clone(),
                digest_bytes: received_bytes,
                public_parameters: cached,
            });
        }
        let unpacked = self
            .engine
            .unpack_public_parameters(
                UnpackPublicParametersParams {
                    expected_descriptor: self.parameter_descriptor.clone(),
                },
                UnpackPublicParametersPayload {
                    matrix_a_bytes: &input.view.matrix_a_bytes,
                    target_syndrome_u_bytes: &input.view.target_syndrome_u_bytes,
                    public_hint_z_pub_bytes: &input.view.public_hint_z_pub_bytes,
                },
            )
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: input.operation,
                    reason: C12MpCat5AlgebraicReason::ParameterSetGeometry,
                })
            })?;
        let public_parameters = Arc::new(unpacked.public_parameters);
        self.insert_cached_public_parameters(received_bytes, Arc::clone(&public_parameters));
        Ok(VerifiedPublicParameters {
            parameter_set_digest: input.view.parameter_set_digest.clone(),
            digest_bytes: received_bytes,
            public_parameters,
        })
    }
}
