//! Relational scope/capability witnesses ([`VerifiedBaseScopeAndCapabilities`] and [`VerifiedChainPqScopeAndCapabilities`]) and [`ChainMemberDeclaration`] validation and `KMAC256` fingerprinting for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, InputFingerprintConstructorParams,
};
use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use chain_forms_port::declaration::ChainFormsIdentifier;
use envelope_port::declaration::EnvelopeChannelRole;
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PrincipalId,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView, ProductKeyedDigestParams,
};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;

use crate::ledger_views::ChainIdentifier;

use super::forms_and_tables::CHAIN_OPERATION_DECLARATIONS;
use super::interface::{
    CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, ChainCrashRepetitionPolicy, ChainFinalityMode,
    ChainInputSlot, ChainOperation,
};
use super::interface_capabilities::{
    BaseServiceCapabilities, ChainPqServiceCapabilities, ChainServiceCapabilities,
    ValidatedBaseServiceCapabilitiesParams, ValidatedChainPqServiceCapabilitiesParams,
};
use super::interface_error::{ChainDeclarationError, InternalBytesReturn, InternalUnitReturn};
use super::interface_member_and_plan::{
    ChainDeclarationFingerprintReturn, ChainDeclaredEffect, ChainMemberDeclaration,
    ChainMemberDeclarationConstructorParams, ChainMemberDeclarationTryNewReturn,
    ValidatedBaseScopeAndCapabilitiesParams, ValidatedChainMemberBinding,
    ValidatedChainMemberDeclarationParams, ValidatedChainPqScopeAndCapabilitiesParams,
    VerifiedBaseScopeAndCapabilities, VerifiedBaseScopeAndCapabilitiesConstructorParams,
    VerifiedBaseScopeAndCapabilitiesTryNewReturn, VerifiedChainPqScopeAndCapabilities,
    VerifiedChainPqScopeAndCapabilitiesConstructorParams,
    VerifiedChainPqScopeAndCapabilitiesTryNewReturn,
};
use super::interface_scope::{
    BaseChainAccessScope, ChainAccessScope, ChainContractTargetScope, ChainNamespaceTargetScope,
    ChainPqChainAccessScope, ValidatedChainAccessScopeParams, ValidatedChainContractBinding,
};
use super::interface_slot_tables::ChainOperationSlotDeclaration;

pub(super) fn validate_recipient_archive_envelope_form(
    chain: ChainIdentifier,
    envelope_form: EnvelopeProductFormDescriptor,
) -> InternalUnitReturn {
    let algebra = envelope_form.envelope_algebra();
    let role = if algebra.is_recipient_delivery_algebra() {
        EnvelopeChannelRole::RecipientDelivery
    } else {
        EnvelopeChannelRole::PairwiseDevicePairing
    };
    if role != EnvelopeChannelRole::RecipientDelivery {
        return Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm { envelope_form });
    }
    match algebra.capability_choice() {
        Some(choice) if chain.admits_capability_choice(choice) => Ok(()),
        Some(_) | None => {
            Err(ChainDeclarationError::DisallowedArchiveEnvelopeForm { envelope_form })
        }
    }
}

fn is_strictly_ascending<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn is_valid_operation_declaration_table(decls: &[ChainOperationSlotDeclaration]) -> bool {
    if decls.len() != ChainOperation::ALL.len() || decls != CHAIN_OPERATION_DECLARATIONS.as_slice()
    {
        return false;
    }
    for (expected_op, decl) in ChainOperation::ALL.iter().copied().zip(decls.iter()) {
        if decl.operation != expected_op
            || !decl.single_use_consumed_input_slots.is_empty()
            || !is_strictly_ascending(decl.input_slots)
            || !is_strictly_ascending(decl.output_slots)
            || !is_strictly_ascending(decl.cross_slot_relations)
            || !is_strictly_ascending(decl.output_inheritances)
        {
            return false;
        }
        let expected_borrowed: &[ChainInputSlot] =
            if expected_op == ChainOperation::EstimateFeeAndResources {
                &[ChainInputSlot::ResourceEstimationTarget]
            } else {
                &[]
            };
        if decl.borrowed_single_use_inspection_slots != expected_borrowed {
            return false;
        }
        for inh in decl.output_inheritances {
            if !is_strictly_ascending(inh.inherited_from_inputs) {
                return false;
            }
        }
    }
    true
}

fn push_checked_bytes(buf: &mut Vec<u8>, bytes: &[u8]) -> InternalUnitReturn {
    let new_len = buf
        .len()
        .checked_add(bytes.len())
        .ok_or(ChainDeclarationError::DigestTranscriptLengthOverflow)?;
    let _ = new_len;
    buf.extend_from_slice(bytes);
    Ok(())
}

fn push_length_prefixed(buf: &mut Vec<u8>, slice: &[u8]) -> InternalUnitReturn {
    let len_u32 = u32::try_from(slice.len())
        .map_err(|_| ChainDeclarationError::DigestTranscriptLengthOverflow)?;
    push_checked_bytes(buf, &len_u32.to_le_bytes())?;
    push_checked_bytes(buf, slice)
}

fn extract_principal_bytes(
    principal: &PrincipalId,
    accepted_form: PrincipalIdFormDescriptor,
) -> InternalBytesReturn {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams { accepted_form })
        .map_err(ChainDeclarationError::DeploymentIdentity)?;
    match view {
        PrincipalIdView::EvmBytes20(v) => Ok(v.bytes.to_vec()),
        PrincipalIdView::ProtocolBytes64(v) => Ok(v.bytes.to_vec()),
    }
}

impl VerifiedBaseScopeAndCapabilities {
    /// Validates `CAIP-2` chain-ID equality between a narrowed `Base` access scope and `BaseServiceCapabilities`.
    pub fn try_new(
        params: VerifiedBaseScopeAndCapabilitiesConstructorParams,
    ) -> VerifiedBaseScopeAndCapabilitiesTryNewReturn {
        if params.access_scope.as_access_scope().caip2_chain_id()
            != params.service_capabilities.caip2_chain_id()
        {
            return Err(ChainDeclarationError::MemberCaip2ChainIdMismatch);
        }
        Ok(Self {
            access_scope: params.access_scope,
            service_capabilities: params.service_capabilities,
        })
    }

    /// Infallibly constructs [`VerifiedBaseScopeAndCapabilities`] sharing one [`protocol_products::intent_and_voucher_forms::Eip155Caip2ChainId`].
    #[must_use]
    pub fn from_validated(params: ValidatedBaseScopeAndCapabilitiesParams) -> Self {
        let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
            contract_binding: ValidatedChainContractBinding::Base {
                caip2_chain_id: params.caip2_chain_id.clone(),
                allowlisted_contracts: params.allowlisted_contracts,
            },
            operations_and_namespaces: params.operations_and_namespaces,
        });
        let service_capabilities =
            BaseServiceCapabilities::from_validated(ValidatedBaseServiceCapabilitiesParams {
                caip2_chain_id: params.caip2_chain_id,
                contracts: params.contracts,
                pricing_policy_set: params.pricing_policy_set,
                primary_content_terms_form: params.primary_content_terms_form,
                additional_content_terms_forms: params.additional_content_terms_forms,
                primary_verifier_form: params.primary_verifier_form,
                additional_verifier_forms: params.additional_verifier_forms,
                primary_payment_asset_form: params.primary_payment_asset_form,
                additional_payment_asset_forms: params.additional_payment_asset_forms,
                tls_profile_form: params.tls_profile_form,
                quorum_endpoint_count: params.quorum_endpoint_count,
            });
        Self {
            access_scope: BaseChainAccessScope { inner: scope },
            service_capabilities,
        }
    }

    /// Borrows the narrowed `Base` access scope.
    #[must_use]
    pub const fn access_scope(&self) -> &BaseChainAccessScope {
        &self.access_scope
    }

    /// Borrows the validated `Base` service capabilities.
    #[must_use]
    pub const fn service_capabilities(&self) -> &BaseServiceCapabilities {
        &self.service_capabilities
    }
}

impl VerifiedChainPqScopeAndCapabilities {
    /// Validates `CAIP-2` chain-ID equality between a narrowed `Chain_PQ` access scope and `ChainPqServiceCapabilities`.
    pub fn try_new(
        params: VerifiedChainPqScopeAndCapabilitiesConstructorParams,
    ) -> VerifiedChainPqScopeAndCapabilitiesTryNewReturn {
        if params.access_scope.as_access_scope().caip2_chain_id()
            != params.service_capabilities.caip2_chain_id()
        {
            return Err(ChainDeclarationError::MemberCaip2ChainIdMismatch);
        }
        Ok(Self {
            access_scope: params.access_scope,
            service_capabilities: params.service_capabilities,
        })
    }

    /// Infallibly constructs [`VerifiedChainPqScopeAndCapabilities`] sharing one [`protocol_products::intent_and_voucher_forms::ChainPqCaip2ChainId`].
    #[must_use]
    pub fn from_validated(params: ValidatedChainPqScopeAndCapabilitiesParams) -> Self {
        let scope = ChainAccessScope::from_validated(ValidatedChainAccessScopeParams {
            contract_binding: ValidatedChainContractBinding::ChainPq {
                caip2_chain_id: params.caip2_chain_id.clone(),
                allowlisted_contracts: params.allowlisted_contracts,
            },
            operations_and_namespaces: params.operations_and_namespaces,
        });
        let service_capabilities =
            ChainPqServiceCapabilities::from_validated(ValidatedChainPqServiceCapabilitiesParams {
                caip2_chain_id: params.caip2_chain_id,
                contracts: params.contracts,
                verifier_policy: params.verifier_policy,
                utility_precompile_posture: params.utility_precompile_posture,
                stark_verifier_posture: params.stark_verifier_posture,
                ct_jmt_512_proof_ceiling_bytes: params.ct_jmt_512_proof_ceiling_bytes,
                tx_max_size_bytes: params.tx_max_size_bytes,
                max_contract_code_bytes: params.max_contract_code_bytes,
                poa_validator_operator_count: params.poa_validator_operator_count,
                b_freeze_continuity: params.b_freeze_continuity,
                primary_content_terms_form: params.primary_content_terms_form,
                additional_content_terms_forms: params.additional_content_terms_forms,
                primary_payment_asset_form: params.primary_payment_asset_form,
                additional_payment_asset_forms: params.additional_payment_asset_forms,
                tls_profile_form: params.tls_profile_form,
                quorum_endpoint_count: params.quorum_endpoint_count,
            });
        Self {
            access_scope: ChainPqChainAccessScope { inner: scope },
            service_capabilities,
        }
    }

    /// Borrows the narrowed `Chain_PQ` access scope.
    #[must_use]
    pub const fn access_scope(&self) -> &ChainPqChainAccessScope {
        &self.access_scope
    }

    /// Borrows the validated `Chain_PQ` service capabilities.
    #[must_use]
    pub const fn service_capabilities(&self) -> &ChainPqServiceCapabilities {
        &self.service_capabilities
    }
}

impl ChainMemberDeclaration {
    /// Validates least-authority scope, service capabilities, recipient-delivery archive envelope forms, thirteen-operation slot table, and read-only effect invariants.
    pub fn try_new(
        params: ChainMemberDeclarationConstructorParams,
    ) -> ChainMemberDeclarationTryNewReturn {
        if params.access_scope.chain_identifier() != params.identifier {
            return Err(ChainDeclarationError::MemberChainMismatch {
                declared_chain: params.identifier,
                actual_chain: params.access_scope.chain_identifier(),
            });
        }
        if params.service_capabilities.chain_identifier() != params.identifier {
            return Err(ChainDeclarationError::MemberChainMismatch {
                declared_chain: params.identifier,
                actual_chain: params.service_capabilities.chain_identifier(),
            });
        }
        if params.access_scope.caip2_chain_id() != params.service_capabilities.caip2_chain_id() {
            return Err(ChainDeclarationError::MemberCaip2ChainIdMismatch);
        }
        let expected_forms = params.identifier.chain_forms_identifier();
        if params.expected_chain_forms != expected_forms {
            return Err(ChainDeclarationError::ChainFormsMismatch {
                expected_forms,
                actual_forms: params.expected_chain_forms,
            });
        }
        if params.admitted_archive_envelope_forms.is_empty() {
            return Err(ChainDeclarationError::EmptyAdmittedFormSet);
        }
        for &envelope_form in &params.admitted_archive_envelope_forms {
            validate_recipient_archive_envelope_form(params.identifier, envelope_form)?;
        }
        if !is_valid_operation_declaration_table(params.operation_declarations) {
            return Err(ChainDeclarationError::InvalidOperationDeclarationTable);
        }
        if params.declared_effect != ChainDeclaredEffect::ReadOnlyExternalView
            || params.crash_repetition_policy != ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery
            || !params.can_raise_post_admission_refusal
        {
            return Err(ChainDeclarationError::NonReadOnlyChainEffectDeclared {
                effect_posture: params.declared_effect.effect_posture(),
                crash_repetition: params.crash_repetition_policy,
                can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            });
        }
        Ok(Self {
            identifier: params.identifier,
            access_scope: params.access_scope,
            service_capabilities: params.service_capabilities,
            expected_chain_forms: params.expected_chain_forms,
            deployment_id_allocation_form: params.deployment_id_allocation_form,
            admitted_archive_envelope_forms: params.admitted_archive_envelope_forms,
            operation_declarations: params.operation_declarations,
            declared_effect: params.declared_effect,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
        })
    }

    /// Infallibly constructs [`ChainMemberDeclaration`] from pre-validated typed state with zero runtime checks.
    #[must_use]
    pub fn from_validated(params: ValidatedChainMemberDeclarationParams) -> Self {
        let (identifier, access_scope, service_capabilities, admitted_archive_envelope_forms) =
            match params.member_binding {
                ValidatedChainMemberBinding::Base {
                    scope_and_capabilities,
                    primary_archive_envelope_form,
                    additional_archive_envelope_forms,
                } => {
                    let mut forms =
                        BTreeSet::from([primary_archive_envelope_form.into_envelope_form()]);
                    for f in additional_archive_envelope_forms {
                        forms.insert(f.into_envelope_form());
                    }
                    (
                        ChainIdentifier::Base,
                        scope_and_capabilities.access_scope.into_access_scope(),
                        ChainServiceCapabilities::Base(scope_and_capabilities.service_capabilities),
                        forms,
                    )
                }
                ValidatedChainMemberBinding::ChainPq {
                    scope_and_capabilities,
                    primary_archive_envelope_form,
                    additional_archive_envelope_forms,
                } => {
                    let mut forms =
                        BTreeSet::from([primary_archive_envelope_form.into_envelope_form()]);
                    for f in additional_archive_envelope_forms {
                        forms.insert(f.into_envelope_form());
                    }
                    (
                        ChainIdentifier::ChainPq,
                        scope_and_capabilities.access_scope.into_access_scope(),
                        ChainServiceCapabilities::ChainPq(
                            scope_and_capabilities.service_capabilities,
                        ),
                        forms,
                    )
                }
            };
        Self {
            identifier,
            access_scope,
            service_capabilities,
            expected_chain_forms: identifier.chain_forms_identifier(),
            deployment_id_allocation_form: params.deployment_id_allocation_form,
            admitted_archive_envelope_forms,
            operation_declarations: &CHAIN_OPERATION_DECLARATIONS,
            declared_effect: ChainDeclaredEffect::ReadOnlyExternalView,
            crash_repetition_policy: ChainCrashRepetitionPolicy::IdempotentReadOnlyQuery,
            can_raise_post_admission_refusal: true,
        }
    }

    /// Declared chain member (`Base` or `ChainPq`).
    #[must_use]
    pub const fn identifier(&self) -> ChainIdentifier {
        self.identifier
    }

    /// Holder-scoped least-authority access scope.
    #[must_use]
    pub const fn access_scope(&self) -> &ChainAccessScope {
        &self.access_scope
    }

    /// Pre-fold service-read capabilities.
    #[must_use]
    pub const fn service_capabilities(&self) -> &ChainServiceCapabilities {
        &self.service_capabilities
    }

    /// Expected `chain-forms-port` member (`Evm` vs `Pq`).
    #[must_use]
    pub const fn expected_chain_forms(&self) -> ChainFormsIdentifier {
        self.expected_chain_forms
    }

    /// State-locked `deployment_id` allocation form descriptor (`FF-04`).
    #[must_use]
    pub const fn deployment_id_allocation_form(&self) -> DeploymentIdFormDescriptor {
        self.deployment_id_allocation_form
    }

    /// Non-empty recipient-delivery archive `E_n` envelope forms admitted on `self.identifier`.
    #[must_use]
    pub const fn admitted_archive_envelope_forms(
        &self,
    ) -> &BTreeSet<EnvelopeProductFormDescriptor> {
        &self.admitted_archive_envelope_forms
    }

    /// Static thirteen-operation slot declaration table (`&CHAIN_OPERATION_DECLARATIONS`).
    #[must_use]
    pub const fn operation_declarations(&self) -> &'static [ChainOperationSlotDeclaration] {
        self.operation_declarations
    }

    /// Declared effect posture (`ReadOnlyExternalView`).
    #[must_use]
    pub const fn declared_effect(&self) -> ChainDeclaredEffect {
        self.declared_effect
    }

    /// Crash-repetition policy (`IdempotentReadOnlyQuery`).
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> ChainCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Whether post-admission runtime `ValueRefusal` outcomes can occur (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Projects `self.deployment_id_allocation_form` onto its move-only [`SingleUseFormDescriptor`] (`FF-04`).
    #[must_use]
    pub const fn deployment_id_single_use_form(&self) -> SingleUseFormDescriptor {
        self.deployment_id_allocation_form
            .single_use_form_descriptor()
    }

    /// Total exhaustive lookup returning the [`ChainOperationSlotDeclaration`] for `operation`.
    #[must_use]
    pub const fn operation_declaration(
        &self,
        operation: ChainOperation,
    ) -> &'static ChainOperationSlotDeclaration {
        match operation {
            ChainOperation::ReadServiceDeclaration => &CHAIN_OPERATION_DECLARATIONS[0],
            ChainOperation::CurrentSettlementReference => &CHAIN_OPERATION_DECLARATIONS[1],
            ChainOperation::InspectReferenceTier => &CHAIN_OPERATION_DECLARATIONS[2],
            ChainOperation::EvaluateAuthorization => &CHAIN_OPERATION_DECLARATIONS[3],
            ChainOperation::EvaluateAuthorizationBatch => &CHAIN_OPERATION_DECLARATIONS[4],
            ChainOperation::ReadDeploymentAndLocators => &CHAIN_OPERATION_DECLARATIONS[5],
            ChainOperation::ReadAssetSupplyAndParameterSets => &CHAIN_OPERATION_DECLARATIONS[6],
            ChainOperation::ReadEntitlementTransitionsAndLocks => &CHAIN_OPERATION_DECLARATIONS[7],
            ChainOperation::ReadGrantRequestsBatch => &CHAIN_OPERATION_DECLARATIONS[8],
            ChainOperation::ReadAccountAndEnvelopeKeys => &CHAIN_OPERATION_DECLARATIONS[9],
            ChainOperation::VerifyStateAndEventProofs => &CHAIN_OPERATION_DECLARATIONS[10],
            ChainOperation::RecoverArchiveEnvelope => &CHAIN_OPERATION_DECLARATIONS[11],
            ChainOperation::EstimateFeeAndResources => &CHAIN_OPERATION_DECLARATIONS[12],
        }
    }

    /// Always returns `false` on validated `chain-port` declarations.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.declared_effect.performs_irreversible_effect()
    }

    /// Always returns `None` on validated `chain-port` declarations.
    #[must_use]
    pub const fn finality_mode(&self) -> Option<ChainFinalityMode> {
        self.declared_effect.finality_mode()
    }

    /// Always returns `false` on validated `chain-port` declarations.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.declared_effect.refusal_can_follow_own_effect()
    }

    /// Computes a domain-separated `KMAC256` [`InputFingerprint`] over member identity, `CAIP-2` chain ID, contracts, scope, and `params.context` without exposing raw secret bytes.
    pub fn fingerprint_declaration(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ChainDeclarationFingerprintReturn {
        if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
            return Err(ChainDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            });
        }
        let principal_form = self.identifier.principal_form();
        let reg_bytes = extract_principal_bytes(
            self.service_capabilities.registry_contract(),
            principal_form,
        )?;
        let adapter_bytes = extract_principal_bytes(
            self.service_capabilities.adapter_registry_contract(),
            principal_form,
        )?;
        let mut transcript = Vec::new();
        push_checked_bytes(
            &mut transcript,
            &[
                self.identifier.wire_code(),
                self.expected_chain_forms.wire_code(),
                self.deployment_id_allocation_form.wire_code(),
                self.declared_effect.effect_posture().wire_code(),
                self.crash_repetition_policy.wire_code(),
                u8::from(self.access_scope.permits_archive_history_reads()),
                self.service_capabilities.quorum_endpoint_count(),
                self.service_capabilities.tls_profile_form().wire_code(),
            ],
        )?;
        push_length_prefixed(
            &mut transcript,
            self.service_capabilities
                .caip2_chain_id()
                .as_caip2_text()
                .as_bytes(),
        )?;
        push_length_prefixed(&mut transcript, &reg_bytes)?;
        push_length_prefixed(&mut transcript, &adapter_bytes)?;
        let op_codes: Vec<u8> = self
            .access_scope
            .allowed_operations()
            .iter()
            .map(|op| op.wire_code())
            .collect();
        push_length_prefixed(&mut transcript, &op_codes)?;
        match self.access_scope.contract_scope() {
            ChainContractTargetScope::RegistryBoundDefaultsOnly => {
                push_checked_bytes(&mut transcript, &[0_u8])?;
            }
            ChainContractTargetScope::AllowlistedPrincipals(principals) => {
                push_checked_bytes(&mut transcript, &[1_u8])?;
                let count_u32 = u32::try_from(principals.len())
                    .map_err(|_| ChainDeclarationError::DigestTranscriptLengthOverflow)?;
                push_checked_bytes(&mut transcript, &count_u32.to_le_bytes())?;
                for p in principals {
                    let p_bytes = extract_principal_bytes(p, principal_form)?;
                    push_length_prefixed(&mut transcript, &p_bytes)?;
                }
            }
        }
        match self.access_scope.namespace_scope() {
            ChainNamespaceTargetScope::NoAliasNamespaceReads => {
                push_checked_bytes(&mut transcript, &[0_u8])?;
            }
            ChainNamespaceTargetScope::AllowlistedNamespaces(namespaces) => {
                push_checked_bytes(&mut transcript, &[1_u8])?;
                let count_u32 = u32::try_from(namespaces.len())
                    .map_err(|_| ChainDeclarationError::DigestTranscriptLengthOverflow)?;
                push_checked_bytes(&mut transcript, &count_u32.to_le_bytes())?;
                for ns in namespaces {
                    push_length_prefixed(&mut transcript, ns.as_bytes())?;
                }
            }
        }
        let env_codes: Vec<u8> = self
            .admitted_archive_envelope_forms
            .iter()
            .map(|f| f.wire_code())
            .collect();
        push_length_prefixed(&mut transcript, &env_codes)?;
        push_length_prefixed(&mut transcript, params.context)?;
        let digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: CHAIN_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(ChainDeclarationError::SecretWrapper)?;
        InputFingerprint::try_new(InputFingerprintConstructorParams { digest })
            .map_err(ChainDeclarationError::IdempotencyPrimitives)
    }
}
