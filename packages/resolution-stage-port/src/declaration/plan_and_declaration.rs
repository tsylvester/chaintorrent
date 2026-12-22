//! Validated plan-parameter constructor and static member declaration constructor with canonical form sets.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use protocol_products::swarm_locators::SwarmLocatorKind;

use super::interface::{
    MAX_OUTAGE_PACKUMENT_VERSIONS, ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation,
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionStageDeclarationDomain,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::{
    ResolutionConsentState, ResolutionGrantRequestBatchPolicy, ResolutionHealthProbePolicy,
    ResolutionHedgeDeadlinePolicy, ResolutionPrefetchPolicy, ResolutionStageInputForm,
    ResolutionStageMemberDeclaration, ResolutionStageMemberDeclarationConstructorParams,
    ResolutionStageMemberDeclarationTryNewReturn, ResolutionStageOutputForm,
    ResolutionStagePlanParameters, ResolutionStagePlanParametersConstructorParams,
    ResolutionStagePlanParametersTryNewReturn,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

impl ResolutionStagePlanParameters {
    /// Validates and constructs [`ResolutionStagePlanParameters`] enforcing operating-mode consistency and `PR-09`/`SI-20`.
    pub fn try_new(
        params: ResolutionStagePlanParametersConstructorParams,
    ) -> ResolutionStagePlanParametersTryNewReturn {
        if !params
            .operation_kind
            .is_admitted_in_mode(params.operating_mode)
        {
            return Err(
                ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                    operating_mode: params.operating_mode,
                    operation_kind: params.operation_kind,
                },
            );
        }
        let sub_policy_mode_mismatch = params.consent_state.operating_mode()
            != params.operating_mode
            || params.hedge_policy.operating_mode() != params.operating_mode
            || params.health_probe_policy.operating_mode() != params.operating_mode;
        let presence_mismatch = match params.operating_mode {
            ResolutionOperatingMode::CacheOnly => {
                params.grant_batch_policy.is_some() || params.prefetch_policy.is_some()
            }
            ResolutionOperatingMode::DefaultHedged => {
                params.grant_batch_policy.is_none()
                    || params.prefetch_policy.is_none()
                    || params.admitted_release_set_form.is_none()
            }
        };
        if sub_policy_mode_mismatch || presence_mismatch {
            return Err(
                ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                    operating_mode: params.operating_mode,
                },
            );
        }
        if params.outage_packument_max_versions == 0_u16
            || params.outage_packument_max_versions > MAX_OUTAGE_PACKUMENT_VERSIONS
        {
            return Err(
                ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                    actual_limit: params.outage_packument_max_versions,
                    max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
                },
            );
        }
        Ok(Self {
            operating_mode: params.operating_mode,
            operation_kind: params.operation_kind,
            consent_state: params.consent_state,
            hedge_policy: params.hedge_policy,
            grant_batch_policy: params.grant_batch_policy,
            prefetch_policy: params.prefetch_policy,
            health_probe_policy: params.health_probe_policy,
            finality_mode: params.finality_mode,
            outage_packument_max_versions: params.outage_packument_max_versions,
            admitted_release_set_form: params.admitted_release_set_form,
        })
    }

    /// Returns the active [`ResolutionOperatingMode`].
    #[must_use]
    pub const fn operating_mode(&self) -> ResolutionOperatingMode {
        self.operating_mode
    }

    /// Returns the planned [`ResolutionStageOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> ResolutionStageOperationKind {
        self.operation_kind
    }

    /// Returns the validated [`ResolutionConsentState`].
    #[must_use]
    pub const fn consent_state(&self) -> ResolutionConsentState {
        self.consent_state
    }

    /// Returns the validated [`ResolutionHedgeDeadlinePolicy`].
    #[must_use]
    pub const fn hedge_policy(&self) -> &ResolutionHedgeDeadlinePolicy {
        &self.hedge_policy
    }

    /// Returns the optional [`ResolutionGrantRequestBatchPolicy`].
    #[must_use]
    pub const fn grant_batch_policy(&self) -> Option<ResolutionGrantRequestBatchPolicy> {
        self.grant_batch_policy
    }

    /// Returns the optional [`ResolutionPrefetchPolicy`].
    #[must_use]
    pub const fn prefetch_policy(&self) -> Option<ResolutionPrefetchPolicy> {
        self.prefetch_policy
    }

    /// Returns the validated [`ResolutionHealthProbePolicy`].
    #[must_use]
    pub const fn health_probe_policy(&self) -> &ResolutionHealthProbePolicy {
        &self.health_probe_policy
    }

    /// Returns the planned [`ResolutionStageFinalityMode`].
    #[must_use]
    pub const fn finality_mode(&self) -> ResolutionStageFinalityMode {
        self.finality_mode
    }

    /// Returns the maximum outage packument version expansion limit.
    #[must_use]
    pub const fn outage_packument_max_versions(&self) -> u16 {
        self.outage_packument_max_versions
    }

    /// Returns the optional admitted [`ReleaseCompatibilitySetFormDescriptor`].
    #[must_use]
    pub const fn admitted_release_set_form(&self) -> Option<ReleaseCompatibilitySetFormDescriptor> {
        self.admitted_release_set_form
    }
}

fn build_canonical_accepted_input_forms() -> BTreeSet<ResolutionStageInputForm> {
    let mut forms = BTreeSet::new();
    for codec_kind in MerkleCodecKind::ALL {
        forms.insert(ResolutionStageInputForm::ResolvePackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
        });
    }
    for commitment_scheme in CommitmentSchemeId::ALL {
        for statement_form in CompatibilityStatementFormDescriptor::ALL {
            for hash_card_form in DeploymentHashCardFormDescriptor::ALL {
                for principal_form in PrincipalIdFormDescriptor::ALL {
                    forms.insert(ResolutionStageInputForm::ResolvePackageHedged {
                        commitment_scheme,
                        statement_form,
                        hash_card_form,
                        principal_form,
                    });
                }
            }
        }
        for hash_card_form in DeploymentHashCardFormDescriptor::ALL {
            for principal_form in PrincipalIdFormDescriptor::ALL {
                forms.insert(ResolutionStageInputForm::SynthesizeOutagePackument {
                    commitment_scheme,
                    hash_card_form,
                    principal_form,
                });
            }
        }
        for locator_kind in SwarmLocatorKind::ALL {
            for credential_form in CredentialForm::ALL {
                for finality_mode in ResolutionStageFinalityMode::ALL {
                    forms.insert(ResolutionStageInputForm::PrefetchSetMatch {
                        commitment_scheme,
                        locator_kind,
                        credential_form,
                        finality_mode,
                    });
                }
            }
        }
    }
    for caip2_namespace in Caip2ChainNamespace::ALL {
        let (principal_form, signed_intent_form) = match caip2_namespace {
            Caip2ChainNamespace::Eip155 => (
                PrincipalIdFormDescriptor::EvmBytes20,
                SignedIntentFormDescriptor::EvmEip712,
            ),
            Caip2ChainNamespace::ChainPq => (
                PrincipalIdFormDescriptor::ProtocolBytes64,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ),
        };
        for finality_mode in ResolutionStageFinalityMode::ALL {
            forms.insert(ResolutionStageInputForm::EnqueueGrantRequestBatch {
                principal_form,
                signed_intent_form,
                caip2_namespace,
                finality_mode,
            });
        }
    }
    for operating_mode in ResolutionOperatingMode::ALL {
        for tls_profile_form in TlsProfileDescriptorFormDescriptor::ALL {
            for secret_custody_class in SecretCustodyClass::ALL {
                forms.insert(ResolutionStageInputForm::EvaluateIndependenceHealth {
                    operating_mode,
                    tls_profile_form,
                    secret_custody_class,
                });
            }
        }
    }
    forms
}

fn build_canonical_emitted_output_forms() -> BTreeSet<ResolutionStageOutputForm> {
    let mut forms = BTreeSet::new();
    for codec_kind in MerkleCodecKind::ALL {
        forms.insert(ResolutionStageOutputForm::ResolvedPackageCacheOnly {
            plaintext_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
        });
    }
    for commitment_scheme in CommitmentSchemeId::ALL {
        for statement_form in CompatibilityStatementFormDescriptor::ALL {
            for hash_card_form in DeploymentHashCardFormDescriptor::ALL {
                forms.insert(ResolutionStageOutputForm::ResolvedPackageHedged {
                    commitment_scheme,
                    statement_form,
                    hash_card_form,
                    non_blocking_upstream_serve: true,
                });
            }
        }
        forms.insert(ResolutionStageOutputForm::SynthesizedOutagePackument {
            commitment_scheme,
            dist_tags_best_effort: true,
        });
        for locator_kind in SwarmLocatorKind::ALL {
            for credential_form in CredentialForm::ALL {
                for finality_mode in ResolutionStageFinalityMode::ALL {
                    forms.insert(ResolutionStageOutputForm::PrefetchedSetMatch {
                        commitment_scheme,
                        locator_kind,
                        credential_form,
                        finality_mode,
                    });
                }
            }
        }
    }
    for caip2_namespace in Caip2ChainNamespace::ALL {
        let principal_form = match caip2_namespace {
            Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
            Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
        };
        for finality_mode in ResolutionStageFinalityMode::ALL {
            forms.insert(ResolutionStageOutputForm::EnqueuedGrantRequestBatch {
                principal_form,
                caip2_namespace,
                finality_mode,
                open_request_authorizes_nothing: true,
            });
        }
    }
    for operating_mode in ResolutionOperatingMode::ALL {
        forms.insert(ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode,
            active_probe_verified: true,
        });
    }
    forms
}

impl ResolutionStageMemberDeclaration {
    /// Validates and constructs a static concrete-independent [`ResolutionStageMemberDeclaration`].
    pub fn try_new(
        params: ResolutionStageMemberDeclarationConstructorParams,
    ) -> ResolutionStageMemberDeclarationTryNewReturn {
        if params.supported_operating_modes.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::OperatingMode,
            });
        }
        if params.supported_operations.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::Operation,
            });
        }
        if params.accepted_input_forms.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::InputForm,
            });
        }
        if params.emitted_output_forms.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::OutputForm,
            });
        }
        if params.required_cross_slot_relations.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::CrossSlotRelation,
            });
        }
        if params.inner_family_slots.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::InnerFamilySlot,
            });
        }
        if params.supported_finality_modes.is_empty() {
            return Err(ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::FinalityMode,
            });
        }
        if params.performs_irreversible_side_effect
            && params.can_raise_post_admission_refusal
            && params.refusal_can_follow_own_effect
            && !params
                .supported_finality_modes
                .contains(&ResolutionStageFinalityMode::Compensable)
        {
            return Err(
                ResolutionStageDeclarationError::CompensableFinalityRequiredForPostEffectRefusal,
            );
        }
        Ok(Self {
            member_id: params.member_id,
            supported_operating_modes: params.supported_operating_modes,
            supported_operations: params.supported_operations,
            accepted_input_forms: params.accepted_input_forms,
            emitted_output_forms: params.emitted_output_forms,
            required_cross_slot_relations: params.required_cross_slot_relations,
            inner_family_slots: params.inner_family_slots,
            supported_finality_modes: params.supported_finality_modes,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
        })
    }

    /// Returns the canonical static concrete-independent declaration for `identifier`.
    #[must_use]
    pub fn for_member(identifier: ResolutionStageIdentifier) -> Self {
        match identifier {
            ResolutionStageIdentifier::HedgedResolution => Self {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                supported_operating_modes: BTreeSet::from(ResolutionOperatingMode::ALL),
                supported_operations: BTreeSet::from(ResolutionStageOperationKind::ALL),
                accepted_input_forms: build_canonical_accepted_input_forms(),
                emitted_output_forms: build_canonical_emitted_output_forms(),
                required_cross_slot_relations: BTreeSet::from(ResolutionCrossSlotRelation::ALL),
                inner_family_slots: BTreeSet::from(ResolutionInnerFamilySlot::ALL),
                supported_finality_modes: BTreeSet::from(ResolutionStageFinalityMode::ALL),
                performs_irreversible_side_effect: true,
                crash_repetition_policy:
                    ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse,
                can_raise_post_admission_refusal: true,
                refusal_can_follow_own_effect: true,
            },
        }
    }

    /// Returns the closed family member identifier.
    #[must_use]
    pub const fn member_id(&self) -> ResolutionStageIdentifier {
        self.member_id
    }

    /// Returns the supported operating modes set.
    #[must_use]
    pub const fn supported_operating_modes(&self) -> &BTreeSet<ResolutionOperatingMode> {
        &self.supported_operating_modes
    }

    /// Returns the supported stage operations set.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<ResolutionStageOperationKind> {
        &self.supported_operations
    }

    /// Returns the accepted input form descriptors set.
    #[must_use]
    pub const fn accepted_input_forms(&self) -> &BTreeSet<ResolutionStageInputForm> {
        &self.accepted_input_forms
    }

    /// Returns the emitted output form descriptors set.
    #[must_use]
    pub const fn emitted_output_forms(&self) -> &BTreeSet<ResolutionStageOutputForm> {
        &self.emitted_output_forms
    }

    /// Returns the required cross-slot relations set.
    #[must_use]
    pub const fn required_cross_slot_relations(&self) -> &BTreeSet<ResolutionCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Returns the inner family dependency slots set.
    #[must_use]
    pub const fn inner_family_slots(&self) -> &BTreeSet<ResolutionInnerFamilySlot> {
        &self.inner_family_slots
    }

    /// Returns the supported finality modes set.
    #[must_use]
    pub const fn supported_finality_modes(&self) -> &BTreeSet<ResolutionStageFinalityMode> {
        &self.supported_finality_modes
    }

    /// Returns whether this member performs irreversible write-path side effects.
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the crash-repetition policy for this member.
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> ResolutionCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns whether this member can raise post-admission refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a post-admission refusal can follow this member's own side effect.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }
}
