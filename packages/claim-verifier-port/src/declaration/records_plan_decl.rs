//! Validated constructors and read accessors for operational bounds, plan parameters, and member declarations.

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierDeclarationSetSlot,
    ClaimVerifierFinalityMode, ClaimVerifierIdentifier, ClaimVerifierOperationKind,
    ClaimVerifierSlotRelation, ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion,
    MAX_CALL_DEADLINE_MILLIS, MAX_COVERED_ESCROW_RECORDS, MAX_PROOF_MATERIAL_BYTES,
    MAX_RETRY_ATTEMPTS, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_VERIFIER_KEYS_PER_QUERY,
    MAX_VOUCHER_TTL_SECONDS, MIN_CALL_DEADLINE_MILLIS, MIN_COVERED_ESCROW_RECORDS,
    MIN_PROOF_MATERIAL_BYTES, MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MIN_VERIFIER_KEYS_PER_QUERY,
    MIN_VOUCHER_TTL_SECONDS, VerifierKeyFormDescriptor, VoucherReplayKeyingPolicy,
};
use super::interface_error::{ClaimVerifierDeclarationError, InternalCheckReturn};
use super::interface_records::{
    ClaimVerifierMemberDeclaration, ClaimVerifierMemberDeclarationConstructorParams,
    ClaimVerifierMemberDeclarationReturn, ClaimVerifierOperationalBounds,
    ClaimVerifierOperationalBoundsConstructorParams, ClaimVerifierOperationalBoundsReturn,
    ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParams,
    ClaimVerifierPlanParamsReturn,
};
use super::records::validate_proof_material_form;

fn require_non_empty_set<T>(
    set: &BTreeSet<T>,
    slot: ClaimVerifierDeclarationSetSlot,
) -> InternalCheckReturn {
    if set.is_empty() {
        return Err(ClaimVerifierDeclarationError::EmptyDeclarationSet { slot });
    }
    Ok(())
}

impl ClaimVerifierOperationalBounds {
    /// Validates all six operational ceilings and constructs [`ClaimVerifierOperationalBounds`].
    pub fn try_new(
        params: ClaimVerifierOperationalBoundsConstructorParams,
    ) -> ClaimVerifierOperationalBoundsReturn {
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.max_call_deadline_millis)
        {
            return Err(ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.max_call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(ClaimVerifierDeclarationError::RetryAttemptsExceedMaximum {
                actual_attempts: params.max_retry_attempts,
                max_attempts: MAX_RETRY_ATTEMPTS,
            });
        }
        if !(MIN_COVERED_ESCROW_RECORDS..=MAX_COVERED_ESCROW_RECORDS)
            .contains(&params.max_covered_escrow_records)
        {
            return Err(
                ClaimVerifierDeclarationError::CoveredRecordCountOutOfBounds {
                    actual_count: params.max_covered_escrow_records,
                    min_count: MIN_COVERED_ESCROW_RECORDS,
                    max_count: MAX_COVERED_ESCROW_RECORDS,
                },
            );
        }
        if !(MIN_VERIFIER_KEYS_PER_QUERY..=MAX_VERIFIER_KEYS_PER_QUERY)
            .contains(&params.max_verifier_keys_per_query)
        {
            return Err(
                ClaimVerifierDeclarationError::VerifierKeyQueryLimitOutOfBounds {
                    actual_limit: params.max_verifier_keys_per_query,
                    min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
                    max_limit: MAX_VERIFIER_KEYS_PER_QUERY,
                },
            );
        }
        if !(MIN_PROOF_MATERIAL_BYTES..=MAX_PROOF_MATERIAL_BYTES)
            .contains(&params.max_proof_material_bytes)
        {
            return Err(
                ClaimVerifierDeclarationError::ProofMaterialByteLimitOutOfBounds {
                    actual_bytes: params.max_proof_material_bytes,
                    min_bytes: MIN_PROOF_MATERIAL_BYTES,
                    max_bytes: MAX_PROOF_MATERIAL_BYTES,
                },
            );
        }
        if !(MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES..=MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES)
            .contains(&params.max_upstream_target_bytes)
        {
            return Err(
                ClaimVerifierDeclarationError::UpstreamTargetByteLimitOutOfBounds {
                    actual_bytes: params.max_upstream_target_bytes,
                    min_bytes: MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
                    max_bytes: MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES,
                },
            );
        }
        Ok(Self {
            max_call_deadline_millis: params.max_call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
            retryable_failures: params.retryable_failures,
            max_covered_escrow_records: params.max_covered_escrow_records,
            max_verifier_keys_per_query: params.max_verifier_keys_per_query,
            max_proof_material_bytes: params.max_proof_material_bytes,
            max_upstream_target_bytes: params.max_upstream_target_bytes,
        })
    }

    /// Returns the outside-service call deadline ceiling in milliseconds.
    #[must_use]
    pub const fn max_call_deadline_millis(&self) -> u64 {
        self.max_call_deadline_millis
    }

    /// Returns the maximum bounded transient retry attempt count.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }

    /// Returns the ordered set of transient failure flavors eligible for bounded retry.
    #[must_use]
    pub fn retryable_failures(&self) -> &BTreeSet<ClaimVerifierTransientFailureKind> {
        &self.retryable_failures
    }

    /// Returns the maximum covered escrow records per voucher.
    #[must_use]
    pub const fn max_covered_escrow_records(&self) -> u32 {
        self.max_covered_escrow_records
    }

    /// Returns the maximum verifier keys returned per registry query.
    #[must_use]
    pub const fn max_verifier_keys_per_query(&self) -> u16 {
        self.max_verifier_keys_per_query
    }

    /// Returns the maximum memory-only single-use proof material length in bytes.
    #[must_use]
    pub const fn max_proof_material_bytes(&self) -> usize {
        self.max_proof_material_bytes
    }

    /// Returns the maximum upstream package identifier length in bytes.
    #[must_use]
    pub const fn max_upstream_target_bytes(&self) -> usize {
        self.max_upstream_target_bytes
    }
}

impl ClaimVerifierPlanParams {
    /// Validates stage plan parameters, mandatory post-quantum and `Base` dual key forms, and TTL/deadline/retry ceilings (`PC-03`, `PC-07`, `XA-11`).
    pub fn try_new(
        params: ClaimVerifierPlanParamsConstructorParams,
    ) -> ClaimVerifierPlanParamsReturn {
        require_non_empty_set(
            &params.admitted_proof_classes,
            ClaimVerifierDeclarationSetSlot::ProofClass,
        )?;
        require_non_empty_set(
            &params.admitted_verifier_key_forms,
            ClaimVerifierDeclarationSetSlot::VerifierKeyForm,
        )?;
        if !params
            .admitted_verifier_key_forms
            .contains(&VerifierKeyFormDescriptor::MlDsa87Primary)
        {
            return Err(ClaimVerifierDeclarationError::MissingMandatoryMlDsa87KeyForm);
        }
        if params.caip2_chain_id.namespace() == Caip2ChainNamespace::Eip155
            && !params
                .admitted_verifier_key_forms
                .contains(&VerifierKeyFormDescriptor::BaseDualClassical)
        {
            return Err(ClaimVerifierDeclarationError::MissingClassicalDualKeyForm);
        }
        if !(MIN_VOUCHER_TTL_SECONDS..=MAX_VOUCHER_TTL_SECONDS)
            .contains(&params.max_voucher_ttl_seconds)
        {
            return Err(ClaimVerifierDeclarationError::VoucherTtlOutOfBounds {
                actual_seconds: params.max_voucher_ttl_seconds,
                min_seconds: MIN_VOUCHER_TTL_SECONDS,
                max_seconds: MAX_VOUCHER_TTL_SECONDS,
            });
        }
        if !(MIN_CALL_DEADLINE_MILLIS..=MAX_CALL_DEADLINE_MILLIS)
            .contains(&params.call_deadline_millis)
        {
            return Err(ClaimVerifierDeclarationError::CallDeadlineOutOfBounds {
                actual_millis: params.call_deadline_millis,
                min_millis: MIN_CALL_DEADLINE_MILLIS,
                max_millis: MAX_CALL_DEADLINE_MILLIS,
            });
        }
        if params.max_retry_attempts > MAX_RETRY_ATTEMPTS {
            return Err(ClaimVerifierDeclarationError::RetryAttemptsExceedMaximum {
                actual_attempts: params.max_retry_attempts,
                max_attempts: MAX_RETRY_ATTEMPTS,
            });
        }
        Ok(Self {
            member_id: params.member_id,
            operation_kind: params.operation_kind,
            caip2_chain_id: params.caip2_chain_id,
            required_voucher_version: params.required_voucher_version,
            required_tls_profile_form: params.required_tls_profile_form,
            admitted_proof_classes: params.admitted_proof_classes,
            admitted_verifier_key_forms: params.admitted_verifier_key_forms,
            allow_rotated_keys_for_verification: params.allow_rotated_keys_for_verification,
            max_voucher_ttl_seconds: params.max_voucher_ttl_seconds,
            call_deadline_millis: params.call_deadline_millis,
            max_retry_attempts: params.max_retry_attempts,
        })
    }

    /// Returns the selected closed member identifier.
    #[must_use]
    pub const fn member_id(&self) -> ClaimVerifierIdentifier {
        self.member_id
    }

    /// Returns the target operation kind.
    #[must_use]
    pub const fn operation_kind(&self) -> ClaimVerifierOperationKind {
        self.operation_kind
    }

    /// Returns the target `CAIP-2` chain identifier.
    #[must_use]
    pub fn caip2_chain_id(&self) -> &Caip2ChainId {
        &self.caip2_chain_id
    }

    /// Returns the required claim-voucher wire schema version.
    #[must_use]
    pub const fn required_voucher_version(&self) -> ClaimVerifierVoucherVersion {
        self.required_voucher_version
    }

    /// Returns the required `XA-11` TLS 1.3 transport profile form descriptor.
    #[must_use]
    pub const fn required_tls_profile_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.required_tls_profile_form
    }

    /// Returns the non-empty ordered set of admitted publisher proof classes.
    #[must_use]
    pub fn admitted_proof_classes(&self) -> &BTreeSet<ClaimProofClassIdentifier> {
        &self.admitted_proof_classes
    }

    /// Returns the non-empty ordered set of admitted verifier key forms.
    #[must_use]
    pub fn admitted_verifier_key_forms(&self) -> &BTreeSet<VerifierKeyFormDescriptor> {
        &self.admitted_verifier_key_forms
    }

    /// Returns whether rotated (never revoked) keys are admitted during verification.
    #[must_use]
    pub const fn allow_rotated_keys_for_verification(&self) -> bool {
        self.allow_rotated_keys_for_verification
    }

    /// Returns the maximum voucher TTL ceiling in seconds.
    #[must_use]
    pub const fn max_voucher_ttl_seconds(&self) -> u64 {
        self.max_voucher_ttl_seconds
    }

    /// Returns the outside-service call deadline in milliseconds.
    #[must_use]
    pub const fn call_deadline_millis(&self) -> u64 {
        self.call_deadline_millis
    }

    /// Returns the maximum bounded transient retry attempt count.
    #[must_use]
    pub const fn max_retry_attempts(&self) -> u8 {
        self.max_retry_attempts
    }
}

impl ClaimVerifierMemberDeclaration {
    /// Validates all eleven required closed sets, voucher/namespace/principal coherence, key-form/scheme requirements, `PC-06` proof-material forms, and non-irreversible lifecycle flags (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
    pub fn try_new(
        params: ClaimVerifierMemberDeclarationConstructorParams,
    ) -> ClaimVerifierMemberDeclarationReturn {
        require_non_empty_set(
            &params.supported_operations,
            ClaimVerifierDeclarationSetSlot::Operation,
        )?;
        require_non_empty_set(
            &params.accepted_voucher_versions,
            ClaimVerifierDeclarationSetSlot::VoucherVersion,
        )?;
        require_non_empty_set(
            &params.accepted_voucher_forms,
            ClaimVerifierDeclarationSetSlot::VoucherForm,
        )?;
        require_non_empty_set(
            &params.accepted_proof_classes,
            ClaimVerifierDeclarationSetSlot::ProofClass,
        )?;
        require_non_empty_set(
            &params.accepted_caip2_namespaces,
            ClaimVerifierDeclarationSetSlot::Caip2Namespace,
        )?;
        require_non_empty_set(
            &params.accepted_principal_forms,
            ClaimVerifierDeclarationSetSlot::PrincipalForm,
        )?;
        require_non_empty_set(
            &params.accepted_verifier_key_forms,
            ClaimVerifierDeclarationSetSlot::VerifierKeyForm,
        )?;
        require_non_empty_set(
            &params.accepted_tls_profile_forms,
            ClaimVerifierDeclarationSetSlot::TlsProfileForm,
        )?;
        require_non_empty_set(
            &params.accepted_proof_material_forms,
            ClaimVerifierDeclarationSetSlot::ProofMaterialForm,
        )?;
        require_non_empty_set(
            &params.slot_relations,
            ClaimVerifierDeclarationSetSlot::SlotRelation,
        )?;
        require_non_empty_set(
            &params.required_signature_schemes,
            ClaimVerifierDeclarationSetSlot::SignatureScheme,
        )?;

        for &voucher_form in &params.accepted_voucher_forms {
            let (required_ns, required_principal) = match voucher_form {
                ClaimVoucherFormDescriptor::BaseDualSigned => (
                    Caip2ChainNamespace::Eip155,
                    PrincipalIdFormDescriptor::EvmBytes20,
                ),
                ClaimVoucherFormDescriptor::PqPureMlDsa87 => (
                    Caip2ChainNamespace::ChainPq,
                    PrincipalIdFormDescriptor::ProtocolBytes64,
                ),
            };
            if !params.accepted_caip2_namespaces.contains(&required_ns) {
                return Err(
                    ClaimVerifierDeclarationError::VoucherFormNamespaceMismatch {
                        voucher_form,
                        namespace: required_ns,
                    },
                );
            }
            if !params
                .accepted_principal_forms
                .contains(&required_principal)
            {
                return Err(
                    ClaimVerifierDeclarationError::VoucherFormPrincipalMismatch {
                        voucher_form,
                        principal_form: required_principal,
                    },
                );
            }
        }

        if !params
            .accepted_verifier_key_forms
            .contains(&VerifierKeyFormDescriptor::MlDsa87Primary)
        {
            return Err(ClaimVerifierDeclarationError::MissingMandatoryMlDsa87KeyForm);
        }
        if !params
            .required_signature_schemes
            .contains(&SignatureSchemeId::MlDsa87)
        {
            return Err(ClaimVerifierDeclarationError::MissingMandatoryMlDsa87Scheme);
        }
        if params
            .accepted_voucher_forms
            .contains(&ClaimVoucherFormDescriptor::BaseDualSigned)
        {
            if !params
                .accepted_verifier_key_forms
                .contains(&VerifierKeyFormDescriptor::BaseDualClassical)
            {
                return Err(ClaimVerifierDeclarationError::MissingClassicalDualKeyForm);
            }
            let has_classical = params
                .required_signature_schemes
                .iter()
                .any(|&scheme| VerifierKeyFormDescriptor::BaseDualClassical.admits_scheme(scheme));
            if !has_classical {
                return Err(ClaimVerifierDeclarationError::MissingClassicalDualScheme);
            }
        }

        let max_proof_bytes = params.operational_bounds.max_proof_material_bytes();
        for &form_descriptor in &params.accepted_proof_material_forms {
            validate_proof_material_form(form_descriptor, max_proof_bytes)?;
        }

        if params.performs_irreversible_side_effect {
            return Err(ClaimVerifierDeclarationError::IrreversibleSideEffectDisallowed);
        }
        if params.refusal_can_follow_own_effect {
            return Err(ClaimVerifierDeclarationError::RefusalAfterEffectDisallowed);
        }

        Ok(Self {
            member_id: params.member_id,
            supported_operations: params.supported_operations,
            accepted_voucher_versions: params.accepted_voucher_versions,
            accepted_voucher_forms: params.accepted_voucher_forms,
            accepted_proof_classes: params.accepted_proof_classes,
            accepted_caip2_namespaces: params.accepted_caip2_namespaces,
            accepted_principal_forms: params.accepted_principal_forms,
            accepted_verifier_key_forms: params.accepted_verifier_key_forms,
            accepted_tls_profile_forms: params.accepted_tls_profile_forms,
            accepted_proof_material_forms: params.accepted_proof_material_forms,
            replay_keying_policy: params.replay_keying_policy,
            claim_set_policy: params.claim_set_policy,
            slot_relations: params.slot_relations,
            required_signature_schemes: params.required_signature_schemes,
            uses_service_varying_verifier_keys: params.uses_service_varying_verifier_keys,
            performs_irreversible_side_effect: params.performs_irreversible_side_effect,
            finality_mode: params.finality_mode,
            crash_repetition_mode: params.crash_repetition_mode,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            refusal_can_follow_own_effect: params.refusal_can_follow_own_effect,
            operational_bounds: params.operational_bounds,
        })
    }

    /// Returns the closed member identifier.
    #[must_use]
    pub const fn member_id(&self) -> ClaimVerifierIdentifier {
        self.member_id
    }

    /// Returns the non-empty ordered set of supported operations.
    #[must_use]
    pub fn supported_operations(&self) -> &BTreeSet<ClaimVerifierOperationKind> {
        &self.supported_operations
    }

    /// Returns the non-empty ordered set of accepted voucher wire versions.
    #[must_use]
    pub fn accepted_voucher_versions(&self) -> &BTreeSet<ClaimVerifierVoucherVersion> {
        &self.accepted_voucher_versions
    }

    /// Returns the non-empty ordered set of accepted claim-voucher forms.
    #[must_use]
    pub fn accepted_voucher_forms(&self) -> &BTreeSet<ClaimVoucherFormDescriptor> {
        &self.accepted_voucher_forms
    }

    /// Returns the non-empty ordered set of accepted publisher proof classes.
    #[must_use]
    pub fn accepted_proof_classes(&self) -> &BTreeSet<ClaimProofClassIdentifier> {
        &self.accepted_proof_classes
    }

    /// Returns the non-empty ordered set of accepted `CAIP-2` chain namespaces.
    #[must_use]
    pub fn accepted_caip2_namespaces(&self) -> &BTreeSet<Caip2ChainNamespace> {
        &self.accepted_caip2_namespaces
    }

    /// Returns the non-empty ordered set of accepted principal forms.
    #[must_use]
    pub fn accepted_principal_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.accepted_principal_forms
    }

    /// Returns the non-empty ordered set of accepted verifier key forms.
    #[must_use]
    pub fn accepted_verifier_key_forms(&self) -> &BTreeSet<VerifierKeyFormDescriptor> {
        &self.accepted_verifier_key_forms
    }

    /// Returns the non-empty ordered set of accepted `XA-11` TLS profile forms.
    #[must_use]
    pub fn accepted_tls_profile_forms(&self) -> &BTreeSet<TlsProfileDescriptorFormDescriptor> {
        &self.accepted_tls_profile_forms
    }

    /// Returns the non-empty ordered set of accepted unscoped memory-only proof-material forms.
    #[must_use]
    pub fn accepted_proof_material_forms(&self) -> &BTreeSet<SingleUseFormDescriptor> {
        &self.accepted_proof_material_forms
    }

    /// Returns the explicit replay-keying policy (`X33`).
    #[must_use]
    pub const fn replay_keying_policy(&self) -> VoucherReplayKeyingPolicy {
        self.replay_keying_policy
    }

    /// Returns the upstream metadata claim-set establishment policy (`PC-04`).
    #[must_use]
    pub const fn claim_set_policy(&self) -> ClaimSetEstablishmentPolicy {
        self.claim_set_policy
    }

    /// Returns the non-empty ordered set of cross-slot invariants enforced by this member.
    #[must_use]
    pub fn slot_relations(&self) -> &BTreeSet<ClaimVerifierSlotRelation> {
        &self.slot_relations
    }

    /// Returns the non-empty ordered set of required inner signature schemes.
    #[must_use]
    pub fn required_signature_schemes(&self) -> &BTreeSet<SignatureSchemeId> {
        &self.required_signature_schemes
    }

    /// Returns whether this member reads service-varying verifier keys prior to the DAG fold.
    #[must_use]
    pub const fn uses_service_varying_verifier_keys(&self) -> bool {
        self.uses_service_varying_verifier_keys
    }

    /// Returns whether this member performs an irreversible side effect (always `false`).
    #[must_use]
    pub const fn performs_irreversible_side_effect(&self) -> bool {
        self.performs_irreversible_side_effect
    }

    /// Returns the finality mode (`NonIrreversible`).
    #[must_use]
    pub const fn finality_mode(&self) -> ClaimVerifierFinalityMode {
        self.finality_mode
    }

    /// Returns the crash-repetition mode (`IdempotentWithoutCustody`).
    #[must_use]
    pub const fn crash_repetition_mode(&self) -> ClaimVerifierCrashRepetitionMode {
        self.crash_repetition_mode
    }

    /// Returns whether this member may raise a post-admission refusal.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a refusal can follow an own irreversible effect (always `false`).
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        self.refusal_can_follow_own_effect
    }

    /// Returns the validated operational bounds ceilings.
    #[must_use]
    pub fn operational_bounds(&self) -> &ClaimVerifierOperationalBounds {
        &self.operational_bounds
    }
}
