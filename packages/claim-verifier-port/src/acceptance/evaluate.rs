//! Pure deterministic claim-verifier composition acceptance entrypoint [`admit_claim_verifier_composition`] and closed [`ClaimVerifierKeyRole`] helpers for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::SignatureSchemeId;

use crate::declaration::{
    ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind, ClaimVerifierSlotRelation,
};

use super::interface::{
    ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
    ClaimVerifierAcceptanceReturn, ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole,
    NamespaceExpectedForms, NamespaceExpectedFormsReturn,
};
use super::operations::{admit_key_query, admit_request_voucher, admit_verify_voucher};

impl ClaimVerifierKeyRole {
    /// All closed [`ClaimVerifierKeyRole`] variants in strictly ascending `Ord` order.
    pub const ALL: [Self; 2] = [Self::PrimaryMlDsa87, Self::DualClassical];

    /// Returns the total lowercase snake-case spelling for this verifier key role (`PC-07`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrimaryMlDsa87 => "primary_ml_dsa_87",
            Self::DualClassical => "dual_classical",
        }
    }
}

const fn is_slot_relation_required(
    operation_kind: ClaimVerifierOperationKind,
    plan_namespace: Caip2ChainNamespace,
    relation: ClaimVerifierSlotRelation,
) -> bool {
    match operation_kind {
        ClaimVerifierOperationKind::QueryKeys => match relation {
            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal => true,
            ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry
            | ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity
            | ClaimVerifierSlotRelation::KeyStatusAdmitsOperation
            | ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys
            | ClaimVerifierSlotRelation::ExplicitNonceDeduplication => false,
        },
        ClaimVerifierOperationKind::RequestVoucher => match relation {
            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal
            | ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry
            | ClaimVerifierSlotRelation::KeyStatusAdmitsOperation
            | ClaimVerifierSlotRelation::ExplicitNonceDeduplication => true,
            ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity => false,
            ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys => match plan_namespace {
                Caip2ChainNamespace::Eip155 => true,
                Caip2ChainNamespace::ChainPq => false,
            },
        },
        ClaimVerifierOperationKind::VerifyVoucher => match relation {
            ClaimVerifierSlotRelation::NamespaceMatchesVoucherAndPrincipal
            | ClaimVerifierSlotRelation::ClaimantDistinctFromRegistry
            | ClaimVerifierSlotRelation::VoucherWindowWithinKeyValidity
            | ClaimVerifierSlotRelation::KeyStatusAdmitsOperation
            | ClaimVerifierSlotRelation::ExplicitNonceDeduplication => true,
            ClaimVerifierSlotRelation::DualVoucherDistinctAttestorKeys => match plan_namespace {
                Caip2ChainNamespace::Eip155 => true,
                Caip2ChainNamespace::ChainPq => false,
            },
        },
    }
}

const fn expected_principal_for_namespace(
    namespace: Caip2ChainNamespace,
) -> PrincipalIdFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => PrincipalIdFormDescriptor::EvmBytes20,
        Caip2ChainNamespace::ChainPq => PrincipalIdFormDescriptor::ProtocolBytes64,
    }
}

fn validate_shared_preconditions(
    params: &ClaimVerifierAcceptanceParams,
    payload: ClaimVerifierAcceptancePayload,
) -> NamespaceExpectedFormsReturn {
    let operation_kind = params.plan_params.operation_kind();
    if !params
        .declaration
        .supported_operations()
        .contains(&operation_kind)
    {
        return Err(ClaimVerifierCompositionRefusal::UnsupportedOperation { operation_kind });
    }

    let actual_operation = payload.input_form.operation_kind();
    if actual_operation != operation_kind {
        return Err(ClaimVerifierCompositionRefusal::InputOperationMismatch {
            expected_operation: operation_kind,
            actual_operation,
        });
    }

    let plan_namespace = params.plan_params.caip2_chain_id().namespace();
    for relation in ClaimVerifierSlotRelation::ALL {
        if is_slot_relation_required(operation_kind, plan_namespace, relation)
            && !params.declaration.slot_relations().contains(&relation)
        {
            return Err(ClaimVerifierCompositionRefusal::MissingSlotRelation {
                operation_kind,
                missing_relation: relation,
            });
        }
    }

    let planned_millis = params.plan_params.call_deadline_millis();
    let declared_max_millis = params
        .declaration
        .operational_bounds()
        .max_call_deadline_millis();
    if planned_millis > declared_max_millis {
        return Err(
            ClaimVerifierCompositionRefusal::CallDeadlineExceedsDeclarationBound {
                planned_millis,
                declared_max_millis,
            },
        );
    }

    let planned_attempts = params.plan_params.max_retry_attempts();
    let declared_max_attempts = params.declaration.operational_bounds().max_retry_attempts();
    if planned_attempts > declared_max_attempts {
        return Err(
            ClaimVerifierCompositionRefusal::RetryAttemptsExceedDeclarationBound {
                planned_attempts,
                declared_max_attempts,
            },
        );
    }

    let required_schemes = params.declaration.required_signature_schemes();
    if params.bound_signature_schemes != *required_schemes {
        let missing_schemes: BTreeSet<SignatureSchemeId> = required_schemes
            .difference(&params.bound_signature_schemes)
            .copied()
            .collect();
        let unexpected_schemes: BTreeSet<SignatureSchemeId> = params
            .bound_signature_schemes
            .difference(required_schemes)
            .copied()
            .collect();
        return Err(
            ClaimVerifierCompositionRefusal::SignatureSchemeCollaboratorMismatch {
                missing_schemes,
                unexpected_schemes,
            },
        );
    }

    if !params
        .declaration
        .accepted_caip2_namespaces()
        .contains(&plan_namespace)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedCaip2Namespace {
            namespace: plan_namespace,
        });
    }

    let expected_principal_form = expected_principal_for_namespace(plan_namespace);
    if !params
        .declaration
        .accepted_principal_forms()
        .contains(&expected_principal_form)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedPrincipalForm {
            namespace: plan_namespace,
            expected_principal_form,
        });
    }

    let actual_namespace = payload.input_form.caip2_namespace();
    if actual_namespace != plan_namespace {
        return Err(ClaimVerifierCompositionRefusal::InputNamespaceMismatch {
            expected_namespace: plan_namespace,
            actual_namespace,
        });
    }

    let actual_principal_form = payload.input_form.principal_form();
    if actual_principal_form != expected_principal_form {
        return Err(
            ClaimVerifierCompositionRefusal::InputPrincipalFormMismatch {
                expected_principal_form,
                actual_principal_form,
            },
        );
    }

    let required_tls_form = params.plan_params.required_tls_profile_form();
    if !params
        .declaration
        .accepted_tls_profile_forms()
        .contains(&required_tls_form)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedTlsProfileForm {
            required_form: required_tls_form,
        });
    }

    Ok(NamespaceExpectedForms {
        plan_namespace,
        expected_principal_form,
    })
}

/// Pure, deterministic pre-run fold and pre-decode receipt compatibility function for `claim-verifier-port` (`IC-05`, `PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
///
/// Evaluates member-declaration, stage plan-parameter, bound signature-scheme collaborator, slot-form, and pre-fold revocable verifier-key-status compatibility strictly from closed descriptors without reading runtime payload bytes or performing external side effects.
///
/// # Examples
///
/// ```
/// // Covers: IC-05, PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-REQUEST-ADMITTED
/// // Contract: admit_claim_verifier_composition admits a coherent BaseDualSigned RequestVoucher composition and returns IssuedVoucherOutputForm with exposes_raw_proof_material == false.
/// // Arrange: default ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, and ClaimVerifierAcceptancePayload for RequestVoucher.
/// // Act: invoke admit_claim_verifier_composition.
/// // Assert: returns Ok(IssuedVoucher) with BaseDualSigned, Eip155, EvmBytes20, and exposes_raw_proof_material == false.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use claim_verifier_port::acceptance::{
///     ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
///     ClaimVerifierKeyStatusExpectation, admit_claim_verifier_composition,
/// };
/// use claim_verifier_port::declaration::{
///     ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
///     ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration,
///     ClaimVerifierMemberDeclarationConstructorParams, ClaimVerifierOperationKind,
///     ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
///     ClaimVerifierOutputFormDescriptor, ClaimVerifierPlanParams,
///     ClaimVerifierPlanParamsConstructorParams, ClaimVerifierSlotRelation,
///     ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, IssuedVoucherOutputForm,
///     VerifierKeyFormDescriptor, VerifierKeyStatus, VoucherReplayKeyingPolicy,
///     VoucherRequestInputForm,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
///     ClaimVoucherFormDescriptor,
/// };
/// use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
///
/// // Arrange
/// let proof_material_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: SecretFormDescriptor::VerificationSecret {
///         declared_byte_length: 32,
///     },
/// };
/// let bounds = ClaimVerifierOperationalBounds::try_new(
///     ClaimVerifierOperationalBoundsConstructorParams {
///         max_call_deadline_millis: 15_000,
///         max_retry_attempts: 3,
///         retryable_failures: ClaimVerifierTransientFailureKind::ALL.into_iter().collect(),
///         max_covered_escrow_records: 128,
///         max_verifier_keys_per_query: 32,
///         max_proof_material_bytes: 1_024,
///         max_upstream_target_bytes: 256,
///     },
/// )?;
/// let declaration = ClaimVerifierMemberDeclaration::try_new(
///     ClaimVerifierMemberDeclarationConstructorParams {
///         member_id: ClaimVerifierIdentifier::Attestor,
///         supported_operations: ClaimVerifierOperationKind::ALL.into_iter().collect(),
///         accepted_voucher_versions: ClaimVerifierVoucherVersion::ALL.into_iter().collect(),
///         accepted_voucher_forms: ClaimVoucherFormDescriptor::ALL.into_iter().collect(),
///         accepted_proof_classes: ClaimProofClassIdentifier::ALL.into_iter().collect(),
///         accepted_caip2_namespaces: Caip2ChainNamespace::ALL.into_iter().collect(),
///         accepted_principal_forms: PrincipalIdFormDescriptor::ALL.into_iter().collect(),
///         accepted_verifier_key_forms: VerifierKeyFormDescriptor::ALL.into_iter().collect(),
///         accepted_tls_profile_forms: TlsProfileDescriptorFormDescriptor::ALL.into_iter().collect(),
///         accepted_proof_material_forms: BTreeSet::from([proof_material_form]),
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         slot_relations: ClaimVerifierSlotRelation::ALL.into_iter().collect(),
///         required_signature_schemes: BTreeSet::from([
///             SignatureSchemeId::MlDsa87,
///             SignatureSchemeId::Ed25519,
///         ]),
///         uses_service_varying_verifier_keys: true,
///         performs_irreversible_side_effect: false,
///         finality_mode: ClaimVerifierFinalityMode::NonIrreversible,
///         crash_repetition_mode: ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///         operational_bounds: bounds,
///     },
/// )?;
/// let plan_params = ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     operation_kind: ClaimVerifierOperationKind::RequestVoucher,
///     caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::Eip155,
///         chain_id: 8_453,
///     })?,
///     required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///     required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///     admitted_verifier_key_forms: BTreeSet::from([
///         VerifierKeyFormDescriptor::MlDsa87Primary,
///         VerifierKeyFormDescriptor::BaseDualClassical,
///     ]),
///     allow_rotated_keys_for_verification: true,
///     max_voucher_ttl_seconds: 3_600,
///     call_deadline_millis: 10_000,
///     max_retry_attempts: 2,
/// })?;
/// let deps = ClaimVerifierAcceptanceDeps {};
/// let params = ClaimVerifierAcceptanceParams {
///     bound_signature_schemes: declaration.required_signature_schemes().clone(),
///     declaration,
///     plan_params,
/// };
/// let payload = ClaimVerifierAcceptancePayload {
///     input_form: ClaimVerifierInputFormDescriptor::VoucherRequest(VoucherRequestInputForm {
///         voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         proof_class: ClaimProofClassIdentifier::Provenance,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         proof_material_form,
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         max_covered_records: 16,
///     }),
///     key_status_expectation: ClaimVerifierKeyStatusExpectation::BaseDualSigned {
///         pq_key_status: VerifierKeyStatus::Active,
///         classical_key_status: VerifierKeyStatus::Active,
///     },
/// };
///
/// // Act
/// let output = admit_claim_verifier_composition(&deps, params, payload)?;
///
/// // Assert
/// assert_eq!(
///     output,
///     ClaimVerifierOutputFormDescriptor::IssuedVoucher(IssuedVoucherOutputForm {
///         voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         proof_class: ClaimProofClassIdentifier::Provenance,
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         max_covered_records: 16,
///         exposes_raw_proof_material: false,
///     })
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// ```
/// // Covers: PC-07, BRANCH-VERIFY-KEY-STATUS-REFUSED, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// // Contract: admit_claim_verifier_composition unconditionally refuses a Revoked verifier key on VerifyVoucher even when allow_rotated_keys_for_verification is true, and returns a secret-free leaf error with source() == None.
/// // Arrange: valid VerifyVoucher params with allow_rotated_keys_for_verification == true and a Revoked primary ML-DSA-87 key expectation.
/// // Act: invoke admit_claim_verifier_composition and inspect Display and Error::source().
/// // Assert: returns Err(KeyStatusRefusedForOperation { VerifyVoucher, PrimaryMlDsa87, Revoked, true }), Display names "revoked" and "primary_ml_dsa_87", and source() is None.
/// use std::collections::BTreeSet;
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use claim_verifier_port::acceptance::{
///     ClaimVerifierAcceptanceDeps, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptancePayload,
///     ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole, ClaimVerifierKeyStatusExpectation,
///     admit_claim_verifier_composition,
/// };
/// use claim_verifier_port::declaration::{
///     ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
///     ClaimVerifierIdentifier, ClaimVerifierInputFormDescriptor, ClaimVerifierMemberDeclaration,
///     ClaimVerifierMemberDeclarationConstructorParams, ClaimVerifierOperationKind,
///     ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
///     ClaimVerifierPlanParams, ClaimVerifierPlanParamsConstructorParams, ClaimVerifierSlotRelation,
///     ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, VerifierKeyFormDescriptor,
///     VerifierKeyStatus, VoucherReplayKeyingPolicy, VoucherVerificationInputForm,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
///     ClaimVoucherFormDescriptor,
/// };
/// use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
///
/// // Arrange
/// let bounds = ClaimVerifierOperationalBounds::try_new(
///     ClaimVerifierOperationalBoundsConstructorParams {
///         max_call_deadline_millis: 15_000,
///         max_retry_attempts: 3,
///         retryable_failures: ClaimVerifierTransientFailureKind::ALL.into_iter().collect(),
///         max_covered_escrow_records: 128,
///         max_verifier_keys_per_query: 32,
///         max_proof_material_bytes: 1_024,
///         max_upstream_target_bytes: 256,
///     },
/// )?;
/// let declaration = ClaimVerifierMemberDeclaration::try_new(
///     ClaimVerifierMemberDeclarationConstructorParams {
///         member_id: ClaimVerifierIdentifier::Attestor,
///         supported_operations: ClaimVerifierOperationKind::ALL.into_iter().collect(),
///         accepted_voucher_versions: ClaimVerifierVoucherVersion::ALL.into_iter().collect(),
///         accepted_voucher_forms: BTreeSet::from([ClaimVoucherFormDescriptor::PqPureMlDsa87]),
///         accepted_proof_classes: ClaimProofClassIdentifier::ALL.into_iter().collect(),
///         accepted_caip2_namespaces: BTreeSet::from([Caip2ChainNamespace::ChainPq]),
///         accepted_principal_forms: BTreeSet::from([PrincipalIdFormDescriptor::ProtocolBytes64]),
///         accepted_verifier_key_forms: BTreeSet::from([VerifierKeyFormDescriptor::MlDsa87Primary]),
///         accepted_tls_profile_forms: TlsProfileDescriptorFormDescriptor::ALL.into_iter().collect(),
///         accepted_proof_material_forms: BTreeSet::from([SingleUseFormDescriptor::Unscoped {
///             secret_form: SecretFormDescriptor::VerificationSecret {
///                 declared_byte_length: 32,
///             },
///         }]),
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         slot_relations: ClaimVerifierSlotRelation::ALL.into_iter().collect(),
///         required_signature_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
///         uses_service_varying_verifier_keys: true,
///         performs_irreversible_side_effect: false,
///         finality_mode: ClaimVerifierFinalityMode::NonIrreversible,
///         crash_repetition_mode: ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody,
///         can_raise_post_admission_refusal: true,
///         refusal_can_follow_own_effect: false,
///         operational_bounds: bounds,
///     },
/// )?;
/// let plan_params = ClaimVerifierPlanParams::try_new(ClaimVerifierPlanParamsConstructorParams {
///     member_id: ClaimVerifierIdentifier::Attestor,
///     operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
///     caip2_chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::ChainPq,
///         chain_id: 1,
///     })?,
///     required_voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///     required_tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     admitted_proof_classes: BTreeSet::from([ClaimProofClassIdentifier::Provenance]),
///     admitted_verifier_key_forms: BTreeSet::from([VerifierKeyFormDescriptor::MlDsa87Primary]),
///     allow_rotated_keys_for_verification: true,
///     max_voucher_ttl_seconds: 3_600,
///     call_deadline_millis: 10_000,
///     max_retry_attempts: 2,
/// })?;
/// let deps = ClaimVerifierAcceptanceDeps {};
/// let params = ClaimVerifierAcceptanceParams {
///     bound_signature_schemes: BTreeSet::from([SignatureSchemeId::MlDsa87]),
///     declaration,
///     plan_params,
/// };
/// let payload = ClaimVerifierAcceptancePayload {
///     input_form: ClaimVerifierInputFormDescriptor::VoucherVerification(
///         VoucherVerificationInputForm {
///             voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///             voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
///             caip2_namespace: Caip2ChainNamespace::ChainPq,
///             principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
///             pq_verifier_key_form: VerifierKeyFormDescriptor::MlDsa87Primary,
///             classical_verifier_key_form: None,
///             replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         },
///     ),
///     key_status_expectation: ClaimVerifierKeyStatusExpectation::PostQuantumOnly {
///         pq_key_status: VerifierKeyStatus::Revoked,
///     },
/// };
///
/// // Act
/// let result = admit_claim_verifier_composition(&deps, params, payload);
///
/// // Assert
/// let expected = ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
///     operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
///     key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
///     status: VerifierKeyStatus::Revoked,
///     allow_rotated: true,
/// };
/// assert_eq!(result, Err(expected.clone()));
/// assert!(expected.to_string().contains("revoked"));
/// assert!(expected.to_string().contains("primary_ml_dsa_87"));
/// assert!(expected.source().is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn admit_claim_verifier_composition(
    deps: &ClaimVerifierAcceptanceDeps,
    params: ClaimVerifierAcceptanceParams,
    payload: ClaimVerifierAcceptancePayload,
) -> ClaimVerifierAcceptanceReturn {
    let ClaimVerifierAcceptanceDeps {} = *deps;
    let expected = validate_shared_preconditions(&params, payload)?;

    match payload.input_form {
        ClaimVerifierInputFormDescriptor::VoucherRequest(form) => {
            admit_request_voucher(&params, form, payload.key_status_expectation, expected)
        }
        ClaimVerifierInputFormDescriptor::KeyQuery(form) => {
            admit_key_query(&params, form, payload.key_status_expectation, expected)
        }
        ClaimVerifierInputFormDescriptor::VoucherVerification(form) => {
            admit_verify_voucher(&params, form, payload.key_status_expectation, expected)
        }
    }
}
