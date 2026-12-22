//! Operation-specific admission and refusal checks for `RequestVoucher`, `QueryKeys`, and `VerifyVoucher` in [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseScope};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;

use crate::declaration::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierFinalityMode,
    ClaimVerifierOperationKind, ClaimVerifierOutputFormDescriptor, ClaimVerifierVoucherVersion,
    IssuedVoucherOutputForm, MIN_COVERED_ESCROW_RECORDS, MIN_PROOF_MATERIAL_BYTES,
    MIN_VERIFIER_KEYS_PER_QUERY, QueriedVerifierKeysOutputForm, VerifiedVoucherOutputForm,
    VerifierKeyFormDescriptor, VerifierKeyQueryInputForm, VoucherReplayKeyingPolicy,
    VoucherRequestInputForm, VoucherVerificationInputForm,
};

use super::interface::{
    AcceptanceCheckReturn, ClaimVerifierAcceptanceParams, ClaimVerifierAcceptanceReturn,
    ClaimVerifierCompositionRefusal, ClaimVerifierKeyRole, ClaimVerifierKeyStatusExpectation,
    NamespaceExpectedForms,
};

const fn expected_voucher_for_namespace(
    namespace: Caip2ChainNamespace,
) -> ClaimVoucherFormDescriptor {
    match namespace {
        Caip2ChainNamespace::Eip155 => ClaimVoucherFormDescriptor::BaseDualSigned,
        Caip2ChainNamespace::ChainPq => ClaimVoucherFormDescriptor::PqPureMlDsa87,
    }
}

fn validate_voucher_form(
    params: &ClaimVerifierAcceptanceParams,
    plan_namespace: Caip2ChainNamespace,
    actual_voucher_form: ClaimVoucherFormDescriptor,
) -> AcceptanceCheckReturn {
    let expected_voucher_form = expected_voucher_for_namespace(plan_namespace);
    if !params
        .declaration
        .accepted_voucher_forms()
        .contains(&expected_voucher_form)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedVoucherForm {
            namespace: plan_namespace,
            expected_voucher_form,
        });
    }
    if actual_voucher_form != expected_voucher_form {
        return Err(ClaimVerifierCompositionRefusal::InputVoucherFormMismatch {
            expected_voucher_form,
            actual_voucher_form,
        });
    }
    Ok(())
}

fn validate_proof_material_form(
    params: &ClaimVerifierAcceptanceParams,
    form_descriptor: SingleUseFormDescriptor,
) -> AcceptanceCheckReturn {
    let is_unscoped_memory_only_verification_secret = match form_descriptor.scope() {
        SingleUseScope::Unscoped => match form_descriptor.material_kind() {
            Some(SecretMaterialKind::VerificationSecret) => {
                match SecretMaterialKind::VerificationSecret.custody_class() {
                    SecretCustodyClass::MemoryOnly => true,
                    SecretCustodyClass::CustodyProtected => false,
                }
            }
            Some(
                SecretMaterialKind::IdentitySigningKey
                | SecretMaterialKind::PostQuantumAnchorKey
                | SecretMaterialKind::RecipientEnvelopeSecret
                | SecretMaterialKind::IssuanceSecret
                | SecretMaterialKind::HolderSeed
                | SecretMaterialKind::PublisherDerivationSeed
                | SecretMaterialKind::WrappingKey
                | SecretMaterialKind::DecryptedCredential
                | SecretMaterialKind::PieceGroupKey
                | SecretMaterialKind::CipherState
                | SecretMaterialKind::EphemeralPairingSecret
                | SecretMaterialKind::TrapdoorSetupIntermediate
                | SecretMaterialKind::ProtocolWitness
                | SecretMaterialKind::DerivedKeyMaterial
                | SecretMaterialKind::EntropyDraw,
            )
            | None => false,
        },
        SingleUseScope::AssetScope | SingleUseScope::EntitlementScope => false,
    };
    if !is_unscoped_memory_only_verification_secret {
        return Err(
            ClaimVerifierCompositionRefusal::NonMemoryOnlyProofMaterialForm { form_descriptor },
        );
    }

    let actual_bytes = form_descriptor.declared_byte_length();
    let max_bytes = params
        .declaration
        .operational_bounds()
        .max_proof_material_bytes();
    if !(MIN_PROOF_MATERIAL_BYTES..=max_bytes).contains(&actual_bytes) {
        return Err(
            ClaimVerifierCompositionRefusal::ProofMaterialLengthOutOfBounds {
                actual_bytes,
                min_bytes: MIN_PROOF_MATERIAL_BYTES,
                max_bytes,
            },
        );
    }

    if !params
        .declaration
        .accepted_proof_material_forms()
        .contains(&form_descriptor)
    {
        return Err(
            ClaimVerifierCompositionRefusal::UnacceptedProofMaterialForm { form_descriptor },
        );
    }

    Ok(())
}

fn validate_issuance_key_status(
    voucher_form: ClaimVoucherFormDescriptor,
    actual_expectation: ClaimVerifierKeyStatusExpectation,
) -> AcceptanceCheckReturn {
    match (voucher_form, actual_expectation) {
        (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ClaimVerifierKeyStatusExpectation::PostQuantumOnly { pq_key_status },
        ) => {
            if !pq_key_status.admits_issuance() {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                        status: pq_key_status,
                        allow_rotated: false,
                    },
                );
            }
            Ok(())
        }
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status,
                classical_key_status,
            },
        ) => {
            if !pq_key_status.admits_issuance() {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                        status: pq_key_status,
                        allow_rotated: false,
                    },
                );
            }
            if !classical_key_status.admits_issuance() {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                        key_role: ClaimVerifierKeyRole::DualClassical,
                        status: classical_key_status,
                        allow_rotated: false,
                    },
                );
            }
            Ok(())
        }
        (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
            | ClaimVerifierKeyStatusExpectation::BaseDualSigned { .. },
        )
        | (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
            | ClaimVerifierKeyStatusExpectation::PostQuantumOnly { .. },
        ) => Err(
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::RequestVoucher,
                expected_voucher_form: Some(voucher_form),
                actual_expectation,
            },
        ),
    }
}

fn validate_verification_key_status(
    voucher_form: ClaimVoucherFormDescriptor,
    actual_expectation: ClaimVerifierKeyStatusExpectation,
    allow_rotated: bool,
) -> AcceptanceCheckReturn {
    match (voucher_form, actual_expectation) {
        (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ClaimVerifierKeyStatusExpectation::PostQuantumOnly { pq_key_status },
        ) => {
            if !pq_key_status.admits_verification(allow_rotated) {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                        status: pq_key_status,
                        allow_rotated,
                    },
                );
            }
            Ok(())
        }
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            ClaimVerifierKeyStatusExpectation::BaseDualSigned {
                pq_key_status,
                classical_key_status,
            },
        ) => {
            if !pq_key_status.admits_verification(allow_rotated) {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                        key_role: ClaimVerifierKeyRole::PrimaryMlDsa87,
                        status: pq_key_status,
                        allow_rotated,
                    },
                );
            }
            if !classical_key_status.admits_verification(allow_rotated) {
                return Err(
                    ClaimVerifierCompositionRefusal::KeyStatusRefusedForOperation {
                        operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                        key_role: ClaimVerifierKeyRole::DualClassical,
                        status: classical_key_status,
                        allow_rotated,
                    },
                );
            }
            Ok(())
        }
        (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
            | ClaimVerifierKeyStatusExpectation::BaseDualSigned { .. },
        )
        | (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery
            | ClaimVerifierKeyStatusExpectation::PostQuantumOnly { .. },
        ) => Err(
            ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                operation_kind: ClaimVerifierOperationKind::VerifyVoucher,
                expected_voucher_form: Some(voucher_form),
                actual_expectation,
            },
        ),
    }
}

fn confirm_non_irreversible_lifecycle(params: &ClaimVerifierAcceptanceParams) {
    match params.declaration.finality_mode() {
        ClaimVerifierFinalityMode::NonIrreversible => {}
    }
    match params.declaration.crash_repetition_mode() {
        ClaimVerifierCrashRepetitionMode::IdempotentWithoutCustody => {}
    }
}

fn confirm_voucher_version_and_replay_policy(
    voucher_version: ClaimVerifierVoucherVersion,
    replay_keying_policy: VoucherReplayKeyingPolicy,
) {
    match voucher_version {
        ClaimVerifierVoucherVersion::CtClaimVoucherV1 => {
            let _schema_tag = voucher_version.schema_tag();
        }
    }
    match replay_keying_policy {
        VoucherReplayKeyingPolicy::ExplicitVoucherNonce => {
            match replay_keying_policy.replay_keying_mode() {
                ReplayKeyingModeIdentifier::VoucherIdentifier
                | ReplayKeyingModeIdentifier::IntentCounter
                | ReplayKeyingModeIdentifier::RotationCounter => {}
            }
        }
    }
}

pub(super) fn admit_request_voucher(
    params: &ClaimVerifierAcceptanceParams,
    form: VoucherRequestInputForm,
    key_status_expectation: ClaimVerifierKeyStatusExpectation,
    expected: NamespaceExpectedForms,
) -> ClaimVerifierAcceptanceReturn {
    validate_voucher_form(params, expected.plan_namespace, form.voucher_form)?;

    if !params
        .plan_params
        .admitted_proof_classes()
        .contains(&form.proof_class)
    {
        return Err(ClaimVerifierCompositionRefusal::UnadmittedProofClass {
            proof_class: form.proof_class,
        });
    }
    if !params
        .declaration
        .accepted_proof_classes()
        .contains(&form.proof_class)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedProofClass {
            proof_class: form.proof_class,
        });
    }

    let expected_tls_form = params.plan_params.required_tls_profile_form();
    if form.tls_profile_form != expected_tls_form {
        return Err(
            ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch {
                expected_form: expected_tls_form,
                actual_form: form.tls_profile_form,
            },
        );
    }

    validate_proof_material_form(params, form.proof_material_form)?;

    let max_limit = params
        .declaration
        .operational_bounds()
        .max_covered_escrow_records();
    if !(MIN_COVERED_ESCROW_RECORDS..=max_limit).contains(&form.max_covered_records) {
        return Err(
            ClaimVerifierCompositionRefusal::CoveredRecordLimitOutOfBounds {
                actual_limit: form.max_covered_records,
                min_limit: MIN_COVERED_ESCROW_RECORDS,
                max_limit,
            },
        );
    }

    validate_issuance_key_status(form.voucher_form, key_status_expectation)?;
    confirm_voucher_version_and_replay_policy(form.voucher_version, form.replay_keying_policy);
    match form.claim_set_policy {
        ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification => {}
    }
    confirm_non_irreversible_lifecycle(params);

    Ok(ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        IssuedVoucherOutputForm {
            voucher_version: form.voucher_version,
            voucher_form: form.voucher_form,
            caip2_namespace: expected.plan_namespace,
            principal_form: expected.expected_principal_form,
            proof_class: form.proof_class,
            replay_keying_policy: form.replay_keying_policy,
            claim_set_policy: form.claim_set_policy,
            max_covered_records: form.max_covered_records,
            exposes_raw_proof_material: false,
        },
    ))
}

pub(super) fn admit_key_query(
    params: &ClaimVerifierAcceptanceParams,
    form: VerifierKeyQueryInputForm,
    key_status_expectation: ClaimVerifierKeyStatusExpectation,
    expected: NamespaceExpectedForms,
) -> ClaimVerifierAcceptanceReturn {
    let expected_tls_form = params.plan_params.required_tls_profile_form();
    if form.tls_profile_form != expected_tls_form {
        return Err(
            ClaimVerifierCompositionRefusal::InputTlsProfileFormMismatch {
                expected_form: expected_tls_form,
                actual_form: form.tls_profile_form,
            },
        );
    }

    if !params
        .plan_params
        .admitted_verifier_key_forms()
        .contains(&form.verifier_key_form)
    {
        return Err(ClaimVerifierCompositionRefusal::UnadmittedVerifierKeyForm {
            key_form: form.verifier_key_form,
        });
    }
    if !params
        .declaration
        .accepted_verifier_key_forms()
        .contains(&form.verifier_key_form)
    {
        return Err(ClaimVerifierCompositionRefusal::UnacceptedVerifierKeyForm {
            key_form: form.verifier_key_form,
        });
    }

    let max_limit = params
        .declaration
        .operational_bounds()
        .max_verifier_keys_per_query();
    if !(MIN_VERIFIER_KEYS_PER_QUERY..=max_limit).contains(&form.max_keys_returned) {
        return Err(ClaimVerifierCompositionRefusal::KeyQueryLimitOutOfBounds {
            actual_limit: form.max_keys_returned,
            min_limit: MIN_VERIFIER_KEYS_PER_QUERY,
            max_limit,
        });
    }

    match key_status_expectation {
        ClaimVerifierKeyStatusExpectation::NotApplicableForKeyQuery => {}
        ClaimVerifierKeyStatusExpectation::PostQuantumOnly { .. }
        | ClaimVerifierKeyStatusExpectation::BaseDualSigned { .. } => {
            return Err(
                ClaimVerifierCompositionRefusal::KeyStatusExpectationShapeMismatch {
                    operation_kind: ClaimVerifierOperationKind::QueryKeys,
                    expected_voucher_form: None,
                    actual_expectation: key_status_expectation,
                },
            );
        }
    }

    confirm_non_irreversible_lifecycle(params);

    Ok(ClaimVerifierOutputFormDescriptor::QueriedKeys(
        QueriedVerifierKeysOutputForm {
            caip2_namespace: expected.plan_namespace,
            principal_form: expected.expected_principal_form,
            verifier_key_form: form.verifier_key_form,
            max_keys_returned: form.max_keys_returned,
        },
    ))
}

pub(super) fn admit_verify_voucher(
    params: &ClaimVerifierAcceptanceParams,
    form: VoucherVerificationInputForm,
    key_status_expectation: ClaimVerifierKeyStatusExpectation,
    expected: NamespaceExpectedForms,
) -> ClaimVerifierAcceptanceReturn {
    validate_voucher_form(params, expected.plan_namespace, form.voucher_form)?;

    if form.pq_verifier_key_form != VerifierKeyFormDescriptor::MlDsa87Primary {
        return Err(
            ClaimVerifierCompositionRefusal::NonPrimaryPqVerifierKeyForm {
                actual_form: form.pq_verifier_key_form,
            },
        );
    }

    let classical_valid = match (form.voucher_form, form.classical_verifier_key_form) {
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            Some(VerifierKeyFormDescriptor::BaseDualClassical),
        )
        | (ClaimVoucherFormDescriptor::PqPureMlDsa87, None) => true,
        (
            ClaimVoucherFormDescriptor::BaseDualSigned,
            None
            | Some(
                VerifierKeyFormDescriptor::MlDsa87Primary
                | VerifierKeyFormDescriptor::BoundSchemeAlternate,
            ),
        )
        | (
            ClaimVoucherFormDescriptor::PqPureMlDsa87,
            Some(
                VerifierKeyFormDescriptor::MlDsa87Primary
                | VerifierKeyFormDescriptor::BaseDualClassical
                | VerifierKeyFormDescriptor::BoundSchemeAlternate,
            ),
        ) => false,
    };
    if !classical_valid {
        return Err(
            ClaimVerifierCompositionRefusal::InvalidClassicalVerifierKeyForm {
                voucher_form: form.voucher_form,
                actual_form: form.classical_verifier_key_form,
            },
        );
    }

    let allow_rotated = params.plan_params.allow_rotated_keys_for_verification();
    validate_verification_key_status(form.voucher_form, key_status_expectation, allow_rotated)?;
    confirm_voucher_version_and_replay_policy(form.voucher_version, form.replay_keying_policy);
    confirm_non_irreversible_lifecycle(params);

    Ok(ClaimVerifierOutputFormDescriptor::VerifiedVoucher(
        VerifiedVoucherOutputForm {
            voucher_version: form.voucher_version,
            voucher_form: form.voucher_form,
            caip2_namespace: expected.plan_namespace,
            principal_form: expected.expected_principal_form,
            pq_verifier_key_form: form.pq_verifier_key_form,
            classical_verifier_key_form: form.classical_verifier_key_form,
            replay_keying_policy: form.replay_keying_policy,
        },
    ))
}
