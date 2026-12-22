//! Unit tests for closed-set ordering, identifier spellings/wire codes/admissions, policy methods, and form-descriptor projections.

use std::collections::BTreeSet;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, CLAIM_VOUCHER_SCHEMA_TAG, Caip2ChainNamespace,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};

use super::interface::{
    ClaimSetEstablishmentPolicy, ClaimVerifierCrashRepetitionMode, ClaimVerifierDeclarationSetSlot,
    ClaimVerifierDomain, ClaimVerifierFinalityMode, ClaimVerifierIdentifier,
    ClaimVerifierInputFormDescriptor, ClaimVerifierOperationKind,
    ClaimVerifierOutputFormDescriptor, ClaimVerifierSlotRelation,
    ClaimVerifierTransientFailureKind, ClaimVerifierVoucherVersion, VerifierKeyFormDescriptor,
    VerifierKeyStatus, VoucherReplayKeyingPolicy,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::mock::{
    IssuedVoucherOutputFormOverrides, QueriedVerifierKeysOutputFormOverrides,
    VerifiedVoucherOutputFormOverrides, VerifierKeyQueryInputFormOverrides,
    VoucherRequestInputFormOverrides, VoucherVerificationInputFormOverrides,
    build_issued_voucher_output_form, build_queried_verifier_keys_output_form,
    build_verified_voucher_output_form, build_verifier_key_query_input_form,
    build_voucher_request_input_form, build_voucher_verification_input_form,
};

fn assert_closed_identifier_laws<T>(
    domain: ClaimVerifierDomain,
    all: &[T],
    name_of: fn(T) -> &'static str,
    wire_code_of: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, ClaimVerifierDeclarationError>,
    from_code: fn(u8) -> Result<T, ClaimVerifierDeclarationError>,
    unknown_names: &[&str],
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ClaimVerifierDeclarationError>
        + TryFrom<u8, Error = ClaimVerifierDeclarationError>,
{
    assert!(!all.is_empty(), "ALL must be non-empty for {domain:?}");

    let mut ordered_set = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut expected_code = 1_u8;

    for (idx, &variant) in all.iter().enumerate() {
        assert_eq!(
            wire_code_of(variant),
            expected_code,
            "wire_code mismatch at index {idx} for {domain:?}"
        );
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(
                all[prev_idx] < variant,
                "ALL must be strictly ascending in Ord for {domain:?}"
            );
        }
        let spelling = name_of(variant);
        assert!(
            names.insert(spelling),
            "duplicate spelling {spelling} in {domain:?}"
        );
        assert_eq!(from_name(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(from_code(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
        ordered_set.insert(variant);
        expected_code = expected_code.saturating_add(1_u8);
    }

    let reversed: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = reversed.into_iter().collect();
    assert_eq!(collected.as_slice(), all);
    assert_eq!(ordered_set.len(), all.len());

    assert_eq!(
        from_code(0_u8),
        Err(ClaimVerifierDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        T::try_from(0_u8),
        Err(ClaimVerifierDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        from_code(expected_code),
        Err(ClaimVerifierDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: expected_code,
        })
    );
    assert_eq!(
        from_code(u8::MAX),
        Err(ClaimVerifierDeclarationError::UnknownU8WireCode {
            domain,
            wire_code: u8::MAX,
        })
    );

    for &unknown in unknown_names {
        let expected = Err(ClaimVerifierDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: unknown.to_owned(),
        });
        assert_eq!(from_name(unknown), expected);
    }
}

/// Covers: PC-03, PC-04, PC-06, PC-07, XA-11, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: all thirteen closed identifiers enforce strictly ascending Ord/ALL/wire_code order, total snake-case names, known/unknown name admission, and nonzero/unknown u8 wire-code admission.
/// Arrange: ALL slices and rejected boundary spellings/wire codes for all thirteen closed identifiers plus parameterized input/output form descriptors.
/// Act: verify ordering, BTreeSet deduplication, name/wire_code round-trips, and unknown-name/zero/out-of-range refusals across every identifier and form descriptor sum.
/// Assert: every variant round-trips both name and wire_code, 0_u8 and out-of-range codes return UnknownU8WireCode, unknown/mock/deprecated names return UnknownIdentifierName, and parameterized form descriptors rank deterministically across variants and single-field variations.
#[test]
fn closed_identifiers_and_form_descriptors_satisfy_ordering_and_boundary_admission_laws() {
    // Arrange
    let request_form_small = ClaimVerifierInputFormDescriptor::VoucherRequest(
        build_voucher_request_input_form(VoucherRequestInputFormOverrides {
            max_covered_records: Some(16),
            ..Default::default()
        }),
    );
    let request_form = ClaimVerifierInputFormDescriptor::VoucherRequest(
        build_voucher_request_input_form(VoucherRequestInputFormOverrides::default()),
    );
    let query_form = ClaimVerifierInputFormDescriptor::KeyQuery(
        build_verifier_key_query_input_form(VerifierKeyQueryInputFormOverrides::default()),
    );
    let verify_form = ClaimVerifierInputFormDescriptor::VoucherVerification(
        build_voucher_verification_input_form(VoucherVerificationInputFormOverrides::default()),
    );
    let issued_form_small = ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides {
            max_covered_records: Some(16),
            ..Default::default()
        }),
    );
    let issued_form = ClaimVerifierOutputFormDescriptor::IssuedVoucher(
        build_issued_voucher_output_form(IssuedVoucherOutputFormOverrides::default()),
    );
    let queried_form = ClaimVerifierOutputFormDescriptor::QueriedKeys(
        build_queried_verifier_keys_output_form(QueriedVerifierKeysOutputFormOverrides::default()),
    );
    let verified_form = ClaimVerifierOutputFormDescriptor::VerifiedVoucher(
        build_verified_voucher_output_form(VerifiedVoucherOutputFormOverrides::default()),
    );

    // Act
    assert_closed_identifier_laws(
        ClaimVerifierDomain::Domain,
        &ClaimVerifierDomain::ALL,
        ClaimVerifierDomain::name,
        ClaimVerifierDomain::wire_code,
        ClaimVerifierDomain::try_from_name,
        ClaimVerifierDomain::try_from_wire_code,
        &["", "Domain", "unknown_domain"],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::MemberIdentifier,
        &ClaimVerifierIdentifier::ALL,
        ClaimVerifierIdentifier::name,
        ClaimVerifierIdentifier::wire_code,
        ClaimVerifierIdentifier::try_from_name,
        ClaimVerifierIdentifier::try_from_wire_code,
        &["mock", "test_attestor", "Attestor", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::OperationKind,
        &ClaimVerifierOperationKind::ALL,
        ClaimVerifierOperationKind::name,
        ClaimVerifierOperationKind::wire_code,
        ClaimVerifierOperationKind::try_from_name,
        ClaimVerifierOperationKind::try_from_wire_code,
        &["reconcile", "issue", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::VoucherVersion,
        &ClaimVerifierVoucherVersion::ALL,
        ClaimVerifierVoucherVersion::name,
        ClaimVerifierVoucherVersion::wire_code,
        ClaimVerifierVoucherVersion::try_from_name,
        ClaimVerifierVoucherVersion::try_from_wire_code,
        &["ct_claim_voucher_v2", "CT-CLAIM-VOUCHER-V1", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::VerifierKeyStatus,
        &VerifierKeyStatus::ALL,
        VerifierKeyStatus::name,
        VerifierKeyStatus::wire_code,
        VerifierKeyStatus::try_from_name,
        VerifierKeyStatus::try_from_wire_code,
        &["pending", "expired", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::VerifierKeyForm,
        &VerifierKeyFormDescriptor::ALL,
        VerifierKeyFormDescriptor::name,
        VerifierKeyFormDescriptor::wire_code,
        VerifierKeyFormDescriptor::try_from_name,
        VerifierKeyFormDescriptor::try_from_wire_code,
        &["classical_only", "ml_dsa_65_primary", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::ReplayKeyingPolicy,
        &VoucherReplayKeyingPolicy::ALL,
        VoucherReplayKeyingPolicy::name,
        VoucherReplayKeyingPolicy::wire_code,
        VoucherReplayKeyingPolicy::try_from_name,
        VoucherReplayKeyingPolicy::try_from_wire_code,
        &["signature_bytes", "hash_signature", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::ClaimSetPolicy,
        &ClaimSetEstablishmentPolicy::ALL,
        ClaimSetEstablishmentPolicy::name,
        ClaimSetEstablishmentPolicy::wire_code,
        ClaimSetEstablishmentPolicy::try_from_name,
        ClaimSetEstablishmentPolicy::try_from_wire_code,
        &["first_finder_commitment", "maintainer_salt", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::SlotRelation,
        &ClaimVerifierSlotRelation::ALL,
        ClaimVerifierSlotRelation::name,
        ClaimVerifierSlotRelation::wire_code,
        ClaimVerifierSlotRelation::try_from_name,
        ClaimVerifierSlotRelation::try_from_wire_code,
        &["reconcile_effect", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::FinalityMode,
        &ClaimVerifierFinalityMode::ALL,
        ClaimVerifierFinalityMode::name,
        ClaimVerifierFinalityMode::wire_code,
        ClaimVerifierFinalityMode::try_from_name,
        ClaimVerifierFinalityMode::try_from_wire_code,
        &["irreversible", "durable_saga", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::CrashRepetition,
        &ClaimVerifierCrashRepetitionMode::ALL,
        ClaimVerifierCrashRepetitionMode::name,
        ClaimVerifierCrashRepetitionMode::wire_code,
        ClaimVerifierCrashRepetitionMode::try_from_name,
        ClaimVerifierCrashRepetitionMode::try_from_wire_code,
        &["durable_custody_replay", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::TransientFailure,
        &ClaimVerifierTransientFailureKind::ALL,
        ClaimVerifierTransientFailureKind::name,
        ClaimVerifierTransientFailureKind::wire_code,
        ClaimVerifierTransientFailureKind::try_from_name,
        ClaimVerifierTransientFailureKind::try_from_wire_code,
        &["revoked_key", "tls_refusal", ""],
    );
    assert_closed_identifier_laws(
        ClaimVerifierDomain::DeclarationSetSlot,
        &ClaimVerifierDeclarationSetSlot::ALL,
        ClaimVerifierDeclarationSetSlot::name,
        ClaimVerifierDeclarationSetSlot::wire_code,
        ClaimVerifierDeclarationSetSlot::try_from_name,
        ClaimVerifierDeclarationSetSlot::try_from_wire_code,
        &["reconcile_slot", ""],
    );

    let ordered_inputs: Vec<ClaimVerifierInputFormDescriptor> = BTreeSet::from([
        verify_form,
        query_form,
        request_form,
        request_form_small,
        query_form,
    ])
    .into_iter()
    .collect();
    let ordered_outputs: Vec<ClaimVerifierOutputFormDescriptor> = BTreeSet::from([
        verified_form,
        queried_form,
        issued_form,
        issued_form_small,
        queried_form,
    ])
    .into_iter()
    .collect();

    // Assert
    assert!(request_form_small < request_form);
    assert!(issued_form_small < issued_form);
    assert_eq!(
        ordered_inputs,
        vec![request_form_small, request_form, query_form, verify_form]
    );
    assert_eq!(
        ordered_outputs,
        vec![issued_form_small, issued_form, queried_form, verified_form]
    );
    assert_eq!(ClaimVerifierDomain::ALL.len(), 13);
    assert_eq!(ClaimVerifierDeclarationSetSlot::ALL.len(), 11);
} // closed_identifiers_and_form_descriptors_satisfy_ordering_and_boundary_admission_laws

/// Covers: PC-03, X33, BRANCH-VOUCHER-VERSION-AND-REPLAY-MODE
/// Contract: CtClaimVoucherV1 binds CLAIM_VOUCHER_SCHEMA_TAG and CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT; ExplicitVoucherNonce binds ReplayKeyingModeIdentifier::VoucherIdentifier.
/// Arrange: CtClaimVoucherV1 and ExplicitVoucherNonce variants.
/// Act: call schema_tag(), mldsa87_signing_context(), and replay_keying_mode().
/// Assert: exact static byte slices and ReplayKeyingModeIdentifier::VoucherIdentifier are returned.
#[test]
fn voucher_version_and_replay_policy_bind_protocol_framing_constants() {
    // Arrange
    let version = ClaimVerifierVoucherVersion::CtClaimVoucherV1;
    let replay_policy = VoucherReplayKeyingPolicy::ExplicitVoucherNonce;

    // Act
    let schema_tag = version.schema_tag();
    let signing_context = version.mldsa87_signing_context();
    let replay_mode = replay_policy.replay_keying_mode();

    // Assert
    assert_eq!(schema_tag, CLAIM_VOUCHER_SCHEMA_TAG);
    assert_eq!(signing_context, CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT);
    assert_eq!(replay_mode, ReplayKeyingModeIdentifier::VoucherIdentifier);
} // voucher_version_and_replay_policy_bind_protocol_framing_constants

/// Covers: PC-07, BRANCH-KEY-STATUS-ADMIT-ISSUANCE-ACTIVE, BRANCH-KEY-STATUS-ROTATED, BRANCH-KEY-STATUS-REVOKED-UNCONDITIONAL-REFUSAL
/// Contract: Active admits issuance and verification, Rotated forbids issuance and admits verification only when allow_rotated is true, and Revoked unconditionally refuses both.
/// Arrange: table of all three VerifierKeyStatus variants with expected (issuance, verify_false, verify_true) outcomes.
/// Act: evaluate admits_issuance, admits_verification(false), and admits_verification(true) for each row.
/// Assert: every status produces the exact expected admission triple.
#[test]
fn verifier_key_status_governs_issuance_and_verification_admission() {
    // Arrange
    let cases = [
        ("active", VerifierKeyStatus::Active, true, true, true),
        ("rotated", VerifierKeyStatus::Rotated, false, false, true),
        ("revoked", VerifierKeyStatus::Revoked, false, false, false),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, status, exp_issue, exp_verify_strict, exp_verify_rotated)| {
                (
                    case_name,
                    (
                        status.admits_issuance(),
                        status.admits_verification(false),
                        status.admits_verification(true),
                    ),
                    (exp_issue, exp_verify_strict, exp_verify_rotated),
                )
            },
        )
        .collect();

    // Assert
    for (case_name, actual, expected) in results {
        assert_eq!(
            actual, expected,
            "admission triple mismatch for {case_name}"
        );
    }
} // verifier_key_status_governs_issuance_and_verification_admission

/// Covers: PC-07, BRANCH-KEY-FORM-MLDSA87-PRIMARY, BRANCH-KEY-FORM-BASE-DUAL-CLASSICAL, BRANCH-KEY-FORM-BOUND-SCHEME-ALTERNATE
/// Contract: MlDsa87Primary admits solely MlDsa87, BaseDualClassical admits solely the four classical schemes, and BoundSchemeAlternate admits every closed SignatureSchemeId.
/// Arrange: all eight closed SignatureSchemeId variants evaluated against all three VerifierKeyFormDescriptor variants.
/// Act: call admits_scheme across every (form, scheme) pair.
/// Assert: MlDsa87Primary matches only MlDsa87, BaseDualClassical matches Ed25519/Secp256k1/EcdsaP256/EcdsaP384 only, and BoundSchemeAlternate returns true for all eight.
#[test]
fn verifier_key_form_descriptor_enforces_exact_scheme_admission_matrix() {
    // Arrange
    let classical = BTreeSet::from([
        SignatureSchemeId::Ed25519,
        SignatureSchemeId::Secp256k1,
        SignatureSchemeId::EcdsaP256,
        SignatureSchemeId::EcdsaP384,
    ]);

    // Act
    let results: Vec<_> = SignatureSchemeId::ALL
        .into_iter()
        .map(|scheme| {
            (
                scheme,
                VerifierKeyFormDescriptor::MlDsa87Primary.admits_scheme(scheme),
                VerifierKeyFormDescriptor::BaseDualClassical.admits_scheme(scheme),
                VerifierKeyFormDescriptor::BoundSchemeAlternate.admits_scheme(scheme),
            )
        })
        .collect();

    // Assert
    for (scheme, pq_ok, classical_ok, alternate_ok) in results {
        assert_eq!(
            pq_ok,
            scheme == SignatureSchemeId::MlDsa87,
            "MlDsa87Primary mismatch on {scheme:?}"
        );
        assert_eq!(
            classical_ok,
            classical.contains(&scheme),
            "BaseDualClassical mismatch on {scheme:?}"
        );
        assert!(alternate_ok, "BoundSchemeAlternate must admit {scheme:?}");
    }
} // verifier_key_form_descriptor_enforces_exact_scheme_admission_matrix

/// Covers: PC-03, PC-07, BRANCH-FORM-DESCRIPTOR-OPERATION-AND-IDENTITY-PROJECTION
/// Contract: ClaimVerifierInputFormDescriptor and ClaimVerifierOutputFormDescriptor project exact operation_kind, caip2_namespace, and principal_form across all variants.
/// Arrange: all three input form variants and all three output form variants across both Eip155/EvmBytes20 and ChainPq/ProtocolBytes64.
/// Act: invoke operation_kind(), caip2_namespace(), and principal_form() on each variant.
/// Assert: each projection returns the exact operation, CAIP-2 namespace, and principal form descriptor.
#[test]
fn form_descriptors_project_operation_namespace_and_principal_form() {
    // Arrange
    let input_cases = [
        (
            "voucher_request_eip155",
            ClaimVerifierInputFormDescriptor::VoucherRequest(build_voucher_request_input_form(
                VoucherRequestInputFormOverrides::default(),
            )),
            ClaimVerifierOperationKind::RequestVoucher,
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
        (
            "key_query_chainpq",
            ClaimVerifierInputFormDescriptor::KeyQuery(build_verifier_key_query_input_form(
                VerifierKeyQueryInputFormOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                },
            )),
            ClaimVerifierOperationKind::QueryKeys,
            Caip2ChainNamespace::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        (
            "verify_voucher_eip155",
            ClaimVerifierInputFormDescriptor::VoucherVerification(
                build_voucher_verification_input_form(
                    VoucherVerificationInputFormOverrides::default(),
                ),
            ),
            ClaimVerifierOperationKind::VerifyVoucher,
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
    ];
    let output_cases = [
        (
            "issued_voucher_eip155",
            ClaimVerifierOutputFormDescriptor::IssuedVoucher(build_issued_voucher_output_form(
                IssuedVoucherOutputFormOverrides::default(),
            )),
            ClaimVerifierOperationKind::RequestVoucher,
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
        (
            "queried_keys_chainpq",
            ClaimVerifierOutputFormDescriptor::QueriedKeys(
                build_queried_verifier_keys_output_form(QueriedVerifierKeysOutputFormOverrides {
                    caip2_namespace: Some(Caip2ChainNamespace::ChainPq),
                    principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
                    ..Default::default()
                }),
            ),
            ClaimVerifierOperationKind::QueryKeys,
            Caip2ChainNamespace::ChainPq,
            PrincipalIdFormDescriptor::ProtocolBytes64,
        ),
        (
            "verified_voucher_eip155",
            ClaimVerifierOutputFormDescriptor::VerifiedVoucher(build_verified_voucher_output_form(
                VerifiedVoucherOutputFormOverrides::default(),
            )),
            ClaimVerifierOperationKind::VerifyVoucher,
            Caip2ChainNamespace::Eip155,
            PrincipalIdFormDescriptor::EvmBytes20,
        ),
    ];

    // Act
    let input_results: Vec<_> = input_cases
        .into_iter()
        .map(|(case_name, form, exp_op, exp_ns, exp_principal)| {
            (
                case_name,
                (
                    form.operation_kind(),
                    form.caip2_namespace(),
                    form.principal_form(),
                ),
                (exp_op, exp_ns, exp_principal),
            )
        })
        .collect();
    let output_results: Vec<_> = output_cases
        .into_iter()
        .map(|(case_name, form, exp_op, exp_ns, exp_principal)| {
            (
                case_name,
                (
                    form.operation_kind(),
                    form.caip2_namespace(),
                    form.principal_form(),
                ),
                (exp_op, exp_ns, exp_principal),
            )
        })
        .collect();

    // Assert
    for (case_name, actual, expected) in input_results {
        assert_eq!(actual, expected, "input projection {case_name}");
    }
    for (case_name, actual, expected) in output_results {
        assert_eq!(actual, expected, "output projection {case_name}");
    }
} // form_descriptors_project_operation_namespace_and_principal_form
