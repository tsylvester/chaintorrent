//! Unit tests for fail-closed `V1` [`super::RedirectSettledOutput`] header, framing, inner-product, and receipt-verification refusals.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{IdempotencyPrimitiveError, IdempotencyScopeKind};
use idempotency_store_port::declaration::IdempotencyStoreDeclarationError;
use protocol_products::deployment_identity::{
    DeploymentIdentityDomain, DeploymentIdentityError, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleCommitmentError, MerkleRootForm,
    PlaintextRootDisclosureMode,
};

use crate::declaration::{
    RedirectDeclarationDomain, RedirectDeclarationError, RedirectOperationKind,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPresentRootForm, RedirectScope,
    RedirectScopedBindingForm, RedirectTargetBindingKind,
};

use super::interface::{
    MIN_REDIRECT_SETTLED_SLOT_BYTES, RedirectSettledOutcomeRecordParams, RedirectSettledOutput,
    RedirectSettledOutputCandidate, RedirectSettledOutputConstructorParams,
    RedirectSettledSlotDecodeError,
};
use super::mock::{
    RedirectSettledOutcomeRecordParamsOverrides, build_redirect_settled_outcome_record_params,
};
use super::test_settled_codec_roundtrip::build_output_for_frame;

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-SETTLED-OUTPUT-TRY-NEW-VERSION-OR-FRAME-REFUSED
/// Contract: RedirectSettledOutput::try_new fails closed on empty slot payloads, unknown version tags, invalid closed-set tags/wire codes, illegal present-root or scoped-binding pairings, and truncated or trailing bytes.
/// Arrange: a valid User EvmBytes20 PriorAbsent 203-byte frame mutated across empty payload, bad version tag, bad operation tag, illegal (User, DirectoryRootCommitted) pairing, bad principal wire code, illegal (Public, Blake3Bao1k) present-root triple, Absent disclosure mode on present root, and truncated/trailing lengths.
/// Act: pass each mutated byte vector to RedirectSettledOutput::try_new.
/// Assert: each returns its exact whole RedirectSettledSlotDecodeError value.
#[test]
fn settled_output_try_new_refuses_version_header_and_length_violations() -> Result<(), String> {
    // Arrange
    let ct_public = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (_output, expected_forms, validated_params) = build_output_for_frame(
        RedirectScopedBindingForm::User,
        PrincipalIdFormDescriptor::EvmBytes20,
        ct_public,
        false,
    )?;
    let valid_bytes = RedirectSettledOutput::from_validated_output(validated_params)
        .slot_bytes()
        .to_vec();

    let mut bad_version = valid_bytes.clone();
    bad_version[0] = 9_u8;

    let mut bad_op = valid_bytes.clone();
    bad_op[1] = 0_u8;

    let mut bad_binding = valid_bytes.clone();
    // [0]=ver, [1]=op, [2]=member, [3]=scope(User=1), [4]=binding_kind(DirectoryRootCommitted=2)
    bad_binding[4] = RedirectTargetBindingKind::DirectoryRootCommitted.tag();

    let mut bad_principal_code = valid_bytes.clone();
    // [5]=backup_policy, [6]=principal_form wire code
    bad_principal_code[6] = 0xFE_u8;

    let mut bad_public_scheme = valid_bytes.clone();
    // [7]=disclosure(Public), [8]=scheme(Blake3Bao1k), [9]=codec(FieldFrame)
    bad_public_scheme[7] = PlaintextRootDisclosureMode::Public.wire_code();
    bad_public_scheme[8] = CommitmentSchemeId::Blake3Bao1k.wire_code();

    let mut bad_absent_present_root = valid_bytes.clone();
    bad_absent_present_root[7] = PlaintextRootDisclosureMode::Absent.wire_code();

    let mut truncated = valid_bytes.clone();
    let _ = truncated.pop();

    let mut trailing = valid_bytes.clone();
    trailing.push(0xAA_u8);

    // Act
    let r_empty = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(Vec::new()),
    });
    let r_ver = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_version),
    });
    let r_op = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_op),
    });
    let r_binding = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_binding),
    });
    let r_principal = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_principal_code),
    });
    let r_pub_scheme = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_public_scheme),
    });
    let r_absent_root = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(bad_absent_present_root),
    });
    let r_trunc = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(truncated),
    });
    let r_trail = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms,
        candidate: RedirectSettledOutputCandidate::SlotBytes(trailing),
    });

    // Assert
    assert_eq!(
        r_empty,
        Err(RedirectSettledSlotDecodeError::EmptySlotPayload)
    );
    assert_eq!(
        r_ver,
        Err(RedirectSettledSlotDecodeError::UnsupportedSlotVersion {
            unsupported_tag: 9_u8,
        })
    );
    assert_eq!(
        r_op,
        Err(RedirectSettledSlotDecodeError::Declaration(Box::new(
            RedirectDeclarationError::UnknownIdentifierTag {
                domain: RedirectDeclarationDomain::OperationKind,
                tag: 0_u8,
            }
        )))
    );
    assert_eq!(
        r_binding,
        Err(RedirectSettledSlotDecodeError::Declaration(Box::new(
            RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
                scope: RedirectScope::User,
            }
        )))
    );
    assert_eq!(
        r_principal,
        Err(RedirectSettledSlotDecodeError::DeploymentIdentity(
            Box::new(DeploymentIdentityError::UnknownWireCode {
                domain: DeploymentIdentityDomain::PrincipalIdForm,
                wire_code: 0xFE_u8,
            })
        ))
    );
    assert_eq!(
        r_pub_scheme,
        Err(RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(
            MerkleCommitmentError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme_id: CommitmentSchemeId::Blake3Bao1k,
            }
        )))
    );
    assert_eq!(
        r_absent_root,
        Err(RedirectSettledSlotDecodeError::Declaration(Box::new(
            RedirectDeclarationError::InvalidPresentMerkleRootForm {
                actual_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::FieldFrame,
                },
            }
        )))
    );
    assert_eq!(
        r_trunc,
        Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: MIN_REDIRECT_SETTLED_SLOT_BYTES,
            actual_bytes: 202,
        })
    );
    assert_eq!(
        r_trail,
        Err(RedirectSettledSlotDecodeError::TruncatedOrTrailingBytes {
            expected_bytes: MIN_REDIRECT_SETTLED_SLOT_BYTES,
            actual_bytes: 204,
        })
    );
    Ok(())
} // settled_output_try_new_refuses_version_header_and_length_violations

/// Covers: XA-03@v3, SI-07@v3, IC-06@v3, BRANCH-SETTLED-OUTPUT-TRY-NEW-PRODUCT-OR-RECEIPT-REFUSED
/// Contract: RedirectSettledOutput::try_new validates every reconstructed boundary product and verifies RedirectOutput::verify_receipt against expected_forms, surfacing SagaRunOriginatingKey, IdempotencyPrimitive, DeploymentIdentity, MerkleCommitment, and Declaration errors intact.
/// Arrange: a valid 203-byte User frame mutated to carry a SagaRun originating key, all-zero correlation_id, all-zero EvmBytes20 principal, privileged loopback port 80, all-zero applied MerkleRoot, and mismatched expected_forms operation.
/// Act: invoke RedirectSettledOutput::try_new across all six cases plus to_outcome_record with a zero settled_at timestamp.
/// Assert: each returns its exact whole error value with Error::source preserved where wrapping an upstream error.
#[test]
fn settled_output_try_new_refuses_invalid_inner_products_and_receipt_mismatch() -> Result<(), String>
{
    // Arrange
    let ct_public = RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let (_output, expected_forms, validated_params) = build_output_for_frame(
        RedirectScopedBindingForm::User,
        PrincipalIdFormDescriptor::EvmBytes20,
        ct_public,
        false,
    )?;
    let valid_settled = RedirectSettledOutput::from_validated_output(validated_params);
    let valid_bytes = valid_settled.slot_bytes().to_vec();
    // Header for User is 11 bytes:
    // [11] = originating_key scope_kind tag
    // [12..44] = correlation_id (32 bytes)
    // [116..136] = EvmBytes20 principal (20 bytes)
    // [136..138] = loopback port u16 LE
    // [138] = baseline tag (PriorAbsent = 1)
    // [139..203] = applied_config_root (64 bytes)
    let mut saga_run_key = valid_bytes.clone();
    saga_run_key[11] = IdempotencyScopeKind::SagaRun.tag();

    let mut zero_corr = valid_bytes.clone();
    zero_corr[12..44].fill(0_u8);

    let mut zero_principal = valid_bytes.clone();
    zero_principal[116..136].fill(0_u8);

    let mut privileged_port = valid_bytes.clone();
    privileged_port[136..138].copy_from_slice(&80_u16.to_le_bytes());

    let mut zero_applied_root = valid_bytes.clone();
    zero_applied_root[139..203].fill(0_u8);

    let mismatched_forms =
        RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_form: expected_forms.active_scope_form,
        });

    // Act
    let r_saga = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(saga_run_key),
    });
    let r_corr = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(zero_corr),
    });
    let r_principal = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(zero_principal),
    });
    let r_port = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(privileged_port),
    });
    let r_root = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: expected_forms.clone(),
        candidate: RedirectSettledOutputCandidate::SlotBytes(zero_applied_root),
    });
    let r_receipt = RedirectSettledOutput::try_new(RedirectSettledOutputConstructorParams {
        expected_forms: mismatched_forms,
        candidate: RedirectSettledOutputCandidate::SlotBytes(valid_bytes),
    });
    let r_record_zero_ts = valid_settled.to_outcome_record(RedirectSettledOutcomeRecordParams {
        settled_at_unix_millis: 0_u64,
        ..build_redirect_settled_outcome_record_params(
            RedirectSettledOutcomeRecordParamsOverrides::default(),
        )
    });

    // Assert
    assert_eq!(
        r_saga,
        Err(RedirectSettledSlotDecodeError::SagaRunOriginatingKey)
    );
    assert_eq!(
        r_corr,
        Err(RedirectSettledSlotDecodeError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroCorrelationId,
        ))
    );
    if let Err(err) = r_corr {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<IdempotencyPrimitiveError>()),
            Some(&IdempotencyPrimitiveError::ZeroCorrelationId)
        );
    }
    assert_eq!(
        r_principal,
        Err(RedirectSettledSlotDecodeError::DeploymentIdentity(
            Box::new(DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            })
        ))
    );
    if let Err(err) = r_principal {
        assert_eq!(
            err.source()
                .and_then(|src| src.downcast_ref::<DeploymentIdentityError>()),
            Some(&DeploymentIdentityError::ZeroPrincipalId {
                form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            })
        );
    }
    assert_eq!(
        r_port,
        Err(RedirectSettledSlotDecodeError::Declaration(Box::new(
            RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 }
        )))
    );
    assert_eq!(
        r_root,
        Err(RedirectSettledSlotDecodeError::MerkleCommitment(Box::new(
            MerkleCommitmentError::AllZeroMerkleRoot {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            }
        )))
    );
    assert_eq!(
        r_receipt,
        Err(RedirectSettledSlotDecodeError::Declaration(Box::new(
            RedirectDeclarationError::OutputOperationMismatch {
                expected_operation: RedirectOperationKind::FinalizeRedirect,
                actual_operation: RedirectOperationKind::BackupAndApply,
            }
        )))
    );
    assert_eq!(
        r_record_zero_ts,
        Err(IdempotencyStoreDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::ZeroSettlementTimestamp,
        ))
    );
    Ok(())
} // settled_output_try_new_refuses_invalid_inner_products_and_receipt_mismatch
