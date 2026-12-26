//! Unit tests for [`super::C12MpCat5Kem`] `IKemPort::setup` refusal and inner collaborator failure branches (`CD-08`, `CR-08`).

#![allow(clippy::expect_used)]

use std::pin::pin;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use entropy_port::error::{EntropyDisposition, EntropyError, EntropyMemberSourceParams};
use entropy_port::port_substitute::{EntropySubstituteFaultKind, EntropySubstituteMemberError};
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use kem_port::declaration::{
    KemInputSlot, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use kem_port::error::KemError;
use kem_port::port::{
    IKemPort, KemPublisherSetupSeedOverrides, KemSetupInputOverrides, KemSetupParamsOverrides,
    KemSetupPayloadOverrides, KemSetupSeedSource, build_kem_publisher_setup_seed,
    build_kem_setup_input, build_kem_setup_params, build_kem_setup_payload,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::error::{C12MpCat5Error, C12MpCat5RefusalDetail};

use super::test::{
    WiredHashingCollaborator, WiredKdfCollaborator, build_failing_hashing_deps,
    build_unavailable_entropy_deps, poll_ready, real_hashing_deps, real_kdf_deps,
};
use super::{C12MpCat5KemConstructorParamsOverrides, build_c12_mp_cat5_kem};

/// Covers: CD-08, CR-08@v3, BRANCH-SETUP-PRE-DECODE-RECEIPT-REFUSAL@v3, BRANCH-SETUP-PUBLISHER-SEED-MATERIAL-REFUSAL
/// Contract: IKemPort::setup refuses wrong operations, non-None delivery_purpose, and IdentityScope::Entitlement pre-decode with ReceiptFormRefusal, and refuses non-PublisherDerivationSeed SecretWrapper material with ValueRefusal carrying C12MpCat5RefusalDetail::InputProductReceipt.
/// Arrange: real C12MpCat5Kem, three invalid KemStagePlanParams (Issue op, Some(Mint) purpose, Entitlement scope), and a PublisherDerived setup payload carrying a DerivedKeyMaterial SecretWrapper instead of PublisherDerivationSeed.
/// Act: poll IKemPort::setup across the invalid plan parameters and wrong seed material.
/// Assert: pre-decode refusals match whole expected KemError::from_receipt_form_refusal(op, None, None), and wrong seed material matches whole expected KemError and downcasts to InputProductReceipt { operation: Setup, slot: ParameterSet }.
#[test]
fn setup_refuses_pre_decode_stage_params_and_wrong_publisher_seed_kind() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let bad_plans = [
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Issue),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(None),
        }),
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Asset),
            delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
        }),
        build_kem_stage_plan_params(KemStagePlanParamsOverrides {
            operation: Some(KemOperation::Setup),
            identity_scope: Some(IdentityScope::Entitlement),
            delivery_purpose: Some(None),
        }),
    ];
    let wrong_seed = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: 64,
        }),
        secret_bytes: None,
    });

    // Act
    let bad_plan_errors = bad_plans.map(|plan_params| {
        (
            plan_params.operation,
            poll_ready(pin!(kem.setup(
                build_kem_setup_params(KemSetupParamsOverrides {
                    plan_params: Some(plan_params),
                }),
                build_kem_setup_payload(KemSetupPayloadOverrides {
                    idempotency_key: Some(key),
                    input: None,
                }),
            )))
            .expect_err("invalid setup stage plan must be refused pre-decode"),
        )
    });
    let seed_err = poll_ready(pin!(kem.setup(
        build_kem_setup_params(KemSetupParamsOverrides::default()),
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides {
                        asset_derivation_seed: Some(wrong_seed),
                    }),
                )),
            })),
        }),
    )))
    .expect_err("non-PublisherDerivationSeed must be refused");

    // Assert
    for (operation, err) in bad_plan_errors {
        assert_eq!(
            err,
            KemError::from_receipt_form_refusal(operation, None, None)
        );
    }
    let expected_seed_detail = C12MpCat5RefusalDetail::InputProductReceipt {
        operation: KemOperation::Setup,
        slot: KemInputSlot::ParameterSet,
    };
    assert_eq!(
        seed_err,
        C12MpCat5Error::from(expected_seed_detail).into_kem_error(None)
    );
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&seed_err),
        Some(&C12MpCat5Error::from(expected_seed_detail))
    );
} // setup_refuses_pre_decode_stage_params_and_wrong_publisher_seed_kind

/// Covers: CR-08@v3, BRANCH-SETUP-INNER-COLLABORATOR-OR-TRAPDOOR-FAILURE@v2
/// Contract: IKemPort::setup preserves inner EntropyError on FreshEntropy failure and preserves inner HashingError on PublisherDerived ExpandXof failure intact inside opaque C12MpCat5Error member sources.
/// Arrange: one C12MpCat5Kem wired with AlwaysUnavailable EntropyPortSubstitute and one C12MpCat5Kem wired with FailingHashingPort.
/// Act: invoke FreshEntropy setup on the unavailable-entropy concrete and PublisherDerived setup on the failing-hashing concrete.
/// Assert: both match whole expected outer KemError values and downcast to &C12MpCat5Error preserving the inner EntropyError (including nested EntropySubstituteMemberError) and HashingError unchanged.
#[test]
fn setup_preserves_inner_entropy_and_hashing_collaborator_failures() {
    // Arrange
    let WiredHashingCollaborator {
        declaration: hashing_decl,
        call_deps: hashing_deps,
    } = real_hashing_deps();
    let WiredKdfCollaborator {
        declaration: kdf_decl,
        call_deps: kdf_deps,
    } = real_kdf_deps();
    let entropy_fail_kem = build_c12_mp_cat5_kem(
        hashing_deps,
        kdf_deps.clone(),
        C12MpCat5KemConstructorParamsOverrides {
            entropy_call_deps: Some(build_unavailable_entropy_deps()),
            hashing_declaration: Some(hashing_decl),
            kdf_declaration: Some(kdf_decl.clone()),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let WiredHashingCollaborator {
        declaration: fail_hash_decl,
        call_deps: fail_hash_deps,
    } = build_failing_hashing_deps();
    let hash_fail_kem = build_c12_mp_cat5_kem(
        fail_hash_deps,
        kdf_deps,
        C12MpCat5KemConstructorParamsOverrides {
            hashing_declaration: Some(fail_hash_decl),
            kdf_declaration: Some(kdf_decl),
            ..C12MpCat5KemConstructorParamsOverrides::default()
        },
    );
    let setup_params = build_kem_setup_params(KemSetupParamsOverrides::default());
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    // Act
    let ent_err = poll_ready(pin!(entropy_fail_kem.setup(
        setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: None,
        }),
    )))
    .expect_err("unavailable entropy must fail setup");
    let hash_err = poll_ready(pin!(hash_fail_kem.setup(
        setup_params,
        build_kem_setup_payload(KemSetupPayloadOverrides {
            idempotency_key: Some(key),
            input: Some(build_kem_setup_input(KemSetupInputOverrides {
                seed_source: Some(KemSetupSeedSource::PublisherDerived(
                    build_kem_publisher_setup_seed(KemPublisherSetupSeedOverrides::default()),
                )),
            })),
        }),
    )))
    .expect_err("failing hashing XOF must fail publisher-derived setup");

    // Assert
    let expected_substitute_fault = EntropySubstituteMemberError::InjectedFault {
        fault: EntropySubstituteFaultKind::OsSourceUnavailable,
        call_index: 0,
    };
    let expected_ent_outer = C12MpCat5Error::from(EntropyError::from_member_source(
        EntropyMemberSourceParams {
            disposition: EntropyDisposition::PreEffectFailure,
            source: expected_substitute_fault,
        },
    ))
    .into_kem_error(None);
    let expected_ent_member = C12MpCat5Error::from(EntropyError::from_member_source(
        EntropyMemberSourceParams {
            disposition: EntropyDisposition::PreEffectFailure,
            source: expected_substitute_fault,
        },
    ));
    assert_eq!(ent_err, expected_ent_outer);
    let ent_member = C12MpCat5Error::recover_from_kem_error(&ent_err)
        .expect("KemError must carry C12MpCat5Error");
    assert_eq!(ent_member, &expected_ent_member);
    assert_eq!(
        ent_member
            .entropy_error()
            .and_then(EntropyError::downcast_member_source::<EntropySubstituteMemberError>),
        Some(&expected_substitute_fault)
    );

    let expected_hash_outer =
        C12MpCat5Error::from(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        }))
        .into_kem_error(None);
    let expected_hash_member =
        C12MpCat5Error::from(HashingError::new(HashingErrorConstructorParams {
            origin: HashingErrorOrigin::PreEffectRefusal {
                disposition: HashingRecoverableDisposition::PreEffectFailure,
                detail: HashingRecoverableRefusalDetail::LiveLeaseConflict,
                unconsumed_single_use_inputs: Vec::new(),
            },
        }));
    assert_eq!(hash_err, expected_hash_outer);
    assert_eq!(
        C12MpCat5Error::recover_from_kem_error(&hash_err),
        Some(&expected_hash_member)
    );
} // setup_preserves_inner_entropy_and_hashing_collaborator_failures
