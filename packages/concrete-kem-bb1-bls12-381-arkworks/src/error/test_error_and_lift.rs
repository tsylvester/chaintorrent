//! Unit tests for `Bb1Bls12_381ArkworksError` construction, delegation, `Display`, `Error::source`, `into_parts`, `into_kem_error`, thread-safety bounds, and `mock.rs` builders.

use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_commit_params,
    build_single_use_wrapper,
};
use entropy_port::declaration::EntropyIdentifier;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyErrorCause, EntropyErrorConstructorParamsOverrides,
    EntropyRefusalDetail, build_entropy_error,
};
use hashing_port::declaration::{HashingIdentifier, HashingOperationKind};
use hashing_port::error::{
    HashingErrorConstructorParamsOverrides, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingSyntheticMemberErrorOverrides, build_hashing_error,
    build_hashing_synthetic_member_error,
};
use kdf_port::declaration::{KdfDomainProfile, KdfIdentifier, KdfOperationMode};
use kdf_port::error::{
    KdfDisposition, KdfErrorConstructorParamsOverrides, KdfUnconsumedInputsOverrides,
    KdfUnconsumedKeyInput, build_kdf_error, build_kdf_unconsumed_inputs,
};
use kem_port::declaration::{KemDeclarationError, KemIdentifier, KemOperation, KemSupportedScopes};
use kem_port::error::{
    KemDisposition, KemErrorCause, KemErrorOverrides, KemSingleUseProductKind, KemUnconsumedInput,
    build_kem_error, build_kem_unconsumed_input_for_kind,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, IdentityScope,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView, PAIRING_SCALAR_BYTES,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
};

use crate::declaration::Bb1Bls12_381ArkworksDeclarationError;

use super::{
    Bb1Bls12_381ArkworksError, Bb1Bls12_381ArkworksErrorCause, Bb1Bls12_381ArkworksErrorKind,
    Bb1Bls12_381ArkworksErrorParams, Bb1Bls12_381ArkworksErrorParamsOverrides,
    Bb1Bls12_381ArkworksErrorParts, Bb1Bls12_381ArkworksErrorPartsOverrides,
    Bb1Bls12_381ArkworksPreEffectDisposition, Bb1Bls12_381ArkworksRecoveryParams,
    Bb1Bls12_381ArkworksRecoveryParamsOverrides, Bb1Bls12_381ArkworksScalarFailure,
    build_bb1_bls12_381_arkworks_error, build_bb1_bls12_381_arkworks_error_params,
    build_bb1_bls12_381_arkworks_error_parts, build_bb1_bls12_381_arkworks_recovery_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, CD-08, BRANCH-ERROR-NEW-FIXES-MEMBER-IDENTITY, BRANCH-ERROR-INSPECT-AND-DELEGATE
/// Contract: Bb1Bls12_381ArkworksError::new and From fix member identity to Bb1Bls12_381Arkworks, preserve Send + Sync + 'static, and delegate all accessors and Error::source to cause.
/// Arrange: Declaration and KemDeclaration constructor params from build_bb1_bls12_381_arkworks_error_params and compile-time Send + Sync + 'static checks.
/// Act:     construct Bb1Bls12_381ArkworksError values via new() and From::from() and query their accessors and Error::source().
/// Assert:  new() and From::from() produce equal errors with fixed Bb1Bls12_381Arkworks member identity, delegated metadata/disposition, and exact inner-error borrows and Error::source downcasts.
#[test]
fn error_new_and_from_fix_member_identity_and_delegate_accessors() {
    // Arrange
    assert_send_sync_static::<Bb1Bls12_381ArkworksError>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksErrorCause>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksErrorParams>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksErrorParts>();
    assert_send_sync_static::<Bb1Bls12_381ArkworksRecoveryParams>();

    let decl_inner = Bb1Bls12_381ArkworksDeclarationError::MissingDomainSeparatedHashingMode {
        member: HashingIdentifier::CtMerkle,
    };
    let decl_params_for_new =
        build_bb1_bls12_381_arkworks_error_params(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Setup),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::Declaration(
                decl_inner.clone(),
            )),
        });
    let decl_params_for_from =
        build_bb1_bls12_381_arkworks_error_params(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Setup),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::Declaration(
                decl_inner.clone(),
            )),
        });
    let kem_decl_inner = KemDeclarationError::UnsupportedIdentityScopeForMember {
        identifier: KemIdentifier::C12MpCat5,
        attempted_scope: IdentityScope::Entitlement,
        supported_scopes: KemSupportedScopes::AssetOnly,
    };
    let kem_decl_params =
        build_bb1_bls12_381_arkworks_error_params(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Issue),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::KemDeclaration(
                kem_decl_inner.clone(),
            )),
        });

    // Act
    let via_new = Bb1Bls12_381ArkworksError::new(decl_params_for_new);
    let via_from = Bb1Bls12_381ArkworksError::from(decl_params_for_from);
    let kem_decl_error = Bb1Bls12_381ArkworksError::new(kem_decl_params);

    // Assert
    assert_eq!(via_new, via_from);
    assert_eq!(via_new.member(), KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(via_new.operation(), KemOperation::Setup);
    assert_eq!(via_new.kind(), Bb1Bls12_381ArkworksErrorKind::Declaration);
    assert_eq!(
        via_new.cause(),
        &Bb1Bls12_381ArkworksErrorCause::Declaration(decl_inner.clone())
    );
    assert_eq!(
        via_new.pre_effect_disposition(),
        Bb1Bls12_381ArkworksPreEffectDisposition::ValueRefusal
    );
    assert_eq!(via_new.kem_disposition(), KemDisposition::ValueRefusal);
    assert!(via_new.entropy_error().is_none());
    assert!(via_new.hashing_error().is_none());
    assert!(via_new.kdf_error().is_none());
    assert_eq!(via_new.declaration_error(), Some(&decl_inner));
    assert!(via_new.kem_declaration_error().is_none());
    assert_eq!(
        via_new
            .source()
            .and_then(|src| src.downcast_ref::<Bb1Bls12_381ArkworksDeclarationError>()),
        Some(&decl_inner)
    );
    assert_eq!(
        kem_decl_error.kem_declaration_error(),
        Some(&kem_decl_inner)
    );
    assert_eq!(
        kem_decl_error
            .source()
            .and_then(|src| src.downcast_ref::<KemDeclarationError>()),
        Some(&kem_decl_inner)
    );
} // error_new_and_from_fix_member_identity_and_delegate_accessors

/// Covers: CR-08, CD-08, BRANCH-ERROR-DISPLAY-SECRET-FREE
/// Contract: Bb1Bls12_381ArkworksError::fmt renders member, operation, kind, and cause metadata without leaking raw secret bytes.
/// Arrange: a secret-canary Kdf-backed Bb1Bls12_381ArkworksError built via owning builders.
/// Act:     format Display and Debug strings for the error.
/// Assert:  Display contains member, operation, kind, and KDF member spellings, and neither Display nor Debug contains the secret canary.
#[test]
fn error_display_is_secret_free_and_includes_closed_identifiers() {
    // Arrange
    const SECRET_SENTINEL: &str = "ERROR_SECRET_SENTINEL_DO_NOT_LOG";
    let kdf_error = build_kdf_error(KdfErrorConstructorParamsOverrides {
        disposition: Some(KdfDisposition::PreEffectFailure),
        unconsumed_inputs: Some(build_kdf_unconsumed_inputs(KdfUnconsumedInputsOverrides {
            primary_key: Some(Some(KdfUnconsumedKeyInput::SecretMaterial(
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: None,
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                                declared_byte_length: SECRET_SENTINEL.len(),
                            }),
                            secret_bytes: Some(SECRET_SENTINEL.as_bytes().to_vec()),
                        },
                    ))),
                }),
            ))),
            secondary_key: Some(None),
        })),
        ..Default::default()
    });
    let error = build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
        operation: Some(KemOperation::Encapsulate),
        cause: Some(Bb1Bls12_381ArkworksErrorCause::Kdf {
            member: KdfIdentifier::Kmac256,
            operation_mode: KdfOperationMode::DomainSeparatedDerivation,
            domain_profile: KdfDomainProfile::PieceGroupCapsuleCoins,
            source: kdf_error,
        }),
    });

    // Act
    let display = error.to_string();
    let debug = format!("{error:?}");

    // Assert
    assert!(display.contains(KemIdentifier::Bb1Bls12_381Arkworks.name()));
    assert!(display.contains(KemOperation::Encapsulate.name()));
    assert!(display.contains(Bb1Bls12_381ArkworksErrorKind::Kdf.name()));
    assert!(display.contains(KdfIdentifier::Kmac256.name()));
    assert!(!display.contains(SECRET_SENTINEL));
    assert!(!debug.contains(SECRET_SENTINEL));
} // error_display_is_secret_free_and_includes_closed_identifiers

/// Covers: CR-08, BRANCH-ERROR-INTO-PARTS-BY-MOVE
/// Contract: into_parts dismantles Bb1Bls12_381ArkworksError by move so callers recover owned inner HashingError single-use wrappers without dropping them.
/// Arrange: an Issue Bb1Bls12_381ArkworksError carrying a HashingError with one unconsumed SingleUseWrapper built via owning builders.
/// Act:     dismantle the error via into_parts().
/// Assert:  parts carry Bb1Bls12_381Arkworks member and Issue operation, and the recovered HashingError yields the single-use wrapper intact for clean OutputEmission commit with matching form descriptor.
#[test]
fn error_into_parts_extracts_owned_inner_error_with_single_use_recovery_by_move() {
    // Arrange
    let wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: None,
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::EntropyDraw {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(b"RECOVER_ME_BY_MOVE_32_BYTES!!!!!".to_vec()),
            },
        ))),
    });
    let expected_form = wrapper.form_descriptor();
    let hashing_error = build_hashing_error(HashingErrorConstructorParamsOverrides {
        origin: Some(HashingErrorOrigin::PreEffectMember {
            disposition: HashingRecoverableDisposition::PreEffectFailure,
            member_identifier: HashingIdentifier::CtMerkle,
            source: Box::new(build_hashing_synthetic_member_error(
                HashingSyntheticMemberErrorOverrides::default(),
            )),
            unconsumed_single_use_inputs: vec![wrapper],
        }),
    });
    let error = build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
        operation: Some(KemOperation::Issue),
        cause: Some(Bb1Bls12_381ArkworksErrorCause::Hashing {
            member: HashingIdentifier::CtMerkle,
            hashing_operation: HashingOperationKind::DigestBytes64,
            source: hashing_error,
        }),
    });

    // Act
    let parts = error.into_parts();

    // Assert
    assert_eq!(parts.member, KemIdentifier::Bb1Bls12_381Arkworks);
    assert_eq!(parts.operation, KemOperation::Issue);
    match parts.cause {
        Bb1Bls12_381ArkworksErrorCause::Hashing { source, .. } => {
            let mut recovered = source.into_unconsumed_single_use_inputs();
            assert_eq!(recovered.len(), 1);
            let recovered_wrapper = recovered
                .pop()
                .expect("single-use wrapper must be recovered by move");
            let receipt = recovered_wrapper
                .commit(build_single_use_commit_params(
                    SingleUseCommitParamsOverrides {
                        mode: Some(SingleUseCommitMode::OutputEmission),
                    },
                ))
                .expect("recovered single-use wrapper commits cleanly");
            assert_eq!(receipt.form_descriptor, expected_form);
        }
        other @ (Bb1Bls12_381ArkworksErrorCause::Entropy { .. }
        | Bb1Bls12_381ArkworksErrorCause::Kdf { .. }
        | Bb1Bls12_381ArkworksErrorCause::Declaration(_)
        | Bb1Bls12_381ArkworksErrorCause::KemDeclaration(_)
        | Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden
        | Bb1Bls12_381ArkworksErrorCause::InputEncoding { .. }
        | Bb1Bls12_381ArkworksErrorCause::PairingVerification { .. }
        | Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic { .. }
        | Bb1Bls12_381ArkworksErrorCause::CrossSlotBinding { .. }
        | Bb1Bls12_381ArkworksErrorCause::OutputEncoding { .. }) => {
            panic!("expected Hashing cause after into_parts, got {other:?}")
        }
    }
} // error_into_parts_extracts_owned_inner_error_with_single_use_recovery_by_move

/// Covers: CR-08, CD-08, BRANCH-LIFT-INTO-KEM-ERROR-VALUE-REFUSAL
/// Contract: into_kem_error lifts ValueRefusal errors via KemError::from_value_refusal_member, preserving whole KemError equality, typed downcast, and optional KemUnconsumedInput recovery by move.
/// Arrange: two ValueRefusal Bb1Bls12_381ArkworksError fixtures (one Reissue with Credential recovery, one Decapsulate without recovery) and their expected whole KemError and member-error values from owning builders.
/// Act:     lift both errors into KemError via into_kem_error().
/// Assert:  both lifted errors equal their whole expected KemError values, satisfy is_recovery_consistent(), downcast by reference and via Error::source to their whole expected Bb1Bls12_381ArkworksError values, and return the expected Option<KemUnconsumedInput> by move.
#[test]
fn error_into_kem_error_lifts_value_refusal_with_and_without_unconsumed_single_use() {
    // Arrange
    let error_with_recovery =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Reissue),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden),
        });
    let expected_inner_with_recovery =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Reissue),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden),
        });
    let recovery_with_input =
        build_bb1_bls12_381_arkworks_recovery_params(Bb1Bls12_381ArkworksRecoveryParamsOverrides {
            unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::Credential,
            ))),
        });
    let expected_unconsumed =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::Credential);
    let expected_kem_with_recovery = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::ValueRefusal),
        cause: Some(KemErrorCause::from_member_error(
            build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
                operation: Some(KemOperation::Reissue),
                cause: Some(Bb1Bls12_381ArkworksErrorCause::HolderGrantForbidden),
            }),
        )),
        unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        ))),
    });

    let error_without_recovery =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
                reason: Bb1Bls12_381ArkworksScalarFailure::HashToScalarReduction,
            }),
        });
    let expected_inner_without_recovery =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Decapsulate),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
                reason: Bb1Bls12_381ArkworksScalarFailure::HashToScalarReduction,
            }),
        });
    let recovery_without_input =
        build_bb1_bls12_381_arkworks_recovery_params(Bb1Bls12_381ArkworksRecoveryParamsOverrides {
            unconsumed_single_use: Some(None),
        });
    let expected_kem_without_recovery = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::ValueRefusal),
        cause: Some(KemErrorCause::from_member_error(
            build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
                operation: Some(KemOperation::Decapsulate),
                cause: Some(Bb1Bls12_381ArkworksErrorCause::ScalarArithmetic {
                    reason: Bb1Bls12_381ArkworksScalarFailure::HashToScalarReduction,
                }),
            }),
        )),
        unconsumed_single_use: Some(None),
    });

    // Act
    let lifted_with_recovery = error_with_recovery.into_kem_error(recovery_with_input);
    let lifted_without_recovery = error_without_recovery.into_kem_error(recovery_without_input);

    // Assert
    assert_eq!(lifted_with_recovery, expected_kem_with_recovery);
    assert!(lifted_with_recovery.is_recovery_consistent());
    assert_eq!(
        lifted_with_recovery.downcast_member_source_ref::<Bb1Bls12_381ArkworksError>(),
        Some(&expected_inner_with_recovery)
    );
    assert_eq!(
        lifted_with_recovery
            .source()
            .and_then(|src| src.downcast_ref::<Bb1Bls12_381ArkworksError>()),
        Some(&expected_inner_with_recovery)
    );
    assert_eq!(
        lifted_with_recovery.into_unconsumed_single_use(),
        Some(expected_unconsumed)
    );

    assert_eq!(lifted_without_recovery, expected_kem_without_recovery);
    assert!(lifted_without_recovery.is_recovery_consistent());
    assert_eq!(
        lifted_without_recovery.downcast_member_source_ref::<Bb1Bls12_381ArkworksError>(),
        Some(&expected_inner_without_recovery)
    );
    assert_eq!(
        lifted_without_recovery
            .source()
            .and_then(|src| src.downcast_ref::<Bb1Bls12_381ArkworksError>()),
        Some(&expected_inner_without_recovery)
    );
    assert!(
        lifted_without_recovery
            .into_unconsumed_single_use()
            .is_none()
    );
} // error_into_kem_error_lifts_value_refusal_with_and_without_unconsumed_single_use

/// Covers: CR-08, BRANCH-LIFT-INTO-KEM-ERROR-PRE-EFFECT-FAILURE
/// Contract: into_kem_error lifts PreEffectFailure errors via KemError::from_pre_effect_member, preserving whole KemError equality, whole member-error and inner-family-error equality across Error::source, and KemUnconsumedInput recovery by move.
/// Arrange: an Issue Entropy-backed PreEffectFailure Bb1Bls12_381ArkworksError with IssuanceSecret recovery and expected whole KemError, Bb1Bls12_381ArkworksError, EntropyError, and KemUnconsumedInput values from owning builders.
/// Act:     lift the error into KemError via into_kem_error().
/// Assert:  lifted equals expected KemError, is recovery-consistent, downcasts to the whole expected Bb1Bls12_381ArkworksError whose entropy_error() and Error::source() downcast equal the whole expected EntropyError, and yields the expected KemUnconsumedInput by move.
#[test]
fn error_into_kem_error_lifts_pre_effect_failure_preserving_inner_error_and_single_use_recovery() {
    // Arrange
    let inner_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
        cause: Some(EntropyErrorCause::RefusalDetail(
            EntropyRefusalDetail::LiveLeaseConflict,
        )),
    });
    let expected_inner_entropy = build_entropy_error(EntropyErrorConstructorParamsOverrides {
        disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
        cause: Some(EntropyErrorCause::RefusalDetail(
            EntropyRefusalDetail::LiveLeaseConflict,
        )),
    });
    let error = build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
        operation: Some(KemOperation::Issue),
        cause: Some(Bb1Bls12_381ArkworksErrorCause::Entropy {
            member: EntropyIdentifier::Os,
            requested_bytes: 32,
            source: inner_entropy,
        }),
    });
    let expected_member =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
            operation: Some(KemOperation::Issue),
            cause: Some(Bb1Bls12_381ArkworksErrorCause::Entropy {
                member: EntropyIdentifier::Os,
                requested_bytes: 32,
                source: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                    disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                    cause: Some(EntropyErrorCause::RefusalDetail(
                        EntropyRefusalDetail::LiveLeaseConflict,
                    )),
                }),
            }),
        });
    let recovery_params = build_bb1_bls12_381_arkworks_recovery_params(
        Bb1Bls12_381ArkworksRecoveryParamsOverrides::default(),
    );
    let expected_unconsumed =
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret);
    let expected_kem_error = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::PreEffectFailure),
        cause: Some(KemErrorCause::from_member_error(
            build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides {
                operation: Some(KemOperation::Issue),
                cause: Some(Bb1Bls12_381ArkworksErrorCause::Entropy {
                    member: EntropyIdentifier::Os,
                    requested_bytes: 32,
                    source: build_entropy_error(EntropyErrorConstructorParamsOverrides {
                        disposition: Some(EntropyDisposition::AmbiguousInFlightFailure),
                        cause: Some(EntropyErrorCause::RefusalDetail(
                            EntropyRefusalDetail::LiveLeaseConflict,
                        )),
                    }),
                }),
            }),
        )),
        unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::IssuanceSecret,
        ))),
    });

    // Act
    let lifted = error.into_kem_error(recovery_params);

    // Assert
    assert_eq!(lifted, expected_kem_error);
    assert!(lifted.is_recovery_consistent());
    let recovered_member = lifted
        .downcast_member_source_ref::<Bb1Bls12_381ArkworksError>()
        .expect("lifted PreEffectFailure must downcast to Bb1Bls12_381ArkworksError");
    assert_eq!(recovered_member, &expected_member);
    assert_eq!(
        recovered_member.entropy_error(),
        Some(&expected_inner_entropy)
    );
    assert_eq!(
        recovered_member
            .source()
            .and_then(|src| src.downcast_ref::<EntropyError>()),
        Some(&expected_inner_entropy)
    );
    assert_eq!(
        lifted.into_unconsumed_single_use(),
        Some(expected_unconsumed)
    );
} // error_into_kem_error_lifts_pre_effect_failure_preserving_inner_error_and_single_use_recovery

/// Covers: CR-08, BRANCH-ERROR-NEW-FIXES-MEMBER-IDENTITY, BRANCH-ERROR-INTO-PARTS-BY-MOVE
/// Contract: test-support builders construct valid defaults and honor overrides, and Bb1Bls12_381ArkworksRecoveryParams Debug formatting never exposes raw secret bytes.
/// Arrange: default and overridden fixtures from this folder's mock builders plus a secret-canary IssuanceSecretProduct built via owning builders.
/// Act:     inspect default_error.operation(), dismantle default_error via into_parts(), and format Debug output on the secret-canary recovery params.
/// Assert:  default error aligns with default params and parts, default/cleared recovery params match expected Some/None presence, and Debug output does not contain the secret canary.
#[test]
fn mock_builders_produce_valid_defaults_and_recovery_params_debug_is_secret_free() {
    // Arrange
    let default_params = build_bb1_bls12_381_arkworks_error_params(
        Bb1Bls12_381ArkworksErrorParamsOverrides::default(),
    );
    let default_error =
        build_bb1_bls12_381_arkworks_error(Bb1Bls12_381ArkworksErrorParamsOverrides::default());
    let default_parts = build_bb1_bls12_381_arkworks_error_parts(
        Bb1Bls12_381ArkworksErrorPartsOverrides::default(),
    );
    let default_recovery = build_bb1_bls12_381_arkworks_recovery_params(
        Bb1Bls12_381ArkworksRecoveryParamsOverrides::default(),
    );
    let cleared_recovery =
        build_bb1_bls12_381_arkworks_recovery_params(Bb1Bls12_381ArkworksRecoveryParamsOverrides {
            unconsumed_single_use: Some(None),
        });
    let sentinel = *b"RECOVERY_DEBUG_CANARY_32_BYTES!!";
    let secret_recovery =
        build_bb1_bls12_381_arkworks_recovery_params(Bb1Bls12_381ArkworksRecoveryParamsOverrides {
            unconsumed_single_use: Some(Some(KemUnconsumedInput::IssuanceSecret(
                build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                    form_descriptor: None,
                    view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                        build_boneh_boyen_issuance_secret_material_view(
                            BonehBoyenIssuanceSecretMaterialViewOverrides {
                                parameter_set_digest: None,
                                master_scalar_alpha: Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SecretFormDescriptor::IssuanceSecret {
                                                declared_byte_length: PAIRING_SCALAR_BYTES,
                                            },
                                        ),
                                        secret_bytes: Some(sentinel.to_vec()),
                                    },
                                )),
                            },
                        ),
                    )),
                }),
            ))),
        });

    // Act
    let error_operation = default_error.operation();
    let error_parts = default_error.into_parts();
    let recovery_debug = format!("{secret_recovery:?}");

    // Assert
    assert_eq!(error_operation, default_params.operation);
    assert_eq!(error_parts, default_parts);
    assert!(default_recovery.unconsumed_single_use.is_some());
    assert!(cleared_recovery.unconsumed_single_use.is_none());
    assert!(!recovery_debug.contains("RECOVERY_DEBUG_CANARY_32_BYTES!!"));
} // mock_builders_produce_valid_defaults_and_recovery_params_debug_is_secret_free
