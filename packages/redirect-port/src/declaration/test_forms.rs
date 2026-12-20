//! Unit tests covering bounded value objects, closed form descriptors, and output-form inheritance.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use super::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_PRESENCE_CONFIRMATION_NONCE_BYTES, MAX_REDIRECT_LOOPBACK_PORT,
    MIN_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_REDIRECT_LOOPBACK_PORT, RedirectConsentSlotForm,
    RedirectDeclarationError, RedirectInputSlot, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParamsOverrides, RedirectOperationKind, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParamsOverrides, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParamsOverrides, RedirectPresenceNonceLength,
    RedirectPresenceNonceLengthParamsOverrides, RedirectPresentRootForm, RedirectScope,
    RedirectScopedBindingForm, RedirectScopedBindingFormParamsOverrides,
    RedirectSnapshotInheritedField, RedirectSnapshotLifecycleState, RedirectTargetBindingKind,
    build_redirect_loopback_port_constructor_params, build_redirect_output_slot_forms_params,
    build_redirect_passthrough_count_constructor_params, build_redirect_presence_nonce_length,
    build_redirect_presence_nonce_length_params, build_redirect_scoped_binding_form_params,
};

/// Covers: SI-07, BRANCH-LOOPBACK-PORT-PRIVILEGED-OR-ZERO, BRANCH-LOOPBACK-PORT-VALID
/// Contract: RedirectLoopbackPort::try_new refuses port 0 and privileged ports 1..=1_023 and admits 1_024..=65_535.
/// Arrange: constructor params at ports 0, 1, 1_023, 1_024, 4_873, and 65_535.
/// Act: invoke RedirectLoopbackPort::try_new on each candidate port.
/// Assert: ports 0, 1, 1_023 return PrivilegedOrZeroLoopbackPort and ports 1_024, 4_873, 65_535 succeed with exact get() values.
#[test]
fn loopback_port_enforces_unprivileged_bounds() {
    // Arrange
    let refused_ports = [0_u16, 1_u16, 1_023_u16];
    let admitted_ports = [
        MIN_REDIRECT_LOOPBACK_PORT,
        4_873_u16,
        MAX_REDIRECT_LOOPBACK_PORT,
    ];

    // Act & Assert
    for port in refused_ports {
        let params = build_redirect_loopback_port_constructor_params(
            RedirectLoopbackPortConstructorParamsOverrides { port: Some(port) },
        );
        assert_eq!(
            RedirectLoopbackPort::try_new(params),
            Err(RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port })
        );
    }
    for port in admitted_ports {
        let params = build_redirect_loopback_port_constructor_params(
            RedirectLoopbackPortConstructorParamsOverrides { port: Some(port) },
        );
        let admitted = RedirectLoopbackPort::try_new(params).expect("valid port admitted");
        assert_eq!(admitted.get(), port);
    }
} // loopback_port_enforces_unprivileged_bounds

/// Covers: SI-07, BRANCH-PASSTHROUGH-COUNT-EXCEEDS-MAXIMUM, BRANCH-PASSTHROUGH-COUNT-VALID
/// Contract: RedirectPassthroughCount::try_new admits 0..=256 and refuses counts above 256.
/// Arrange: constructor params at counts 0, 17, 256, 257, and u16::MAX.
/// Act: invoke RedirectPassthroughCount::try_new on each count.
/// Assert: counts 0, 17, 256 succeed with exact get() values and counts 257 and u16::MAX return PassthroughCountExceedsMaximum.
#[test]
fn passthrough_count_enforces_maximum_bound() {
    // Arrange
    let admitted_counts = [0_u16, 17_u16, MAX_PASSTHROUGH_SCOPE_COUNT];
    let refused_counts = [257_u16, u16::MAX];

    // Act & Assert
    for count in admitted_counts {
        let params = build_redirect_passthrough_count_constructor_params(
            RedirectPassthroughCountConstructorParamsOverrides { count: Some(count) },
        );
        let admitted = RedirectPassthroughCount::try_new(params).expect("valid count admitted");
        assert_eq!(admitted.get(), count);
    }
    for count in refused_counts {
        let params = build_redirect_passthrough_count_constructor_params(
            RedirectPassthroughCountConstructorParamsOverrides { count: Some(count) },
        );
        assert_eq!(
            RedirectPassthroughCount::try_new(params),
            Err(RedirectDeclarationError::PassthroughCountExceedsMaximum {
                actual_count: count,
                max_count: MAX_PASSTHROUGH_SCOPE_COUNT,
            })
        );
    }
} // passthrough_count_enforces_maximum_bound

/// Covers: SI-07, IC-06, BRANCH-PRESENCE-NONCE-LENGTH-OUT-OF-BOUNDS, BRANCH-PRESENCE-NONCE-LENGTH-VALID, BRANCH-PRESENCE-NONCE-FROM-SINGLE-USE-INVALID-KIND, BRANCH-PRESENCE-NONCE-FROM-SINGLE-USE-DELEGATES-BOUNDS
/// Contract: RedirectPresenceNonceLength enforces 16..=128 bytes on try_new and from_single_use_form, projects into PublicUnscoped PresenceConfirmationNonce, and refuses non-presence or secret descriptors.
/// Arrange: in-bounds and out-of-bounds lengths plus secret-backed and non-presence SingleUseFormDescriptor values.
/// Act: invoke try_new, into_single_use_form_descriptor, and from_single_use_form across every case.
/// Assert: valid widths round-trip with exact SingleUseFormDescriptor, out-of-bounds widths return PresenceNonceLengthOutOfBounds, and wrong descriptor kinds return InvalidPresenceNonceDescriptor.
#[test]
fn presence_nonce_length_enforces_bounds_and_single_use_form_narrowing() {
    // Arrange
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let invalid_descriptors = [
        SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseFormDescriptor::EntitlementScoped { secret_form },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 32,
        },
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 32,
        },
    ];

    // Act & Assert
    for length in [0_usize, 15_usize, 129_usize, 1024_usize] {
        let params = build_redirect_presence_nonce_length_params(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(length),
            },
        );
        let expected_err = Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
            declared_byte_length: length,
            min_bytes: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
            max_bytes: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
        });
        assert_eq!(RedirectPresenceNonceLength::try_new(params), expected_err);
        assert_eq!(
            RedirectPresenceNonceLength::from_single_use_form(
                SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: length,
                }
            ),
            expected_err
        );
    }

    for length in [
        MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
        32_usize,
        MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
    ] {
        let params = build_redirect_presence_nonce_length_params(
            RedirectPresenceNonceLengthParamsOverrides {
                declared_byte_length: Some(length),
            },
        );
        let valid = RedirectPresenceNonceLength::try_new(params).expect("valid nonce length");
        assert_eq!(valid.get(), length);
        let projected = valid.into_single_use_form_descriptor();
        assert_eq!(
            projected,
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: length,
            }
        );
        assert_eq!(
            RedirectPresenceNonceLength::from_single_use_form(projected),
            Ok(valid)
        );
    }

    for descriptor in invalid_descriptors {
        assert_eq!(
            RedirectPresenceNonceLength::from_single_use_form(descriptor),
            Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor {
                actual_descriptor: descriptor,
            })
        );
    }
} // presence_nonce_length_enforces_bounds_and_single_use_form_narrowing

/// Covers: SI-07, IC-06, BRANCH-PRESENT-ROOT-FORM-ADMIT-AND-PROJECT, BRANCH-PRESENT-ROOT-FORM-REFUSE-NON-PRESENT
/// Contract: RedirectPresentRootForm narrows PlaintextPublic and PlaintextKeyed MerkleRootForm values with lossless projections and refuses PlaintextAbsent, Ciphertext, Sidecar, and ClaimSet.
/// Arrange: all 18 closed MerkleRootForm::ALL variants.
/// Act: invoke try_from_merkle_root_form on each variant and inspect projected MerkleRootForm, absent_merkle_root_form, scheme_id, and codec_kind on admitted variants.
/// Assert: PlaintextPublic and PlaintextKeyed admit and project identically while all other MerkleRootForm variants return InvalidPresentMerkleRootForm.
#[test]
fn present_root_form_narrows_and_projects_merkle_root_forms() {
    // Arrange
    let all_forms = MerkleRootForm::ALL;

    // Act & Assert
    for form in all_forms {
        match form {
            MerkleRootForm::PlaintextPublic { codec_kind } => {
                let narrowed = RedirectPresentRootForm::try_from_merkle_root_form(form)
                    .expect("PlaintextPublic admitted");
                assert_eq!(
                    narrowed,
                    RedirectPresentRootForm::PlaintextPublicCtMerkle512 { codec_kind }
                );
                assert_eq!(narrowed.into_merkle_root_form(), form);
                assert_eq!(
                    narrowed.absent_merkle_root_form(),
                    MerkleRootForm::PlaintextAbsent { codec_kind }
                );
                assert_eq!(narrowed.scheme_id(), CommitmentSchemeId::CtMerkle512_4kV1);
                assert_eq!(narrowed.codec_kind(), codec_kind);
            }
            MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            } => {
                let narrowed = RedirectPresentRootForm::try_from_merkle_root_form(form)
                    .expect("PlaintextKeyed admitted");
                assert_eq!(
                    narrowed,
                    RedirectPresentRootForm::PlaintextKeyed {
                        scheme_id,
                        codec_kind,
                    }
                );
                assert_eq!(narrowed.into_merkle_root_form(), form);
                assert_eq!(
                    narrowed.absent_merkle_root_form(),
                    MerkleRootForm::PlaintextAbsent { codec_kind }
                );
                assert_eq!(narrowed.scheme_id(), scheme_id);
                assert_eq!(narrowed.codec_kind(), codec_kind);
            }
            MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => {
                assert_eq!(
                    RedirectPresentRootForm::try_from_merkle_root_form(form),
                    Err(RedirectDeclarationError::InvalidPresentMerkleRootForm {
                        actual_form: form,
                    })
                );
            }
        }
    }
} // present_root_form_narrows_and_projects_merkle_root_forms

/// Covers: SI-07, IC-06, BRANCH-SCOPED-BINDING-FORM-USER-WITH-DIRECTORY-REFUSED, BRANCH-SCOPED-BINDING-FORM-DIRECTORY-SCOPE-MISSING-ROOT, BRANCH-SCOPED-BINDING-FORM-ADMITTED
/// Contract: RedirectScopedBindingForm::try_new admits all seven legal (scope, directory_root_form) pairings and refuses User+Some and Project/Workspace+None.
/// Arrange: all ten (RedirectScope, Option<RedirectPresentRootForm>) combinations.
/// Act: evaluate RedirectScopedBindingForm::try_new and project scope(), target_binding_kind(), and directory_root_form().
/// Assert: the seven legal pairings return Ok with exact accessors, User+Some returns ScopeDisallowsDirectoryRoot, and Project/Workspace+None return ScopeRequiresDirectoryRoot.
#[test]
fn scoped_binding_form_enforces_scope_and_directory_root_pairing() {
    // Arrange
    let root_form = RedirectPresentRootForm::PlaintextKeyed {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        codec_kind: MerkleCodecKind::EvmAbi,
    };

    // Act & Assert
    assert_eq!(
        RedirectScopedBindingForm::try_new(build_redirect_scoped_binding_form_params(
            RedirectScopedBindingFormParamsOverrides {
                scope: Some(RedirectScope::User),
                directory_root_form: Some(Some(root_form)),
            }
        )),
        Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
            scope: RedirectScope::User,
        })
    );
    for dir_scope in [RedirectScope::Project, RedirectScope::Workspace] {
        assert_eq!(
            RedirectScopedBindingForm::try_new(build_redirect_scoped_binding_form_params(
                RedirectScopedBindingFormParamsOverrides {
                    scope: Some(dir_scope),
                    directory_root_form: Some(None),
                }
            )),
            Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot { scope: dir_scope })
        );
    }

    let valid_cases = [
        (
            RedirectScope::User,
            None,
            RedirectScopedBindingForm::User,
            RedirectTargetBindingKind::UserConfig,
        ),
        (
            RedirectScope::Project,
            Some(root_form),
            RedirectScopedBindingForm::Project {
                directory_root_form: root_form,
            },
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ),
        (
            RedirectScope::Workspace,
            Some(root_form),
            RedirectScopedBindingForm::Workspace {
                directory_root_form: root_form,
            },
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ),
        (
            RedirectScope::Proxy,
            None,
            RedirectScopedBindingForm::ProxyUser,
            RedirectTargetBindingKind::UserConfig,
        ),
        (
            RedirectScope::Proxy,
            Some(root_form),
            RedirectScopedBindingForm::ProxyDirectory {
                directory_root_form: root_form,
            },
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ),
        (
            RedirectScope::CustomRegistry,
            None,
            RedirectScopedBindingForm::CustomRegistryUser,
            RedirectTargetBindingKind::UserConfig,
        ),
        (
            RedirectScope::CustomRegistry,
            Some(root_form),
            RedirectScopedBindingForm::CustomRegistryDirectory {
                directory_root_form: root_form,
            },
            RedirectTargetBindingKind::DirectoryRootCommitted,
        ),
    ];
    for (scope, maybe_root, expected_form, expected_kind) in valid_cases {
        let built = RedirectScopedBindingForm::try_new(build_redirect_scoped_binding_form_params(
            RedirectScopedBindingFormParamsOverrides {
                scope: Some(scope),
                directory_root_form: Some(maybe_root),
            },
        ))
        .expect("legal scoped binding form admitted");
        assert_eq!(built, expected_form);
        assert_eq!(built.scope(), scope);
        assert_eq!(built.target_binding_kind(), expected_kind);
        assert_eq!(built.directory_root_form(), maybe_root);
    }
} // scoped_binding_form_enforces_scope_and_directory_root_pairing

/// Covers: SI-07, IC-06, BRANCH-CONSENT-SLOT-FORM-OPERATION-ADMITTED, BRANCH-CONSENT-SLOT-FORM-OPERATION-REFUSED, BRANCH-OUTPUT-FORMS-INHERITANCE
/// Contract: RedirectConsentSlotForm::validate_for_operation enforces operation-consent pairing and RedirectOutputSlotForms::from_validated_slots derives lifecycle state and complete snapshot field inheritance.
/// Arrange: SagaGoverned and PresenceConfirmed consent forms across all three operations, plus output slot derivation params for all three operations.
/// Act: evaluate validate_for_operation and from_validated_slots across all operations.
/// Assert: allowed pairs return Ok, disallowed pairs return ConsentFormDisallowedForOperation, and snapshot_inheritance maps all six fields to ScopeTarget on apply and PriorSnapshot on restore/finalize.
#[test]
fn consent_slot_form_and_output_slot_inheritance_match_operation_rules() {
    // Arrange
    let presence = RedirectConsentSlotForm::PresenceConfirmed {
        nonce_length: build_redirect_presence_nonce_length(Default::default()),
    };
    let saga = RedirectConsentSlotForm::SagaGoverned;

    // Act & Assert (consent rules)
    assert_eq!(
        presence.validate_for_operation(RedirectOperationKind::BackupAndApply),
        Ok(presence)
    );
    assert_eq!(
        presence.validate_for_operation(RedirectOperationKind::CompensateRestore),
        Ok(presence)
    );
    assert_eq!(
        saga.validate_for_operation(RedirectOperationKind::CompensateRestore),
        Ok(saga)
    );
    assert_eq!(
        saga.validate_for_operation(RedirectOperationKind::FinalizeRedirect),
        Ok(saga)
    );
    assert_eq!(
        saga.validate_for_operation(RedirectOperationKind::BackupAndApply),
        Err(
            RedirectDeclarationError::ConsentFormDisallowedForOperation {
                operation: RedirectOperationKind::BackupAndApply,
                consent_form: saga,
            }
        )
    );
    assert_eq!(
        presence.validate_for_operation(RedirectOperationKind::FinalizeRedirect),
        Err(
            RedirectDeclarationError::ConsentFormDisallowedForOperation {
                operation: RedirectOperationKind::FinalizeRedirect,
                consent_form: presence,
            }
        )
    );

    // Act & Assert (output slot inheritance)
    let expected_inheritance = [
        (
            RedirectOperationKind::BackupAndApply,
            RedirectSnapshotLifecycleState::ProvisionalApplied,
            RedirectInputSlot::ScopeTarget,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            RedirectSnapshotLifecycleState::CompensatedRestored,
            RedirectInputSlot::PriorSnapshot,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            RedirectSnapshotLifecycleState::FinalizedActive,
            RedirectInputSlot::PriorSnapshot,
        ),
    ];
    for (operation, expected_state, expected_source) in expected_inheritance {
        let params =
            build_redirect_output_slot_forms_params(RedirectOutputSlotFormsParamsOverrides {
                operation: Some(operation),
                ..Default::default()
            });
        let derived = RedirectOutputSlotForms::from_validated_slots(params);
        assert_eq!(derived.operation, operation);
        assert_eq!(derived.active_scope_form, params.scope_form);
        assert_eq!(derived.backup_snapshot_form.lifecycle_state, expected_state);
        assert_eq!(
            derived.backup_snapshot_form.config_root_form,
            params.scope_form.applied_config_root_form
        );
        assert_eq!(
            derived.snapshot_inheritance.len(),
            RedirectSnapshotInheritedField::ALL.len()
        );
        for field in RedirectSnapshotInheritedField::ALL {
            assert_eq!(
                derived.snapshot_inheritance.get(&field),
                Some(&expected_source)
            );
        }
    }
} // consent_slot_form_and_output_slot_inheritance_match_operation_rules
