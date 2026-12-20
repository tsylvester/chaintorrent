//! Unit tests for [`super::CasOutputSlotForms`] and [`super::CasStagePlanParams::input_fingerprint`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperError, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleRootForm,
    MerkleVerifiedSliceForm,
};

use super::interface::{
    CasAdmittedOutputFormsParams, CasCiphertextIsolationForm, CasCommitProvenanceForm,
    CasDeclarationError, CasEvictionFormDescriptor, CasFinalityMode, CasHitAccessBoundaryForm,
    CasInheritedProperty, CasInputSlotName, CasOperationKind, CasOutputSlotForms,
    CasOutputSlotName, CasPinFormDescriptor, CasPinOperationKind, CasPolicyOperationKind,
    CasQuotaFormDescriptor, CasRootFormDescriptor, CasSymlinkPolicyForm,
    MAX_CAS_FINGERPRINT_CONTEXT_BYTES,
};
use super::mock::{
    CasCachePolicyReportFormDescriptorOverrides, CasInputSlotFormsOverrides,
    CasPinOutcomeFormDescriptorOverrides, CasQuotaBytesConstructorParamsOverrides,
    CasServedArtifactFormDescriptorOverrides, CasSlotInheritanceRuleOverrides,
    build_cas_cache_policy_report_form_descriptor, build_cas_input_slot_forms,
    build_cas_pin_outcome_form_descriptor, build_cas_quota_bytes,
    build_cas_served_artifact_form_descriptor, build_cas_slot_inheritance_rule,
};
use super::mock_slots::{
    CasCommitOutputFormsParamsOverrides, CasFinalizeOutputFormsParamsOverrides,
    CasOutputSlotFormsConstructorParamsOverrides, CasPinOutputFormsParamsOverrides,
    CasPlanFingerprintParamsOverrides, CasPolicyOutputFormsParamsOverrides,
    CasServeHitOutputFormsParamsOverrides, CasStagePlanParamsOverrides,
    build_cas_commit_output_forms_params, build_cas_finalize_output_forms_params,
    build_cas_output_slot_forms_constructor_params, build_cas_pin_output_forms_params,
    build_cas_plan_fingerprint_params, build_cas_policy_output_forms_params,
    build_cas_serve_hit_output_forms_params, build_cas_stage_plan_params,
};

/// Covers: PR-04, PR-05, PR-06, BRANCH-OUTPUT-FORMS-FROM-ADMITTED, BRANCH-OUTPUT-FORMS-TRY-NEW-VALID
/// Contract: CasOutputSlotForms::from_admitted constructs exact per-operation slots, compliant policy guarantees, and canonical inheritance rules across all eight operations, and each round-trips through CasOutputSlotForms::try_new.
/// Arrange: all eight CasAdmittedOutputFormsParams arms covering CommitArtifact, FinalizeCommit, CompensateCommit, ServeHit, PinProject, UnpinProject, EnforceQuotaEviction, and InspectCachePolicy.
/// Act: build each via from_admitted, inspect accessors, and re-admit its fields via try_new.
/// Assert: exact slot presence, policy guarantees, pin forms, and inheritance rules match per operation and try_new returns Ok equal to from_admitted.
#[test]
fn output_slot_forms_from_admitted_and_try_new_round_trip_all_operations() {
    // Arrange
    let committed_scheme = build_cas_slot_inheritance_rule(Default::default());
    let committed_disclosure = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        inherited_property: Some(CasInheritedProperty::PlaintextPublicDisclosure),
        ..Default::default()
    });
    let policy_reauth = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        output_slot: Some(CasOutputSlotName::CachePolicyReport),
        source_input_slot: Some(CasInputSlotName::CommitProvenance),
        inherited_property: Some(CasInheritedProperty::ReauthorizationClass),
    });
    let served_scheme = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        output_slot: Some(CasOutputSlotName::ServedTarball),
        ..Default::default()
    });
    let served_disclosure = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        output_slot: Some(CasOutputSlotName::ServedTarball),
        inherited_property: Some(CasInheritedProperty::PlaintextPublicDisclosure),
        ..Default::default()
    });
    let pin_scheme = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        output_slot: Some(CasOutputSlotName::PinState),
        ..Default::default()
    });
    let pin_disposition = build_cas_slot_inheritance_rule(CasSlotInheritanceRuleOverrides {
        output_slot: Some(CasOutputSlotName::PinState),
        source_input_slot: Some(CasInputSlotName::ProjectPin),
        inherited_property: Some(CasInheritedProperty::PinDisposition),
    });
    let cases = [
        (
            CasOperationKind::CommitArtifact,
            CasAdmittedOutputFormsParams::Commit(build_cas_commit_output_forms_params(
                CasCommitOutputFormsParamsOverrides::default(),
            )),
            (true, false, false, true),
            BTreeSet::from([committed_scheme, committed_disclosure, policy_reauth]),
        ),
        (
            CasOperationKind::FinalizeCommit,
            CasAdmittedOutputFormsParams::Finalize(build_cas_finalize_output_forms_params(
                CasFinalizeOutputFormsParamsOverrides::default(),
            )),
            (true, false, false, false),
            BTreeSet::from([committed_scheme, committed_disclosure]),
        ),
        (
            CasOperationKind::CompensateCommit,
            CasAdmittedOutputFormsParams::Compensate,
            (false, false, false, false),
            BTreeSet::new(),
        ),
        (
            CasOperationKind::ServeHit,
            CasAdmittedOutputFormsParams::ServeHit(build_cas_serve_hit_output_forms_params(
                CasServeHitOutputFormsParamsOverrides::default(),
            )),
            (false, true, false, false),
            BTreeSet::from([served_scheme, served_disclosure]),
        ),
        (
            CasOperationKind::PinProject,
            CasAdmittedOutputFormsParams::PinOrUnpin(build_cas_pin_output_forms_params(
                CasPinOutputFormsParamsOverrides {
                    operation: Some(CasPinOperationKind::PinProject),
                    ..Default::default()
                },
            )),
            (false, false, true, false),
            BTreeSet::from([pin_scheme, pin_disposition]),
        ),
        (
            CasOperationKind::UnpinProject,
            CasAdmittedOutputFormsParams::PinOrUnpin(build_cas_pin_output_forms_params(
                CasPinOutputFormsParamsOverrides {
                    operation: Some(CasPinOperationKind::UnpinProject),
                    ..Default::default()
                },
            )),
            (false, false, true, false),
            BTreeSet::from([pin_scheme, pin_disposition]),
        ),
        (
            CasOperationKind::EnforceQuotaEviction,
            CasAdmittedOutputFormsParams::EvictOrInspectPolicy(
                build_cas_policy_output_forms_params(CasPolicyOutputFormsParamsOverrides {
                    operation: Some(CasPolicyOperationKind::EnforceQuotaEviction),
                    ..Default::default()
                }),
            ),
            (false, false, false, true),
            BTreeSet::new(),
        ),
        (
            CasOperationKind::InspectCachePolicy,
            CasAdmittedOutputFormsParams::EvictOrInspectPolicy(
                build_cas_policy_output_forms_params(CasPolicyOutputFormsParamsOverrides {
                    operation: Some(CasPolicyOperationKind::InspectCachePolicy),
                    ..Default::default()
                }),
            ),
            (false, false, false, true),
            BTreeSet::new(),
        ),
    ];

    // Act & Assert
    for (expected_op, admitted_params, expected_slots, expected_rules) in cases {
        let forms = CasOutputSlotForms::from_admitted(admitted_params);
        assert_eq!(forms.operation(), expected_op);
        assert_eq!(
            (
                forms.committed_root_form().is_some(),
                forms.served_tarball_form().is_some(),
                forms.pin_state_form().is_some(),
                forms.cache_policy_report_form().is_some(),
            ),
            expected_slots
        );
        assert_eq!(forms.inheritance_rules(), &expected_rules);

        let rebuilt = CasOutputSlotForms::try_new(build_cas_output_slot_forms_constructor_params(
            CasOutputSlotFormsConstructorParamsOverrides {
                operation: Some(forms.operation()),
                committed_root_form: Some(forms.committed_root_form()),
                served_tarball_form: Some(forms.served_tarball_form()),
                pin_state_form: Some(forms.pin_state_form()),
                cache_policy_report_form: Some(forms.cache_policy_report_form()),
                inheritance_rules: Some(forms.inheritance_rules().clone()),
            },
        ));
        assert_eq!(rebuilt, Ok(forms.clone()));

        if expected_op == CasOperationKind::PinProject {
            assert_eq!(
                forms.pin_state_form().map(|p| p.pin_form),
                Some(CasPinFormDescriptor::LiveProjectPinned)
            );
        }
        if expected_op == CasOperationKind::UnpinProject {
            assert_eq!(
                forms.pin_state_form().map(|p| p.pin_form),
                Some(CasPinFormDescriptor::LiveProjectUnpin)
            );
        }
        if let Some(served) = forms.served_tarball_form() {
            assert_eq!(
                served.hit_access_boundary,
                CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth
            );
            assert_eq!(served.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks);
        }
        if let Some(report) = forms.cache_policy_report_form() {
            assert_eq!(report.symlink_policy, CasSymlinkPolicyForm::ZeroSymlinks);
            assert_eq!(
                report.ciphertext_isolation,
                CasCiphertextIsolationForm::IndependentFromSeedHostObligations
            );
        }
    }
} // output_slot_forms_from_admitted_and_try_new_round_trip_all_operations

/// Covers: PR-04, PR-05, PR-06, BRANCH-OUTPUT-FORMS-TRY-NEW-SLOT-MISMATCH, BRANCH-OUTPUT-FORMS-TRY-NEW-INHERITANCE-MISMATCH
/// Contract: CasOutputSlotForms::try_new refuses slot presence violations, pin-form mismatches, non-compliant policies, and non-canonical inheritance rules.
/// Arrange: invalid slot layouts, wrong pin form on PinProject/UnpinProject, SymlinksPermitted, SharedWithCiphertextStore, RequiresRemoteOrAuthorization, and altered inheritance_rules.
/// Act: invoke CasOutputSlotForms::try_new across all invalid cases.
/// Assert: slot/pin/policy violations return Err(InvalidOutputSlotCombination) and inheritance violations return Err(InvalidOutputInheritanceSet).
#[test]
fn output_slot_forms_try_new_refuses_invalid_slots_policies_and_inheritance() {
    // Arrange
    let pin_valid = CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::PinOrUnpin(
        build_cas_pin_output_forms_params(CasPinOutputFormsParamsOverrides {
            operation: Some(CasPinOperationKind::PinProject),
            ..Default::default()
        }),
    ));
    let serve_valid = CasOutputSlotForms::from_admitted(CasAdmittedOutputFormsParams::ServeHit(
        build_cas_serve_hit_output_forms_params(Default::default()),
    ));
    let cases = [
        (
            "commit_missing_policy_report",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    cache_policy_report_form: Some(None),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "commit_symlinks_permitted",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    cache_policy_report_form: Some(Some(
                        build_cas_cache_policy_report_form_descriptor(
                            CasCachePolicyReportFormDescriptorOverrides {
                                symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "commit_shared_ciphertext_store",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    cache_policy_report_form: Some(Some(
                        build_cas_cache_policy_report_form_descriptor(
                            CasCachePolicyReportFormDescriptorOverrides {
                                ciphertext_isolation: Some(
                                    CasCiphertextIsolationForm::SharedWithCiphertextStore,
                                ),
                                ..Default::default()
                            },
                        ),
                    )),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
        (
            "compensate_populated_root",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    operation: Some(CasOperationKind::CompensateCommit),
                    committed_root_form: Some(Some(
                        CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                            codec_kind: MerkleCodecKind::FieldFrame,
                        },
                    )),
                    cache_policy_report_form: Some(None),
                    inheritance_rules: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::CompensateCommit,
            },
        ),
        (
            "serve_hit_requires_remote_or_auth",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    operation: Some(CasOperationKind::ServeHit),
                    committed_root_form: Some(None),
                    served_tarball_form: Some(Some(build_cas_served_artifact_form_descriptor(
                        CasServedArtifactFormDescriptorOverrides {
                            hit_access_boundary: Some(
                                CasHitAccessBoundaryForm::RequiresRemoteOrAuthorization,
                            ),
                            ..Default::default()
                        },
                    ))),
                    cache_policy_report_form: Some(None),
                    inheritance_rules: Some(serve_valid.inheritance_rules().clone()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::ServeHit,
            },
        ),
        (
            "pin_project_wrong_pin_form",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    operation: Some(CasOperationKind::PinProject),
                    committed_root_form: Some(None),
                    pin_state_form: Some(Some(build_cas_pin_outcome_form_descriptor(
                        CasPinOutcomeFormDescriptorOverrides {
                            pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
                            ..Default::default()
                        },
                    ))),
                    cache_policy_report_form: Some(None),
                    inheritance_rules: Some(pin_valid.inheritance_rules().clone()),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputSlotCombination {
                operation: CasOperationKind::PinProject,
            },
        ),
        (
            "commit_inheritance_missing_rule",
            build_cas_output_slot_forms_constructor_params(
                CasOutputSlotFormsConstructorParamsOverrides {
                    inheritance_rules: Some(BTreeSet::from([build_cas_slot_inheritance_rule(
                        CasSlotInheritanceRuleOverrides {
                            output_slot: Some(CasOutputSlotName::CommittedRoot),
                            source_input_slot: Some(CasInputSlotName::TargetRoot),
                            inherited_property: Some(
                                CasInheritedProperty::CommitmentSchemeAndCodec,
                            ),
                        },
                    )])),
                    ..Default::default()
                },
            ),
            CasDeclarationError::InvalidOutputInheritanceSet {
                operation: CasOperationKind::CommitArtifact,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, expected_err) in cases {
        assert_eq!(
            CasOutputSlotForms::try_new(params),
            Err(expected_err),
            "{case_name}: unexpected try_new outcome"
        );
    }
} // output_slot_forms_try_new_refuses_invalid_slots_policies_and_inheritance

/// Covers: PR-04, PR-05, PR-06, BRANCH-FINGERPRINT-CONTEXT-EXCEEDS-MAXIMUM, BRANCH-FINGERPRINT-INVALID-SINGLE-USE-SLOT, BRANCH-FINGERPRINT-SECRET-WRAPPER-ERROR, BRANCH-FINGERPRINT-SUCCESS
/// Contract: CasStagePlanParams::input_fingerprint refuses oversized context, invalid single-use slots, and SecretWrapper errors, and deterministically commits every plan, input-slot, and context field.
/// Arrange: valid plan, SecretWrapper, oversized caller context, secret single-use input slot, empty digest key, and perturbed plan/input/context variants.
/// Act: invoke input_fingerprint across error cases and deterministic/perturbation success cases.
/// Assert: error cases return exact CasDeclarationError variants, identical inputs produce equal digests, and each perturbed field produces a distinct InputFingerprint.
#[test]
fn stage_plan_input_fingerprint_validates_inputs_and_distinguishes_fields() {
    // Arrange
    let secret_key = build_secret_wrapper(Default::default());
    let base_plan = build_cas_stage_plan_params(Default::default());
    let base_inputs = build_cas_input_slot_forms(Default::default());
    let oversized_len = MAX_CAS_FINGERPRINT_CONTEXT_BYTES
        .checked_add(1)
        .expect("MAX_CAS_FINGERPRINT_CONTEXT_BYTES + 1 fits in usize");
    let oversized_context = vec![0x55_u8; oversized_len];
    let secret_ticket = SingleUseFormDescriptor::Unscoped {
        secret_form: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
    };
    let bad_single_use_inputs = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        single_use_ticket_form: Some(Some(secret_ticket)),
        ..Default::default()
    });
    let alternate_plan = build_cas_stage_plan_params(CasStagePlanParamsOverrides {
        requested_finality: Some(Some(CasFinalityMode::Resumable)),
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
                max_retained_bytes: Some(1_048_576),
            }),
        }),
        eviction_form: Some(CasEvictionFormDescriptor::RefuseOnQuotaExceeded),
        declared_tarball_byte_ceiling: Some(None),
        ..Default::default()
    });
    let alternate_inputs = build_cas_input_slot_forms(CasInputSlotFormsOverrides {
        target_root_form: Some(Some(MerkleRootForm::PlaintextKeyed {
            scheme_id: CommitmentSchemeId::Blake3Bao1k,
            codec_kind: MerkleCodecKind::EvmAbi,
        })),
        tarball_outboard_form: Some(Some(MerkleOutboardForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        })),
        tarball_verified_slice_form: Some(Some(MerkleVerifiedSliceForm::Sidecar {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::EvmAbi,
        })),
        commit_provenance_form: Some(Some(
            CasCommitProvenanceForm::AuthorizedCiphertextDecryption {
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                reauthorizable_after_eviction: false,
            },
        )),
        single_use_ticket_form: Some(Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::DeploymentId,
            declared_byte_length: 65,
        })),
        ..Default::default()
    });

    // Act
    let context_err = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        CasPlanFingerprintParamsOverrides {
            caller_context: Some(&oversized_context),
            ..Default::default()
        },
    ));
    let single_use_err = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &bad_single_use_inputs,
        Default::default(),
    ));
    let secret_wrapper_err = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        CasPlanFingerprintParamsOverrides {
            digest_key: Some(&[]),
            ..Default::default()
        },
    ));
    let fp_first = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        Default::default(),
    ));
    let fp_second = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        Default::default(),
    ));
    let fp_alt_plan = alternate_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        Default::default(),
    ));
    let fp_alt_inputs = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &alternate_inputs,
        Default::default(),
    ));
    let fp_alt_context = base_plan.input_fingerprint(build_cas_plan_fingerprint_params(
        &secret_key,
        &base_inputs,
        CasPlanFingerprintParamsOverrides {
            caller_context: Some(b"distinct-context"),
            ..Default::default()
        },
    ));

    // Assert
    assert_eq!(
        context_err,
        Err(CasDeclarationError::FingerprintContextExceedsMaximum {
            actual_byte_length: oversized_len,
            max_byte_length: MAX_CAS_FINGERPRINT_CONTEXT_BYTES,
        })
    );
    assert_eq!(
        single_use_err,
        Err(CasDeclarationError::SecretSingleUseFormForbiddenInCas {
            actual_form: secret_ticket,
        })
    );
    assert_eq!(
        secret_wrapper_err,
        Err(CasDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
    let base_fp = fp_first.expect("base fingerprint succeeds");
    assert_eq!(fp_second, Ok(base_fp));
    assert_ne!(fp_alt_plan.expect("alt plan succeeds"), base_fp);
    assert_ne!(fp_alt_inputs.expect("alt inputs succeeds"), base_fp);
    assert_ne!(fp_alt_context.expect("alt context succeeds"), base_fp);
} // stage_plan_input_fingerprint_validates_inputs_and_distinguishes_fields
