//! Unit tests for [`super::derive_output_form_for_input`] covering mode mismatch, unadmitted input forms, health-probe custody-class mismatch, and exhaustive canonical 134 -> 90 output-form derivation.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    ResolutionOperatingMode, ResolutionStageFinalityMode, ResolutionStageInputForm,
    ResolutionStageOutputForm,
};

use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT, HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT,
    HedgedResolutionDeclarationError,
};
use super::mock::{DeriveOutputFormParamsOverrides, build_derive_output_form_params};
use super::{derive_output_form_for_input, hedged_resolution_member_declaration};

/// Covers: SI-20, BRANCH-DERIVE-OUTPUT-MODE-MISMATCH
/// Contract: derive_output_form_for_input refuses any input form whose required_operating_mode disagrees with Settings::operating_mode.
/// Arrange: CacheOnly Settings paired with a DefaultHedged ResolvePackageHedged form, and DefaultHedged Settings paired with a CacheOnly ResolvePackageCacheOnly form.
/// Act: invoke derive_output_form_for_input on both mismatched parameter sets.
/// Assert: both return Err(InputFormModeMismatch) carrying the exact settings_mode and form_required_mode.
#[test]
fn derive_output_form_for_input_refuses_operating_mode_mismatch() {
    // Arrange
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let hedged_input = build_derive_output_form_params(
        &hedged_settings,
        DeriveOutputFormParamsOverrides::default(),
    )
    .input_form;
    let cache_only_input = build_derive_output_form_params(
        &cache_only_settings,
        DeriveOutputFormParamsOverrides::default(),
    )
    .input_form;
    let cache_settings_with_hedged_form = build_derive_output_form_params(
        &cache_only_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(hedged_input),
        },
    );
    let hedged_settings_with_cache_form = build_derive_output_form_params(
        &hedged_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(cache_only_input),
        },
    );

    // Act
    let cache_mismatch = derive_output_form_for_input(cache_settings_with_hedged_form);
    let hedged_mismatch = derive_output_form_for_input(hedged_settings_with_cache_form);

    // Assert
    assert_eq!(
        cache_mismatch,
        Err(HedgedResolutionDeclarationError::InputFormModeMismatch {
            settings_mode: ResolutionOperatingMode::CacheOnly,
            form_required_mode: ResolutionOperatingMode::DefaultHedged,
        })
    );
    assert_eq!(
        hedged_mismatch,
        Err(HedgedResolutionDeclarationError::InputFormModeMismatch {
            settings_mode: ResolutionOperatingMode::DefaultHedged,
            form_required_mode: ResolutionOperatingMode::CacheOnly,
        })
    );
} // derive_output_form_for_input_refuses_operating_mode_mismatch

/// Covers: PR-06, PR-10, LC-12, BRANCH-DERIVE-OUTPUT-FORM-NOT-ADMITTED
/// Contract: derive_output_form_for_input refuses non-PlaintextPublic ResolvePackageCacheOnly forms and cross-namespace or mismatched-principal EnqueueGrantRequestBatch forms.
/// Arrange: CacheOnly Settings with Ciphertext MerkleRootForm, and DefaultHedged Settings with EvmBytes20 + PqNativeMlDsa87 + Eip155 and ProtocolBytes64 + PqNativeMlDsa87 + Eip155.
/// Act: invoke derive_output_form_for_input on all three unadmitted input forms.
/// Assert: each returns Err(HedgedResolutionDeclarationError::InputFormNotAdmittedByMember { input_form }).
#[test]
fn derive_output_form_for_input_refuses_unadmitted_input_forms() {
    // Arrange
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let non_plaintext_root_form = ResolutionStageInputForm::ResolvePackageCacheOnly {
        plaintext_root_form: MerkleRootForm::Ciphertext {
            scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
            codec_kind: MerkleCodecKind::FieldFrame,
        },
    };
    let bad_principal_grant_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Compensable,
    };
    let bad_namespace_grant_form = ResolutionStageInputForm::EnqueueGrantRequestBatch {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
        caip2_namespace: Caip2ChainNamespace::Eip155,
        finality_mode: ResolutionStageFinalityMode::Resumable,
    };

    // Act
    let root_outcome = derive_output_form_for_input(build_derive_output_form_params(
        &cache_only_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(non_plaintext_root_form),
        },
    ));
    let principal_outcome = derive_output_form_for_input(build_derive_output_form_params(
        &hedged_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(bad_principal_grant_form),
        },
    ));
    let namespace_outcome = derive_output_form_for_input(build_derive_output_form_params(
        &hedged_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(bad_namespace_grant_form),
        },
    ));

    // Assert
    assert_eq!(
        root_outcome,
        Err(
            HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
                input_form: non_plaintext_root_form,
            }
        )
    );
    assert_eq!(
        principal_outcome,
        Err(
            HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
                input_form: bad_principal_grant_form,
            }
        )
    );
    assert_eq!(
        namespace_outcome,
        Err(
            HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
                input_form: bad_namespace_grant_form,
            }
        )
    );
} // derive_output_form_for_input_refuses_unadmitted_input_forms

/// Covers: SI-13, SI-20, BRANCH-DERIVE-OUTPUT-CUSTODY-CLASS-MISMATCH
/// Contract: derive_output_form_for_input refuses EvaluateIndependenceHealth forms whose secret_custody_class disagrees with Settings::health_probe_secret_custody_class.
/// Arrange: DefaultHedged Settings with MemoryOnly health-probe input form and CacheOnly Settings with CustodyProtected health-probe input form.
/// Act: invoke derive_output_form_for_input on both custody-mismatched parameter sets.
/// Assert: both return Err(HealthProbeCustodyClassMismatch) carrying exact expected_custody_class and actual_custody_class.
#[test]
fn derive_output_form_for_input_refuses_health_probe_custody_class_mismatch() {
    // Arrange
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let hedged_wrong_custody = build_derive_output_form_params(
        &hedged_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                secret_custody_class: SecretCustodyClass::MemoryOnly,
            }),
        },
    );
    let cache_wrong_custody = build_derive_output_form_params(
        &cache_only_settings,
        DeriveOutputFormParamsOverrides {
            input_form: Some(ResolutionStageInputForm::EvaluateIndependenceHealth {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                secret_custody_class: SecretCustodyClass::CustodyProtected,
            }),
        },
    );

    // Act
    let hedged_outcome = derive_output_form_for_input(hedged_wrong_custody);
    let cache_outcome = derive_output_form_for_input(cache_wrong_custody);

    // Assert
    assert_eq!(
        hedged_outcome,
        Err(
            HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
                expected_custody_class: SecretCustodyClass::CustodyProtected,
                actual_custody_class: SecretCustodyClass::MemoryOnly,
            }
        )
    );
    assert_eq!(
        cache_outcome,
        Err(
            HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
                expected_custody_class: SecretCustodyClass::MemoryOnly,
                actual_custody_class: SecretCustodyClass::CustodyProtected,
            }
        )
    );
} // derive_output_form_for_input_refuses_health_probe_custody_class_mismatch

/// Covers: IC-05, PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-DERIVE-OUTPUT-FORM-ADMITTED
/// Contract: derive_output_form_for_input exhaustively projects every canonical accepted input form matching its mode and custody class onto the exact canonical emitted output form set of size 90.
/// Arrange: canonical declaration from hedged_resolution_member_declaration(), DefaultHedged Settings, and CacheOnly Settings.
/// Act: derive output forms across all 134 canonical accepted input forms using the mode-matching Settings.
/// Assert: zero unexpected refusals occur, every custody-aligned canonical input form succeeds (130 admitted, 4 health-probe custody mismatches), and the set of derived output forms equals declaration.emitted_output_forms() (exact cardinality 90) including both EvaluatedIndependenceHealth modes.
#[test]
fn derive_output_form_for_input_covers_all_canonical_input_and_output_forms() {
    // Arrange
    let declaration = hedged_resolution_member_declaration();
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let mut derived_outputs = BTreeSet::new();
    let mut admitted_count: usize = 0;
    let mut custody_mismatch_count: usize = 0;
    let mut unexpected_refusal_count: usize = 0;

    // Act
    for &input_form in declaration.accepted_input_forms() {
        let settings = match input_form.required_operating_mode() {
            ResolutionOperatingMode::DefaultHedged => &hedged_settings,
            ResolutionOperatingMode::CacheOnly => &cache_only_settings,
        };
        let params = build_derive_output_form_params(
            settings,
            DeriveOutputFormParamsOverrides {
                input_form: Some(input_form),
            },
        );
        match derive_output_form_for_input(params) {
            Ok(output_form) => {
                admitted_count = admitted_count.saturating_add(1);
                derived_outputs.insert(output_form);
            }
            Err(HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch { .. }) => {
                custody_mismatch_count = custody_mismatch_count.saturating_add(1);
            }
            Err(
                HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember
                | HedgedResolutionDeclarationError::InputFormModeMismatch { .. }
                | HedgedResolutionDeclarationError::InputFormNotAdmittedByMember { .. }
                | HedgedResolutionDeclarationError::DeclarationPolicy(_),
            ) => {
                unexpected_refusal_count = unexpected_refusal_count.saturating_add(1);
            }
        }
    }

    // Assert
    assert_eq!(unexpected_refusal_count, 0_usize);
    assert_eq!(admitted_count, 130_usize);
    assert_eq!(custody_mismatch_count, 4_usize);
    assert_eq!(
        admitted_count.saturating_add(custody_mismatch_count),
        HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT
    );
    assert_eq!(
        derived_outputs.len(),
        HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT
    );
    assert_eq!(&derived_outputs, declaration.emitted_output_forms());
    assert!(
        derived_outputs.contains(&ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode: ResolutionOperatingMode::DefaultHedged,
            active_probe_verified: true,
        })
    );
    assert!(
        derived_outputs.contains(&ResolutionStageOutputForm::EvaluatedIndependenceHealth {
            operating_mode: ResolutionOperatingMode::CacheOnly,
            active_probe_verified: true,
        })
    );
} // derive_output_form_for_input_covers_all_canonical_input_and_output_forms
