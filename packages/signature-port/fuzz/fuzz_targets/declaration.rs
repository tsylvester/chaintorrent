//! Coverage-guided `libfuzzer-sys` fuzz target for `signature_port::declaration` untrusted boundary admissions and receipt decoders (`CR-03@v2`, `LC08`, `S40`, `X33`).

#![no_main]

mod declaration_support;

use std::collections::BTreeSet;
use std::sync::Once;

use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseCommitParams};
use declaration_support::exercise_seeded_receipt_decoders;
use libfuzzer_sys::fuzz_target;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    IntentNonce, IntentNonceConstructorParams, VoucherNonce, VoucherNonceConstructorParams,
    signature_byte_bounds_for_scheme,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use signature_port::declaration::{
    CompositeComponentKeyCommitments, DeclaredComponentExclusions,
    DeclaredComponentExclusionsConstructorParams, DigitalSignatureConstructorParams,
    DigitalSignatureFormDescriptor, DigitalSignatureProduct, DigitalSignatureReceiptParams,
    DigitalSignatureView, MAX_DECLARED_COMPONENT_EXCLUSIONS, MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES,
    MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, NonEmptyDomainContextBounds,
    NonEmptyDomainContextBoundsConstructorParams, SignatureByteWidthBounds,
    SignatureByteWidthBoundsConstructorParams, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureDeclarationConformanceCheck, SignatureDeclarationConformanceDepsOverrides,
    SignatureDeclarationConformanceParamsOverrides,
    SignatureDeclarationConformancePayloadOverrides, SignatureDeclarationDomain,
    SignatureDeclarationError, SignatureDeclarationFuzzRegressionCaseOverrides,
    SignatureDeclarationProductSample, SignatureDeclarationRegressionCase, SignatureEffectProfile,
    SignatureEncodingVersion, SignatureIdentifier, SignatureInheritedProperty, SignatureInputSlot,
    SignatureKeyUsageIsolation, SignatureLayerRole, SignatureMemberDeclaration,
    SignatureMemberDeclarationParams, SignatureMessageConstructorParams,
    SignatureMessageFormDescriptor, SignatureMessageProduct, SignatureMessageReceiptParams,
    SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureReplayBindingKind, SignatureSlotRelation, SignatureStagePlanParams,
    SignatureStagePlanParamsInput, SignatureVerificationConstructorParams,
    SignatureVerificationFormDescriptor, SignatureVerificationProduct,
    SignatureVerificationReceiptParams, SignatureVerificationView, SigningKeyConstructorParams,
    SigningKeyFormDescriptor, SigningKeyProduct, SigningKeyReceiptParams, SigningKeyView,
    SingleUseSigningMaterial, VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor,
    VerifyingKeyProduct, VerifyingKeyReceiptParams, VerifyingKeyView,
    build_signature_declaration_conformance_deps, build_signature_declaration_conformance_params,
    build_signature_declaration_conformance_payload,
    build_signature_declaration_fuzz_regression_case, run_signature_declaration_form_conformance,
};

static REGRESSION_FIXTURES_CHECK: Once = Once::new();

fn verify_persisted_regressions_once() {
    REGRESSION_FIXTURES_CHECK.call_once(|| {
        let deps = build_signature_declaration_conformance_deps(
            SignatureDeclarationConformanceDepsOverrides,
        );
        let params = build_signature_declaration_conformance_params(
            SignatureDeclarationConformanceParamsOverrides {
                proptest_cases: Some(0),
                seed: None,
            },
        );
        let payload = build_signature_declaration_conformance_payload(
            SignatureDeclarationConformancePayloadOverrides::default(),
        );
        assert!(run_signature_declaration_form_conformance(&deps, params, payload).is_ok());

        let fuzz_fixture = build_signature_declaration_fuzz_regression_case(
            SignatureDeclarationFuzzRegressionCaseOverrides::default(),
        );
        if let Some(&first_byte) = fuzz_fixture.raw_input.first() {
            assert!(SignatureEncodingVersion::try_from_wire_code(first_byte).is_err());
        }
    });
}

fn derive_seed_32(data: &[u8]) -> [u8; 32] {
    let mut seed = [0xC3_u8; 32];
    for (idx, &byte) in data.iter().enumerate() {
        let slot = idx.checked_rem(32).unwrap_or(0);
        seed[slot] ^= byte.rotate_left(u32::try_from(slot).unwrap_or(0));
    }
    seed
}

fn select_from_slice<T: Copy>(all: &[T], selector: u8, fallback: T) -> T {
    let idx = usize::from(selector).checked_rem(all.len()).unwrap_or(0);
    all.get(idx).copied().unwrap_or(fallback)
}

fn read_fixed_array<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut out = [0_u8; N];
    if let Some(slice) = data.get(offset..) {
        let copy_len = slice.len().min(N);
        out[..copy_len].copy_from_slice(&slice[..copy_len]);
    }
    out
}

fn read_u64_be(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(read_fixed_array::<8>(data, offset))
}

fn read_padded_vec(data: &[u8], len: usize, fill: u8) -> Vec<u8> {
    let mut out = vec![fill; len];
    let copy_len = data.len().min(len);
    out[..copy_len].copy_from_slice(&data[..copy_len]);
    out
}

#[derive(Clone, Copy)]
struct SelectedForms {
    sk: SigningKeyFormDescriptor,
    vk: VerifyingKeyFormDescriptor,
    msg: SignatureMessageFormDescriptor,
    sig: DigitalSignatureFormDescriptor,
    ver: SignatureVerificationFormDescriptor,
}

fn select_forms(s0: u8, s1: u8, s2: u8, s3: u8) -> SelectedForms {
    SelectedForms {
        sk: select_from_slice(
            &SigningKeyFormDescriptor::ALL,
            s0,
            SigningKeyFormDescriptor::MlDsa87IdentitySeed,
        ),
        vk: select_from_slice(
            &VerifyingKeyFormDescriptor::ALL,
            s1,
            VerifyingKeyFormDescriptor::MlDsa87,
        ),
        msg: select_from_slice(
            &SignatureMessageFormDescriptor::ALL,
            s2,
            SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
        ),
        sig: select_from_slice(
            &DigitalSignatureFormDescriptor::ALL,
            s3,
            DigitalSignatureFormDescriptor::MlDsa87,
        ),
        ver: select_from_slice(
            &SignatureVerificationFormDescriptor::ALL,
            s0,
            SignatureVerificationFormDescriptor::MlDsa87,
        ),
    }
}

fn assert_round_trip<P, V: std::fmt::Debug + PartialEq>(
    built: Result<P, SignatureDeclarationError>,
    expected: V,
    decode: impl FnOnce(&P) -> Result<V, SignatureDeclarationError>,
) {
    if let Ok(product) = built {
        assert_eq!(decode(&product), Ok(expected));
    }
}

fn decode_fuzz_replay(selector: u8, raw_num: u64) -> Option<SignatureReplayBinding> {
    match selector.checked_rem(4).unwrap_or(0) {
        0 => Some(SignatureReplayBinding::LayerScopedNoCounter),
        1 => IntentNonce::try_new(IntentNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
            counter: raw_num,
        })
        .ok()
        .map(SignatureReplayBinding::ExplicitIntentCounter),
        2 => VoucherNonce::try_new(VoucherNonceConstructorParams {
            replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            nonce: raw_num,
        })
        .ok()
        .map(SignatureReplayBinding::ExplicitVoucherIdentifier),
        _ => Some(SignatureReplayBinding::ExplicitRotationCounter(raw_num)),
    }
}

macro_rules! check_closed_u8_wire_codes {
    ($b:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_wire_code($b) {
                assert_eq!(v.wire_code(), $b);
            }
        )*
    };
}

macro_rules! check_closed_names {
    ($t:expr, [ $($ty:ident),* $(,)? ]) => {
        $(
            if let Ok(v) = $ty::try_from_name($t) {
                assert_eq!(v.name(), $t);
            }
        )*
    };
}

macro_rules! for_all_closed_declaration_types {
    ($mac:ident, $arg:expr) => {
        $mac!(
            $arg,
            [
                SignatureDeclarationDomain,
                SignatureEncodingVersion,
                SignatureIdentifier,
                SignatureCollaboratorSet,
                SignatureKeyUsageIsolation,
                SignatureOperationKind,
                SignatureInputSlot,
                SignatureLayerRole,
                SignatureContextPolicy,
                SignatureReplayBindingKind,
                SignatureEffectProfile,
                SignatureSlotRelation,
                SignatureInheritedProperty,
                SigningKeyFormDescriptor,
                VerifyingKeyFormDescriptor,
                SignatureMessageFormDescriptor,
                DigitalSignatureFormDescriptor,
                SignatureVerificationFormDescriptor,
            ]
        );
    };
}

fn exercise_identifiers_plan_and_member_declarations(data: &[u8]) {
    for &b in data.iter().take(20) {
        for_all_closed_declaration_types!(check_closed_u8_wire_codes, b);
    }
    if let Ok(t) = std::str::from_utf8(data) {
        for_all_closed_declaration_types!(check_closed_names, t);
    }

    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let s3 = data.get(3).copied().unwrap_or(0);

    let min_b = usize::from(s0);
    let max_b = usize::from(s1);
    let wide_max_b = usize::from(u16::from_be_bytes([data.get(4).copied().unwrap_or(0), s1]));
    if let Ok(non_empty_bounds) =
        NonEmptyDomainContextBounds::try_new(NonEmptyDomainContextBoundsConstructorParams {
            min_bytes: min_b,
            max_bytes: wide_max_b,
        })
    {
        assert!(non_empty_bounds.min_bytes() >= MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES);
        assert!(non_empty_bounds.min_bytes() <= non_empty_bounds.max_bytes());
        assert!(non_empty_bounds.max_bytes() <= MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES);
        assert_eq!(non_empty_bounds.min_bytes(), min_b);
        assert_eq!(non_empty_bounds.max_bytes(), wide_max_b);
        let projected = non_empty_bounds.into_byte_width_bounds();
        assert_eq!(projected.min_bytes(), min_b);
        assert_eq!(projected.max_bytes(), wide_max_b);
    }

    let max_fuzz_exclusions = MAX_DECLARED_COMPONENT_EXCLUSIONS.saturating_add(2);
    let target_exclusions = usize::from(data.get(5).copied().unwrap_or(0))
        .checked_rem(max_fuzz_exclusions.saturating_add(1))
        .unwrap_or(0);
    let mut fuzz_commitments = BTreeSet::new();
    for idx in 0..target_exclusions {
        let mut entry = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(data, 6);
        if (idx > 0 || (s3 & 2) == 0)
            && let Some(first) = entry.first_mut()
        {
            *first = u8::try_from(idx.saturating_add(1)).unwrap_or(1);
        }
        fuzz_commitments.insert(entry);
    }
    if let Ok(declared_exclusions) =
        DeclaredComponentExclusions::try_new(DeclaredComponentExclusionsConstructorParams {
            commitments: fuzz_commitments,
        })
    {
        assert!(declared_exclusions.commitments().len() <= MAX_DECLARED_COMPONENT_EXCLUSIONS);
        assert!(
            !declared_exclusions
                .commitments()
                .contains(&[0_u8; BYTES64_IDENTIFIER_BYTES])
        );
        let owned_commitments = declared_exclusions.into_commitments();
        assert!(owned_commitments.len() <= MAX_DECLARED_COMPONENT_EXCLUSIONS);
        assert!(!owned_commitments.contains(&[0_u8; BYTES64_IDENTIFIER_BYTES]));
    }

    if let Ok(bounds) =
        SignatureByteWidthBounds::try_new(SignatureByteWidthBoundsConstructorParams {
            min_bytes: min_b,
            max_bytes: max_b,
        })
    {
        assert!(bounds.min_bytes() <= bounds.max_bytes());
        let _ = bounds.contains(usize::from(s2));

        let operation = select_from_slice(
            &SignatureOperationKind::ALL,
            s0,
            SignatureOperationKind::Sign,
        );
        let layer_role = select_from_slice(
            &SignatureLayerRole::ALL,
            s1,
            SignatureLayerRole::HandshakeAndContent,
        );
        let context_policy = select_from_slice(
            &SignatureContextPolicy::ALL,
            s2,
            SignatureContextPolicy::RequiredNonEmpty,
        );
        let required_replay_mode = match s3.checked_rem(4).unwrap_or(0) {
            0 => None,
            1 => Some(ReplayKeyingModeIdentifier::IntentCounter),
            2 => Some(ReplayKeyingModeIdentifier::VoucherIdentifier),
            _ => Some(ReplayKeyingModeIdentifier::RotationCounter),
        };
        let mut exclusions = BTreeSet::new();
        if (s3 & 1) == 1 {
            exclusions.insert(read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(data, 4));
        }
        if let Ok(plan_params) = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
            operation,
            layer_role,
            context_policy,
            declared_context_bounds: bounds,
            required_replay_mode,
            disallowed_component_commitments: exclusions,
        }) {
            assert_eq!(plan_params.operation(), operation);
            assert_eq!(plan_params.layer_role(), layer_role);
            assert_eq!(plan_params.context_policy(), context_policy);
        }
    }

    let member_identifier =
        select_from_slice(&SignatureIdentifier::ALL, s0, SignatureIdentifier::MlDsa87);
    let scheme_id = select_from_slice(&SignatureSchemeId::ALL, s1, SignatureSchemeId::MlDsa87);
    let collaborator_set = select_from_slice(
        &SignatureCollaboratorSet::ALL,
        s2,
        SignatureCollaboratorSet::RandomSource,
    );
    let key_usage_isolation = select_from_slice(
        &SignatureKeyUsageIsolation::ALL,
        s3,
        SignatureKeyUsageIsolation::SingleSchemeIsolated,
    );
    let forms = select_forms(s0, s1, s2, s3);
    if let Ok(decl) = SignatureMemberDeclaration::try_new(SignatureMemberDeclarationParams {
        member_identifier,
        scheme_id,
        collaborator_set,
        key_usage_isolation,
        has_pq_rotation_and_migration_authority: (s2 & 1) == 1,
        exposes_address_derivation: (s2 & 2) == 2,
        exposes_public_key_recovery: (s2 & 4) == 4,
        effect_profile: SignatureEffectProfile::PureInProcessTransform,
        accepted_signing_key_forms: BTreeSet::from([forms.sk]),
        accepted_verifying_key_forms: BTreeSet::from([forms.vk]),
        accepted_message_forms: BTreeSet::from([forms.msg]),
        accepted_signature_forms: BTreeSet::from([forms.sig]),
        emitted_signature_form: forms.sig,
        emitted_verification_form: forms.ver,
    }) {
        assert_eq!(decl.member_identifier(), member_identifier);
        assert_eq!(decl.scheme_id(), scheme_id);
        assert!(!decl.exposes_address_derivation());
        assert!(!decl.exposes_public_key_recovery());
    }
}

fn exercise_direct_product_intakes(data: &[u8]) {
    let s0 = data.first().copied().unwrap_or(0);
    let s1 = data.get(1).copied().unwrap_or(0);
    let s2 = data.get(2).copied().unwrap_or(0);
    let payload = data.get(3..).unwrap_or(data);
    let forms = select_forms(s0, s1, s2, s0);
    let sk_form = forms.sk;
    let vk_form = forms.vk;
    let msg_form = forms.msg;
    let sig_form = forms.sig;
    let ver_form = select_from_slice(
        &SignatureVerificationFormDescriptor::ALL,
        s1,
        SignatureVerificationFormDescriptor::MlDsa87,
    );

    let deps =
        build_signature_declaration_conformance_deps(SignatureDeclarationConformanceDepsOverrides);
    let zero_params = build_signature_declaration_conformance_params(
        SignatureDeclarationConformanceParamsOverrides {
            proptest_cases: Some(0),
            seed: None,
        },
    );
    let raw_su_case = SignatureDeclarationRegressionCase {
        check: SignatureDeclarationConformanceCheck::MalformedRejected,
        sample: SignatureDeclarationProductSample::SingleUseSigningMaterial {
            form_descriptor: sk_form,
            single_use_form_descriptor: sk_form.single_use_form_descriptor(),
            encoding: payload.to_vec(),
        },
    };
    let _ = run_signature_declaration_form_conformance(
        &deps,
        zero_params,
        build_signature_declaration_conformance_payload(
            SignatureDeclarationConformancePayloadOverrides {
                regression_cases: Some(vec![raw_su_case]),
            },
        ),
    );

    let outer_comm = read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 0);
    let components = if (s2 & 1) == 1 {
        Some(CompositeComponentKeyCommitments {
            mldsa_component_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 8),
            p384_component_commitment: read_fixed_array::<BYTES64_IDENTIFIER_BYTES>(payload, 16),
        })
    } else {
        None
    };

    if let Ok(raw_secret) = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: sk_form.raw_key_secret_form_descriptor(),
        secret_bytes: read_padded_vec(payload, sk_form.key_byte_length(), s1),
    }) {
        let sk_view = SigningKeyView {
            scheme_id: sk_form.scheme_id(),
            usage_isolation: sk_form.usage_isolation(),
            public_key_commitment: outer_comm,
            composite_component_commitments: components,
            signing_key_material: raw_secret,
        };
        assert_round_trip(
            SigningKeyProduct::try_new(SigningKeyConstructorParams {
                form_descriptor: sk_form,
                view: sk_view.clone(),
            }),
            sk_view.clone(),
            |p| {
                p.decode_receipt(SigningKeyReceiptParams {
                    accepted_form: sk_form,
                })
            },
        );
        if let Ok(su_material) = SingleUseSigningMaterial::try_new(SigningKeyConstructorParams {
            form_descriptor: sk_form,
            view: sk_view.clone(),
        }) {
            assert_eq!(
                su_material.decode_receipt(SigningKeyReceiptParams {
                    accepted_form: sk_form,
                }),
                Ok(sk_view)
            );
            if let Err(refused) = su_material.commit(SingleUseCommitParams {
                mode: SingleUseCommitMode::HolderAssistedGrantEmission,
            }) {
                assert!(
                    refused
                        .into_unconsumed()
                        .commit(SingleUseCommitParams {
                            mode: SingleUseCommitMode::DurableStoreCustody,
                        })
                        .is_ok()
                );
            }
        }
    }

    let vk_view = VerifyingKeyView {
        scheme_id: vk_form.scheme_id(),
        usage_isolation: vk_form.usage_isolation(),
        key_commitment: outer_comm,
        composite_component_commitments: components,
        public_key_bytes: read_padded_vec(
            payload,
            vk_form.public_key_byte_bounds().min_bytes(),
            s0,
        ),
    };
    assert_round_trip(
        VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
            form_descriptor: vk_form,
            view: vk_view.clone(),
        }),
        vk_view,
        |p| {
            p.decode_receipt(VerifyingKeyReceiptParams {
                accepted_form: vk_form,
            })
        },
    );

    let Some(replay_binding) = decode_fuzz_replay(s1, read_u64_be(payload, 0)) else {
        return;
    };
    let ctx_slice = payload
        .get(..usize::from(s0).min(payload.len()))
        .unwrap_or(&[]);
    let msg_view = SignatureMessageView {
        layer_role: msg_form.layer_role(),
        context_policy: msg_form.context_policy(),
        domain_context: ctx_slice.to_vec(),
        replay_binding,
        message_bytes: payload.to_vec(),
    };
    assert_round_trip(
        SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
            form_descriptor: msg_form,
            view: msg_view.clone(),
        }),
        msg_view,
        |p| {
            p.decode_receipt(SignatureMessageReceiptParams {
                accepted_form: msg_form,
            })
        },
    );

    let sig_min = signature_byte_bounds_for_scheme(sig_form.scheme_id()).min_bytes;
    let sig_view = DigitalSignatureView {
        scheme_id: sig_form.scheme_id(),
        usage_isolation: sig_form.usage_isolation(),
        layer_role: msg_form.layer_role(),
        context_policy: msg_form.context_policy(),
        signer_key_commitment: outer_comm,
        signature_bytes: read_padded_vec(payload, sig_min, s2),
    };
    assert_round_trip(
        DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
            form_descriptor: sig_form,
            view: sig_view.clone(),
        }),
        sig_view,
        |p| {
            p.decode_receipt(DigitalSignatureReceiptParams {
                accepted_form: sig_form,
            })
        },
    );

    let ver_view = SignatureVerificationView {
        scheme_id: ver_form.scheme_id(),
        layer_role: msg_form.layer_role(),
        context_policy: msg_form.context_policy(),
        verified_key_commitment: outer_comm,
        replay_binding,
    };
    if let Ok(ver_product) =
        SignatureVerificationProduct::try_new(SignatureVerificationConstructorParams {
            form_descriptor: ver_form,
            view: ver_view,
        })
    {
        assert_eq!(
            ver_product.decode_receipt(SignatureVerificationReceiptParams {
                accepted_form: ver_form,
            }),
            Ok(ver_view)
        );
    }
}

fuzz_target!(|data: &[u8]| {
    verify_persisted_regressions_once();
    let seed = derive_seed_32(data);
    exercise_identifiers_plan_and_member_declarations(data);
    exercise_direct_product_intakes(data);
    exercise_seeded_receipt_decoders(data, &seed);
});
