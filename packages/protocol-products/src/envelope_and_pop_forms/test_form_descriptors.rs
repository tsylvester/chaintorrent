//! Unit tests for all five `*FormDescriptor` types and all five `*View` types: canonical spellings, `u8` wire codes, boundary admissions/refusals, and algebra/custody/scope projections (`CR-04`, `IW-05`, `LC-08`, `S32`, `XA-01`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::HashSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseScope;

use crate::credential_forms::{CredentialForm, IdentityScope};

use super::{
    EnvelopeAlgebraIdentifier, EnvelopeFormsDomain, EnvelopeFormsError,
    EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProductConstructorParamsOverrides,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProductConstructorParamsOverrides,
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides,
    build_envelope_product_constructor_params,
    build_envelope_public_key_product_constructor_params,
    build_envelope_secret_key_product_constructor_params,
    build_pop_statement_product_constructor_params, build_wrap_coins_product_constructor_params,
};

/// Covers: CR-04, IW-05, LC-08, S32, XA-01, BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS, BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN, BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN
/// Contract: all 34 closed variants across EnvelopePublicKeyFormDescriptor (6), EnvelopeSecretKeyFormDescriptor (6), PopStatementFormDescriptor (6), EnvelopeProductFormDescriptor (8), and WrapCoinsFormDescriptor (8), plus their 5 *View enums, expose distinct canonical spellings and nonzero u8 wire codes, round-trip via try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, refuse unknown spellings and wire codes, and project exact algebra, custody, CredentialForm, IdentityScope, and SingleUseScope metadata.
/// Arrange: ALL variant arrays across all five *FormDescriptor types, all 6 EnvelopeAlgebraIdentifier and 6 CredentialForm values, built *View instances for every variant, and unknown spellings/wire codes for all five domains.
/// Act: evaluate name(), wire_code(), try_from_name(), TryFrom<&str>, try_from_wire_code(), TryFrom<u8>, envelope_algebra(), from_algebra(), secret_material_kind(), custody_class(), from_credential_form(), credential_form(), identity_scope(), from_envelope_form(), envelope_form(), single_use_scope(), and *View projections across every variant, plus unknown inputs.
/// Assert: every descriptor family has distinct spellings with its declared prefix and distinct nonzero wire codes, every TryFrom/try_from_* admission succeeds on valid inputs and returns exact UnknownIdentifierName/UnknownWireCode on invalid inputs, and every descriptor and *View projection agrees across all 34 forms.
#[test]
fn all_five_form_descriptor_and_view_families_round_trip_and_project_exact_metadata() {
    // Arrange
    let pk_forms = EnvelopePublicKeyFormDescriptor::ALL;
    let sk_forms = EnvelopeSecretKeyFormDescriptor::ALL;
    let pop_forms = PopStatementFormDescriptor::ALL;
    let env_forms = EnvelopeProductFormDescriptor::ALL;
    let coin_forms = WrapCoinsFormDescriptor::ALL;

    // Act
    let bad_pk_name = EnvelopePublicKeyFormDescriptor::try_from_name("unknown_pk");
    let bad_pk_code = EnvelopePublicKeyFormDescriptor::try_from_wire_code(0);
    let bad_sk_name = EnvelopeSecretKeyFormDescriptor::try_from("unknown_sk");
    let bad_sk_code = EnvelopeSecretKeyFormDescriptor::try_from(7_u8);
    let bad_pop_name = PopStatementFormDescriptor::try_from_name("unknown_pop");
    let bad_pop_code = PopStatementFormDescriptor::try_from_wire_code(99);
    let bad_env_name = EnvelopeProductFormDescriptor::try_from("unknown_env");
    let bad_env_code = EnvelopeProductFormDescriptor::try_from(0_u8);
    let bad_coin_name = WrapCoinsFormDescriptor::try_from_name("unknown_coins");
    let bad_coin_code = WrapCoinsFormDescriptor::try_from_wire_code(9);

    // Assert
    let pk_names: HashSet<_> = pk_forms
        .into_iter()
        .map(EnvelopePublicKeyFormDescriptor::name)
        .collect();
    let pk_codes: HashSet<_> = pk_forms
        .into_iter()
        .map(EnvelopePublicKeyFormDescriptor::wire_code)
        .collect();
    assert_eq!(pk_names.len(), 6);
    assert_eq!(pk_codes.len(), 6);
    for form in pk_forms {
        assert!(form.name().starts_with("envelope_public_key_"));
        assert_ne!(form.wire_code(), 0);
        assert_eq!(
            EnvelopePublicKeyFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopePublicKeyFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopePublicKeyFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            EnvelopePublicKeyFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            EnvelopePublicKeyFormDescriptor::from_algebra(form.envelope_algebra()),
            form
        );
        let built = build_envelope_public_key_product_constructor_params(
            EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        assert_eq!(built.view.form_descriptor(), form);
        assert_eq!(built.view.envelope_algebra(), form.envelope_algebra());
    }

    let sk_names: HashSet<_> = sk_forms
        .into_iter()
        .map(EnvelopeSecretKeyFormDescriptor::name)
        .collect();
    let sk_codes: HashSet<_> = sk_forms
        .into_iter()
        .map(EnvelopeSecretKeyFormDescriptor::wire_code)
        .collect();
    assert_eq!(sk_names.len(), 6);
    assert_eq!(sk_codes.len(), 6);
    for form in sk_forms {
        assert!(form.name().starts_with("envelope_secret_key_"));
        assert_ne!(form.wire_code(), 0);
        assert_eq!(
            EnvelopeSecretKeyFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeSecretKeyFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeSecretKeyFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeSecretKeyFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeSecretKeyFormDescriptor::from_algebra(form.envelope_algebra()),
            form
        );
        if form.envelope_algebra().is_recipient_delivery_algebra() {
            assert_eq!(
                form.secret_material_kind(),
                SecretMaterialKind::RecipientEnvelopeSecret
            );
            assert_eq!(form.custody_class(), SecretCustodyClass::CustodyProtected);
        } else {
            assert_eq!(
                form.secret_material_kind(),
                SecretMaterialKind::EphemeralPairingSecret
            );
            assert_eq!(form.custody_class(), SecretCustodyClass::MemoryOnly);
        }
        let built = build_envelope_secret_key_product_constructor_params(
            EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        assert_eq!(built.view.form_descriptor(), form);
        assert_eq!(built.view.envelope_algebra(), form.envelope_algebra());
    }

    let pop_names: HashSet<_> = pop_forms
        .into_iter()
        .map(PopStatementFormDescriptor::name)
        .collect();
    let pop_codes: HashSet<_> = pop_forms
        .into_iter()
        .map(PopStatementFormDescriptor::wire_code)
        .collect();
    assert_eq!(pop_names.len(), 6);
    assert_eq!(pop_codes.len(), 6);
    for form in pop_forms {
        assert!(form.name().starts_with("pop_statement_"));
        assert_ne!(form.wire_code(), 0);
        assert_eq!(
            PopStatementFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(PopStatementFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            PopStatementFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            PopStatementFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            PopStatementFormDescriptor::from_algebra(form.envelope_algebra()),
            form
        );
        let built = build_pop_statement_product_constructor_params(
            PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        assert_eq!(built.view.form_descriptor(), form);
        assert_eq!(built.view.envelope_algebra(), form.envelope_algebra());
    }

    let env_names: HashSet<_> = env_forms
        .into_iter()
        .map(EnvelopeProductFormDescriptor::name)
        .collect();
    let env_codes: HashSet<_> = env_forms
        .into_iter()
        .map(EnvelopeProductFormDescriptor::wire_code)
        .collect();
    assert_eq!(env_names.len(), 8);
    assert_eq!(env_codes.len(), 8);
    for cf in CredentialForm::ALL {
        let mapped = EnvelopeProductFormDescriptor::from_credential_form(cf);
        assert_eq!(mapped.credential_form(), Some(cf));
        assert_eq!(mapped.identity_scope(), Some(cf.identity_scope()));
        assert_eq!(
            mapped.envelope_algebra(),
            EnvelopeAlgebraIdentifier::for_credential_form(cf)
        );
    }
    for form in env_forms {
        assert!(form.name().starts_with("envelope_"));
        assert_ne!(form.wire_code(), 0);
        assert_eq!(
            EnvelopeProductFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeProductFormDescriptor::try_from(form.name()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeProductFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            EnvelopeProductFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        if form.envelope_algebra().is_pairwise_device_pairing_algebra() {
            assert_eq!(form.credential_form(), None);
            assert_eq!(form.identity_scope(), None);
        }
        let built =
            build_envelope_product_constructor_params(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            });
        assert_eq!(built.view.form_descriptor(), form);
        assert_eq!(built.view.envelope_algebra(), form.envelope_algebra());
        assert_eq!(built.view.credential_form(), form.credential_form());
        assert_eq!(built.view.identity_scope(), form.identity_scope());
    }

    let coin_names: HashSet<_> = coin_forms
        .into_iter()
        .map(WrapCoinsFormDescriptor::name)
        .collect();
    let coin_codes: HashSet<_> = coin_forms
        .into_iter()
        .map(WrapCoinsFormDescriptor::wire_code)
        .collect();
    assert_eq!(coin_names.len(), 8);
    assert_eq!(coin_codes.len(), 8);
    for form in coin_forms {
        assert!(form.name().starts_with("wrap_coins_"));
        assert_ne!(form.wire_code(), 0);
        assert_eq!(
            WrapCoinsFormDescriptor::try_from_name(form.name()),
            Ok(form)
        );
        assert_eq!(WrapCoinsFormDescriptor::try_from(form.name()), Ok(form));
        assert_eq!(
            WrapCoinsFormDescriptor::try_from_wire_code(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            WrapCoinsFormDescriptor::try_from(form.wire_code()),
            Ok(form)
        );
        assert_eq!(
            WrapCoinsFormDescriptor::from_envelope_form(form.envelope_form()),
            form
        );
        assert_eq!(
            form.credential_form(),
            form.envelope_form().credential_form()
        );
        assert_eq!(form.identity_scope(), form.envelope_form().identity_scope());
        match form.identity_scope() {
            Some(IdentityScope::AssetScope) => {
                assert_eq!(form.single_use_scope(), SingleUseScope::AssetScope);
                assert_eq!(
                    form.secret_material_kind(),
                    SecretMaterialKind::ProtocolWitness
                );
            }
            Some(IdentityScope::EntitlementScope) => {
                assert_eq!(form.single_use_scope(), SingleUseScope::EntitlementScope);
                assert_eq!(
                    form.secret_material_kind(),
                    SecretMaterialKind::ProtocolWitness
                );
            }
            None => {
                assert_eq!(form.single_use_scope(), SingleUseScope::Unscoped);
                assert_eq!(
                    form.secret_material_kind(),
                    SecretMaterialKind::EphemeralPairingSecret
                );
            }
        }
        let built = build_wrap_coins_product_constructor_params(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(form),
                view: None,
            },
        );
        assert_eq!(built.view.form_descriptor(), form);
        assert_eq!(built.view.envelope_algebra(), form.envelope_algebra());
        assert_eq!(built.view.credential_form(), form.credential_form());
        assert_eq!(built.view.identity_scope(), form.identity_scope());
    }

    assert_eq!(
        bad_pk_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopePublicKeyForm,
            unrecognized_name: "unknown_pk".to_owned(),
        })
    );
    assert_eq!(
        bad_pk_code,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopePublicKeyForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_sk_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeSecretKeyForm,
            unrecognized_name: "unknown_sk".to_owned(),
        })
    );
    assert_eq!(
        bad_sk_code,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeSecretKeyForm,
            wire_code: 7,
        })
    );
    assert_eq!(
        bad_pop_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::PopStatementForm,
            unrecognized_name: "unknown_pop".to_owned(),
        })
    );
    assert_eq!(
        bad_pop_code,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::PopStatementForm,
            wire_code: 99,
        })
    );
    assert_eq!(
        bad_env_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::EnvelopeProductForm,
            unrecognized_name: "unknown_env".to_owned(),
        })
    );
    assert_eq!(
        bad_env_code,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::EnvelopeProductForm,
            wire_code: 0,
        })
    );
    assert_eq!(
        bad_coin_name,
        Err(EnvelopeFormsError::UnknownIdentifierName {
            domain: EnvelopeFormsDomain::WrapCoinsForm,
            unrecognized_name: "unknown_coins".to_owned(),
        })
    );
    assert_eq!(
        bad_coin_code,
        Err(EnvelopeFormsError::UnknownWireCode {
            domain: EnvelopeFormsDomain::WrapCoinsForm,
            wire_code: 9,
        })
    );
} // all_five_form_descriptor_and_view_families_round_trip_and_project_exact_metadata
