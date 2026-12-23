//! Reusable `test-support` `Option`-override constructor-parameter and real [`Aes256GcmAtRestCipherAdapter`] builders backed by operational [`entropy_port::port_substitute::EntropyPortSubstitute`] and [`clock_port::port_substitute::ClockPortSubstitute`] with zero adapter mock or invalidator (`CR-07`, `IW-05`).

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use clock_port::call::{CallClockDeps, ClockPortMemberTable, WiredClockMember};
use clock_port::declaration::{
    ClockDeclarationOverrides, ClockIdentifier, build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use entropy_port::call::{EntropyCallDeps, EntropyMemberMap};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyIdentifier,
    build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstituteConstructorParamsOverrides, build_entropy_port_substitute,
};

use crate::declaration::{
    AES_256_GCM_MAX_ENTROPY_DRAW_BYTES, AES_256_GCM_MIN_ENTROPY_DRAW_BYTES,
    AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE, AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM,
    Aes256GcmAtRestDeclaration, Aes256GcmAtRestDeclarationOverrides,
    build_aes_256_gcm_at_rest_declaration,
};

use super::cipher_adapter::Aes256GcmAtRestCipherAdapter;
use super::interface::Aes256GcmAtRestCipherAdapterConstructorParams;

/// Optional field overrides for [`build_aes_256_gcm_at_rest_cipher_adapter_constructor_params`] and [`build_aes_256_gcm_at_rest_cipher_adapter`].
#[derive(Debug, Default)]
pub struct Aes256GcmAtRestCipherAdapterConstructorParamsOverrides {
    /// Optional replacement admitted holder-scoped [`Aes256GcmAtRestDeclaration`].
    pub declaration: Option<Aes256GcmAtRestDeclaration>,
    /// Optional replacement inner [`EntropyDeclaration`] (defaults to `EntropyIdentifier::Os` over `[12, 64]` bytes).
    pub entropy_declaration: Option<EntropyDeclaration>,
    /// Optional replacement inner [`EntropyCallDeps`] (defaults to operational `EntropyPortSubstitute` wired under `EntropyIdentifier::Os`).
    pub entropy_call_deps: Option<EntropyCallDeps>,
    /// Optional replacement inner [`CallClockDeps`] (defaults to operational `ClockPortSubstitute` wired under `ClockIdentifier::OsClock` with `MonotonicReadOnly`).
    pub clock_call_deps: Option<CallClockDeps>,
}

/// Builds valid [`Aes256GcmAtRestCipherAdapterConstructorParams`] defaulting inner entropy and clock collaborators to operational stateful [`entropy_port::port_substitute::EntropyPortSubstitute`] and [`clock_port::port_substitute::ClockPortSubstitute`] handles (`CR-07`, `IW-05`).
#[must_use]
pub fn build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(
    overrides: Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
) -> Aes256GcmAtRestCipherAdapterConstructorParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_aes_256_gcm_at_rest_declaration(Aes256GcmAtRestDeclarationOverrides::default())
    });
    let entropy_declaration = overrides.entropy_declaration.unwrap_or_else(|| {
        build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
            identifier: Some(EntropyIdentifier::Os),
            min_draw_byte_length: Some(AES_256_GCM_MIN_ENTROPY_DRAW_BYTES),
            max_draw_byte_length: Some(AES_256_GCM_MAX_ENTROPY_DRAW_BYTES),
            ..EntropyDeclarationConstructorParamsOverrides::default()
        })
    });
    let entropy_call_deps = overrides.entropy_call_deps.unwrap_or_else(|| {
        let substitute =
            build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
                declaration: Some(entropy_declaration),
                handle_scope: None,
                initial_state: None,
            });
        let mut members = EntropyMemberMap::new();
        let _ = members.insert(EntropyIdentifier::Os, Arc::new(substitute));
        EntropyCallDeps { members }
    });
    let clock_call_deps = overrides.clock_call_deps.unwrap_or_else(|| {
        let clock_declaration = build_clock_declaration(ClockDeclarationOverrides {
            identifier: Some(ClockIdentifier::OsClock),
            granted_authority_scope: Some(AES_256_GCM_REQUIRED_CLOCK_AUTHORITY_SCOPE),
            accepted_request_forms: Some(BTreeSet::from([AES_256_GCM_REQUIRED_CLOCK_REQUEST_FORM])),
            can_raise_post_admission_refusal_or_failure: Some(true),
        });
        let substitute =
            build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
                declaration: Some(clock_declaration.clone()),
                ..ClockPortSubstituteConstructorParamsOverrides::default()
            });
        let mut members: ClockPortMemberTable = BTreeMap::new();
        let _ = members.insert(
            ClockIdentifier::OsClock,
            WiredClockMember {
                declaration: clock_declaration,
                port: Box::new(substitute),
            },
        );
        CallClockDeps { members }
    });
    Aes256GcmAtRestCipherAdapterConstructorParams {
        declaration,
        entropy_declaration,
        entropy_call_deps,
        clock_call_deps,
    }
}

/// Builds a real validated [`Aes256GcmAtRestCipherAdapter`] through [`Aes256GcmAtRestCipherAdapter::try_new`] with documented operational substitute defaults (`CR-07`, `IW-05`).
#[must_use]
pub fn build_aes_256_gcm_at_rest_cipher_adapter(
    overrides: Aes256GcmAtRestCipherAdapterConstructorParamsOverrides,
) -> Aes256GcmAtRestCipherAdapter {
    Aes256GcmAtRestCipherAdapter::try_new(
        build_aes_256_gcm_at_rest_cipher_adapter_constructor_params(overrides),
    )
    .expect("built Aes256GcmAtRestCipherAdapterConstructorParams satisfy inner entropy and clock declarations")
}
