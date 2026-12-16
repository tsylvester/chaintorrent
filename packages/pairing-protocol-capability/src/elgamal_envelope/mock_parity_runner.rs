//! Reusable four-slot `test-support` cross-library byte-parity runner [`run_cross_library_elgamal_envelope_parity`] for [`super`].

#![allow(clippy::expect_used)]

use hash_to_scalar_capability::scalar_hash_trait::IHashToScalarCapability;
use pairing_capability::pairing_trait::IPairingCapability;

use super::interface::{
    EVM_PRINCIPAL_BYTE_LENGTH, ElGamalPopContext, ElGamalPopContextConstructorParams,
    ElGamalPopPrincipalBytes, ElGamalSecretSlot, SecretScalarMaterialInput,
};
use super::interface_capability::{
    DeriveRecipientKeypairParams, DeriveRecipientKeypairPayload, IElGamalEnvelopeCapability,
    ProveSchnorrPopParams, ProveSchnorrPopPayload, SuiteDeclarationParams, SuiteDeclarationPayload,
    UnwrapEnvelopeMaterialParams, UnwrapEnvelopeMaterialPayload, VerifySchnorrPopParams,
    VerifySchnorrPopPayload, WrapCredentialMaterialParams, WrapCredentialMaterialPayload,
};
use super::interface_error::{
    CrossLibraryElGamalEnvelopeParityDeps, CrossLibraryElGamalEnvelopeParityParams,
    CrossLibraryElGamalEnvelopeParityPayload, CrossLibraryElGamalEnvelopeParityReturn,
    CrossLibraryElGamalEnvelopeParitySuccessReturn, ElGamalEnvelopeConformanceCheck,
    ElGamalEnvelopeConformanceError, ElGamalEnvelopeRegressionCase,
};
use super::mock::{default_algebra_for_curve, default_credential_form_for_curve};
use super::mock_conformance_checks::{build_credential_from_seeds, wrap_seed_for_slot};

fn parity_failure(
    detail: impl Into<String>,
    fixture: Option<&ElGamalEnvelopeRegressionCase>,
) -> ElGamalEnvelopeConformanceError {
    ElGamalEnvelopeConformanceError {
        failed_check: ElGamalEnvelopeConformanceCheck::CrossLibraryByteParity,
        detail: detail.into(),
        minimized_regression: fixture.cloned().map(Box::new),
    }
}

/// Compares two independent `(PL, HL)` and `(PR, HR)` capability backends for bit-for-bit byte parity across keygen, Schnorr PoP, and ElGamal wrap/unwrap.
pub fn run_cross_library_elgamal_envelope_parity<
    PL: IPairingCapability,
    HL: IHashToScalarCapability + 'static,
    PR: IPairingCapability,
    HR: IHashToScalarCapability + 'static,
>(
    deps: &CrossLibraryElGamalEnvelopeParityDeps<PL, HL, PR, HR>,
    params: CrossLibraryElGamalEnvelopeParityParams,
    payload: CrossLibraryElGamalEnvelopeParityPayload,
) -> CrossLibraryElGamalEnvelopeParityReturn {
    let left_decl = deps
        .left
        .suite_declaration(SuiteDeclarationParams, SuiteDeclarationPayload);
    let right_decl = deps
        .right
        .suite_declaration(SuiteDeclarationParams, SuiteDeclarationPayload);
    if left_decl != right_decl || left_decl.curve() != params.expected_curve {
        return Err(parity_failure(
            "left and right suite_declaration disagreed or mismatched expected_curve",
            None,
        ));
    }

    let curve = params.expected_curve;
    let envelope_algebra = default_algebra_for_curve(curve);
    let credential_form = default_credential_form_for_curve(curve);
    let mut cases_verified: usize = 0;

    for fixture in &payload.fixtures {
        let x_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarX, fixture.scalar_x_seed);
        let y_sw = wrap_seed_for_slot(ElGamalSecretSlot::RecipientScalarY, fixture.scalar_y_seed);
        let k1_sw = wrap_seed_for_slot(ElGamalSecretSlot::PopNonceK1, fixture.nonce_k1_seed);
        let k2_sw = wrap_seed_for_slot(ElGamalSecretSlot::PopNonceK2, fixture.nonce_k2_seed);
        let rho_sw = wrap_seed_for_slot(ElGamalSecretSlot::WrapCoinRho, fixture.coin_rho_seed);
        let sigma_sw =
            wrap_seed_for_slot(ElGamalSecretSlot::WrapCoinSigma, fixture.coin_sigma_seed);

        let left_kp = deps
            .left
            .derive_recipient_keypair(
                DeriveRecipientKeypairParams { envelope_algebra },
                DeriveRecipientKeypairPayload {
                    scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
                    scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_sw),
                },
            )
            .map_err(|err| parity_failure(format!("left keygen failed: {err}"), Some(fixture)))?;
        let right_kp = deps
            .right
            .derive_recipient_keypair(
                DeriveRecipientKeypairParams { envelope_algebra },
                DeriveRecipientKeypairPayload {
                    scalar_x_seed: SecretScalarMaterialInput::CanonicalSecret(&x_sw),
                    scalar_y_seed: SecretScalarMaterialInput::CanonicalSecret(&y_sw),
                },
            )
            .map_err(|err| parity_failure(format!("right keygen failed: {err}"), Some(fixture)))?;

        if left_kp.public_key.pk1_g1_evm_bytes != right_kp.public_key.pk1_g1_evm_bytes
            || left_kp.public_key.pk2_g2_evm_bytes != right_kp.public_key.pk2_g2_evm_bytes
            || left_kp.secret_key.scalar_x_secret.expose_secret_bytes()
                != right_kp.secret_key.scalar_x_secret.expose_secret_bytes()
            || left_kp.secret_key.scalar_y_secret.expose_secret_bytes()
                != right_kp.secret_key.scalar_y_secret.expose_secret_bytes()
        {
            return Err(parity_failure(
                "public-key or secret-key encodings diverged between left and right backends",
                Some(fixture),
            ));
        }

        let pop_context = ElGamalPopContext::try_new(ElGamalPopContextConstructorParams {
            envelope_algebra,
            suite_id_bytes: fixture.suite_id_bytes,
            recipient_principal: ElGamalPopPrincipalBytes::Evm20(
                [0x33_u8; EVM_PRINCIPAL_BYTE_LENGTH],
            ),
            signer_scheme_id: 1_u16,
            signer_key_commitment_bytes: [0x44_u8; 64],
            public_key_digest: fixture.public_key_digest,
        })
        .map_err(|err| parity_failure(format!("PoP context failed: {err}"), Some(fixture)))?;

        let left_pop = deps
            .left
            .prove_schnorr_pop(
                ProveSchnorrPopParams { envelope_algebra },
                ProveSchnorrPopPayload {
                    public_key: &left_kp.public_key,
                    secret_key: &left_kp.secret_key,
                    pop_context: &pop_context,
                    nonce_k1_seed: SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
                    nonce_k2_seed: SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
                },
            )
            .map_err(|err| {
                parity_failure(format!("left PoP prove failed: {err}"), Some(fixture))
            })?;
        let right_pop = deps
            .right
            .prove_schnorr_pop(
                ProveSchnorrPopParams { envelope_algebra },
                ProveSchnorrPopPayload {
                    public_key: &right_kp.public_key,
                    secret_key: &right_kp.secret_key,
                    pop_context: &pop_context,
                    nonce_k1_seed: SecretScalarMaterialInput::CanonicalSecret(&k1_sw),
                    nonce_k2_seed: SecretScalarMaterialInput::CanonicalSecret(&k2_sw),
                },
            )
            .map_err(|err| {
                parity_failure(format!("right PoP prove failed: {err}"), Some(fixture))
            })?;

        if left_pop.commitment_r1_g1_evm_bytes != right_pop.commitment_r1_g1_evm_bytes
            || left_pop.response_s1_be_bytes != right_pop.response_s1_be_bytes
            || left_pop.commitment_r2_g2_evm_bytes != right_pop.commitment_r2_g2_evm_bytes
            || left_pop.response_s2_be_bytes != right_pop.response_s2_be_bytes
        {
            return Err(parity_failure(
                "Schnorr PoP (R1, s1, R2, s2) bytes diverged between left and right backends",
                Some(fixture),
            ));
        }

        let left_ver = deps
            .left
            .verify_schnorr_pop(
                VerifySchnorrPopParams { envelope_algebra },
                VerifySchnorrPopPayload {
                    public_key: &left_kp.public_key,
                    pop_context: &pop_context,
                    pop_proof: &left_pop,
                },
            )
            .map_err(|err| {
                parity_failure(format!("left PoP verify failed: {err}"), Some(fixture))
            })?;
        let right_ver = deps
            .right
            .verify_schnorr_pop(
                VerifySchnorrPopParams { envelope_algebra },
                VerifySchnorrPopPayload {
                    public_key: &right_kp.public_key,
                    pop_context: &pop_context,
                    pop_proof: &right_pop,
                },
            )
            .map_err(|err| {
                parity_failure(format!("right PoP verify failed: {err}"), Some(fixture))
            })?;
        if left_ver != right_ver {
            return Err(parity_failure(
                "Schnorr PoP verification challenge bytes diverged between left and right backends",
                Some(fixture),
            ));
        }

        let left_cred = build_credential_from_seeds(
            deps.left.pairing(),
            curve,
            credential_form,
            fixture.credential_a_seed,
            fixture.credential_b_seed,
        )
        .map_err(|err| parity_failure(format!("left cred build failed: {err}"), Some(fixture)))?;
        let right_cred = build_credential_from_seeds(
            deps.right.pairing(),
            curve,
            credential_form,
            fixture.credential_a_seed,
            fixture.credential_b_seed,
        )
        .map_err(|err| parity_failure(format!("right cred build failed: {err}"), Some(fixture)))?;

        let left_wrap = deps
            .left
            .wrap_credential_material(
                WrapCredentialMaterialParams {
                    envelope_algebra,
                    credential_form,
                },
                WrapCredentialMaterialPayload {
                    recipient_public_key: &left_kp.public_key,
                    credential: &left_cred,
                    coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                    coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&sigma_sw),
                },
            )
            .map_err(|err| parity_failure(format!("left wrap failed: {err}"), Some(fixture)))?;
        let right_wrap = deps
            .right
            .wrap_credential_material(
                WrapCredentialMaterialParams {
                    envelope_algebra,
                    credential_form,
                },
                WrapCredentialMaterialPayload {
                    recipient_public_key: &right_kp.public_key,
                    credential: &right_cred,
                    coin_rho_seed: SecretScalarMaterialInput::CanonicalSecret(&rho_sw),
                    coin_sigma_seed: SecretScalarMaterialInput::CanonicalSecret(&sigma_sw),
                },
            )
            .map_err(|err| parity_failure(format!("right wrap failed: {err}"), Some(fixture)))?;

        if left_wrap.ciphertext.c1_g1_evm_bytes != right_wrap.ciphertext.c1_g1_evm_bytes
            || left_wrap.ciphertext.c2_g1_evm_bytes != right_wrap.ciphertext.c2_g1_evm_bytes
            || left_wrap.ciphertext.d1_g2_evm_bytes != right_wrap.ciphertext.d1_g2_evm_bytes
            || left_wrap.ciphertext.d2_g2_evm_bytes != right_wrap.ciphertext.d2_g2_evm_bytes
            || left_wrap.wrap_coins.coin_rho_secret.expose_secret_bytes()
                != right_wrap.wrap_coins.coin_rho_secret.expose_secret_bytes()
            || left_wrap.wrap_coins.coin_sigma_secret.expose_secret_bytes()
                != right_wrap
                    .wrap_coins
                    .coin_sigma_secret
                    .expose_secret_bytes()
        {
            return Err(parity_failure(
                "ElGamal ciphertext or wrap-coin bytes diverged between left and right backends",
                Some(fixture),
            ));
        }

        let left_unwrapped = deps
            .left
            .unwrap_envelope_material(
                UnwrapEnvelopeMaterialParams {
                    envelope_algebra,
                    credential_form,
                },
                UnwrapEnvelopeMaterialPayload {
                    recipient_secret_key: &left_kp.secret_key,
                    ciphertext: &left_wrap.ciphertext,
                },
            )
            .map_err(|err| parity_failure(format!("left unwrap failed: {err}"), Some(fixture)))?;
        let right_unwrapped = deps
            .right
            .unwrap_envelope_material(
                UnwrapEnvelopeMaterialParams {
                    envelope_algebra,
                    credential_form,
                },
                UnwrapEnvelopeMaterialPayload {
                    recipient_secret_key: &right_kp.secret_key,
                    ciphertext: &right_wrap.ciphertext,
                },
            )
            .map_err(|err| parity_failure(format!("right unwrap failed: {err}"), Some(fixture)))?;

        if left_unwrapped.point_a_g1_secret.expose_secret_bytes()
            != right_unwrapped.point_a_g1_secret.expose_secret_bytes()
            || left_unwrapped.point_b_g2_secret.expose_secret_bytes()
                != right_unwrapped.point_b_g2_secret.expose_secret_bytes()
        {
            return Err(parity_failure(
                "recovered DecryptedCredential (A, B) bytes diverged between left and right backends",
                Some(fixture),
            ));
        }

        cases_verified = cases_verified
            .checked_add(1)
            .expect("parity case count fits in usize");
    }

    Ok(CrossLibraryElGamalEnvelopeParitySuccessReturn { cases_verified })
}
