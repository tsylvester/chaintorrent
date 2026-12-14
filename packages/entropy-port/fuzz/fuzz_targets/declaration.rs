//! Coverage-guided fuzz target over `entropy_port::declaration` untrusted boundary admissions and receipt decoders, seeded from `entropy_port::declaration`'s persisted regression fixtures and malformed-encoding generators.

#![no_main]

use std::sync::Once;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretWrapper, SecretWrapperConstructorParams,
};
use entropy_port::declaration::{
    DeclarationFuzzSeedCorpus, EncodeEntropyDrawParams, EncodeEntropyRequestParams,
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor,
    EntropyDrawProduct, EntropyHandleScope, EntropyHandleScopeConstructorParams, EntropyIdentifier,
    EntropyRequestFormDescriptor, EntropyRequestProduct, declaration_fuzz_seed_corpus,
    persisted_malformed_entropy_draw_regressions, persisted_malformed_entropy_request_regressions,
    secret_form_descriptor_for_fuzz_selector, wrap_malformed_entropy_draw_product,
    wrap_malformed_entropy_request_product,
};
use libfuzzer_sys::fuzz_target;

static SEED_REPLAY_ONCE: Once = Once::new();

fn exercise_identifier_boundary(raw: &[u8]) {
    if let Ok(text) = std::str::from_utf8(raw) {
        let by_method = EntropyIdentifier::try_from_name(text);
        let by_trait = EntropyIdentifier::try_from(text);
        assert_eq!(by_method, by_trait);
        if let Ok(identifier) = by_method {
            assert_eq!(identifier.name(), text);
        } else {
            assert_ne!(text, "os");
        }
    }
}

fn exercise_request_receipt_decoder(
    accepted_width: usize,
    product_width: usize,
    raw_encoding: &[u8],
) {
    let accepted_form = EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: accepted_width,
    };
    let product_form = EntropyRequestFormDescriptor::FreshDraw {
        draw_byte_length: product_width,
    };
    let candidate = wrap_malformed_entropy_request_product(product_form, raw_encoding.to_vec());
    if let Ok(view) = candidate.decode_receipt(accepted_form) {
        let reencoded = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
            form_descriptor: accepted_form,
            view,
        })
        .expect("admitted request receipt must re-encode cleanly");
        assert_eq!(reencoded, candidate);
    }
}

fn exercise_draw_receipt_decoder(
    accepted_width: usize,
    product_width: usize,
    material_selector: u8,
    raw_bytes: &[u8],
) {
    if !(MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH).contains(&raw_bytes.len()) {
        return;
    }
    let secret_descriptor =
        secret_form_descriptor_for_fuzz_selector(material_selector, raw_bytes.len());
    let Ok(secret_wrapper) = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_descriptor,
        secret_bytes: raw_bytes.to_vec(),
    }) else {
        return;
    };
    let accepted_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: accepted_width,
    };
    let product_form = EntropyDrawFormDescriptor::SecretRandomBytes {
        draw_byte_length: product_width,
    };
    let candidate = wrap_malformed_entropy_draw_product(product_form, secret_wrapper);
    if let Ok(view) = candidate.decode_receipt(accepted_form) {
        let reencoded = EntropyDrawProduct::encode(EncodeEntropyDrawParams {
            form_descriptor: accepted_form,
            view,
        })
        .expect("admitted draw receipt must re-encode cleanly");
        assert_eq!(reencoded, candidate);
    }
}

fn exercise_bounds_and_handle_scope(a: usize, b: usize, c: usize, d: usize) {
    if let (Ok(member_bounds), Ok(holder_bounds)) = (
        EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: a,
            max_draw_byte_length: b,
        }),
        EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
            min_draw_byte_length: c,
            max_draw_byte_length: d,
        }),
    ) {
        let scope_result = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
            member_draw_bounds: member_bounds,
            holder_draw_bounds: holder_bounds,
        });
        assert_eq!(scope_result.is_ok(), member_bounds.encloses(holder_bounds));
    }
}

fn run_fuzz_input(data: &[u8]) {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode & 0x03_u8 {
        0 => exercise_identifier_boundary(rest),
        1 => {
            if let Some((&[a0, a1, p0, p1], raw_encoding)) = rest.split_first_chunk::<4>() {
                let accepted_width = usize::from(u16::from_le_bytes([a0, a1]));
                let product_width = usize::from(u16::from_le_bytes([p0, p1]));
                exercise_request_receipt_decoder(accepted_width, product_width, raw_encoding);
            }
        }
        2 => {
            if let Some((&[a0, a1, p0, p1, selector], raw_bytes)) = rest.split_first_chunk::<5>() {
                let accepted_width = usize::from(u16::from_le_bytes([a0, a1]));
                let product_width = usize::from(u16::from_le_bytes([p0, p1]));
                exercise_draw_receipt_decoder(accepted_width, product_width, selector, raw_bytes);
            }
        }
        _ => {
            if let Some((&[a0, a1, b0, b1, c0, c1, d0, d1], _)) = rest.split_first_chunk::<8>() {
                exercise_bounds_and_handle_scope(
                    usize::from(u16::from_le_bytes([a0, a1])),
                    usize::from(u16::from_le_bytes([b0, b1])),
                    usize::from(u16::from_le_bytes([c0, c1])),
                    usize::from(u16::from_le_bytes([d0, d1])),
                );
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    SEED_REPLAY_ONCE.call_once(|| {
        for req_reg in persisted_malformed_entropy_request_regressions() {
            assert!(
                req_reg
                    .product
                    .decode_receipt(req_reg.accepted_form)
                    .is_err()
            );
        }
        for draw_reg in persisted_malformed_entropy_draw_regressions() {
            assert!(
                draw_reg
                    .product
                    .decode_receipt(draw_reg.accepted_form)
                    .is_err()
            );
        }
        let seeds: DeclarationFuzzSeedCorpus = declaration_fuzz_seed_corpus();
        for seed in seeds {
            run_fuzz_input(&seed);
        }
    });
    run_fuzz_input(data);
});
