//! Strictly private `AES-256-CTR` keystream application over lockfile-pinned RustCrypto `aes`
//! (`Aes256`) and `ctr` (`Ctr64BE<Aes256>`, both compiled with `features = ["zeroize"]`) using
//! disjoint `128`-bit counter blocks `(IV << 64) | block_index`, handling the exact `u64::MAX`
//! terminal block at `2^68` addressable bytes without counter wraparound or vendor error leakage
//! (`CR-01`, `CR-07`).

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use cipher_port::declaration::CipherOperation;
use cipher_port::error::CipherCounterOverflowReason;
use ctr::Ctr64BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

use crate::declaration::{
    AES_256_CTR_COUNTER_BLOCK_BYTES, AES_256_CTR_KEY_BYTES, AES_256_CTR_MAX_COUNTER_VALUE,
};
use crate::error::Aes256CtrErrorReason;

use super::interface::{
    Aes256CtrTransformInput, Aes256CtrTransformOutput, InternalTransformReturn,
};

/// Confines any private RustCrypto `ctr` stream exhaustion error into secret-free, vendor-free
/// [`Aes256CtrErrorReason::KeystreamExhausted`].
pub(super) const fn map_stream_cipher_error(
    operation: CipherOperation,
    starting_block_index: u64,
    slice_byte_length: u32,
) -> Aes256CtrErrorReason {
    Aes256CtrErrorReason::KeystreamExhausted {
        operation,
        starting_block_index,
        slice_byte_length,
    }
}

/// Applies the synchronous `AES-256-CTR` keystream to `input.slice_bytes` under
/// `input.counter_window`, scrubbing all temporary key, counter-block, keystream, and cipher-state
/// buffers via `zeroize` on every exit path and dropping `input.key_material` ahead of output
/// return.
pub(super) fn apply_aes_256_ctr_keystream(
    input: Aes256CtrTransformInput,
) -> InternalTransformReturn {
    let Aes256CtrTransformInput {
        operation,
        deployment_id,
        group_index,
        counter_window,
        key_material,
        slice_bytes,
    } = input;

    let slice_byte_length = u32::try_from(slice_bytes.len()).map_err(|_| {
        Aes256CtrErrorReason::CounterOverflow(
            CipherCounterOverflowReason::CheckedArithmeticOverflow,
        )
    })?;

    let mut key_copy = Zeroizing::new([0_u8; AES_256_CTR_KEY_BYTES]);
    {
        let raw_key = key_material.expose_secret_bytes();
        if raw_key.len() != AES_256_CTR_KEY_BYTES {
            return Err(Aes256CtrErrorReason::KeyLengthMismatch {
                expected_bytes: AES_256_CTR_KEY_BYTES,
                actual_bytes: raw_key.len(),
            });
        }
        key_copy.copy_from_slice(raw_key);
    }
    drop(key_material);

    let starting_block_index = counter_window.starting_block_index();
    let ending_block_index = counter_window.ending_block_index();
    let block_count = counter_window.block_count();
    let initial_counter_block = counter_window.initial_counter_block().map_err(|_| {
        Aes256CtrErrorReason::CounterOverflow(CipherCounterOverflowReason::BlockCounterWraparound {
            counter_layout: counter_window.counter_layout(),
            starting_block_index,
            block_count,
        })
    })?;
    let initial_counter_bytes = Zeroizing::new(*initial_counter_block.as_bytes());
    let mut output_bytes = Zeroizing::new(slice_bytes);

    if ending_block_index < AES_256_CTR_MAX_COUNTER_VALUE {
        let mut stream =
            Ctr64BE::<Aes256>::new((&*key_copy).into(), (&*initial_counter_bytes).into());
        stream.try_apply_keystream(&mut output_bytes).map_err(|_| {
            map_stream_cipher_error(operation, starting_block_index, slice_byte_length)
        })?;
        drop(stream);
    } else {
        let prefix_blocks =
            block_count
                .checked_sub(1)
                .ok_or(Aes256CtrErrorReason::CounterOverflow(
                    CipherCounterOverflowReason::CheckedArithmeticOverflow,
                ))?;
        let prefix_blocks_usize = usize::try_from(prefix_blocks).map_err(|_| {
            Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::CheckedArithmeticOverflow,
            )
        })?;
        let prefix_bytes = prefix_blocks_usize
            .checked_mul(AES_256_CTR_COUNTER_BLOCK_BYTES)
            .ok_or(Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::CheckedArithmeticOverflow,
            ))?;
        if prefix_bytes > output_bytes.len() {
            return Err(Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::CheckedArithmeticOverflow,
            ));
        }

        let (prefix_slice, terminal_slice) = output_bytes.split_at_mut(prefix_bytes);
        if !prefix_slice.is_empty() {
            let mut stream =
                Ctr64BE::<Aes256>::new((&*key_copy).into(), (&*initial_counter_bytes).into());
            stream.try_apply_keystream(prefix_slice).map_err(|_| {
                map_stream_cipher_error(operation, starting_block_index, slice_byte_length)
            })?;
            drop(stream);
        }

        let terminal_counter_block =
            counter_window
                .counter_block_at(prefix_blocks)
                .map_err(|_| {
                    Aes256CtrErrorReason::CounterOverflow(
                        CipherCounterOverflowReason::BlockCounterWraparound {
                            counter_layout: counter_window.counter_layout(),
                            starting_block_index,
                            block_count,
                        },
                    )
                })?;
        let mut keystream_block = Zeroizing::new(*terminal_counter_block.as_bytes());
        let block_cipher = Aes256::new((&*key_copy).into());
        block_cipher.encrypt_block((&mut *keystream_block).into());
        drop(block_cipher);

        for (target, &mask) in terminal_slice.iter_mut().zip(keystream_block.iter()) {
            *target ^= mask;
        }
        drop(keystream_block);
    }

    drop(initial_counter_bytes);
    drop(key_copy);

    Ok(Aes256CtrTransformOutput {
        deployment_id,
        group_index,
        transformed_bytes: output_bytes,
    })
}
