//! `BS33` `512`-bit big-endian versus little-endian boundary value types (`QrvmUint512Word`, `MerkleU64LeLength`,
//! `LittleEndianU64Coeffs`) and `EndianBoundaryError` formatting.

use std::error::Error;
use std::fmt::{Display, Formatter};

use super::interface::{FieldValue, MAX_FIELD_FRAME_BYTES};
use super::interface_bs33::{
    EndianBoundaryError, LittleEndianU64Coeffs, LittleEndianU64CoeffsConstructorParams,
    LittleEndianU64CoeffsTryNewReturn, MERKLE_U64LE_BYTES, MerkleU64LeLength,
    MerkleU64LeLengthConstructorParams, MerkleU64LeLengthTryNewReturn, QRVM_WORD_BYTES,
    QrvmUint512TryToU64Return, QrvmUint512U64SuccessReturn, QrvmUint512Word,
    QrvmUint512WordConstructorParams, QrvmUint512WordTryNewReturn,
};

fn find_lowest_nonzero_high_byte(bytes: &[u8]) -> Option<usize> {
    let high_slice = bytes.get(..56)?;
    for (index, &byte) in high_slice.iter().enumerate() {
        if byte != 0 {
            return Some(index);
        }
    }
    None
}

impl QrvmUint512Word {
    /// Admits a canonical `64`-byte (`512`-bit) big-endian `QRVM` word, optionally enforcing zero high padding `0..56`.
    pub fn try_new(params: QrvmUint512WordConstructorParams) -> QrvmUint512WordTryNewReturn {
        let actual_bytes = params.big_endian_bytes.len();
        if actual_bytes != QRVM_WORD_BYTES {
            return Err(EndianBoundaryError::WrongByteWidth {
                expected_bytes: QRVM_WORD_BYTES,
                actual_bytes,
            });
        }
        if params.require_u64_range
            && let Some(lowest_nonzero_byte_index) =
                find_lowest_nonzero_high_byte(&params.big_endian_bytes)
        {
            return Err(EndianBoundaryError::NonCanonicalHighPadding {
                lowest_nonzero_byte_index,
            });
        }
        let be_bytes: [u8; QRVM_WORD_BYTES] =
            params.big_endian_bytes.try_into().map_err(|v: Vec<u8>| {
                EndianBoundaryError::WrongByteWidth {
                    expected_bytes: QRVM_WORD_BYTES,
                    actual_bytes: v.len(),
                }
            })?;
        Ok(Self { be_bytes })
    }

    /// Returns the validated `64`-byte big-endian `uint512` `QRVM` word bytes.
    pub const fn be_bytes(&self) -> &[u8; QRVM_WORD_BYTES] {
        &self.be_bytes
    }

    /// Projects this `64`-byte `QRVM` word onto `FieldValue::Bytes64`.
    pub const fn to_field_value(&self) -> FieldValue {
        FieldValue::Bytes64(self.be_bytes)
    }

    /// Narrows this `64`-byte big-endian `QRVM` word to `u64` if and only if all high bytes `0..56` equal `0x00`.
    pub fn try_to_u64_be(&self) -> QrvmUint512TryToU64Return {
        if let Some(lowest_nonzero_byte_index) = find_lowest_nonzero_high_byte(&self.be_bytes) {
            return Err(EndianBoundaryError::NonCanonicalHighPadding {
                lowest_nonzero_byte_index,
            });
        }
        let [.., b0, b1, b2, b3, b4, b5, b6, b7] = self.be_bytes;
        Ok(QrvmUint512U64SuccessReturn {
            value: u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        })
    }
}

impl MerkleU64LeLength {
    /// Admits an exact `8`-byte canonical little-endian `CT-MERKLE-512-4K-V1` `u64le` length or index.
    pub fn try_new(params: MerkleU64LeLengthConstructorParams) -> MerkleU64LeLengthTryNewReturn {
        let actual_bytes = params.little_endian_bytes.len();
        let le_bytes: [u8; MERKLE_U64LE_BYTES] =
            params.little_endian_bytes.try_into().map_err(|_| {
                EndianBoundaryError::WrongByteWidth {
                    expected_bytes: MERKLE_U64LE_BYTES,
                    actual_bytes,
                }
            })?;
        let value = u64::from_le_bytes(le_bytes);
        Ok(Self { value, le_bytes })
    }

    /// Returns the decoded `u64` length or index value.
    pub const fn value(&self) -> u64 {
        self.value
    }

    /// Returns the canonical `8`-byte little-endian `u64le` buffer.
    pub const fn le_bytes(&self) -> &[u8; MERKLE_U64LE_BYTES] {
        &self.le_bytes
    }
}

impl LittleEndianU64Coeffs {
    /// Admits an `8`-byte-aligned canonical little-endian `u64le` lattice coefficient vector bounded strictly below `modulus`.
    pub fn try_new(
        params: LittleEndianU64CoeffsConstructorParams,
    ) -> LittleEndianU64CoeffsTryNewReturn {
        if params.modulus < 2 {
            return Err(EndianBoundaryError::InvalidModulus {
                modulus: params.modulus,
            });
        }
        let actual_bytes = params.little_endian_bytes.len();
        if actual_bytes == 0 || actual_bytes > MAX_FIELD_FRAME_BYTES {
            return Err(EndianBoundaryError::CoefficientByteLengthOutOfBounds {
                min_bytes: MERKLE_U64LE_BYTES,
                max_bytes: MAX_FIELD_FRAME_BYTES,
                actual_bytes,
            });
        }
        if actual_bytes.checked_rem(MERKLE_U64LE_BYTES) != Some(0) {
            return Err(EndianBoundaryError::UnalignedCoefficientBytes {
                element_bytes: MERKLE_U64LE_BYTES,
                actual_bytes,
            });
        }
        let (chunks, remainder) = params.little_endian_bytes.as_chunks::<MERKLE_U64LE_BYTES>();
        if !remainder.is_empty() {
            return Err(EndianBoundaryError::UnalignedCoefficientBytes {
                element_bytes: MERKLE_U64LE_BYTES,
                actual_bytes,
            });
        }
        let mut coefficients = Vec::with_capacity(chunks.len());
        for (index, chunk) in chunks.iter().enumerate() {
            let actual_coefficient = u64::from_le_bytes(*chunk);
            if actual_coefficient >= params.modulus {
                return Err(EndianBoundaryError::CoefficientExceedsModulus {
                    index,
                    modulus: params.modulus,
                    actual_coefficient,
                });
            }
            coefficients.push(actual_coefficient);
        }
        Ok(Self {
            modulus: params.modulus,
            coefficients,
            le_bytes: params.little_endian_bytes,
        })
    }

    /// Returns the validated exclusive upper modulus (`>= 2`).
    pub const fn modulus(&self) -> u64 {
        self.modulus
    }

    /// Returns the decoded `u64` lattice coefficients (`< modulus`).
    pub fn coefficients(&self) -> &[u64] {
        &self.coefficients
    }

    /// Returns the canonical `8`-byte-aligned `u64le` byte buffer.
    pub fn le_bytes(&self) -> &[u8] {
        &self.le_bytes
    }
}

impl Display for EndianBoundaryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongByteWidth {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "wrong endian-boundary byte width: expected {expected_bytes} bytes, got {actual_bytes}"
            ),
            Self::NonCanonicalHighPadding {
                lowest_nonzero_byte_index,
            } => write!(
                f,
                "non-canonical uint512 high padding at byte index {lowest_nonzero_byte_index}"
            ),
            Self::InvalidModulus { modulus } => {
                write!(f, "invalid lattice modulus {modulus} (must be >= 2)")
            }
            Self::CoefficientByteLengthOutOfBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "coefficient byte length {actual_bytes} outside {min_bytes}..={max_bytes}"
            ),
            Self::UnalignedCoefficientBytes {
                element_bytes,
                actual_bytes,
            } => write!(
                f,
                "unaligned coefficient buffer length {actual_bytes} (element width {element_bytes} bytes)"
            ),
            Self::CoefficientExceedsModulus {
                index,
                modulus,
                actual_coefficient,
            } => write!(
                f,
                "coefficient {index} value {actual_coefficient} >= modulus {modulus}"
            ),
        }
    }
}

impl Error for EndianBoundaryError {}
