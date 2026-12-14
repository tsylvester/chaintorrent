//! Upstream fixed canonical-format byte and word codecs (with zero plan-selected implementations and zero leaked vendor types, excluded from workflow orchestrators) providing deterministic field-count and per-index field-kind framing, 512-bit big-endian versus little-endian boundary checks (`BS33`), lowest-index form refusals, and 32-byte word canonical EVM ABI encoding and decoding privately wrapping pure-data `alloy-primitives` and `alloy-sol-types`.

pub mod evm_abi;
pub mod field_frame;
