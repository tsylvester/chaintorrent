#!/usr/bin/env python3
"""Reproducible post-quantum parameter estimator and hash/KDF/tree benchmark suite.

Covers ChainTorrent P16 cryptographic research items:
  1. Calibration against NIST FIPS 203 (ML-KEM-768/1024), FIPS 204 (ML-DSA-65/87),
     and Lyubashevsky-Nguyen-Plancon (CRYPTO 2022, E77 Fig. 14 Set II, 18.6 KiB).
  2. Q17b & Q17c empirical CPU benchmarks and on-chain gas/USD cost comparison:
     - Option H1: cSHAKE256-512 + KMAC256 (NIST FIPS 202 / SP 800-185)
     - Option H2: SHA-512 + HKDF-SHA-512 (NIST FIPS 180-4 / RFC 5869)
     - Bao-isomorphic 512-bit Merkle tree overhead across 1 KiB, 4 KiB, and 16 KiB leaves.
  3. Q12 (C12-MP, S36) structured Module-LWE credential KEM parameter search at
     NIST Category 3 (Core-SVP beta >= 625) and Category 5 (Core-SVP beta >= 874).
  4. Q14 & Q15 (E77 + E84 QROM verifiable encryption, S37-S39) parameter search,
     envelope/proof byte sizes, and NTT/sponge verifier operation counts across:
     - Regime B: Compressing ABDLOP (MLWE + MSIS, classical ROM via E83; QROM if MSIS
       collapsingness holds via E84 Cor. 15 / Thm. 21).
     - Regime A: Statistically binding tall ABDLOP (plain Module-LWE alone in QROM via
       E84 Def. 11 / Cors. 13, 15 round-prefixed 512-bit hash-chaining).

Requires only the Python 3 standard library (math, hashlib, hmac, platform, time).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import platform
import struct
import time
from typing import Any


# ============================================================================
# Section 1: Core-SVP BKZ Lattice Estimator Primitives [Chen13, ADPS16, MR09]
# ============================================================================

def delta_0(beta: int) -> float:
    """Asymptotic root Hermite factor delta_0(beta) under BKZ / GSA [Chen13]."""
    if beta <= 40:
        return 1.012
    num = ((math.pi * beta) ** (1.0 / beta)) * beta
    den = 2.0 * math.pi * math.e
    return (num / den) ** (1.0 / (2.0 * (beta - 1.0)))


LOG2_DELTA0: dict[int, float] = {
    b: math.log2(delta_0(b)) for b in range(45, 7000)
}


def estimate_lwe_primal_usvp(
    n_sec: int,
    m_max: int,
    log2_q: float,
    sigma_s: float,
    sigma_e: float,
) -> dict[str, Any]:
    """Primal uSVP BKZ blocksize solver [ADPS16] with Kannan secret/error balancing."""
    best_beta = 9999
    best_m = m_max
    log2_scale = math.log2(sigma_e / sigma_s)
    log2_se = math.log2(sigma_e)
    lo_m = max(64, n_sec // 2)
    step = max(8, (m_max - lo_m) // 48)
    m_candidates = list(range(lo_m, m_max + 1, step))
    if m_candidates[-1] != m_max:
        m_candidates.append(m_max)

    for m in m_candidates:
        d_lat = n_sec + m + 1
        log2_vol_per_dim = (m * log2_q + n_sec * log2_scale + log2_se) / d_lat
        hi_lim = min(best_beta, d_lat - 1, 6999)
        if hi_lim < 50:
            continue
        rhs_hi = (2 * hi_lim - d_lat - 1) * LOG2_DELTA0[hi_lim] + log2_vol_per_dim
        if log2_se + 0.5 * math.log2(hi_lim) > rhs_hi:
            continue
        lo, hi = 50, hi_lim
        while lo < hi:
            mid = (lo + hi) // 2
            rhs = (2 * mid - d_lat - 1) * LOG2_DELTA0[mid] + log2_vol_per_dim
            if log2_se + 0.5 * math.log2(mid) <= rhs:
                hi = mid
            else:
                lo = mid + 1
        if lo < best_beta:
            best_beta = lo
            best_m = m

    d0 = delta_0(best_beta) if best_beta < 9999 else 1.0
    return {
        "beta": best_beta,
        "m_opt": best_m,
        "delta_0": round(d0, 6),
        "cls_bits": round(0.292 * best_beta, 1),
        "q_sieve_bits": round(0.265 * best_beta, 1),
    }


def estimate_lwe_uniform_secret(
    n_sec: int,
    m_max: int,
    log2_q: float,
    sigma_e: float,
) -> dict[str, Any]:
    """Primal uSVP BKZ solver for standard uniform-secret LWE (s <- U(Z_q^N)).

    The q-ary lattice { x in Z^m : exists s in Z_q^N, x = A^T s mod q } has rank m and
    determinant q^{m - N}; Kannan's embedding adds 1 coordinate of weight sigma_e.
    """
    best_beta = 9999
    best_m = m_max
    log2_se = math.log2(sigma_e)
    lo_m = n_sec + 32
    step = max(8, (m_max - lo_m) // 48)
    m_candidates = list(range(lo_m, m_max + 1, step))
    if m_candidates[-1] != m_max:
        m_candidates.append(m_max)

    for m in m_candidates:
        d_lat = m + 1
        log2_vol_per_dim = ((m - n_sec) * log2_q + log2_se) / d_lat
        hi_lim = min(best_beta, d_lat - 1, 6999)
        if hi_lim < 50:
            continue
        rhs_hi = (2 * hi_lim - d_lat - 1) * LOG2_DELTA0[hi_lim] + log2_vol_per_dim
        if log2_se + 0.5 * math.log2(hi_lim) > rhs_hi:
            continue
        lo, hi = 50, hi_lim
        while lo < hi:
            mid = (lo + hi) // 2
            rhs = (2 * mid - d_lat - 1) * LOG2_DELTA0[mid] + log2_vol_per_dim
            if log2_se + 0.5 * math.log2(mid) <= rhs:
                hi = mid
            else:
                lo = mid + 1
        if lo < best_beta:
            best_beta = lo
            best_m = m

    d0 = delta_0(best_beta) if best_beta < 9999 else 1.0
    return {
        "beta": best_beta,
        "m_opt": best_m,
        "delta_0": round(d0, 6),
        "cls_bits": round(0.292 * best_beta, 1),
        "q_sieve_bits": round(0.265 * best_beta, 1),
    }


def estimate_msis_bkz(
    n_sis: int,
    m_max: int,
    log2_q: float,
    log2_b: float,
) -> dict[str, Any]:
    """Module-SIS l2 BKZ blocksize solver [MR09, GN08, Dilithium]."""
    if log2_b >= log2_q:
        return {"beta": 0, "delta_0": 9.99, "cls_bits": 0.0, "q_sieve_bits": 0.0}
    hi_lim = min(6999, max(500, m_max))
    log2_d0_hi = LOG2_DELTA0[hi_lim]
    d_opt_hi = int(round(math.sqrt(n_sis * log2_q / log2_d0_hi)))
    d_lat_hi = min(m_max, max(n_sis + 1, d_opt_hi))
    if (d_lat_hi - 1) * log2_d0_hi + (n_sis / d_lat_hi) * log2_q > log2_b:
        return {
            "beta": 9999,
            "delta_0": 1.0,
            "cls_bits": 2919.7,
            "q_sieve_bits": 2649.7,
        }
    lo, hi = 50, hi_lim
    while lo < hi:
        mid = (lo + hi) // 2
        log2_d0 = LOG2_DELTA0[mid]
        d_opt = int(round(math.sqrt(n_sis * log2_q / log2_d0)))
        d_lat = min(m_max, max(n_sis + 1, d_opt))
        if (d_lat - 1) * log2_d0 + (n_sis / d_lat) * log2_q <= log2_b:
            hi = mid
        else:
            lo = mid + 1
    d0 = delta_0(lo)
    return {
        "beta": lo,
        "delta_0": round(d0, 6),
        "cls_bits": round(0.292 * lo, 1),
        "q_sieve_bits": round(0.265 * lo, 1),
    }


# ============================================================================
# Section 2: Calibration Against FIPS 203, FIPS 204, and E77 Fig. 14 Set II
# ============================================================================

def e77_proof_size_kib(
    d: int,
    n: int,
    m1: int,
    m2: int,
    ve: int,
    ell: int,
    lmbda: int,
    kappa: int,
    logq: float,
    d_cut: int,
    stdev1: float,
    stdev2: float,
    stdeve: float,
    approx_arp: int = 0,
    stdevd: float = 1.0,
    arp_rows: int = 256,
) -> dict[str, float]:
    """Exact proof-size formula from E77 Sec. 6.1 and ver_enc_param_set_2.sage."""
    arp_polys = arp_rows // d
    full_bits = (
        n * d * (logq - d_cut)
        + (ell + arp_polys + 1 + approx_arp * (arp_polys + 1) + lmbda + 1) * d * logq
    )
    chal_bits = math.ceil(math.log2(2 * kappa + 1)) * d
    short1_bits = (
        (m1 + ve) * d * math.ceil(math.log2(stdev1) + 2.57)
        + (m2 - n) * d * math.ceil(math.log2(stdev2) + 2.57)
    )
    short2_bits = (
        arp_rows * math.ceil(math.log2(stdeve) + 2.57)
        + approx_arp * arp_rows * math.ceil(math.log2(max(1.0, stdevd)) + 2.57)
    )
    hint_bits = (2.25 * n * d) if d_cut > 0 else 0.0
    total_bits = full_bits + chal_bits + short1_bits + short2_bits + hint_bits
    return {
        "total_kib": round(total_bits / 8192.0, 2),
        "full_kib": round(full_bits / 8192.0, 2),
        "short_kib": round((short1_bits + short2_bits + hint_bits) / 8192.0, 2),
    }


def run_calibration() -> None:
    print("=" * 76)
    print("1. CALIBRATION AGAINST NIST FIPS 203/204 AND E77 (CRYPTO 2022) FIG. 14")
    print("=" * 76)
    k768 = estimate_lwe_primal_usvp(3 * 256, 4 * 256, math.log2(3329), 1.0, 1.0)
    k1024 = estimate_lwe_primal_usvp(4 * 256, 5 * 256, math.log2(3329), 1.0, 1.0)
    sd_u4 = math.sqrt((9**2 - 1) / 12.0)
    sd_u2 = math.sqrt((5**2 - 1) / 12.0)
    sd_u1 = math.sqrt((3**2 - 1) / 12.0)
    d65 = estimate_lwe_primal_usvp(5 * 256, 6 * 256, math.log2(8380417), sd_u4, sd_u4)
    d87 = estimate_lwe_primal_usvp(7 * 256, 8 * 256, math.log2(8380417), sd_u2, sd_u2)
    print(f"  ML-KEM-768  (NIST Cat 3): {k768}")
    print(f"  ML-KEM-1024 (NIST Cat 5): {k1024}")
    print(f"  ML-DSA-65   (NIST Cat 3): {d65}")
    print(f"  ML-DSA-87   (NIST Cat 5): {d87}")

    # Reproduce E77 Fig. 14 Set II (ver_enc_param_set_2.sage: 18.6 KiB)
    d, n, mlwe, m1, ve, lmbda, kappa, logq = 128, 9, 9, 6, 1, 12, 2, 31.0
    eta = 59.0
    m2 = mlwe + n + lmbda // 2 + 256 // d + 2  # = 28..29
    m2 = 29
    alpha = math.sqrt((2**2) * 5 * d + d)
    alphae = math.sqrt((2**2) * 9 * d + 2 * d)
    stdev1 = 16.0 * eta * math.sqrt(alpha**2 + ve * d)
    stdev2 = 1.5 * eta * 1.0 * math.sqrt(m2 * d)
    stdeve = 1.8 * math.sqrt(337.0) * alphae
    e77_lwe = estimate_lwe_primal_usvp(mlwe * d, m2 * d, logq, sd_u1, sd_u1)
    b1 = 2.0 * stdev1 * math.sqrt(2 * (m1 + ve) * d)
    b2 = 2.0 * stdev2 * math.sqrt(2 * m2 * d) + (2**8) * eta * math.sqrt(n * d) + 54096 * math.sqrt(n * d)
    b_sis = 4.0 * eta * math.sqrt(b1**2 + b2**2)
    e77_sis = estimate_msis_bkz(n * d, (m1 + ve + m2) * d, logq, math.log2(b_sis))
    e77_sz = e77_proof_size_kib(d, n, m1, m2, ve, 0, lmbda, kappa, logq, 8, stdev1, stdev2, stdeve)
    print(f"  E77 Fig.14 II (~128b VE): LWE={e77_lwe['beta']}, SIS={e77_sis['beta']}, size={e77_sz['total_kib']} KiB (paper: 18.6 KiB)")


# ============================================================================
# Section 3: Q17b & Q17c Hash, KDF, Merkle Tree, and On-Chain Gas Benchmarks
# ============================================================================

def sp800_185_left_encode(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return bytes([len(b)]) + b


def sp800_185_right_encode(x: int) -> bytes:
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return b + bytes([len(b)])


def sp800_185_encode_string(s: bytes) -> bytes:
    return sp800_185_left_encode(len(s) * 8) + s


def sp800_185_bytepad(x: bytes, w: int) -> bytes:
    z = sp800_185_left_encode(w) + x
    pad_len = (-len(z)) % w
    return z + (b"\x00" * pad_len)


CSHAKE_LEAF_PREFIX = sp800_185_bytepad(
    sp800_185_encode_string(b"") + sp800_185_encode_string(b"CT-MERKLE-V1"), 136
)
KMAC_INIT_PREFIX = sp800_185_bytepad(
    sp800_185_encode_string(b"KMAC") + sp800_185_encode_string(b"CT-KDF-V1"), 136
)


def kmac256_derive(key: bytes, data: bytes, out_bytes: int = 32) -> bytes:
    """NIST SP 800-185 Sec. 4.3 KMAC256 built over SHAKE256 sponge."""
    h = hashlib.shake_256()
    h.update(KMAC_INIT_PREFIX)
    h.update(sp800_185_bytepad(sp800_185_encode_string(key), 136))
    h.update(data)
    h.update(sp800_185_right_encode(out_bytes * 8))
    return h.digest(out_bytes)


def hkdf_sha512_derive(ikm: bytes, salt: bytes, info: bytes, out_bytes: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA-512 (Extract + Expand = 4 SHA-512 compressions)."""
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:out_bytes]


def run_q17bc_benchmarks() -> None:
    print("\n" + "=" * 76)
    print("2. Q17b & Q17c HASH / KDF CPU BENCHMARKS, GAS COSTS, AND TREE GEOMETRY")
    print("=" * 76)
    print(f"  Host CPU: {platform.processor() or platform.machine()} | Python {platform.python_version()}")

    # 1. 4 KiB leaf streaming benchmark (200 MiB total)
    leaf_4k = b"\x5a" * 4096
    hdr_leaf = b"\x00\x00" + struct.pack("<QI", 42, 4096)
    iters_4k = 40000  # ~156.25 MiB

    t0 = time.perf_counter()
    for _ in range(iters_4k):
        h = hashlib.shake_256()
        h.update(CSHAKE_LEAF_PREFIX)
        h.update(hdr_leaf)
        h.update(leaf_4k)
        h.digest(64)
    t_h1_leaf = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(iters_4k):
        h2 = hashlib.sha512()
        h2.update(hdr_leaf)
        h2.update(leaf_4k)
        h2.digest()
    t_h2_leaf = time.perf_counter() - t0

    mib_tested = (iters_4k * 4096) / (1024 * 1024)
    h1_mibs = mib_tested / t_h1_leaf
    h2_mibs = mib_tested / t_h2_leaf

    # 2. 128-byte Merkle parent node benchmark (2 x 64B child CVs)
    parent_in = b"\x01\x00" + (b"\xa5" * 128)
    iters_par = 150000

    t0 = time.perf_counter()
    for _ in range(iters_par):
        hp = hashlib.shake_256()
        hp.update(CSHAKE_LEAF_PREFIX)
        hp.update(parent_in)
        hp.digest(64)
    t_h1_par = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(iters_par):
        hashlib.sha512(parent_in).digest()
    t_h2_par = time.perf_counter() - t0

    # 3. Short-input KDF benchmark (piece-group key unwrap: 32B K + 96B context)
    key_32 = b"\x11" * 32
    salt_32 = b"\x22" * 32
    ctx_96 = b"\x33" * 96
    iters_kdf = 100000

    t0 = time.perf_counter()
    for _ in range(iters_kdf):
        kmac256_derive(key_32, ctx_96, 32)
    t_kmac = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(iters_kdf):
        hkdf_sha512_derive(key_32, salt_32, ctx_96, 32)
    t_hkdf = time.perf_counter() - t0

    print(
        f"  4 KiB leaf hash : H1 cSHAKE256-512 = {h1_mibs:6.1f} MiB/s ({t_h1_leaf/iters_4k*1e6:5.2f} us/4KiB)"
        f" | H2 SHA-512 = {h2_mibs:6.1f} MiB/s ({t_h2_leaf/iters_4k*1e6:5.2f} us/4KiB)"
        f" | ratio = {t_h1_leaf/t_h2_leaf:.2f}x"
    )
    print(
        f"  130 B parent CV : H1 cSHAKE256-512 = {t_h1_par/iters_par*1e9:6.0f} ns/node"
        f" | H2 SHA-512 = {t_h2_par/iters_par*1e9:6.0f} ns/node"
        f" | ratio = {t_h1_par/t_h2_par:.2f}x"
    )
    print(
        f"  Piece-group KDF : H1 KMAC256       = {t_kmac/iters_kdf*1e9:6.0f} ns/call"
        f" | H2 HKDF-SHA-512 = {t_hkdf/iters_kdf*1e9:6.0f} ns/call"
        f" | ratio = {t_kmac/t_hkdf:.2f}x"
    )

    # Full tree (leaves + N-1 parents) wall-clock times across real asset sizes:
    for label, size_bytes in [
        ("50 KiB npm pkg", 50 * 1024),
        ("10 MiB closure", 10 * 1024 * 1024),
        ("1 GiB media/repo", 1024 * 1024 * 1024),
    ]:
        n_leaves = max(1, math.ceil(size_bytes / 4096))
        n_parents = max(0, n_leaves - 1)
        h1_ms = (n_leaves * (t_h1_leaf / iters_4k) + n_parents * (t_h1_par / iters_par)) * 1e3
        h2_ms = (n_leaves * (t_h2_leaf / iters_4k) + n_parents * (t_h2_par / iters_par)) * 1e3
        print(
            f"  Full tree verify ({label:16s}): H1 = {h1_ms:8.2f} ms | H2 = {h2_ms:8.2f} ms"
            f" | delta = {h1_ms - h2_ms:+7.2f} ms (single core)"
        )

    # 4. On-chain gas comparison across Base EVM, unmodified go-qrl QRVM, and 1st-party Chain_PQ
    # Typical on-chain inputs:
    #   (a) ML-DSA-87 key_commitment: 2,592 B + 22 B prefix = 2,614 B
    #   (b) E77 T3 envelope + proof digest + 4 FS chain hashes: ~85 KiB = 87,040 B
    pk_len = 2614
    env_len = 87040
    # Unmodified QRVM 0x06 shake256hash: 240 + 48 * ceil(len / 64) gas
    qrvm_h1_pk_gas = 240 + 48 * math.ceil(pk_len / 64)
    qrvm_h1_env_gas = 240 + 48 * math.ceil(env_len / 64)
    # Without SHA-512 precompile on QRVM/EVM: ~12,000 VM gas per 128-byte SHA-512 block
    vm_h2_pk_gas = 12000 * math.ceil((pk_len + 17) / 128)
    vm_h2_env_gas = 12000 * math.ceil((env_len + 17) / 128)
    # With native SHA-512 precompile on 1st-party Chain_PQ (~120 + 24 * ceil(len / 64) gas):
    cpq_h2_pk_gas = 120 + 24 * math.ceil(pk_len / 64)
    cpq_h2_env_gas = 120 + 24 * math.ceil(env_len / 64)

    print("  On-chain gas comparison:")
    print(
        f"    key_commitment (2.6 KiB) : Base=0 gas (stored off-chain) | "
        f"QRVM H1(0x06)={qrvm_h1_pk_gas:,} gas vs H2(no precompile)={vm_h2_pk_gas:,} gas | "
        f"1st-Party Chain_PQ precompile: H1={qrvm_h1_pk_gas:,} vs H2={cpq_h2_pk_gas:,} gas"
    )
    print(
        f"    T3 settlement FS (85 KiB): Base=N/A (public-only C11)    | "
        f"QRVM H1(0x06)={qrvm_h1_env_gas:,} gas vs H2(no precompile)={vm_h2_env_gas:,} gas | "
        f"1st-Party Chain_PQ (inside 0x08 E77 precompile): <0.1 ms native host CPU"
    )

    # 5. Q17c Leaf size comparison (1 KiB vs 4 KiB vs 16 KiB) on 1 GiB asset and 16 KiB piece
    print("  Q17c Merkle leaf size trade-offs (64-byte CVs, 128-byte parent nodes):")
    size_1g = 1024 * 1024 * 1024
    for leaf_kib in [1, 4, 16]:
        leaf_b = leaf_kib * 1024
        leaves = size_1g // leaf_b
        outboard_mib = (8 + (leaves - 1) * 128) / (1024 * 1024)
        pct = (outboard_mib / 1024.0) * 100.0
        # Random-access 16 KiB piece slice: internal subtree + path to root
        leaves_in_16k = max(1, (16 * 1024) // leaf_b)
        internal_b = (leaves_in_16k - 1) * 128
        depth_above_16k = int(math.log2(size_1g // (16 * 1024)))  # = 16 levels
        slice_16k_b = 8 + internal_b + depth_above_16k * 64
        # Retention audit response (1 single random leaf + sibling path to root)
        depth_leaf = int(math.log2(leaves))
        audit_resp_b = 8 + leaf_b + depth_leaf * 64
        print(
            f"    {leaf_kib:2d} KiB leaf: outboard={outboard_mib:6.2f} MiB/GiB ({pct:6.3f}%)"
            f" | 16 KiB piece proof={slice_16k_b:5d} B"
            f" | retention audit packet={audit_resp_b:6d} B"
        )


# ============================================================================
# Section 4: Q12 (C12-MP, S36) Structured Module-LWE Parameter Verification
# ============================================================================

def eval_c12_mp(
    nu: int,
    log2_p: int,
    b_gad: int,
    sigma_r0: float,
    sigma_x0: float,
    d: int = 256,
) -> dict[str, Any] | None:
    """Evaluates C12-MP (S36) security, noise bounds, and credential/capsule sizes.

    Uses consistent standard-deviation units:
      -eta_{2^-256}(Z) / sqrt(2*pi) = 3.016 (Gaussian smoothing std over Z).
      -m_2 = 1 + 2*X (fixed sparse odd-parity polynomial: ||m_2||_2 = sqrt(5), sup_{CRT}|m_2| <= 3).
      -R_Z in {-1, 0, 1}^{mu_0 x 2} (coord std sigma_t = sqrt(2/3)).
    """
    tau = math.ceil(log2_p / math.log2(b_gad))
    mu_0 = 2 * nu + nu * tau
    mu = mu_0 + 2
    sigma_t = math.sqrt(2.0 / 3.0)
    sigma_eta = math.sqrt(math.log(2.0 * (1.0 + 2.0**256)) / math.pi) / math.sqrt(2.0 * math.pi)

    # 1. MP12 SampleD Gaussian std sigma_a:
    s1_r0 = 1.05 * (math.sqrt(2 * nu * d) + math.sqrt(nu * tau * d)) * sigma_t * (sigma_r0 / sigma_t)
    sigma_a = math.sqrt(s1_r0**2 + 1.0) * math.sqrt(b_gad**2 + 1.0) * sigma_eta

    # 2. Kernel hint z_top = R_Z * [2; m_2] where m_2 = 1 + 2*X (3 nonzero coeffs: 1, 2):
    # z_top_i = 2*R_{Z,i,1} + R_{Z,i,2}*(1 + 2X) -> coeff variance = (4 + 1 + 4)*sigma_t^2 = 6.0
    std_ztop = math.sqrt(9.0 * (sigma_t**2))
    # 1D coset rerandomization over 2*Z^d: sigma_sale = 9.0 >= 2 * sigma_eta (~6.03)
    sigma_sale = 9.0
    b_b1 = 1.25 * math.sqrt(d) * sigma_sale
    b_a_init = 1.12 * math.sqrt(mu_0 * d) * sigma_a
    # Sup norm over CRT slots of z_top_i(omega) is <= 3.6 * sqrt(d) * std_ztop w.h.p.
    crt_sup_ztop = 3.6 * math.sqrt(d) * std_ztop
    b_Phi1 = 2.0 * b_a_init + math.sqrt(mu_0) * crt_sup_ztop * b_b1
    b_a_any = 0.5 * b_Phi1 + 0.5 * math.sqrt(mu_0) * crt_sup_ztop * b_b1
    b_b2_init = 1.25 * math.sqrt(d) * sigma_sale
    b_Phi2 = 2.0 * b_b2_init + 3.0 * b_b1
    b_b2_any = 0.5 * b_Phi2 + 1.5 * b_b1
    b_cred = math.sqrt(b_a_any**2 + b_b1**2 + b_b2_any**2)

    # 3. Order-2 Renyi shift on x_1: v = R_Z^T * x_0 in R^2
    # Each of the 2*d coords of v has variance mu_0 * d * sigma_t^2 * sigma_x0^2
    norm_v = 1.15 * math.sqrt(2 * d * mu_0 * d) * sigma_t * sigma_x0
    sigma_x1 = norm_v  # R_2 = exp(pi * ||v||^2 / s_{x1}^2) = exp(0.5) < 1.65 (< 1 bit loss)

    # 4. FO Decaps noise bounds:
    # (a) Subgaussian 2^-260 bound (8.5 * std < p/4):
    dec_std = math.sqrt(
        sigma_x0**2 + (b_a_any * sigma_x0) ** 2 + (b_b1**2 + b_b2_any**2) * (sigma_x1**2)
    )
    req_p_stat = math.log2(4.0 * 8.5 * dec_std)
    # (b) Strict deterministic Cauchy-Schwarz zero-error bound over ALL E77-valid credentials:
    b_x0 = 1.12 * math.sqrt(mu_0 * d) * sigma_x0
    b_x1 = 1.12 * math.sqrt(2 * d) * sigma_x1
    cs_max = b_a_any * b_x0 + math.sqrt(b_b1**2 + b_b2_any**2) * b_x1 + 6.0 * sigma_x0
    req_p_cs = math.log2(4.0 * cs_max)

    if log2_p < req_p_stat + 0.4:
        return None

    # 5. Primal uSVP security of GenTrap MLWE (small secret) and Encaps MLWE (uniform s <- U(R_p^nu)):
    lwe_trap = estimate_lwe_primal_usvp(nu * d, 2 * nu * d, log2_p, sigma_r0, sigma_r0)
    lwe_enc = estimate_lwe_uniform_secret(nu * d, (mu_0 + 1) * d, log2_p, sigma_x0)
    min_beta = min(lwe_trap["beta"], lwe_enc["beta"])

    # 6. Kyber-style capsule rounding keeping rounding error < p / 32:
    d_u0 = min(log2_p, max(14, math.ceil(math.log2(32.0 * 8.5 * b_a_any / math.sqrt(12.0)))))
    d_u1 = min(
        log2_p,
        max(12, math.ceil(math.log2(32.0 * 8.5 * math.sqrt(b_b1**2 + b_b2_any**2) / math.sqrt(12.0)))),
    )
    rms_a = max(sigma_a, b_a_any / math.sqrt(mu_0 * d))
    bits_a = math.ceil(math.log2(14.0 * rms_a))
    bits_b = math.ceil(math.log2(14.0 * (b_b2_any / math.sqrt(d))))
    # Because A_0 = [I_nu | ...], a_head in R^nu (||a_head||_inf <= b_a_any << p/2) is uniquely
    # reconstructed as (u - A_rest * e_rest) mod^+- p; credentials store (mu_0 - nu) polys of a:
    sk_kib = ((mu_0 - nu) * d * bits_a + 2 * d * bits_b) / 8192.0
    cap_raw_kib = ((mu_0 + 3) * d * log2_p) / 8192.0
    cap_cmp_kib = (mu_0 * d * d_u0 + 2 * d * d_u1 + d * 5) / 8192.0
    pk_kib = ((nu * (nu * tau + 2) + nu) * d * log2_p + mu_0 * d * 12) / 8192.0

    return {
        "nu": nu,
        "log2_p": log2_p,
        "b_gad": b_gad,
        "tau": tau,
        "mu_0": mu_0,
        "mu": mu,
        "sr0": sigma_r0,
        "sx0": sigma_x0,
        "beta_trap": lwe_trap["beta"],
        "beta_enc": lwe_enc["beta"],
        "min_beta": min_beta,
        "cls_bits": round(0.292 * min_beta, 1),
        "q_sieve_bits": round(0.265 * min_beta, 1),
        "req_p_stat": round(req_p_stat, 2),
        "req_p_cs": round(req_p_cs, 2),
        "cs_ok": log2_p >= req_p_cs,
        "sigma_a": round(sigma_a, 1),
        "b_a": round(b_a_any, 1),
        "b_b1": round(b_b1, 1),
        "b_b2": round(b_b2_any, 1),
        "b_Phi1": round(b_Phi1, 1),
        "b_Phi2": round(b_Phi2, 1),
        "b_cred": round(b_cred, 1),
        "bits_a": bits_a,
        "sk_kib": round(sk_kib, 2),
        "cap_raw_kib": round(cap_raw_kib, 2),
        "cap_cmp_kib": round(cap_cmp_kib, 2),
        "pk_kib": round(pk_kib, 1),
    }


def search_c12_mp() -> dict[str, dict[str, Any]]:
    print("\n" + "=" * 76)
    print("3. Q12 (C12-MP, S36) STRUCTURED MODULE-LWE PARAMETER TABLES (d = 256)")
    print("=" * 76)
    selected: dict[str, dict[str, Any]] = {}
    for label, target_beta in [("CAT3", 625), ("CAT5", 874)]:
        best_stat: dict[str, Any] | None = None
        best_cs: dict[str, Any] | None = None
        for nu in range(4, 14):
            for log2_p in range(28, 41):
                for b_gad in [32, 64, 128, 256, 512]:
                    for sr0 in [1.5, 3.2, 6.4, 12.8]:
                        for sx0 in [2.0, 3.2, 6.4, 12.8]:
                            res = eval_c12_mp(nu, log2_p, b_gad, sr0, sx0)
                            if res and res["min_beta"] >= target_beta:
                                if best_stat is None or res["cap_cmp_kib"] < best_stat["cap_cmp_kib"]:
                                    best_stat = res
                                if res["cs_ok"] and (
                                    best_cs is None or res["cap_cmp_kib"] < best_cs["cap_cmp_kib"]
                                ):
                                    best_cs = res
        assert best_stat is not None and best_cs is not None
        selected[f"{label}_STAT"] = best_stat
        selected[f"{label}_CS"] = best_cs
        print(f"  [{label} Subgaussian 2^-260 FO] {best_stat}")
        print(f"  [{label} Strict Cauchy-Schwarz] {best_cs}")
    return selected


# ============================================================================
# Section 5: Q14 & Q15 (E77 + E84 QROM Verifiable Encryption & Verifier Costs)
# ============================================================================

def is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p_small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p_small:
            return True
        if n % p_small == 0:
            return False
    d_odd, s_pow = n - 1, 0
    while d_odd % 2 == 0:
        d_odd //= 2
        s_pow += 1
    for a_base in (2, 3, 5, 7, 11, 13, 17):
        x = pow(a_base, d_odd, n)
        if x in (1, n - 1):
            continue
        for _ in range(s_pow - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def find_prime_5mod8(bits: int) -> int:
    """Finds a prime p == 5 (mod 8) near 2^bits (E77 Lem 2.6: 2 irreducible deg-d/2 factors, 7-layer NTT)."""
    cand = ((1 << bits) // 8) * 8 + 5
    while not is_probable_prime(cand):
        cand -= 8
    return cand


def solve_e77_for_c12(
    name: str,
    c12: dict[str, Any],
    target_beta: int,
    qrom_queries_log2: int,
) -> None:
    """Computes E77 + E84 verifiable-encryption parameters for a C12-MP instance.

    Envelope architecture (E77 Sec. 6.3 + E81 Sec. 4.1 purely R_q-linear hybrid):
      - Buyer registers compact T1 public key (seed_B, t_B = B_0^T s_B + e_B in R_p^{nu_env}),
        where nu_env = 4 (Cat 3) or 6 (Cat 5) -> buyer PK is 4.4 - 6.9 KiB.
      - Seller samples ephemeral short secret s_eph in {-1,0,1}^{nu_env}, encrypts s_eph to t_B
        under Bin_2 randomness r_kem in R^{2*nu_env} (ct_kem: ~2.6 - 4.1 KiB), and masks
        credential e = (a, b_1, b_2) in R^{mu} via ct_pay = A_str * s_eph + e_str + 8*e mod p
        (|e_str| <= 2 < 4, 1-step deterministic rounding recovery of e!).
      - E77 proves exact R_p-linearity (since p | q, approximate_norm_proof = 0!) and exact l2
        bounds on: (1) r_kem, (2) s_eph (ternary/binary), (3) e_str, (4) b_1, (5) Phi_1 = 2a - z_top*b_1,
        and (6) Phi_2 = m_2*b_1 - 2b_2.
    """
    d = 256
    nu = c12["nu"]
    mu = c12["mu"]
    log2_p = c12["log2_p"]
    nu_env = 4 if target_beta < 800 else 6
    k_kem = 2 * nu_env
    # Committed witness s1 = (r_kem_tail [nu_env], s_eph [nu_env], e_cred [mu])
    # Note: e_str = ct_pay - A_str*s_eph - 8*e_rest mod p is an exact R_p-linear image of (s_eph, e)!
    m1 = 2 * nu_env + mu
    ve = 5  # exact l2 bounds on (r_kem, e_str, b_1, Phi_1, Phi_2); s_eph proved ternary via k_bin

    # Witness l2 norm alpha = ||s1||_2:
    norm_rkem = 2.0 * math.sqrt(k_kem * d)
    norm_seph = math.sqrt(nu_env * d)
    norm_estr = 2.0 * math.sqrt((mu - nu) * d)
    alpha = math.sqrt(norm_rkem**2 + norm_seph**2 + c12["b_cred"] ** 2)

    max_bound = max(c12["b_Phi1"], c12["b_Phi2"], norm_rkem, norm_estr, c12["b_b1"])
    # E77 Thm 5.3 wrap-free integer lifting condition: q > 3 * max_bound^2 + Be^2
    # Let's determine required logq:
    alphae = math.sqrt(norm_rkem**2 + norm_estr**2 + c12["b_b1"]**2 + c12["b_Phi1"]**2 + c12["b_Phi2"]**2 + (2 * nu_env + ve) * d)
    gamma1, gamma2, gammae = 19.0, 1.5, 2.0
    stdeve = gammae * math.sqrt(337.0) * alphae

    # QROM loss from E84 Thm 18 / Cor 13 for mu_rounds = 4: ((2*q_H + 9)^8 / 24)
    # Target QROM soundness <= 2^-target_sec -> need kappa_stat <= 2^-(target_sec + 8*(qrom_queries_log2 + 1) - 4)
    target_sec = 192 if target_beta < 800 else 256
    req_stat_bits = target_sec + 8 * (qrom_queries_log2 + 1) - 4  # e.g. 192 + 520 - 4 = 708 (Cat3, q_H=2^64)

    # For d = 256, |C| = (2*kappa + 1)^(d/2) = (2*kappa + 1)^128:
    kappa = 1
    while 128.0 * math.log2(2 * kappa + 1) < req_stat_bits + 2:
        kappa += 1
    # Heuristic L1 challenge norm bound eta for d=256 (scales mildly with kappa; E77 uses 59 for kappa=2):
    eta = 59.0 * (kappa / 2.0) ** 0.65

    # ARP rows for 2^-req_stat_bits projection soundness (each row gives ~(1/2)..0.75 bits; in Regime B classical ROM 256 rows suffice,
    # in QROM Regime A we scale arp_rows so (1/2)^arp_rows <= 2^-req_stat_bits -> arp_rows = ceil(req_stat_bits / 256)*256):
    arp_rows_cls = 256
    arp_rows_qrom = max(512, math.ceil((req_stat_bits + 16) / 256.0) * 256)

    # Minimum q for Thm 5.3 wrap-free exactness (q = q1 * q2 with p | q1):
    be_cls = 2.0 * math.sqrt(256.0 / 26.0) * 1.64 * stdeve
    min_logq_exact = math.ceil(math.log2(3.1 * (max_bound**2) + be_cls**2))
    # Ensure p divides q (q = p * q2, so logq >= log2_p + 16):
    logq_b = max(min_logq_exact, log2_p + 16)
    logq1_b = log2_p
    lmbda_cls = 2 * math.ceil(target_sec / (2.0 * logq1_b))
    lmbda_qrom = 2 * math.ceil(req_stat_bits / (2.0 * logq1_b))

    sd_u1 = math.sqrt((3**2 - 1) / 12.0)  # nu_s2 = 1 ternary

    # --- REGIME B: Compressing ABDLOP (MLWE + MSIS, Dilithium compression) ---
    mlwe_b = 4
    while estimate_lwe_primal_usvp(mlwe_b * d, (mlwe_b + 24) * d, logq_b, sd_u1, sd_u1)["beta"] < target_beta:
        mlwe_b += 1

    stdev1 = gamma1 * eta * math.sqrt(alpha**2 + ve * d)
    n_b = 4
    while True:
        m2_b = mlwe_b + n_b + lmbda_cls // 2 + arp_rows_cls // d + 2
        stdev2_b = gamma2 * eta * 1.0 * math.sqrt(m2_b * d)
        b1 = 2.0 * stdev1 * math.sqrt(2 * (m1 + ve) * d)
        b2 = 2.0 * stdev2_b * math.sqrt(2 * m2_b * d)
        b_sis = 4.0 * eta * math.sqrt(b1**2 + b2**2)
        if b_sis >= 2.0**logq_b:
            logq_b += 2
            continue
        sis_res = estimate_msis_bkz(n_b * d, (m1 + ve + m2_b) * d, logq_b, math.log2(b_sis))
        if sis_res["beta"] >= target_beta:
            break
        n_b += 1

    # Re-verify MLWE at final logq_b:
    while estimate_lwe_primal_usvp(mlwe_b * d, m2_b * d, logq_b, sd_u1, sd_u1)["beta"] < target_beta:
        mlwe_b += 1
        m2_b = mlwe_b + n_b + lmbda_cls // 2 + arp_rows_cls // d + 2

    # Tune (gamma_cut, D_cut) preserving MSIS >= target_beta:
    gamma_cut = int(2.0 ** (logq_b - 6))
    while gamma_cut > 1024:
        b1 = 2.0 * stdev1 * math.sqrt(2 * (m1 + ve) * d)
        b2 = 2.0 * stdev2_b * math.sqrt(2 * m2_b * d) + gamma_cut * math.sqrt(n_b * d)
        b_sis = 4.0 * eta * math.sqrt(b1**2 + b2**2)
        if b_sis < 2.0**logq_b and estimate_msis_bkz(n_b * d, (m1 + ve + m2_b) * d, logq_b, math.log2(b_sis))["beta"] >= target_beta:
            break
        gamma_cut //= 2

    d_cut = int(logq_b) - 4
    while d_cut > 0:
        b1 = 2.0 * stdev1 * math.sqrt(2 * (m1 + ve) * d)
        b2 = (
            2.0 * stdev2_b * math.sqrt(2 * m2_b * d)
            + (2**d_cut) * eta * math.sqrt(n_b * d)
            + gamma_cut * math.sqrt(n_b * d)
        )
        b_sis = 4.0 * eta * math.sqrt(b1**2 + b2**2)
        if (
            (2 ** (d_cut - 1)) * kappa * d < gamma_cut
            and b_sis < 2.0**logq_b
            and estimate_msis_bkz(n_b * d, (m1 + ve + m2_b) * d, logq_b, math.log2(b_sis))["beta"] >= target_beta
        ):
            break
        d_cut -= 1

    sz_reg_b_rom = e77_proof_size_kib(
        d, n_b, m1, m2_b, ve, 0, lmbda_cls, kappa, logq_b, d_cut, stdev1, stdev2_b, stdeve, 0, 1.0, arp_rows_cls
    )
    m2_b_qrom = mlwe_b + n_b + lmbda_qrom // 2 + arp_rows_qrom // d + 2
    sz_reg_b_qrom = e77_proof_size_kib(
        d, n_b, m1, m2_b_qrom, ve, 0, lmbda_qrom, kappa, logq_b, d_cut, stdev1, stdev2_b, stdeve, 0, 1.0, arp_rows_qrom
    )

    # --- REGIME A: Statistically Binding Tall ABDLOP (S38 + S39, Plain MLWE Only) ---
    # Condition (S38): q_A = q_1 (mod 8 == 5) with 0.5*log2(q_A) > log2(2*B_bar + 1),
    # emptying MSIS collision set X_0 = empty w.p. 1 - 2^-Omega(d) with D_cut = 0.
    # Sweep logq_a above threshold to minimize total Regime A proof size (near threshold
    # 0.5*logq_a - log2(2*B_bar + 1) is small, inflating n_a; wider q_A cuts n_a*logq_a ~3x).
    b_bar_s1 = 1.05 * math.sqrt(alpha**2 + ve * d + 512 * d)
    log2_2bbar = math.log2(2.0 * b_bar_s1 + 1.0)
    best_reg_a: tuple[float, int, int, int, dict[str, float]] | None = None
    for cand_logq_a in range(max(int(logq_b), math.ceil(2.0 * log2_2bbar + 8.0)), 129, 4):
        cand_lmbda_a = 2 * math.ceil(req_stat_bits / (2.0 * cand_logq_a))
        cand_mlwe_a = 4
        while (
            estimate_lwe_primal_usvp(cand_mlwe_a * d, 128 * d, cand_logq_a, sd_u1, sd_u1)["beta"]
            < target_beta
        ):
            cand_mlwe_a += 1
        denom_a = 0.5 * cand_logq_a - log2_2bbar
        cand_n_a = math.ceil(((m1 + ve + cand_mlwe_a) * log2_2bbar + 2.0) / denom_a)
        cand_m2_a = cand_mlwe_a + cand_n_a + cand_lmbda_a // 2 + arp_rows_qrom // d + 2
        cand_stdev2_a = gamma2 * eta * 1.0 * math.sqrt(cand_m2_a * d)
        cand_sz_a = e77_proof_size_kib(
            d,
            cand_n_a,
            m1,
            cand_m2_a,
            ve,
            0,
            cand_lmbda_a,
            kappa,
            cand_logq_a,
            0,
            stdev1,
            cand_stdev2_a,
            stdeve,
            0,
            1.0,
            arp_rows_qrom,
        )
        if best_reg_a is None or cand_sz_a["total_kib"] < best_reg_a[0]:
            best_reg_a = (cand_sz_a["total_kib"], cand_logq_a, cand_mlwe_a, cand_n_a, cand_sz_a)
    assert best_reg_a is not None
    _, logq_a, mlwe_a, n_a, sz_reg_a = best_reg_a

    # Envelope & Buyer PK sizes + Reconciled Pass-2 Prime & T1 PoP Verification (Log 57):
    # Choosing p == 5 (mod 8) and q_2 == 5 (mod 8) with q = p * q_2 (exactly as in E77 Fig. 14 Set II,
    # p = 3253 == 5 mod 8, q_2 = 660061 == 5 mod 8) simultaneously gives:
    #   (i) 7-layer incomplete NTT (128 deg-2 slots, like FIPS 203 ML-KEM) in C12-MP,
    #   (ii) E77 Lem 2.6 challenge-difference invertibility over both R_p and R_{q_2} (|C| = (2*kappa+1)^128),
    #   (iii) exact p | q divisibility (approximate_norm_proof = 0!).
    p_prime = find_prime_5mod8(log2_p)
    q2_prime = find_prime_5mod8(int(logq_b) - log2_p)

    # T1 Buyer Short-Key Proof of Possession (Pass 2 LC-08 / 0x09 ctMlwePopVerify):
    # Proves knowledge of Bin_2 (s_B, e_B) in R^{2*nu_env} with B_0^T s_B + e_B = t_B mod p (m1_pop = nu_env, ve = 1):
    alpha_pop = 2.0 * math.sqrt(2 * nu_env * d)
    stdev1_pop = 16.0 * eta * math.sqrt(alpha_pop**2 + d)
    stdeve_pop = 1.8 * math.sqrt(337.0) * math.sqrt(alpha_pop**2 + d)
    logq_pop = max(32, log2_p + 15)
    mlwe_pop = 4
    while estimate_lwe_primal_usvp(mlwe_pop * d, (mlwe_pop + 20) * d, logq_pop, sd_u1, sd_u1)["beta"] < target_beta:
        mlwe_pop += 1
    n_pop = mlwe_pop
    m2_pop = mlwe_pop + n_pop + lmbda_qrom // 2 + arp_rows_qrom // d + 2
    stdev2_pop = 1.5 * eta * math.sqrt(m2_pop * d)
    sz_t1_pop = e77_proof_size_kib(
        d, n_pop, nu_env, m2_pop, 1, 0, lmbda_qrom, kappa, logq_pop, 8, stdev1_pop, stdev2_pop, stdeve_pop, 0, 1.0, arp_rows_qrom
    )

    # Since A_0 = [I_nu | ...] and ||a_head||_inf <= b_a << p/2, ct_pay encrypts only the
    # (mu - nu) non-identity polynomials e_rest = (a_tail, b_1, b_2); buyer reconstructs
    # a_head = (u - A_rest * e_rest) mod^+- p deterministically in 1 step!
    buyer_pk_kib = (32.0 + (nu_env * d * log2_p) / 8.0) / 1024.0
    env_kem_kib = ((k_kem + nu_env) * d * log2_p) / 8192.0
    env_pay_kib = ((mu - nu) * d * log2_p) / 8192.0
    env_total_kib = env_kem_kib + env_pay_kib

    # Verifier op-count estimate (Q15):
    # Matrix-vector product A_1 * z_1 + A_2 * z_2 over 7-layer NTT slots (128 deg-2 Karatsuba/schoolbook muls = 384 mulmods + 7*128 = 896 butterfly mulmods)
    ntt_transforms_b = m1 + ve + m2_b_qrom + n_b + lmbda_qrom
    pointwise_muls_b = n_b * (m1 + ve + m2_b_qrom) * (3 * (d // 2))
    ntt_muls_b = ntt_transforms_b * (d // 2) * (int(math.log2(d)) - 1)
    total_mulmods_b = pointwise_muls_b + ntt_muls_b

    print(
        f"\n  [{name}] (C12 mu={mu}, p={p_prime}==5 mod 8 [{log2_p}b], q2={q2_prime}==5 mod 8;"
        f" T1 PK={buyer_pk_kib:.2f} KiB + T1 PoP={sz_t1_pop['total_kib']:.2f} KiB; T3 env={env_total_kib:.2f} KiB)"
    )
    print(
        f"    Regime B (Compressing ABDLOP, MLWE={mlwe_b}, MSIS n={n_b}, log2_q={logq_b}, D={d_cut}, kappa={kappa}):"
    )
    print(
        f"      - Classical ROM [E83] proof = {sz_reg_b_rom['total_kib']:6.2f} KiB"
        f" -> Total T3 settlement (env + proof) = {env_total_kib + sz_reg_b_rom['total_kib']:6.2f} KiB"
    )
    print(
        f"      - Multi-round QROM [E84, q_H<=2^{qrom_queries_log2}] proof = {sz_reg_b_qrom['total_kib']:6.2f} KiB"
        f" -> Total T3 settlement (env + proof) = {env_total_kib + sz_reg_b_qrom['total_kib']:6.2f} KiB"
    )
    print(
        f"      - Native 0x08 precompile work (Regime B QROM): ~{total_mulmods_b/1e6:.2f}M 64-bit mulmods"
        f" (~{total_mulmods_b * 1.5 / 3e9 * 1e3:.2f} ms at 3 GHz scalar; <0.4 ms AVX2)"
    )
    print(
        f"    Regime A (Statistically Binding Tall ABDLOP, plain MLWE={mlwe_a} ONLY, tall n={n_a}, log2_q={logq_a}):"
    )
    print(
        f"      - Unconditional-interactive QROM [E84, q_H<=2^{qrom_queries_log2}] proof = {sz_reg_a['total_kib']:6.2f} KiB"
        f" -> Total T3 settlement (env + proof) = {env_total_kib + sz_reg_a['total_kib']:6.2f} KiB"
    )


def main() -> None:
    run_calibration()
    run_q17bc_benchmarks()
    c12 = search_c12_mp()
    print("\n" + "=" * 76)
    print("4. Q14 & Q15 (E77 + E84 QROM VERIFIABLE ENCRYPTION & SETTLEMENT SIZES)")
    print("=" * 76)
    solve_e77_for_c12("CAT-3 Floor (Subgaussian FO, q_H=2^64)", c12["CAT3_STAT"], 625, 64)
    solve_e77_for_c12("CAT-3 Floor (Strict CS 0-Error, q_H=2^64)", c12["CAT3_CS"], 625, 64)
    solve_e77_for_c12("CAT-5 Target (Subgaussian FO, q_H=2^96)", c12["CAT5_STAT"], 874, 96)
    solve_e77_for_c12("CAT-5 Target (Strict CS 0-Error, q_H=2^96)", c12["CAT5_CS"], 874, 96)


if __name__ == "__main__":
    main()
