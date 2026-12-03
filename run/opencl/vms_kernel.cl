/*
 * This file is part of John the Ripper password cracker,
 *
 * OpenVMS Purdy ($V$) OpenCL kernel added by Giuseppe Marco Randazzo
 * <gmrandazzo@gmail.com> in 2026, no rights reserved.
 *
 * OpenCL port of the OpenVMS Purdy password hash (uaf_hash.c from
 * John the Ripper jumbo). Carries vms_crypt, the format kernel used by
 * src/vms_opencl_fmt_plug.c (one work-item per (password, alg, salt,
 * username) tuple), plus the debug/bench/probe kernels used by the
 * validation harness.
 *
 * Math: collapse password/salt/username into a 64-bit word U, then evaluate
 * the Purdy polynomial mod P = 2^64-59. All arithmetic is 64-bit integer;
 * no tables, no data-dependent memory access.
 */

#define P_MOD 0xFFFFFFFFFFFFFFC5UL /* 2^64 - 59 */
#define A59 59UL

/* PQADD_R0: U + Y mod P (inputs < P) */
inline ulong pq_add(ulong u, ulong y)
{
    ulong r = u + y;
    if ((~0UL - u) < y) /* 64-bit carry: 2^64 == 59 (mod P) */
        return r + A59;
    if (r >= P_MOD)
        r -= P_MOD;
    return r;
}

/* PQMOD_R0: x mod P for any 64-bit x (only top 58 values exceed P) */
inline ulong pqmod(ulong x)
{
    return (x < P_MOD) ? x : x + A59;
}

/* PQLSH_R0: 2^32 * U mod P */
inline ulong pq_lsh32(ulong u)
{
    ulong stack = pqmod((ulong)(uint)(u >> 32) * A59); /* v * 59 */
    return pq_add(u << 32, stack);
}

/* PQMUL_ADD: U * Y + X mod P (inputs < P; pass use_x=0 to skip X) */
inline ulong pq_mul(ulong U, ulong Y, ulong X, int use_x)
{
    uint u = (uint)U, v = (uint)(U >> 32);
    uint y = (uint)Y, z = (uint)(Y >> 32);

    ulong stack = pqmod((ulong)v * z);
    ulong part1 = pq_lsh32(stack);          /* 2^32*(v*z) */
    stack = pqmod((ulong)v * y);
    ulong part2 = pqmod((ulong)u * z);
    ulong part3 = pq_add(stack, part2);     /* v*y + u*z */
    part1 = pq_lsh32(pq_add(part1, part3)); /* 2^64*(v*z) + 2^32*(v*y+u*z) */
    stack = pqmod((ulong)u * y);
    if (use_x)
        stack = pq_add(stack, X);
    return pq_add(part1, stack);
}

/* PQEXP_pair: r0 = X^n0, r1 = X^n1 (mod P) sharing the squaring chain */
inline void pqexp_pair(ulong X, int highbit, uint n0, uint n1,
                       ulong *r0, ulong *r1, int use_r1)
{
    ulong b2[32];
    int i = 0;

    b2[0] = X;
    for (int hb = highbit; hb > 1; hb--, i++)
        b2[i + 1] = pq_mul(b2[i], b2[i], 0, 0);

    int is_one = 1;
    for (i = 0; n0 != 0; i++, n0 >>= 1) {
        if (n0 & 1) {
            if (is_one) { is_one = 0; *r0 = b2[i]; }
            else *r0 = pq_mul(*r0, b2[i], 0, 0);
        }
    }
    if (!use_r1)
        return;
    is_one = 1;
    for (i = 0; n1 != 0; i++, n1 >>= 1) {
        if (n1 & 1) {
            if (is_one) { is_one = 0; *r1 = b2[i]; }
            else *r1 = pq_mul(*r1, b2[i], 0, 0);
        }
    }
}

/* Purdy(): f(U) = U^n0 + U^n1*C1 + U^3*C2 + U^2*C3 + U*C4 + C5 mod P
 *
 * Exponents are compile-time constants, so the squaring chains are fully
 * unrolled into scalars: a dynamically indexed b2[32] array would spill to
 * local memory and throttle the kernel.
 */
inline ulong purdy_poly(ulong U)
{
    const ulong C1 = 0xFFFFFFFFFFFFFFADUL; /* 2^64 - 83  */
    const ulong C2 = 0xFFFFFFFFFFFFFF4DUL; /* 2^64 - 179 */
    const ulong C3 = 0xFFFFFFFFFFFFFEFFUL; /* 2^64 - 257 */
    const ulong C4 = 0xFFFFFFFFFFFFFEBDUL; /* 2^64 - 323 */
    const ulong C5 = 0xFFFFFFFFFFFFFE95UL; /* 2^64 - 363 */

    ulong X = U;
    if (X >= P_MOD)
        X += A59; /* X mod P */

    /* s[i] = X^(2^i), i = 0..15 */
    ulong s0 = X;
    ulong s1 = pq_mul(s0, s0, 0, 0);
    ulong s2 = pq_mul(s1, s1, 0, 0);
    ulong s3 = pq_mul(s2, s2, 0, 0);
    ulong s4 = pq_mul(s3, s3, 0, 0);
    ulong s5 = pq_mul(s4, s4, 0, 0);
    ulong s6 = pq_mul(s5, s5, 0, 0);
    ulong s7 = pq_mul(s6, s6, 0, 0);
    ulong s8 = pq_mul(s7, s7, 0, 0);
    ulong s9 = pq_mul(s8, s8, 0, 0);
    ulong s10 = pq_mul(s9, s9, 0, 0);
    ulong s11 = pq_mul(s10, s10, 0, 0);
    ulong s12 = pq_mul(s11, s11, 0, 0);
    ulong s13 = pq_mul(s12, s12, 0, 0);
    ulong s14 = pq_mul(s13, s13, 0, 0);
    ulong s15 = pq_mul(s14, s14, 0, 0);

    /* X^(n0-n1) = X^60, 60 = 0b111100 -> bits 2,3,4,5 */
    ulong X_n0Mn1 = pq_mul(s2, s3, 0, 0);
    X_n0Mn1 = pq_mul(X_n0Mn1, s4, 0, 0);
    X_n0Mn1 = pq_mul(X_n0Mn1, s5, 0, 0);
    ulong part1 = pq_add(X_n0Mn1, C1);

    /* X^na = X^37449, 37449 = 0b1001001001001001 -> bits 0,3,6,9,12,15 */
    ulong X_na = pq_mul(s0, s3, 0, 0);
    X_na = pq_mul(X_na, s6, 0, 0);
    X_na = pq_mul(X_na, s9, 0, 0);
    X_na = pq_mul(X_na, s12, 0, 0);
    X_na = pq_mul(X_na, s15, 0, 0);

    /* X_na^nb = X_na^448, 448 = 0b111000000 -> bits 6,7,8 of X_na chain */
    ulong t1 = pq_mul(X_na, X_na, 0, 0);
    ulong t2 = pq_mul(t1, t1, 0, 0);
    ulong t3 = pq_mul(t2, t2, 0, 0);
    ulong t4 = pq_mul(t3, t3, 0, 0);
    ulong t5 = pq_mul(t4, t4, 0, 0);
    ulong t6 = pq_mul(t5, t5, 0, 0);
    ulong t7 = pq_mul(t6, t6, 0, 0);
    ulong t8 = pq_mul(t7, t7, 0, 0);
    ulong X_na_nb = pq_mul(t6, t7, 0, 0);
    X_na_nb = pq_mul(X_na_nb, t8, 0, 0);

    ulong X_n1 = pq_mul(X_na_nb, X, 0, 0); /* X^na^nb * X = X^n1 */

    ulong part2 = pq_mul(X, C2, C3, 1); /* X*C2 + C3 */
    part2 = pq_mul(X, part2, C4, 1);    /* (X^2*C2 + X*C3 + C4) */
    part2 = pq_mul(X, part2, C5, 1);    /* X^3*C2 + X^2*C3 + X*C4 + C5 */

    return pq_mul(part1, X_n1, part2, 1);
}

/* COLLAPSE_R2: add string bytes cyclically into U; Purdy_S rotates after
 * every 8th byte. Byte adds wrap mod 256 within each byte (no carries). */
inline ulong collapse(const uchar *s, int len, ulong U, int purdy_s)
{
    for (int r0 = len; r0 != 0; r0--) {
        int r1 = r0 & 7;
        int sh = r1 * 8;
        uchar b = (uchar)(U >> sh) + s[len - r0];
        U = (U & ~(0xFFUL << sh)) | ((ulong)b << sh);
        if (purdy_s && r1 == 7) {
            uint lo = (uint)U, hi = (uint)(U >> 32);
            lo = (lo << 1) | (lo >> 31);
            hi = (hi << 1) | (hi >> 31);
            U = ((ulong)hi << 32) | (ulong)lo;
        }
    }
    return U;
}

/* Salt fold: b[4] += salt>>8; carry b[3]+(salt&0xff) into b[4]; b[3] += low */
inline ulong add_salt(ulong U, ushort salt)
{
    uchar b4 = (uchar)(U >> 32) + (uchar)(salt >> 8);
    U = (U & ~(0xFFUL << 32)) | ((ulong)b4 << 32);
    uchar b3 = (uchar)(U >> 24);
    if ((uint)b3 + (uint)(salt & 0xFF) > 255) {
        b4 = (uchar)(U >> 32) + 1;
        U = (U & ~(0xFFUL << 32)) | ((ulong)b4 << 32);
    }
    b3 = b3 + (uchar)(salt & 0xFF);
    U = (U & ~(0xFFUL << 24)) | ((ulong)b3 << 24);
    return U;
}

#define PW_STRIDE 32
#define UN_STRIDE 16

__kernel void vms_hash(__global const uchar *pw,
                       __global const uchar *pw_len,
                       __global const uchar *alg,
                       __global const ushort *salt,
                       __global const uchar *uname,
                       __global const uchar *un_len,
                       __global ulong *out)
{
    size_t gid = get_global_id(0);
    int plen = pw_len[gid];
    if (plen == 0) { /* null password hashes to 0 */
        out[gid] = 0;
        return;
    }
    int a = alg[gid];

    uchar pbuf[PW_STRIDE];
    for (int i = 0; i < plen; i++)
        pbuf[i] = pw[gid * PW_STRIDE + i];

    uchar ubuf[12];
    int ulen;
    if (a == 1) { /* PURDY: blank-padded 12-char username */
        int n = un_len[gid];
        for (int i = 0; i < 12; i++)
            ubuf[i] = (i < n) ? uname[gid * UN_STRIDE + i] : ' ';
        ulen = 12;
    } else { /* PURDY_V / PURDY_S: trailing blanks stripped */
        ulen = un_len[gid];
        while (ulen > 0 && uname[gid * UN_STRIDE + ulen - 1] == ' ')
            ulen--;
        for (int i = 0; i < ulen; i++)
            ubuf[i] = uname[gid * UN_STRIDE + i];
    }

    ulong U = 0;
    if (a == 3) /* Purdy_S preloads the plaintext length */
        U = (ulong)(uint)plen;
    U = collapse(pbuf, plen, U, a == 3);
    U = add_salt(U, salt[gid]);
    U = collapse(ubuf, ulen, U, a == 3);

    out[gid] = purdy_poly(U);
}

/* Debug: stage trace for vector 0 (USER / alg 3 / salt 64421 / UCX$FTP). */
__kernel void vms_debug(__global ulong *stages)
{
    uchar pbuf[4] = {'U', 'S', 'E', 'R'};
    uchar ubuf[7] = {'U', 'C', 'X', '$', 'F', 'T', 'P'};
    ushort salt = 64421;

    ulong U = 4; /* Purdy_S preload */
    stages[0] = U;
    U = collapse(pbuf, 4, U, 1);
    stages[1] = U;
    U = add_salt(U, salt);
    stages[2] = U;
    U = collapse(ubuf, 7, U, 1);
    stages[3] = U;
    U = purdy_poly(U);
    stages[4] = U;
}

__kernel void vms_poly_probe(__global ulong *out)
{
    out[0] = purdy_poly(0x0123456789abcdefUL);
}

/* Debug: Purdy intermediates for the same probe input. */
__kernel void vms_poly_trace(__global ulong *t)
{
    const ulong C1 = 0xFFFFFFFFFFFFFFADUL;
    const ulong C2 = 0xFFFFFFFFFFFFFF4DUL;
    const ulong C3 = 0xFFFFFFFFFFFFFEFFUL;
    const ulong C4 = 0xFFFFFFFFFFFFFEBDUL;
    const ulong C5 = 0xFFFFFFFFFFFFFE95UL;

    ulong X = 0x0123456789abcdefUL;
    if (X >= P_MOD)
        X += A59;
    t[0] = X;
    ulong X_n0Mn1, X_na, X_na_nb, X_n1, part1, part2;
    pqexp_pair(X, 16, 60, 37449, &X_n0Mn1, &X_na, 1);
    t[1] = X_n0Mn1;
    t[2] = X_na;
    part1 = pq_add(X_n0Mn1, C1);
    t[3] = part1;
    pqexp_pair(X_na, 9, 448, 0, &X_na_nb, NULL, 0);
    t[4] = X_na_nb;
    X_n1 = pq_mul(X_na_nb, X, 0, 0);
    t[5] = X_n1;
    part2 = pq_mul(X, C2, C3, 1);
    part2 = pq_mul(X, part2, C4, 1);
    part2 = pq_mul(X, part2, C5, 1);
    t[6] = part2;
    t[7] = pq_mul(part1, X_n1, part2, 1);
}

/* Bench: pure polynomial throughput, no byte-array pre-processing. */
__kernel void vms_poly_bench(__global ulong *out, uint n_inner)
{
    size_t gid = get_global_id(0);
    ulong U = ((ulong)gid * 0x9E3779B97F4A7C15UL) | 1;
    ulong acc = 0;
    for (uint i = 0; i < n_inner; i++)
        acc ^= purdy_poly(U + i);
    out[gid] = acc;
}

/*
 * john format kernel (vms-opencl): one work-item per candidate, current
 * salt passed by value. Candidate record: 32 password bytes + 1 length
 * byte (33-byte stride). Non-PWDMIX accounts hash the upcased candidate,
 * mirroring uaf_test_password().
 */

/* Collapse password bytes from a global record, optionally upcasing a-z. */
inline ulong vcollapse(__global const uchar *s, int len, ulong U, int purdy_s,
                       int upcase)
{
    for (int r0 = len; r0 != 0; r0--) {
        int r1 = r0 & 7;
        int sh = r1 * 8;
        uchar c = s[len - r0];
        if (upcase && c >= 'a' && c <= 'z')
            c -= 32;
        uchar b = (uchar)(U >> sh) + c;
        U = (U & ~(0xFFUL << sh)) | ((ulong)b << sh);
        if (purdy_s && r1 == 7) {
            uint lo = (uint)U, hi = (uint)(U >> 32);
            lo = (lo << 1) | (lo >> 31);
            hi = (hi << 1) | (hi >> 31);
            U = ((ulong)hi << 32) | (ulong)lo;
        }
    }
    return U;
}

/* Username fold from a 16-byte value packed into two ulongs (LE byte order). */
inline ulong vfold_uname(ulong U, ulong lo, ulong hi, int unlen, int alg)
{
    int n = (alg == 1) ? 12 : unlen;
    for (int r0 = n; r0 != 0; r0--) {
        int r1 = r0 & 7;
        int sh = r1 * 8;
        int p = n - r0;
        uchar c = ' ';
        if (p < unlen)
            c = (uchar)((p < 8 ? lo >> (p * 8) : hi >> ((p - 8) * 8)) & 0xFF);
        uchar b = (uchar)(U >> sh) + c;
        U = (U & ~(0xFFUL << sh)) | ((ulong)b << sh);
        if (alg == 3 && r1 == 7) {
            uint wlo = (uint)U, whi = (uint)(U >> 32);
            wlo = (wlo << 1) | (wlo >> 31);
            whi = (whi << 1) | (whi >> 31);
            U = ((ulong)whi << 32) | (ulong)wlo;
        }
    }
    return U;
}

__kernel void vms_crypt(__global const uchar *pw, /* 33-byte records */
                        __global ulong *out,
                        ulong sfi, /* salt | alg<<16 | pwdmix<<24 | unlen<<32 */
                        ulong un_lo, ulong un_hi)
{
    size_t gid = get_global_id(0);
    __global const uchar *p = pw + gid * 33;
    int len = p[32];
    if (len == 0) { /* null password hashes to 0 */
        out[gid] = 0;
        return;
    }
    ushort salt = (ushort)(sfi & 0xFFFF);
    int alg = (int)((sfi >> 16) & 0xFF);
    int upcase = !((sfi >> 24) & 1); /* upcase unless PWDMIX */
    int unlen = (int)((sfi >> 32) & 0xFF);

    ulong U = (alg == 3) ? (ulong)(uint)len : 0;
    U = vcollapse(p, len, U, alg == 3, upcase);
    U = add_salt(U, salt);
    U = vfold_uname(U, un_lo, un_hi, unlen, alg);
    out[gid] = purdy_poly(U);
}
