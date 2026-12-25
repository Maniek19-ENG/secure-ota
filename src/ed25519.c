#include "ed25519.h"
#include "sha2.h"
#include <string.h>

/* ---- field arithmetic mod p = 2^255 - 19, 8 x 32-bit limbs, little endian ---- */

typedef uint32_t fe[8];

static const fe FE_P = {0xffffffedu,0xffffffffu,0xffffffffu,0xffffffffu,
                        0xffffffffu,0xffffffffu,0xffffffffu,0x7fffffffu};

static void fe_zero(fe r) { memset(r, 0, sizeof(fe)); }
static void fe_one(fe r)  { fe_zero(r); r[0] = 1; }
static void fe_copy(fe r, const fe a) { memcpy(r, a, sizeof(fe)); }

static int fe_cmp(const fe a, const fe b) {
    for (int i = 7; i >= 0; i--) {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static uint32_t sub_borrow(fe r, const fe a, const fe b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)t;
        borrow = (t >> 63) & 1;
    }
    return (uint32_t)borrow;
}

static void fe_reduce_once(fe r) { fe t; if (sub_borrow(t, r, FE_P) == 0) fe_copy(r, t); }

static void fe_add(fe r, const fe a, const fe b) {
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t t = (uint64_t)a[i] + b[i] + carry;
        r[i] = (uint32_t)t; carry = t >> 32;
    }
    /* carry can only be 1; fold 2^256 = 38 mod p */
    if (carry) {
        uint64_t c = 38;
        for (int i = 0; i < 8 && c; i++) { uint64_t t = (uint64_t)r[i] + c; r[i] = (uint32_t)t; c = t >> 32; }
    }
    fe_reduce_once(r);
}

static void fe_sub(fe r, const fe a, const fe b) {
    fe t; fe_copy(t, a);
    if (fe_cmp(t, b) < 0) {        /* add p twice-safe: a < b so a + p >= b */
        uint64_t carry = 0;
        for (int i = 0; i < 8; i++) {
            uint64_t s = (uint64_t)t[i] + FE_P[i] + carry;
            t[i] = (uint32_t)s; carry = s >> 32;
        }
    }
    sub_borrow(r, t, b);
    fe_reduce_once(r);
}

static void fe_mul(fe r, const fe a, const fe b) {
    uint64_t t[16];
    memset(t, 0, sizeof t);
    for (int i = 0; i < 8; i++) {
        uint64_t carry = 0;
        for (int j = 0; j < 8; j++) {
            uint64_t cur = t[i + j] + (uint64_t)a[i] * b[j] + carry;
            t[i + j] = cur & 0xffffffffu;
            carry = cur >> 32;
        }
        int k = i + 8;
        while (carry) { uint64_t cur = t[k] + carry; t[k] = cur & 0xffffffffu; carry = cur >> 32; k++; }
    }
    /* fold: value = lo + 38 * hi  (2^256 == 38 mod p) */
    uint64_t acc[9];
    memset(acc, 0, sizeof acc);
    for (int i = 0; i < 8; i++) acc[i] = t[i];
    uint64_t carry = 0;
    for (int i = 0; i < 8; i++) {
        uint64_t cur = acc[i] + 38 * t[i + 8] + carry;
        acc[i] = cur & 0xffffffffu;
        carry = cur >> 32;
    }
    acc[8] = carry;
    /* fold the one remaining word */
    carry = 0;
    uint64_t top = acc[8];
    for (int i = 0; i < 8; i++) {
        uint64_t cur = acc[i] + (i == 0 ? 38 * top : 0) + carry;
        acc[i] = cur & 0xffffffffu;
        carry = cur >> 32;
    }
    if (carry) {
        uint64_t c = 38 * carry, k = 0;
        while (c && k < 8) { uint64_t cur = acc[k] + c; acc[k] = cur & 0xffffffffu; c = cur >> 32; k++; }
    }
    for (int i = 0; i < 8; i++) r[i] = (uint32_t)acc[i];
    /* top bit folding: r may still be >= p, and bit 255 may be set */
    while (r[7] >> 31) {
        r[7] &= 0x7fffffffu;
        uint64_t c = 19;
        for (int i = 0; i < 8 && c; i++) { uint64_t cur = (uint64_t)r[i] + c; r[i] = (uint32_t)cur; c = cur >> 32; }
    }
    fe_reduce_once(r);
    fe_reduce_once(r);
}

static void fe_sq(fe r, const fe a) { fe_mul(r, a, a); }

/* r = a^(2^n) * b-chain helper: exponentiation by a fixed exponent */
static void fe_pow(fe r, const fe a, const uint8_t *exp_be, int exp_bytes) {
    fe acc; fe_one(acc);
    for (int i = 0; i < exp_bytes; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            fe_sq(acc, acc);
            if ((exp_be[i] >> bit) & 1) fe_mul(acc, acc, a);
        }
    }
    fe_copy(r, acc);
}

/* a^(p-2) = a^-1 */
static void fe_inv(fe r, const fe a) {
    static const uint8_t e[32] = {
        0x7f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xeb};
    fe_pow(r, a, e, 32);
}

/* a^((p-5)/8), the exponent used when recovering x from y */
static void fe_pow_p58(fe r, const fe a) {
    static const uint8_t e[32] = {
        0x0f,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfd};
    fe_pow(r, a, e, 32);
}

static int fe_is_zero(const fe a) {
    uint32_t acc = 0;
    for (int i = 0; i < 8; i++) acc |= a[i];
    return acc == 0;
}

static int fe_eq(const fe a, const fe b) { return fe_cmp(a, b) == 0; }

static void fe_from_bytes(fe r, const uint8_t in[32]) {
    for (int i = 0; i < 8; i++)
        r[i] = (uint32_t)in[4*i] | ((uint32_t)in[4*i+1] << 8) |
               ((uint32_t)in[4*i+2] << 16) | ((uint32_t)in[4*i+3] << 24);
    r[7] &= 0x7fffffffu;
}

static void fe_to_bytes(uint8_t out[32], const fe a) {
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (uint8_t)(a[i]);
        out[4*i+1] = (uint8_t)(a[i] >> 8);
        out[4*i+2] = (uint8_t)(a[i] >> 16);
        out[4*i+3] = (uint8_t)(a[i] >> 24);
    }
}

static int fe_is_negative(const fe a) { return a[0] & 1; }

static void fe_neg(fe r, const fe a) { fe z; fe_zero(z); fe_sub(r, z, a); }

/* ---- group arithmetic, extended coordinates (X:Y:Z:T), X*Y = Z*T ---- */

typedef struct { fe X, Y, Z, T; } ge;

/* d = -121665/121666 */
static const fe GE_D = {0x135978a3u,0x75eb4dcau,0x4141d8abu,0x00700a4du,
                        0x7779e898u,0x8cc74079u,0x2b6ffe73u,0x52036ceeu};
/* sqrt(-1) */
static const fe SQRT_M1 = {0x4a0ea0b0u,0xc4ee1b27u,0xad2fe478u,0x2f431806u,
                           0x3dfbd7a7u,0x2b4d0099u,0x4fc1df0bu,0x2b832480u};
/* base point B */
static const fe GE_BX = {0x8f25d51au,0xc9562d60u,0x9525a7b2u,0x692cc760u,
                         0xfdd6dc5cu,0xc0a4e231u,0xcd6e53feu,0x216936d3u};
static const fe GE_BY = {0x66666658u,0x66666666u,0x66666666u,0x66666666u,
                         0x66666666u,0x66666666u,0x66666666u,0x66666666u};

static void ge_zero(ge *p) { fe_zero(p->X); fe_one(p->Y); fe_one(p->Z); fe_zero(p->T); }

static void ge_add(ge *r, const ge *p, const ge *q) {
    fe A,B,C,D,E,F,G,H,t0,t1;
    fe_sub(t0, p->Y, p->X); fe_sub(t1, q->Y, q->X); fe_mul(A, t0, t1);
    fe_add(t0, p->Y, p->X); fe_add(t1, q->Y, q->X); fe_mul(B, t0, t1);
    fe_mul(C, p->T, q->T); fe_mul(C, C, GE_D); fe_add(C, C, C);
    fe_mul(D, p->Z, q->Z); fe_add(D, D, D);
    fe_sub(E, B, A);
    fe_sub(F, D, C);
    fe_add(G, D, C);
    fe_add(H, B, A);
    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

static void ge_dbl(ge *r, const ge *p) { ge q; memcpy(&q, p, sizeof q); ge_add(r, p, &q); }

static int ge_from_bytes(ge *r, const uint8_t in[32]) {
    fe u, v, v3, vxx, x, y, t;
    fe_from_bytes(y, in);
    fe_copy(r->Y, y);
    fe_one(r->Z);
    fe_sq(u, y);                 /* u = y^2        */
    fe_mul(v, u, GE_D);          /* v = d*y^2      */
    fe_sub(u, u, r->Z);          /* u = y^2 - 1    */
    fe_add(v, v, r->Z);          /* v = d*y^2 + 1  */

    fe_sq(v3, v); fe_mul(v3, v3, v);           /* v^3 */
    fe_sq(x, v3); fe_mul(x, x, v); fe_mul(x, x, u);  /* u * v^7 */
    fe_pow_p58(x, x);
    fe_mul(x, x, v3); fe_mul(x, x, u);         /* x = u*v^3 * (u*v^7)^((p-5)/8) */

    fe_sq(vxx, x); fe_mul(vxx, vxx, v);
    fe_sub(t, vxx, u);
    if (!fe_is_zero(t)) {
        fe_add(t, vxx, u);
        if (!fe_is_zero(t)) return 0;          /* not a point */
        fe_mul(x, x, SQRT_M1);
    }
    if (fe_is_negative(x) != ((in[31] >> 7) & 1)) fe_neg(x, x);
    if (fe_is_zero(x) && ((in[31] >> 7) & 1)) return 0;   /* x = 0, sign 1 is illegal */
    fe_copy(r->X, x);
    fe_mul(r->T, r->X, r->Y);
    return 1;
}

static void ge_to_bytes(uint8_t out[32], const ge *p) {
    fe zi, x, y;
    fe_inv(zi, p->Z);
    fe_mul(x, p->X, zi);
    fe_mul(y, p->Y, zi);
    fe_to_bytes(out, y);
    out[31] |= (uint8_t)(fe_is_negative(x) << 7);
}

/* r = s * p, variable time (all inputs public) */
static void ge_scalarmult(ge *r, const uint8_t s[32], const ge *p) {
    ge acc; ge_zero(&acc);
    for (int i = 255; i >= 0; i--) {
        ge_dbl(&acc, &acc);
        if ((s[i >> 3] >> (i & 7)) & 1) ge_add(&acc, &acc, p);
    }
    memcpy(r, &acc, sizeof acc);
}

/* ---- scalar arithmetic mod L ---- */

static const uint8_t L_LE[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10};

static int bytes_lt(const uint8_t a[32], const uint8_t b[32]) {
    for (int i = 31; i >= 0; i--) {
        if (a[i] < b[i]) return 1;
        if (a[i] > b[i]) return 0;
    }
    return 0;
}

/* out = in mod L, in is 64 bytes little endian; schoolbook shift-and-subtract */
static void sc_reduce64(uint8_t out[32], const uint8_t in[64]) {
    uint8_t r[33];
    memset(r, 0, sizeof r);
    for (int bit = 511; bit >= 0; bit--) {
        /* r <<= 1 */
        uint8_t carry = 0;
        for (int i = 0; i < 33; i++) {
            uint8_t nc = r[i] >> 7;
            r[i] = (uint8_t)((r[i] << 1) | carry);
            carry = nc;
        }
        r[0] |= (uint8_t)((in[bit >> 3] >> (bit & 7)) & 1);
        /* if r >= L, r -= L */
        int ge_l = 1;
        if (r[32]) ge_l = 1;
        else {
            ge_l = !bytes_lt(r, L_LE);
        }
        if (ge_l) {
            int borrow = 0;
            for (int i = 0; i < 32; i++) {
                int t = (int)r[i] - L_LE[i] - borrow;
                if (t < 0) { t += 256; borrow = 1; } else borrow = 0;
                r[i] = (uint8_t)t;
            }
            r[32] = (uint8_t)(r[32] - borrow);
        }
    }
    memcpy(out, r, 32);
}

int ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msg_len,
                   const uint8_t pubkey[32]) {
    ge A, R, sB, hA, check;
    uint8_t h[64], k[32], out[32];

    if (sig[63] & 0xe0) return 0;              /* S must be canonical */
    if (!bytes_lt(sig + 32, L_LE)) return 0;   /* S < L */

    if (!ge_from_bytes(&A, pubkey)) return 0;
    if (!ge_from_bytes(&R, sig)) return 0;

    sha512_ctx c;
    sha512_init(&c);
    sha512_update(&c, sig, 32);
    sha512_update(&c, pubkey, 32);
    sha512_update(&c, msg, msg_len);
    sha512_final(&c, h);
    sc_reduce64(k, h);

    /* check [S]B == R + [k]A  */
    ge B;
    fe_copy(B.X, GE_BX); fe_copy(B.Y, GE_BY); fe_one(B.Z); fe_mul(B.T, GE_BX, GE_BY);

    ge_scalarmult(&sB, sig + 32, &B);
    ge_scalarmult(&hA, k, &A);
    ge_add(&check, &R, &hA);

    uint8_t a_enc[32], b_enc[32];
    ge_to_bytes(a_enc, &sB);
    ge_to_bytes(b_enc, &check);
    uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (uint8_t)(a_enc[i] ^ b_enc[i]);
    (void)out; (void)fe_eq;
    return diff == 0;
}
