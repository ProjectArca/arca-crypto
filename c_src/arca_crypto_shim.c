#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

// ===== OS CSPRNG =====
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
int32_t arca_csprng_bytes(uint8_t* out, size_t len) {
    if (!out && len > 0) return -1;
    arc4random_buf(out, len);
    return 0;
}
#elif defined(__linux__)
#include <sys/random.h>
int32_t arca_csprng_bytes(uint8_t* out, size_t len) {
    if (!out && len > 0) return -1;
    ssize_t r = getrandom(out, len, 0);
    return (r == (ssize_t)len) ? 0 : -1;
}
#elif defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
int32_t arca_csprng_bytes(uint8_t* out, size_t len) {
    if (!out && len > 0) return -1;
    return BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 ? 0 : -1;
}
#else
int32_t arca_csprng_bytes(uint8_t* out, size_t len) {
    (void)out; (void)len;
    return -1;
}
#endif

uint64_t arca_csprng_u64(void) {
    uint64_t val = 0;
    arca_csprng_bytes((uint8_t*)&val, sizeof(val));
    return val;
}

// ===== Constant-Time Memory Comparison =====
int32_t arca_crypto_ct_eq(const uint8_t* a, const uint8_t* b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0 ? 1 : 0;
}

// ===== SHA-256 (FIPS 180-4) =====
static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} Sha256Ctx;

static void sha256_transform(Sha256Ctx* ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16)
             | ((uint32_t)block[i*4+2] << 8) | (uint32_t)block[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i-15], 7) ^ ROR32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR32(w[i-2], 17) ^ ROR32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=ctx->state[0], b=ctx->state[1], c=ctx->state[2], d=ctx->state[3];
    uint32_t e=ctx->state[4], f=ctx->state[5], g=ctx->state[6], h=ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}

static void sha256_init(Sha256Ctx* ctx) {
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(Sha256Ctx* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buf[ctx->buflen++] = data[i];
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(Sha256Ctx* ctx, uint8_t out[32]) {
    size_t i = ctx->buflen;
    ctx->bitlen += ctx->buflen * 8;
    ctx->buf[i++] = 0x80;
    if (i > 56) {
        while (i < 64) ctx->buf[i++] = 0;
        sha256_transform(ctx, ctx->buf);
        i = 0;
    }
    while (i < 56) ctx->buf[i++] = 0;
    for (int j = 0; j < 8; j++) {
        ctx->buf[56 + j] = (uint8_t)((ctx->bitlen >> (56 - j * 8)) & 0xff);
    }
    sha256_transform(ctx, ctx->buf);
    for (int j = 0; j < 8; j++) {
        out[j*4]   = (uint8_t)((ctx->state[j] >> 24) & 0xff);
        out[j*4+1] = (uint8_t)((ctx->state[j] >> 16) & 0xff);
        out[j*4+2] = (uint8_t)((ctx->state[j] >> 8) & 0xff);
        out[j*4+3] = (uint8_t)(ctx->state[j] & 0xff);
    }
}

const char* arca_crypto_sha256_hex(const char* input) {
    static __thread char hex[65];
    static const char* digits = "0123456789abcdef";
    uint8_t digest[32];
    Sha256Ctx ctx;
    sha256_init(&ctx);
    if (input) sha256_update(&ctx, (const uint8_t*)input, strlen(input));
    sha256_final(&ctx, digest);
    for (int i = 0; i < 32; i++) {
        hex[i*2]   = digits[(digest[i] >> 4) & 0xf];
        hex[i*2+1] = digits[digest[i] & 0xf];
    }
    hex[64] = '\0';
    return hex;
}

const char* arca_crypto_hmac_sha256_hex(const char* key, const char* msg) {
    static __thread char hex[65];
    static const char* digits = "0123456789abcdef";
    uint8_t k_pad[64];
    memset(k_pad, 0, 64);
    size_t klen = key ? strlen(key) : 0;
    if (klen > 64) {
        Sha256Ctx kctx;
        sha256_init(&kctx);
        sha256_update(&kctx, (const uint8_t*)key, klen);
        sha256_final(&kctx, k_pad);
    } else if (key) {
        memcpy(k_pad, key, klen);
    }

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k_pad[i] ^ 0x36;
        opad[i] = k_pad[i] ^ 0x5c;
    }

    uint8_t inner[32], outer[32];
    Sha256Ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    if (msg) sha256_update(&ctx, (const uint8_t*)msg, strlen(msg));
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, outer);

    for (int i = 0; i < 32; i++) {
        hex[i*2]   = digits[(outer[i] >> 4) & 0xf];
        hex[i*2+1] = digits[outer[i] & 0xf];
    }
    hex[64] = '\0';
    return hex;
}

// ===== ChaCha20 Stream Cipher (RFC 8439) =====
#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))
#define QR(a, b, c, d) \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);

void arca_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t* in, uint8_t* out, size_t len) {
    uint32_t state[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        0,0,0,0, 0,0,0,0,
        counter, 0,0,0
    };
    for (int i = 0; i < 8; i++) {
        state[4+i] = ((uint32_t)key[i*4]) | ((uint32_t)key[i*4+1]<<8) | ((uint32_t)key[i*4+2]<<16) | ((uint32_t)key[i*4+3]<<24);
    }
    for (int i = 0; i < 3; i++) {
        state[13+i] = ((uint32_t)nonce[i*4]) | ((uint32_t)nonce[i*4+1]<<8) | ((uint32_t)nonce[i*4+2]<<16) | ((uint32_t)nonce[i*4+3]<<24);
    }

    size_t offset = 0;
    while (offset < len) {
        uint32_t x[16];
        memcpy(x, state, sizeof(x));
        for (int i = 0; i < 10; i++) {
            QR(x[0], x[4], x[8],  x[12]); QR(x[1], x[5], x[9],  x[13]);
            QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
            QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
            QR(x[2], x[7], x[8],  x[13]); QR(x[3], x[4], x[9],  x[14]);
        }
        uint8_t ks[64];
        for (int i = 0; i < 16; i++) {
            uint32_t w = x[i] + state[i];
            ks[i*4] = (uint8_t)(w & 0xff);
            ks[i*4+1] = (uint8_t)((w >> 8) & 0xff);
            ks[i*4+2] = (uint8_t)((w >> 16) & 0xff);
            ks[i*4+3] = (uint8_t)((w >> 24) & 0xff);
        }
        size_t chunk = len - offset;
        if (chunk > 64) chunk = 64;
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = in[offset + i] ^ ks[i];
        }
        offset += chunk;
        state[12]++;
    }
}
