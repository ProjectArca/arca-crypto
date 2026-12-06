#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <openssl/evp.h>

int64_t arca_ed25519_keygen(void) {
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!pctx) return 0;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return 0;
    }
    EVP_PKEY_CTX_free(pctx);
    return (int64_t)(intptr_t)pkey;
}

int32_t arca_ed25519_sign(int64_t pkey_h, const uint8_t* msg, size_t msg_len, uint8_t sig_out[64]) {
    EVP_PKEY* pkey = (EVP_PKEY*)(intptr_t)pkey_h;
    if (!pkey || !sig_out) return -1;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    size_t sig_len = 64;
    int ok = (EVP_DigestSignInit(mdctx, NULL, NULL, NULL, pkey) == 1) &&
             (EVP_DigestSign(mdctx, sig_out, &sig_len, msg, msg_len) == 1);
    EVP_MD_CTX_free(mdctx);
    return ok ? 0 : -1;
}

int32_t arca_ed25519_verify(int64_t pkey_h, const uint8_t* msg, size_t msg_len, const uint8_t sig[64]) {
    EVP_PKEY* pkey = (EVP_PKEY*)(intptr_t)pkey_h;
    if (!pkey || !sig) return -1;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    int ok = (EVP_DigestVerifyInit(mdctx, NULL, NULL, NULL, pkey) == 1) &&
             (EVP_DigestVerify(mdctx, sig, 64, msg, msg_len) == 1);
    EVP_MD_CTX_free(mdctx);
    return ok ? 1 : 0;
}

// Self-test helper callable from Arca: signs msg, verifies, flips 1 byte of signature, verifies failure
int32_t arca_ed25519_selftest(const char* msg) {
    int64_t kp = arca_ed25519_keygen();
    if (!kp) return -1;
    uint8_t sig[64];
    size_t mlen = msg ? strlen(msg) : 0;
    if (arca_ed25519_sign(kp, (const uint8_t*)(msg ? msg : ""), mlen, sig) != 0) return -2;
    if (arca_ed25519_verify(kp, (const uint8_t*)(msg ? msg : ""), mlen, sig) != 1) return -3;
    sig[0] ^= 0x01; // Flip 1 byte -> must fail verification!
    if (arca_ed25519_verify(kp, (const uint8_t*)(msg ? msg : ""), mlen, sig) != 0) return -4;
    EVP_PKEY_free((EVP_PKEY*)(intptr_t)kp);
    return 1;
}

// ===== ML-DSA-65 (FIPS 204) via OpenSSL 3.5.2 EVP =====
int64_t arca_mldsa65_keygen(void) {
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    if (!pctx) return 0;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return 0;
    }
    EVP_PKEY_CTX_free(pctx);
    return (int64_t)(intptr_t)pkey;
}

int32_t arca_mldsa65_selftest(const char* msg) {
    int64_t kp = arca_mldsa65_keygen();
    if (!kp) return -1;
    EVP_PKEY* pkey = (EVP_PKEY*)(intptr_t)kp;

    const uint8_t* m = (const uint8_t*)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;

    EVP_MD_CTX* sctx = EVP_MD_CTX_new();
    size_t sig_len = 0;
    if (!sctx ||
        EVP_DigestSignInit_ex(sctx, NULL, NULL, NULL, NULL, pkey, NULL) != 1 ||
        EVP_DigestSign(sctx, NULL, &sig_len, m, mlen) != 1) {
        if (sctx) EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(pkey);
        return -2;
    }

    uint8_t* sig = (uint8_t*)OPENSSL_malloc(sig_len);
    if (!sig || EVP_DigestSign(sctx, sig, &sig_len, m, mlen) != 1) {
        OPENSSL_free(sig);
        EVP_MD_CTX_free(sctx);
        EVP_PKEY_free(pkey);
        return -3;
    }
    EVP_MD_CTX_free(sctx);

    EVP_MD_CTX* vctx = EVP_MD_CTX_new();
    int v_ok = vctx &&
               EVP_DigestVerifyInit_ex(vctx, NULL, NULL, NULL, NULL, pkey, NULL) == 1 &&
               EVP_DigestVerify(vctx, sig, sig_len, m, mlen) == 1;
    EVP_MD_CTX_free(vctx);
    if (!v_ok) {
        OPENSSL_free(sig);
        EVP_PKEY_free(pkey);
        return -4;
    }

    // Flip 1 byte -> verification MUST fail
    sig[0] ^= 0x01;
    EVP_MD_CTX* vctx2 = EVP_MD_CTX_new();
    int v_tampered = vctx2 &&
                     EVP_DigestVerifyInit_ex(vctx2, NULL, NULL, NULL, NULL, pkey, NULL) == 1 &&
                     EVP_DigestVerify(vctx2, sig, sig_len, m, mlen) == 1;
    EVP_MD_CTX_free(vctx2);
    OPENSSL_free(sig);
    EVP_PKEY_free(pkey);

    return (v_tampered == 0) ? 1 : -5;
}

#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

const char* arca_crypto_uuid_v4(void) {
    static char out[64];
    uint8_t b[16];
    if (RAND_bytes(b, sizeof(b)) != 1) return "";
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    snprintf(out, sizeof(out),
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return out;
}

const char* arca_crypto_random_hex(int32_t nbytes) {
    static char out[256];
    if (nbytes <= 0 || nbytes > 120) nbytes = 16;
    uint8_t buf[128];
    if (RAND_bytes(buf, (int)nbytes) != 1) return "";
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < nbytes; i++) {
        out[i * 2] = hex[(buf[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[buf[i] & 0xf];
    }
    out[nbytes * 2] = '\0';
    return out;
}

static void crypto_b64url_encode(const uint8_t* in, size_t len, char* out, size_t out_sz) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0, j = 0;
    while (i < len && j + 5 < out_sz) {
        size_t start_i = i;
        uint32_t a = i < len ? in[i++] : 0;
        uint32_t b = i < len ? in[i++] : 0;
        uint32_t c = i < len ? in[i++] : 0;
        uint32_t t = (a << 16) | (b << 8) | c;
        out[j++] = tbl[(t >> 18) & 0x3F];
        out[j++] = tbl[(t >> 12) & 0x3F];
        size_t rem = len - start_i;
        if (rem > 1) out[j++] = tbl[(t >> 6) & 0x3F];
        if (rem > 2) out[j++] = tbl[t & 0x3F];
    }
    out[j] = '\0';
}

static int crypto_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
}

const char* arca_crypto_b64_encode(const char* s) {
    static char out[4096];
    if (!s) return "";
    crypto_b64url_encode((const uint8_t*)s, strlen(s), out, sizeof(out));
    return out;
}

const char* arca_crypto_b64_decode(const char* s) {
    static char out[4096];
    out[0] = '\0';
    if (!s) return out;
    size_t len = strlen(s), i = 0, j = 0;
    while (i < len && j + 4 < sizeof(out)) {
        int a = crypto_b64_val((unsigned char)s[i++]);
        int b = (i < len) ? crypto_b64_val((unsigned char)s[i++]) : -1;
        int c = (i < len && s[i] != '=') ? crypto_b64_val((unsigned char)s[i++]) : -2;
        int d = (i < len && s[i] != '=') ? crypto_b64_val((unsigned char)s[i++]) : -2;
        if (a < 0 || b < 0) break;
        uint32_t t = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)(c >= 0 ? c : 0) << 6) | (uint32_t)(d >= 0 ? d : 0);
        out[j++] = (char)((t >> 16) & 0xFF);
        if (c >= 0) out[j++] = (char)((t >> 8) & 0xFF);
        if (d >= 0) out[j++] = (char)(t & 0xFF);
    }
    out[j] = '\0';
    return out;
}

const char* arca_crypto_jwt_verify_hs256(const char* token, const char* secret) {
    static char payload[2048];
    payload[0] = '\0';
    if (!token || !secret) return payload;
    const char* d1 = strchr(token, '.');
    if (!d1) return payload;
    const char* d2 = strchr(d1 + 1, '.');
    if (!d2) return payload;

    size_t signing_len = (size_t)(d2 - token);
    uint8_t mac[32];
    unsigned int mac_len = 0;
    HMAC(EVP_sha256(), secret, (int)strlen(secret),
         (const uint8_t*)token, signing_len, mac, &mac_len);

    char expected_sig[64];
    crypto_b64url_encode(mac, mac_len, expected_sig, sizeof(expected_sig));
    if (strcmp(d2 + 1, expected_sig) != 0) return payload;

    size_t plen = (size_t)(d2 - (d1 + 1));
    char* tmp = (char*)malloc(plen + 1);
    memcpy(tmp, d1 + 1, plen);
    tmp[plen] = '\0';
    snprintf(payload, sizeof(payload), "%s", arca_crypto_b64_decode(tmp));
    free(tmp);
    return payload;
}

const char* arca_crypto_sha256_file_hex(const char* file_path) {
    static char out[65];
    out[0] = '\0';
    if (!file_path) return out;
    FILE* f = fopen(file_path, "rb");
    if (!f) return out;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    uint8_t buf[8192];
    size_t rd;
    while ((rd = fread(buf, 1, sizeof(buf), f)) > 0) {
        EVP_DigestUpdate(ctx, buf, rd);
    }
    fclose(f);
    uint8_t dig[32];
    unsigned int dlen = 0;
    EVP_DigestFinal_ex(ctx, dig, &dlen);
    EVP_MD_CTX_free(ctx);
    static const char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < dlen; i++) {
        out[i * 2] = hex[(dig[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[dig[i] & 0xf];
    }
    out[64] = '\0';
    return out;
}
