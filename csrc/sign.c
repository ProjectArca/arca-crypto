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
