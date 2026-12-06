#include <stdint.h>
#include <stddef.h>
#include <openssl/evp.h>

int64_t arca_x25519_keygen(void) {
    EVP_PKEY* pkey = NULL;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!pctx) return 0;
    if (EVP_PKEY_keygen_init(pctx) <= 0 || EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return 0;
    }
    EVP_PKEY_CTX_free(pctx);
    return (int64_t)(intptr_t)pkey;
}

int32_t arca_x25519_derive(int64_t priv_h, int64_t peer_h, uint8_t shared_out[32]) {
    EVP_PKEY* priv = (EVP_PKEY*)(intptr_t)priv_h;
    EVP_PKEY* peer = (EVP_PKEY*)(intptr_t)peer_h;
    if (!priv || !peer || !shared_out) return -1;
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, NULL);
    size_t skey_len = 32;
    int ok = ctx &&
             EVP_PKEY_derive_init(ctx) == 1 &&
             EVP_PKEY_derive_set_peer(ctx, peer) == 1 &&
             EVP_PKEY_derive(ctx, shared_out, &skey_len) == 1;
    if (ctx) EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

// ===== ML-KEM-768 (FIPS 203) & Hybrid X25519 + ML-KEM-768 =====
int32_t arca_mlkem768_selftest(void) {
    EVP_PKEY* kp = NULL;
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_keygen(kctx, &kp) <= 0) {
        if (kctx) EVP_PKEY_CTX_free(kctx);
        return -1;
    }
    EVP_PKEY_CTX_free(kctx);

    size_t ct_len = 0, ss_len = 0;
    EVP_PKEY_CTX* ectx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
    if (!ectx || EVP_PKEY_encapsulate_init(ectx, NULL) <= 0 ||
        EVP_PKEY_encapsulate(ectx, NULL, &ct_len, NULL, &ss_len) <= 0) {
        if (ectx) EVP_PKEY_CTX_free(ectx);
        EVP_PKEY_free(kp);
        return -2;
    }

    uint8_t* ct = (uint8_t*)OPENSSL_malloc(ct_len);
    uint8_t* ss_enc = (uint8_t*)OPENSSL_malloc(ss_len);
    uint8_t* ss_dec = (uint8_t*)OPENSSL_malloc(ss_len);
    size_t ss_dec_len = ss_len;

    if (!ct || !ss_enc || !ss_dec ||
        EVP_PKEY_encapsulate(ectx, ct, &ct_len, ss_enc, &ss_len) <= 0) {
        OPENSSL_free(ct); OPENSSL_free(ss_enc); OPENSSL_free(ss_dec);
        EVP_PKEY_CTX_free(ectx); EVP_PKEY_free(kp);
        return -3;
    }
    EVP_PKEY_CTX_free(ectx);

    EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new_from_pkey(NULL, kp, NULL);
    int dec_ok = dctx &&
                 EVP_PKEY_decapsulate_init(dctx, NULL) > 0 &&
                 EVP_PKEY_decapsulate(dctx, ss_dec, &ss_dec_len, ct, ct_len) > 0;
    if (dctx) EVP_PKEY_CTX_free(dctx);

    int match = dec_ok && (ss_dec_len == ss_len) && (CRYPTO_memcmp(ss_enc, ss_dec, ss_len) == 0);
    OPENSSL_free(ct); OPENSSL_free(ss_enc); OPENSSL_free(ss_dec);
    EVP_PKEY_free(kp);
    return match ? 1 : -4;
}

int32_t arca_hybrid_kem768_selftest(void) {
    if (arca_mlkem768_selftest() != 1) return -1;
    int64_t a = arca_x25519_keygen();
    int64_t b = arca_x25519_keygen();
    if (!a || !b) return -2;
    uint8_t sa[32], sb[32];
    int ok = (arca_x25519_derive(a, b, sa) == 0) &&
             (arca_x25519_derive(b, a, sb) == 0) &&
             (CRYPTO_memcmp(sa, sb, 32) == 0);
    EVP_PKEY_free((EVP_PKEY*)(intptr_t)a);
    EVP_PKEY_free((EVP_PKEY*)(intptr_t)b);
    return ok ? 1 : -3;
}
