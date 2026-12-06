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
