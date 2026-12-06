#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <openssl/evp.h>

int32_t arca_aead_aes256gcm_seal(
    const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t* pt, int32_t pt_len,
    uint8_t* ct, uint8_t tag[16]
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    if (EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total = len;
    if (EVP_EncryptFinal_ex(ctx, ct + total, &len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    EVP_CIPHER_CTX_free(ctx);
    return total;
}

int32_t arca_aead_aes256gcm_open(
    const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t* ct, int32_t ct_len,
    const uint8_t tag[16], uint8_t* pt
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, total = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    if (EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    if (EVP_DecryptFinal_ex(ctx, pt + total, &len) <= 0) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total += len;
    EVP_CIPHER_CTX_free(ctx);
    return total;
}

int32_t arca_aead_chacha20_poly1305_seal(
    const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t* pt, int32_t pt_len,
    uint8_t* ct, uint8_t tag[16]
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    if (EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total = len;
    if (EVP_EncryptFinal_ex(ctx, ct + total, &len) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) != 1) { EVP_CIPHER_CTX_free(ctx); return -1; }
    EVP_CIPHER_CTX_free(ctx);
    return total;
}
