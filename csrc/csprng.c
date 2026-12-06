#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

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
#else
int32_t arca_csprng_bytes(uint8_t* out, size_t len) {
    return RAND_bytes(out, (int)len) == 1 ? 0 : -1;
}
#endif

uint64_t arca_csprng_u64(void) {
    uint64_t v = 0;
    arca_csprng_bytes((uint8_t*)&v, sizeof(v));
    return v;
}

const char* arca_crypto_sha256_hex(const char* input) {
    static __thread char hex[65];
    static const char* digits = "0123456789abcdef";
    uint8_t digest[32];
    unsigned int dlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    if (input) EVP_DigestUpdate(ctx, input, strlen(input));
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);
    for (unsigned int i = 0; i < 32; i++) {
        hex[i * 2] = digits[(digest[i] >> 4) & 0xf];
        hex[i * 2 + 1] = digits[digest[i] & 0xf];
    }
    hex[64] = '\0';
    return hex;
}

const char* arca_crypto_hmac_sha256_hex(const char* key, const char* msg) {
    static __thread char hex[65];
    static const char* digits = "0123456789abcdef";
    uint8_t mac[32];
    unsigned int mlen = 0;
    HMAC(EVP_sha256(),
         key ? key : "", (int)(key ? strlen(key) : 0),
         (const unsigned char*)(msg ? msg : ""), msg ? strlen(msg) : 0,
         mac, &mlen);
    for (unsigned int i = 0; i < 32; i++) {
        hex[i * 2] = digits[(mac[i] >> 4) & 0xf];
        hex[i * 2 + 1] = digits[mac[i] & 0xf];
    }
    hex[64] = '\0';
    return hex;
}
