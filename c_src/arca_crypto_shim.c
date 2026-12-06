#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <stdlib.h>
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
