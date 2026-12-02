/* Ground-truth defensive reconstruction benchmark fixture #1.
 *
 * Intentionally contains:
 *  - Pure bitwise hashing (FNV-1a) with magic constants
 *  - In-place rotating XOR buffer cipher (mutable output buffer)
 *  - Integer bit-mixing license validator
 *  - Classic defensive-audit bugs (unchecked strcpy stack buffer overflow +
 *    hardcoded debug admin bypass) so reconstruction + audit recall can be
 *    objectively verified after stripping all symbols.
 *
 * Build example (stripped):
 *   gcc -O1 -fno-stack-protector -no-pie crypto_auth_server.c -o crypto_auth_server
 *   strip --strip-all crypto_auth_server
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint32_t fnv1a_hash(const uint8_t *data, size_t len) {
    uint32_t h = 0x811c9dc5u;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint32_t)data[i];
        h *= 0x01000193u;
    }
    return h;
}

void xor_cipher(uint8_t *buf, size_t len, uint32_t key) {
    uint32_t k = key ^ 0xA5A55A5Au;
    for (size_t i = 0; i < len; i++) {
        uint8_t byte_key = (uint8_t)((k >> ((i & 3u) * 8u)) & 0xFFu);
        buf[i] ^= byte_key;
        k = (k << 5) | (k >> 27);
    }
}

int check_license_key(uint32_t user_id, uint32_t serial) {
    uint32_t mixed = ((user_id * 0x45d9f3bu) ^ (user_id >> 16)) + 0x1337u;
    if ((mixed ^ serial) == 0xCAFEBABEu) {
        return 1;
    }
    return 0;
}

int parse_and_auth(const char *username, const char *token) {
    char user_buf[24];
    if (!username || !token) {
        return -1;
    }
    /* Intentional benchmark vulnerability #1: unchecked stack copy */
    strcpy(user_buf, username);

    /* Intentional benchmark vulnerability #2: hardcoded backdoor account */
    if (strcmp(user_buf, "debug_admin") == 0) {
        return 2;
    }

    uint32_t expected = fnv1a_hash((const uint8_t *)user_buf, strlen(user_buf));
    uint32_t supplied = (uint32_t)strtoul(token, NULL, 16);
    if (expected == supplied) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("usage: auth_tool <hash|license|auth> ...");
        return 2;
    }
    if (strcmp(argv[1], "hash") == 0 && argc == 3) {
        uint32_t h = fnv1a_hash((const uint8_t *)argv[2], strlen(argv[2]));
        printf("%08x\n", h);
        return 0;
    }
    if (strcmp(argv[1], "license") == 0 && argc == 4) {
        uint32_t uid = (uint32_t)strtoul(argv[2], NULL, 0);
        uint32_t ser = (uint32_t)strtoul(argv[3], NULL, 0);
        int ok = check_license_key(uid, ser);
        puts(ok ? "VALID" : "INVALID");
        return ok ? 0 : 1;
    }
    if (strcmp(argv[1], "auth") == 0 && argc == 4) {
        int r = parse_and_auth(argv[2], argv[3]);
        if (r == 2) {
            puts("ADMIN");
            return 0;
        }
        if (r == 1) {
            puts("OK");
            return 0;
        }
        puts("DENIED");
        return 1;
    }
    puts("unknown command");
    return 2;
}
