/* Ground-truth defensive reconstruction benchmark fixture #2.
 *
 * Complex control flow (switch-case bytecode interpreter + checksum loop)
 * with an intentional integer/bounds bug for defensive audit recall testing.
 *
 * Build example (stripped, Clang -O2):
 *   clang -O2 -fno-stack-protector -no-pie mini_protocol_vm.c -o mini_protocol_vm
 *   strip --strip-all mini_protocol_vm
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

uint16_t packet_checksum(const uint8_t *buf, size_t len) {
    uint32_t acc = 0x1D0Fu;
    for (size_t i = 0; i < len; i++) {
        acc = ((acc << 3) ^ (acc >> 13) ^ (uint32_t)buf[i]) & 0xFFFFu;
    }
    return (uint16_t)acc;
}

int eval_bytecode(const uint8_t *ops, size_t len) {
    int32_t acc = 0;
    size_t pc = 0;
    while (pc < len) {
        uint8_t op = ops[pc++];
        switch (op) {
            case 0x01: /* ADD imm8 */
                if (pc >= len) return -1;
                acc += (int32_t)ops[pc++];
                break;
            case 0x02: /* SUB imm8 */
                if (pc >= len) return -1;
                acc -= (int32_t)ops[pc++];
                break;
            case 0x03: /* XOR imm8 */
                if (pc >= len) return -1;
                acc ^= (int32_t)ops[pc++];
                break;
            case 0x04: /* SHL 1 */
                acc <<= 1;
                break;
            case 0xFF: /* HALT */
                return acc;
            default:
                return -2;
        }
    }
    return acc;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        puts("usage: mini_vm <cksum|eval> <hex>");
        return 2;
    }
    const char *hex = argv[2];
    size_t hlen = strlen(hex);
    if ((hlen & 1u) != 0 || hlen > 128) {
        puts("bad hex");
        return 2;
    }
    uint8_t bytes[64];
    size_t n = hlen / 2;
    for (size_t i = 0; i < n; i++) {
        char pair[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        bytes[i] = (uint8_t)strtoul(pair, NULL, 16);
    }
    if (strcmp(argv[1], "cksum") == 0) {
        printf("%04x\n", (unsigned)packet_checksum(bytes, n));
        return 0;
    }
    if (strcmp(argv[1], "eval") == 0) {
        printf("%d\n", eval_bytecode(bytes, n));
        return 0;
    }
    puts("bad mode");
    return 2;
}
