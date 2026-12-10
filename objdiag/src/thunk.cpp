#include "thunk.h"

#include <cstring>

namespace objdiag {
namespace {

int32_t read_imm32(const uint8_t* p) {
    int32_t v;
    std::memcpy(&v, p, 4);
    return v;
}

// Match "add/sub $imm, %rdi" in the two GCC encodings:
//   48 83 c7 ib / 48 83 ef ib   (imm8 sign-extended)
//   48 81 c7 id / 48 81 ef id   (imm32)
// Returns bytes consumed in *next, 0 on no match.
bool parse_rdi_adjust(const uint8_t* code, size_t n, size_t p,
                      int* adj, size_t* next) {
    if (p + 4 > n) return false;
    if (code[p] == 0x48 && code[p + 1] == 0x83) {
        if (code[p + 2] == 0xc7) {
            *adj = static_cast<int>(static_cast<int8_t>(code[p + 3]));
            *next = p + 4; return true;
        }
        if (code[p + 2] == 0xef) {
            *adj = -static_cast<int>(static_cast<int8_t>(code[p + 3]));
            *next = p + 4; return true;
        }
    }
    if (p + 7 <= n && code[p] == 0x48 && code[p + 1] == 0x81) {
        if (code[p + 2] == 0xc7) { *adj = read_imm32(&code[p + 3]); *next = p + 7; return true; }
        if (code[p + 2] == 0xef) { *adj = -read_imm32(&code[p + 3]); *next = p + 7; return true; }
    }
    return false;
}

// Match a direct relative JMP: eb ib (rel8) or e9 id (rel32).
bool parse_jmp_rel(const uint8_t* code, size_t n, size_t p,
                   int32_t* rel, size_t* next) {
    if (p >= n) return false;
    if (code[p] == 0xeb && p + 2 <= n) {
        *rel = static_cast<int>(static_cast<int8_t>(code[p + 1]));
        *next = p + 2; return true;
    }
    if (code[p] == 0xe9 && p + 5 <= n) {
        *rel = read_imm32(&code[p + 1]);
        *next = p + 5; return true;
    }
    return false;
}

} // namespace

ThunkDecode decode_thunk_bytes(const uint8_t* code, size_t n) {
    ThunkDecode d;
    size_t i = 0;
    // Optional CET endbr64 (f3 0f 1e fa).
    if (n >= 4 && code[0] == 0xf3 && code[1] == 0x0f &&
        code[2] == 0x1e && code[3] == 0xfa)
        i = 4;

    // ---- Non-virtual thunk: this adjust + direct jmp ---------------------
    //   48 83/81 c7|ef imm   ; add/sub $imm,%rdi
    //   eb|e9 rel            ; jmp target
    {
        int adj = 0;
        size_t p = i, after = i;
        if (parse_rdi_adjust(code, n, p, &adj, &after)) {
            int32_t rel = 0;
            size_t jend = 0;
            if (parse_jmp_rel(code, n, after, &rel, &jend)) {
                d.detected = true;
                d.is_virtual = false;
                d.this_adjust = adj;
                d.rel32 = rel;
                d.consumed = jend;
                return d;
            }
        }
    }

    // ---- Virtual thunk ----------------------------------------------------
    // GCC 12 form (observed in shipped binaries):
    //   4c 8b 17             mov    (%rdi),%r10
    //   49 03 7a ib          add    disp8(%r10),%rdi     ; mod=01
    //   49 03 ba id          add    disp32(%r10),%rdi    ; mod=10
    //   [48 83/81 ...]       ; optional extra non-virtual this adjust
    //   eb|e9 rel            ; jmp final function
    //
    // Older GCC / Clang form:
    //   48 8b 07             mov    (%rdi),%rax
    //   48 8b 40 ib / 48 8b 80 id  ; mov disp(%rax),%rax
    //   48 01 c7             add    %rax,%rdi
    size_t q = i;
    int vcall = 0;
    bool matched = false;

    if (q + 4 <= n && code[q] == 0x4c && code[q + 1] == 0x8b && code[q + 2] == 0x17) {
        size_t p = q + 3;
        if (p + 4 <= n && code[p] == 0x49 && code[p + 1] == 0x03 &&
            code[p + 2] == 0x7a) {
            vcall = static_cast<int>(static_cast<int8_t>(code[p + 3]));
            matched = true; q = p + 4;
        } else if (p + 7 <= n && code[p] == 0x49 && code[p + 1] == 0x03 &&
                   code[p + 2] == 0xba) {
            vcall = read_imm32(&code[p + 3]);
            matched = true; q = p + 7;
        }
    } else if (q + 3 <= n && code[q] == 0x48 && code[q + 1] == 0x8b &&
               code[q + 2] == 0x07) {
        size_t p = q + 3;
        if (p + 4 <= n && code[p] == 0x48 && code[p + 1] == 0x8b &&
            code[p + 2] == 0x40) {
            vcall = static_cast<int>(static_cast<int8_t>(code[p + 3]));
            p += 4;
        } else if (p + 7 <= n && code[p] == 0x48 && code[p + 1] == 0x8b &&
                   code[p + 2] == 0x80) {
            vcall = read_imm32(&code[p + 3]);
            p += 7;
        } else {
            p = q;
        }
        if (p + 3 <= n && code[p] == 0x48 && code[p + 1] == 0x01 &&
            code[p + 2] == 0xc7) {
            matched = true; q = p + 3;
        }
    }

    if (matched) {
        int extra_adj = 0;
        size_t after = q;
        parse_rdi_adjust(code, n, q, &extra_adj, &after); // optional
        int32_t rel = 0;
        size_t jend = 0;
        if (parse_jmp_rel(code, n, after, &rel, &jend)) {
            d.detected = true;
            d.is_virtual = true;
            d.vcall_offset = vcall;
            d.this_adjust = extra_adj;
            d.rel32 = rel;
            d.consumed = jend;
            return d;
        }
    }
    return d;
}

ThunkInfo decode_thunk(MemReader& reader, uintptr_t entry_abs) {
    ThunkInfo info;
    if (!entry_abs) return info;
    uint8_t code[40] = {};
    if (!reader.read(entry_abs, code, sizeof(code))) return info;
    ThunkDecode d = decode_thunk_bytes(code, sizeof(code));
    if (!d.detected) return info;
    info.detected = true;
    info.is_virtual = d.is_virtual;
    info.this_adjust = d.this_adjust;
    info.vcall_offset = d.vcall_offset;
    info.next_entry = entry_abs + d.consumed;
    // Both thunk flavors end in a direct relative jmp.
    info.target = info.next_entry + static_cast<uint32_t>(d.rel32);
    return info;
}

} // namespace objdiag
