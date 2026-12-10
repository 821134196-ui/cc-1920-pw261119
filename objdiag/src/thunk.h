// thunk.h - x86-64 runtime thunk decoding.
#ifndef OBJDIAG_THUNK_H
#define OBJDIAG_THUNK_H

#include <cstdint>
#include <string>
#include <vector>

#include "mem_reader.h"

namespace objdiag {

struct ThunkInfo {
    bool        detected = false;
    bool        is_virtual = false;
    int         this_adjust = 0;    // signed immediate added to %rdi
    int         vcall_offset = 0;   // virtual thunk vtable load offset
    uintptr_t   target = 0;         // resolved final function address
    uintptr_t   next_entry = 0;     // address immediately after the thunk
};

// Decode the bytes at entry_abs in the target. Returns detected==false for
// ordinary functions; on success target holds the final (non-thunk) address.
ThunkInfo decode_thunk(MemReader& reader, uintptr_t entry_abs);

// Static byte-level decoder (also unit-testable on captured buffers).
struct ThunkDecode {
    bool        detected = false;
    bool        is_virtual = false;
    int         this_adjust = 0;
    int         vcall_offset = 0;
    int         rel32 = 0;           // displacement if a direct jmp was parsed
    size_t      consumed = 0;        // bytes consumed up to and incl. the jmp
};
ThunkDecode decode_thunk_bytes(const uint8_t* code, size_t n);

} // namespace objdiag

#endif
