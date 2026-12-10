// objdiag.h - native plugin platform object diagnostics.
//
// Given a pointer to a base-class subobject (e.g. an IService* handed across
// a plugin ABI boundary), recover:
//   * the actual dynamic (most-derived) object type,
//   * the vptr / this adjustment needed to reach the complete object,
//   * the final function address behind every virtual slot, decoding
//     non-virtual (_ZThn) and virtual (_ZTv) thunks at runtime.
//
// Reads go through process_vm_readv(): the target process is never stopped,
// and invalid addresses yield an error status instead of a crash.
//
// Itanium C++ ABI (x86-64), GCC/Clang vtable layout:
//   [vptr-16] signed top-offset (subobject -> complete object)
//   [vptr- 8] pointer to std::type_info
//   [vptr+0 ] first virtual function slot
#ifndef OBJDIAG_OBJDIAG_H
#define OBJDIAG_OBJDIAG_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include <sys/types.h>
#include <unistd.h>

namespace objdiag {

enum class DiagStatus {
    Ok = 0,
    BadArgument,
    NoSuchProcess,
    UnreadableMemory,   // process_vm_readv failed / EFAULT
    InvalidVptr,        // vptr is not inside a mapped image
    BadVtable,          // vptr lands in a module but vtable head is garbage
    BadRtti,            // type_info pointer/name failed validation
    Unsupported,        // e.g. 32-bit ELF, unknown architecture
};

enum class Confidence {
    High,   // vptr, type_info vtable kind and name all validated
    Medium, // name valid but RTTI kind unrecognized
    Low,    // partial decode only
};

struct SlotInfo {
    int         index = 0;          // 0-based virtual slot
    uintptr_t   entry_abs = 0;      // raw address stored in the vtable slot
    uintptr_t   final_abs = 0;      // resolved target after thunk decoding
    std::string entry_module;       // module containing the raw entry
    uintptr_t   entry_rel = 0;      // entry_abs - entry module load bias
    std::string final_module;       // module containing the resolved target
    uintptr_t   final_rel = 0;      // final_abs - final module load bias
    bool        is_thunk = false;
    bool        thunk_virtual = false;
    int         thunk_this_adj = 0; // signed this adjustment
    int         thunk_vcall_adj = 0;// vcall offset used by virtual thunks
    std::string symbol;             // empty when unavailable (stripped)
    std::string demangled;
};

struct BaseInfo {
    std::string  name;              // mangled type name (without leading _ZTI)
    std::string  demangled;
    unsigned     flags = 0;         // Itanium base_info offset_flags
    int          offset = 0;        // (offset_flags & ~0xff), signed
    bool         is_virtual = false;
    bool         is_public = false;
};

struct DiagResult {
    DiagStatus  status = DiagStatus::Ok;
    std::string status_reason;
    Confidence  confidence = Confidence::Low;

    uintptr_t   input_ptr = 0;
    uintptr_t   vptr = 0;
    uintptr_t   module_base = 0;
    std::string module_path;
    uintptr_t   vtable_module_off = 0;

    intptr_t    top_offset = 0;
    uintptr_t   complete_obj = 0;

    std::string type_name;          // mangled, e.g. "11VideoPlugin"
    std::string type_demangled;     // "VideoPlugin"
    std::vector<BaseInfo> bases;

    std::vector<SlotInfo> slots;

    uint64_t    elapsed_ns = 0;
    uint64_t    cache_bytes = 0;
    uint32_t    read_syscalls = 0;  // process_vm_readv calls used
};

struct Config {
    size_t cache_budget_bytes = 72ull * 1024 * 1024; // resident cap
    size_t max_slots = 64;                            // vtable slots scanned
    bool   resolve_symbols = true;
};

struct WarmupInfo {
    DiagStatus status = DiagStatus::Ok;
    std::string status_reason;
    size_t modules_indexed = 0;   // ELF images now resident
    uint64_t elapsed_ns = 0;      // one-time indexing cost (not per-sample)
    uint64_t cache_bytes = 0;
};

class Diagnostics {
public:
    explicit Diagnostics(Config cfg = {});
    ~Diagnostics();

    Diagnostics(const Diagnostics&) = delete;
    Diagnostics& operator=(const Diagnostics&) = delete;

    // Diagnose an object inside the calling process. Reads still go through
    // process_vm_readv(pid=0), so bad pointers never fault.
    DiagResult diagnose_local(const void* subobject_ptr);

    // Diagnose an object inside another process (same-uid tracer rights).
    DiagResult diagnose_pid(pid_t pid, uintptr_t subobject_ptr);

    // Explicit one-time indexing phase. Parsing every mapped module's ELF image
    // is deliberately kept out of the per-sample path: call this once when
    // attaching to a target (or during plugin/platform startup) so that all
    // subsequent diagnose_* calls run against a warm cache and meet the
    // per-sample latency budget. Not counted against the 2 ms/sample budget;
    // its own cost is reported in WarmupInfo.elapsed_ns.
    WarmupInfo warmup_pid(pid_t pid);
    WarmupInfo warmup_local() { return warmup_pid(getpid()); }

    size_t cache_bytes() const;
    size_t cache_budget() const;
    void   clear_cache();

private:
    struct Impl;
    Impl* impl_;
};

const char* to_string(DiagStatus s);
const char* to_string(Confidence c);

} // namespace objdiag

#endif // OBJDIAG_OBJDIAG_H
