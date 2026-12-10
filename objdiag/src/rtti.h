// rtti.h - Itanium RTTI recovery from target memory.
#ifndef OBJDIAG_RTTI_H
#define OBJDIAG_RTTI_H

#include <cstdint>
#include <string>
#include <vector>

#include "mem_reader.h"
#include "module_cache.h"
#include "objdiag/objdiag.h"

namespace objdiag {

struct RttiInfo {
    uintptr_t   typeinfo_addr = 0;   // &type_info object
    uintptr_t   kind_vptr = 0;       // vptr inside the type_info object
    int         kind = 0;            // 0=class 1=si 2=vmi, -1=unknown
    std::string name_mangled;        // e.g. "11VideoPlugin"
    std::string name_demangled;
    std::vector<BaseInfo> bases;
    Confidence  confidence = Confidence::Low;
};

// Parse a type_info object located at `typeinfo_addr`. Reads strictly through
// reader (fault-safe). kind vtables come from any loaded module's libstdc++.
bool parse_rtti(MemReader& reader, ModuleCache& cache,
                uintptr_t typeinfo_addr, RttiInfo& out,
                std::string* reason = nullptr);

// Minimal demangler for class names produced by parse_rtti: handles nested
// (<num><name>) sequences, substitutions St/Sa/... best-effort, templates.
std::string demangle_type(const std::string& mangled);

// Validate that a remote C string looks like an Itanium type name.
bool read_remote_cstring(MemReader& reader, uintptr_t addr,
                         std::string& out, size_t max_len = 1024);

} // namespace objdiag

#endif
