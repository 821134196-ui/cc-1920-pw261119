#include "rtti.h"

#include <algorithm>
#include <cctype>
#include <cxxabi.h>
#include <cstring>

namespace objdiag {
namespace {

// Itanium layout offsets (LP64).
constexpr size_t kVptrSize = 8;
constexpr size_t kClassTypeinfoNameOff = 8;   // vptr + const char* name
constexpr size_t kSiTypeinfoBaseOff = 16;     // + const type_info* base
constexpr size_t kVmiFlagsOff = 16;
constexpr size_t kVmiCountOff = 20;
constexpr size_t kVmiBasesOff = 24;
constexpr size_t kBaseInfoSize = 16;          // type_info* (8) + offset_flags (8)
constexpr unsigned kVirtualFlag = 1;
constexpr unsigned kPublicFlag = 2;

bool plausible_mangled(const std::string& s) {
    if (s.empty() || s.size() > 1024) return false;
    // Itanium names are printable ASCII with no spaces or control chars.
    for (unsigned char c : s) {
        if (c < 0x20 || c > 0x7e) return false;
    }
    // A type_info name is either a single substitution/builtin letter or a
    // nested name: an optional 'N' ... 'E' wrapper around one or more
    // "<length><identifier>" components, possibly with template (I...E) and
    // substitution (S...) parts. Validate the structural skeleton rather
    // than maintaining a fragile first-letter whitelist.
    size_t i = 0;
    // GCC marks internal-linkage type names (anonymous-namespace classes and
    // some template-local types) with a leading '*'. It is part of the
    // type_info name and must be accepted.
    if (s[i] == '*') ++i;
    bool nested = false;
    if (s[i] == 'N') { nested = true; ++i; }
    size_t components = 0;
    while (i < s.size()) {
        char c = s[i];
        if (nested && c == 'E') { ++i; break; }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            // <length><identifier>
            size_t len = 0;
            while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
                len = len * 10 + static_cast<size_t>(s[i++] - '0');
            if (len == 0 || len > 512 || i + len > s.size()) return false;
            // Identifier body: alnum / underscore / '.' / '$'.
            for (size_t k = 0; k < len; ++k) {
                unsigned char b = s[i + k];
                if (!(std::isalnum(b) || b == '_' || b == '.' || b == '$'))
                    return false;
            }
            i += len;
            ++components;
            continue;
        }
        // Builtin / substitution / cv-qualifier prefixes and template args are
        // acceptable; they are common in real type names.
        if (std::isalpha(static_cast<unsigned char>(c)) || c == '_' ||
            c == 'I' || c == 'E' || c == 'S' || c == 'T' || c == 'P' ||
            c == 'R' || c == 'A' || c == 'V' || c == 'L' || c == 'X') {
            ++i;
            continue;
        }
        return false;
    }
    if (nested && components == 0) return false;
    return true;
}

int classify_kind(ModuleCache& cache, uintptr_t kind_vptr) {
    for (const auto& up : cache.modules()) {
        if (!up->vti_class) continue;
        if (kind_vptr == up->vti_class) return 0;
        if (kind_vptr == up->vti_si_class) return 1;
        if (kind_vptr == up->vti_vmi_class) return 2;
    }
    return -1;
}

} // namespace

bool read_remote_cstring(MemReader& reader, uintptr_t addr,
                         std::string& out, size_t max_len) {
    out.clear();
    if (!addr) return false;
    // Read in 32-byte chunks to keep syscall count low without risking a fault
    // past the end of the mapped page.
    std::vector<uint8_t> chunk(32);
    while (out.size() < max_len) {
        if (!reader.read(addr + out.size(), chunk.data(), chunk.size())) {
            // Retry byte-by-byte to capture strings ending at a page boundary.
            bool any = false;
            for (size_t i = 0; i < chunk.size() && out.size() < max_len; ++i) {
                uint8_t c = 0;
                if (!reader.read(addr + out.size(), &c, 1)) break;
                any = true;
                if (c == 0) return true;
                out.push_back(static_cast<char>(c));
            }
            return any;
        }
        for (uint8_t c : chunk) {
            if (c == 0) return true;
            if (out.size() >= max_len) return false;
            out.push_back(static_cast<char>(c));
        }
    }
    return false;
}

bool parse_rtti(MemReader& reader, ModuleCache& cache,
                uintptr_t typeinfo_addr, RttiInfo& out, std::string* reason) {
    auto fail = [&](const char* why) {
        if (reason) *reason = why;
        return false;
    };
    if (!typeinfo_addr) return fail("null typeinfo");
    out = RttiInfo{};
    out.typeinfo_addr = typeinfo_addr;

    uintptr_t kind_vptr = 0;
    if (!reader.read_ptr(typeinfo_addr, &kind_vptr)) return fail("typeinfo vptr unreadable");
    out.kind_vptr = kind_vptr;

    // The kind vptr must itself point inside a mapped module.
    ModuleInfo* km = cache.find_addr(kind_vptr);
    if (!km) return fail("RTTI kind vptr outside any module");
    out.kind = classify_kind(cache, kind_vptr);
    if (out.kind < 0) return fail("unrecognized RTTI kind vtable");

    uintptr_t name_ptr = 0;
    if (!reader.read_ptr(typeinfo_addr + kClassTypeinfoNameOff, &name_ptr))
        return fail("typeinfo name ptr unreadable");
    if (!cache.find_addr(name_ptr)) return fail("typeinfo name outside modules");
    if (!read_remote_cstring(reader, name_ptr, out.name_mangled))
        return fail("typeinfo name unreadable");
    if (!plausible_mangled(out.name_mangled)) return fail("implausible type name");

    out.name_demangled = demangle_type(out.name_mangled);
    out.confidence = Confidence::High;

    if (out.kind == 1) {
        // si_class_type_info: single public non-virtual base.
        uintptr_t base_ti = 0;
        if (reader.read_ptr(typeinfo_addr + kSiTypeinfoBaseOff, &base_ti) && base_ti) {
            RttiInfo sub;
            std::string sub_reason;
            if (parse_rtti(reader, cache, base_ti, sub, &sub_reason)) {
                BaseInfo b;
                b.name = sub.name_mangled;
                b.demangled = sub.name_demangled;
                b.is_public = true;
                b.is_virtual = false;
                b.offset = 0;
                out.bases.push_back(std::move(b));
            }
        }
    } else if (out.kind == 2) {
        uint32_t flags = 0;
        uint32_t count = 0;
        if (!reader.read_t<uint32_t>(typeinfo_addr + kVmiFlagsOff, &flags) ||
            !reader.read_t<uint32_t>(typeinfo_addr + kVmiCountOff, &count))
            return fail("vmi header unreadable");
        if (count == 0 || count > 64) return fail("vmi base count out of range");
        for (uint32_t i = 0; i < count; ++i) {
            uintptr_t base_ti = 0;
            uint64_t off_flags = 0;
            uintptr_t ent = typeinfo_addr + kVmiBasesOff + i * kBaseInfoSize;
            if (!reader.read_ptr(ent, &base_ti) ||
                !reader.read_ptr(ent + 8, &off_flags))
                return fail("base_info entry unreadable");
            BaseInfo b;
            b.flags = static_cast<unsigned>(off_flags);
            b.is_virtual = (b.flags & kVirtualFlag) != 0;
            b.is_public = (b.flags & kPublicFlag) != 0;
            // Itanium base_info encoding: the low 8 bits carry flags and the
            // signed offset occupies the high bits, i.e. the stored value is
            // (offset << 8) | flags. For a non-virtual base this is the byte
            // offset of the subobject; for a virtual base it is the (negative)
            // vtable offset used to locate the virtual base at runtime.
            int64_t shifted = static_cast<int64_t>(off_flags) >> 8;
            b.offset = static_cast<int>(shifted);
            RttiInfo sub;
            std::string sub_reason;
            if (base_ti && parse_rtti(reader, cache, base_ti, sub, &sub_reason)) {
                b.name = sub.name_mangled;
                b.demangled = sub.name_demangled;
            } else {
                b.name = "<unresolved>";
            }
            out.bases.push_back(std::move(b));
        }
    }
    return true;
}

std::string demangle_type(const std::string& mangled_in) {
    if (mangled_in.empty()) return mangled_in;
    // Strip the internal-linkage '*' marker for demangling.
    std::string mangled = mangled_in;
    if (!mangled.empty() && mangled[0] == '*') mangled.erase(0, 1);
    // Prefer the platform demangler with a synthetic _Z prefix; class names in
    // type_info are suffixes of full _Z... type encodings.
    std::string candidates[2] = {"_Z" + mangled, mangled};
    int status = 0;
    for (const auto& cand : candidates) {
        char* d = abi::__cxa_demangle(cand.c_str(), nullptr, nullptr, &status);
        if (status == 0 && d) {
            std::string out(d);
            free(d);
            return out;
        }
        if (d) free(d);
    }
    // Fallback: peel "<len><name>" components (handles plain class names).
    std::string s = mangled;
    if (s.size() > 1 && s.front() == 'N' && s.back() == 'E') s = s.substr(1, s.size() - 2);
    std::string out;
    size_t i = 0;
    while (i < s.size()) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) break;
        size_t len = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i])))
            len = len * 10 + (s[i++] - '0');
        if (i + len > s.size()) return mangled;
        if (!out.empty()) out += "::";
        out += s.substr(i, len);
        i += len;
    }
    return out.empty() ? mangled : out;
}

} // namespace objdiag
