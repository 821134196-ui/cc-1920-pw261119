#include "objdiag/objdiag.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <cxxabi.h>
#include <signal.h>
#include <unordered_map>
#include <unistd.h>
#include <utility>

#include "mem_reader.h"
#include "module_cache.h"
#include "rtti.h"
#include "thunk.h"

namespace objdiag {
namespace {

constexpr size_t kWord = sizeof(uintptr_t);

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
}

std::string demangle_sym(const std::string& mangled) {
    int status = 0;
    char* d = abi::__cxa_demangle(mangled.c_str(), nullptr, nullptr, &status);
    std::string out;
    if (status == 0 && d) out = d;
    if (d) free(d);
    return out;
}

const ElfSymbol* sym_at(ModuleInfo* m, uintptr_t runtime_addr) {
    if (!m || !m->elf) return nullptr;
    uint64_t rel = runtime_addr - m->load_bias;
    return m->elf->nearest_func(rel);
}

// Attribute an address to its defining module and record both the module path
// and the file-relative offset (load-bias independent, so comparable across
// processes even when the same DSO is mapped at different addresses).
void attribute_address(ModuleCache& cache, uintptr_t addr,
                       std::string& module_out, uintptr_t& rel_out) {
    if (ModuleInfo* m = cache.find_addr(addr)) {
        module_out = m->path;
        rel_out = addr - m->load_bias;
    } else {
        module_out.clear();
        rel_out = 0;
    }
}

// Decode one slot's entry. Both non-virtual and virtual thunks end in a
// direct relative jmp, so the final address comes from static byte decode.
SlotInfo resolve_slot(MemReader& reader, ModuleCache& cache,
                      int idx, uintptr_t entry, bool want_symbols) {
    SlotInfo s;
    s.index = idx;
    s.entry_abs = entry;
    s.final_abs = entry;
    attribute_address(cache, entry, s.entry_module, s.entry_rel);

    ThunkInfo th = decode_thunk(reader, entry);
    if (th.detected) {
        s.is_thunk = true;
        s.thunk_virtual = th.is_virtual;
        s.thunk_this_adj = th.this_adjust;
        s.thunk_vcall_adj = th.vcall_offset;
        s.final_abs = th.target;
    }

    attribute_address(cache, s.final_abs, s.final_module, s.final_rel);

    if (want_symbols && s.final_abs) {
        if (ModuleInfo* m = cache.find_addr(s.final_abs)) {
            if (const ElfSymbol* sym = sym_at(m, s.final_abs)) {
                s.symbol = sym->name;
                s.demangled = demangle_sym(sym->name);
            }
        }
    }
    return s;
}

} // namespace

struct Diagnostics::Impl {
    Config cfg;
    // One cache per pid; most deployments diagnose a single target.
    std::unordered_map<pid_t, std::unique_ptr<ModuleCache>> caches;
    std::unordered_map<pid_t, uint64_t> maps_generation;

    ModuleCache& cache_for(pid_t pid) {
        auto it = caches.find(pid);
        if (it == caches.end()) {
            auto mc = std::make_unique<ModuleCache>(cfg.cache_budget_bytes);
            it = caches.emplace(pid, std::move(mc)).first;
        }
        return *it->second;
    }
};

Diagnostics::Diagnostics(Config cfg) : impl_(new Impl) { impl_->cfg = cfg; }
Diagnostics::~Diagnostics() { delete impl_; }

size_t Diagnostics::cache_bytes() const {
    size_t total = 0;
    for (auto& kv : impl_->caches) total += kv.second->bytes_resident();
    return total;
}
size_t Diagnostics::cache_budget() const { return impl_->cfg.cache_budget_bytes; }
void Diagnostics::clear_cache() {
    for (auto& kv : impl_->caches) kv.second->clear();
}

WarmupInfo Diagnostics::warmup_pid(pid_t pid) {
    const uint64_t t0 = now_ns();
    WarmupInfo w;
    MemReader reader(pid <= 0 ? getpid() : pid);
    reader.reload_maps();
    if (reader.maps().empty()) {
        // Distinguish a dead/forbidden target from a genuinely empty map set.
        if (::kill(reader.pid(), 0) != 0 && errno == ESRCH)
            w.status = DiagStatus::NoSuchProcess;
        else
            w.status = DiagStatus::UnreadableMemory;
        w.status_reason = "cannot read target maps during warmup";
        w.elapsed_ns = now_ns() - t0;
        return w;
    }
    ModuleCache& cache = impl_->cache_for(reader.pid());
    w.modules_indexed = cache.warmup(reader);
    w.status = DiagStatus::Ok;
    w.elapsed_ns = now_ns() - t0;
    w.cache_bytes = cache.bytes_resident();
    return w;
}

DiagResult Diagnostics::diagnose_local(const void* p) {
    return diagnose_pid(getpid(), reinterpret_cast<uintptr_t>(p));
}

DiagResult Diagnostics::diagnose_pid(pid_t pid, uintptr_t subobject_ptr) {
    const uint64_t t0 = now_ns();
    DiagResult r;
    r.input_ptr = subobject_ptr;
    if (!subobject_ptr) {
        r.status = DiagStatus::BadArgument;
        r.status_reason = "null subobject pointer";
        r.elapsed_ns = now_ns() - t0;
        return r;
    }

    MemReader reader(pid);
    ModuleCache& cache = impl_->cache_for(reader.pid());

    // Refresh maps (cheap; kernel-generated text) and module registry.
    reader.reload_maps();
    cache.refresh(reader);

    // 1) Read the vptr at the subobject.
    uintptr_t vptr = 0;
    if (!reader.read_ptr(subobject_ptr, &vptr)) {
        r.status = DiagStatus::UnreadableMemory;
        r.status_reason = "cannot read vptr at input address";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }
    r.vptr = vptr;
    if (!vptr) {
        r.status = DiagStatus::InvalidVptr;
        r.status_reason = "null vptr";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }

    // 2) vptr must land inside a mapped image.
    ModuleInfo* mod = cache.find_addr(vptr);
    if (!mod) {
        r.status = DiagStatus::InvalidVptr;
        r.status_reason = "vptr not within any mapped module";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }
    r.module_path = mod->path;
    r.module_base = mod->load_bias;
    r.vtable_module_off = vptr - mod->load_bias;

    // 3) Validate the vtable head: top-offset, typeinfo.
    uintptr_t top_slot = 0, typeinfo_ptr = 0;
    if (!reader.read_ptr(vptr - 2 * kWord, &top_slot) ||
        !reader.read_ptr(vptr - 1 * kWord, &typeinfo_ptr)) {
        r.status = DiagStatus::BadVtable;
        r.status_reason = "vtable header (top-offset/typeinfo) unreadable";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }
    // Top-offset is a signed word; a sane value lies within object size range.
    intptr_t top = static_cast<intptr_t>(top_slot);
    if (top > 0 || top < -static_cast<intptr_t>(16 * 1024 * 1024)) {
        r.status = DiagStatus::BadVtable;
        r.status_reason = "implausible top-offset in vtable header";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }
    r.top_offset = top;
    r.complete_obj = static_cast<uintptr_t>(static_cast<intptr_t>(subobject_ptr) + top);
    if (!reader.is_mapped(r.complete_obj, kWord)) {
        r.status = DiagStatus::BadVtable;
        r.status_reason = "reconstructed complete object address unmapped";
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }

    // 4) Recover RTTI (works on stripped images; reads name from memory).
    RttiInfo rtti;
    std::string rtti_reason;
    if (!parse_rtti(reader, cache, typeinfo_ptr, rtti, &rtti_reason)) {
        r.status = DiagStatus::BadRtti;
        r.status_reason = "RTTI recovery failed: " + rtti_reason;
        r.confidence = Confidence::Low;
        r.elapsed_ns = now_ns() - t0;
        r.read_syscalls = reader.syscall_count();
        r.cache_bytes = cache.bytes_resident();
        return r;
    }
    r.type_name = rtti.name_mangled;
    r.type_demangled = rtti.name_demangled;
    r.bases = std::move(rtti.bases);
    r.confidence = rtti.confidence;

    // 5) Walk virtual slots until a null/non-exec/unreadable entry or cap.
    size_t cap = std::min<size_t>(impl_->cfg.max_slots, 64);
    for (size_t i = 0; i < cap; ++i) {
        uintptr_t entry = 0;
        if (!reader.read_ptr(vptr + i * kWord, &entry)) break;
        if (!entry) break;
        const MapRegion* reg = reader.region_of(entry);
        if (!reg || !reg->exec) break; // end of this vtable component
        SlotInfo si = resolve_slot(reader, cache, static_cast<int>(i), entry,
                                   impl_->cfg.resolve_symbols);
        r.slots.push_back(std::move(si));
    }

    r.status = DiagStatus::Ok;
    r.elapsed_ns = now_ns() - t0;
    r.read_syscalls = reader.syscall_count();
    r.cache_bytes = cache.bytes_resident();
    return r;
}

const char* to_string(DiagStatus s) {
    switch (s) {
        case DiagStatus::Ok: return "ok";
        case DiagStatus::BadArgument: return "bad-argument";
        case DiagStatus::NoSuchProcess: return "no-such-process";
        case DiagStatus::UnreadableMemory: return "unreadable-memory";
        case DiagStatus::InvalidVptr: return "invalid-vptr";
        case DiagStatus::BadVtable: return "bad-vtable";
        case DiagStatus::BadRtti: return "bad-rtti";
        case DiagStatus::Unsupported: return "unsupported";
    }
    return "unknown";
}
const char* to_string(Confidence c) {
    switch (c) {
        case Confidence::High: return "high";
        case Confidence::Medium: return "medium";
        case Confidence::Low: return "low";
    }
    return "unknown";
}

} // namespace objdiag
