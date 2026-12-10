#include "module_cache.h"

#include <algorithm>
#include <unordered_set>
#include <unistd.h>

namespace objdiag {
namespace {

constexpr size_t kElfOverheadGuess = 128 * 1024; // bookkeeping per parsed module

std::string normalize_path(const std::string& raw) {
    std::string p = raw;
    // maps shows "(deleted)" for replaced files.
    const std::string suffix = " (deleted)";
    if (p.size() >= suffix.size() &&
        p.compare(p.size() - suffix.size(), suffix.size(), suffix) == 0)
        p.resize(p.size() - suffix.size());
    return p;
}

} // namespace

ModuleCache::ModuleCache(size_t budget_bytes) : budget_(budget_bytes) {}

void ModuleCache::clear() {
    modules_.clear();
    by_path_.clear();
    lru_.clear();
    bytes_ = 0;
}

void ModuleCache::touch(ModuleInfo* m) {
    lru_.erase(std::remove(lru_.begin(), lru_.end(), m), lru_.end());
    lru_.insert(lru_.begin(), m);
}

void ModuleCache::evict_to_fit(size_t incoming) {
    // Drop least recently used parsed ElfImages (never the ModuleInfo shell)
    // until the resident set fits. bytes_ tracks image buffers + overhead.
    while (bytes_ + incoming > budget_ && lru_.size() > 1) {
        ModuleInfo* victim = lru_.back();
        lru_.pop_back();
        if (!victim->elf) continue;
        size_t drop = victim->elf->dynsyms().capacity() * 64 + kElfOverheadGuess;
        bytes_ -= std::min(drop, bytes_);
        victim->elf.reset();
        victim->vti_class = victim->vti_si_class = victim->vti_vmi_class = 0;
    }
}

bool ModuleCache::ensure_elf(ModuleInfo& m) {
    if (m.elf) return true;
    auto img = std::make_unique<ElfImage>();
    std::string err;
    if (!img->load(m.path, &err)) return false;
    size_t est = kElfOverheadGuess + img->dynsyms().capacity() * 64;
    evict_to_fit(est);
    m.elf = std::move(img);
    bytes_ += est;
    if (bytes_ > budget_ && budget_ > 0) {
        // Tight budget: keep at least this image, cap further growth.
        bytes_ = std::min(bytes_, budget_ + est);
    }
    resolve_rtti_kind_vtables(m);
    return true;
}

void ModuleCache::resolve_rtti_kind_vtables(ModuleInfo& m) {
    static const char* kNames[3] = {
        "_ZTVN10__cxxabiv117__class_type_infoE",
        "_ZTVN10__cxxabiv120__si_class_type_infoE",
        "_ZTVN10__cxxabiv121__vmi_class_type_infoE",
    };
    if (!m.elf) return;
    for (int i = 0; i < 3; ++i) {
        const ElfSymbol* s = m.elf->find_dyn(kNames[i]);
        // Undefined (imported) symbols carry st_value == 0; their runtime
        // address belongs to the defining DSO, not this module, so skip them.
        if (!s || s->addr == 0) continue;
        // vtable symbol covers the whole 3-word head; the runtime vptr points
        // two words in. Store the vptr address for direct comparison.
        uintptr_t vptr = m.to_runtime(s->addr) + 2 * sizeof(uintptr_t);
        if (i == 0) m.vti_class = vptr;
        else if (i == 1) m.vti_si_class = vptr;
        else m.vti_vmi_class = vptr;
    }
}

void ModuleCache::refresh(MemReader& reader) {
    const auto& regions = reader.maps();

    // Aggregate file-backed regions by path.
    struct Agg {
        uintptr_t start = UINTPTR_MAX;
        uintptr_t end = 0;
        uint64_t  min_off = UINT64_MAX;
        bool      exec = false;
        bool      readable = false;
        std::vector<std::pair<uintptr_t, uintptr_t>> regions;
    };
    std::unordered_map<std::string, Agg> agg;
    for (const auto& r : regions) {
        if (!r.has_path || r.path.empty()) continue;
        std::string p = normalize_path(r.path);
        // Skip pseudo-entries like [heap]/[stack]/[vvar].
        if (!p.empty() && p[0] == '[') continue;
        if (::access(p.c_str(), R_OK) != 0) continue;
        Agg& a = agg[p];
        a.start = std::min(a.start, r.start);
        a.end = std::max(a.end, r.end);
        a.min_off = std::min(a.min_off, r.offset);
        a.exec |= r.exec;
        a.readable |= r.readable;
        a.regions.emplace_back(r.start, r.end);
    }

    // Drop modules that are no longer mapped (releasing their parsed images).
    std::unordered_set<ModuleInfo*> removed;
    modules_.erase(
        std::remove_if(modules_.begin(), modules_.end(),
            [&](const std::unique_ptr<ModuleInfo>& m) {
                if (agg.find(m->path) != agg.end()) return false;
                if (m->elf) {
                    size_t drop = m->elf->dynsyms().capacity() * 64 + kElfOverheadGuess;
                    bytes_ -= std::min(drop, bytes_);
                }
                removed.insert(m.get());
                return true;
            }),
        modules_.end());
    if (!removed.empty()) {
        lru_.erase(std::remove_if(lru_.begin(), lru_.end(),
            [&](ModuleInfo* m) { return removed.find(m) != removed.end(); }),
            lru_.end());
    }

    // Index the surviving modules by path for O(1) reuse.
    std::unordered_map<std::string, ModuleInfo*> present;
    present.reserve(modules_.size());
    for (auto& up : modules_) present[up->path] = up.get();

    // Update survivors' runtime extents; create newly-mapped modules.
    for (const auto& kv : agg) {
        const std::string& path = kv.first;
        const Agg& a = kv.second;
        auto it = present.find(path);
        if (it != present.end()) {
            ModuleInfo* m = it->second;
            m->start = a.start;
            m->end = a.end;
            m->is_executable = a.exec;
            m->regions = a.regions;
            continue;
        }
        auto m = std::make_unique<ModuleInfo>();
        m->path = path;
        m->start = a.start;
        m->end = a.end;
        m->is_executable = a.exec;
        m->regions = a.regions;
        // Load bias: prefer the segment mapped at file offset 0 (first
        // PT_LOAD); otherwise derive from the lowest region.
        m->load_bias = 0;
        bool found_bias = false;
        for (const auto& r : regions) {
            if (!r.has_path || normalize_path(r.path) != path) continue;
            if (r.offset == 0) { m->load_bias = r.start; found_bias = true; break; }
        }
        if (!found_bias) {
            for (const auto& r : regions) {
                if (!r.has_path || normalize_path(r.path) != path) continue;
                m->load_bias = r.start - r.offset;
                break;
            }
        }
        // Register a lightweight shell. The ELF image is parsed lazily on the
        // first address that lands in this module (find_addr/find_path), so a
        // process mapping dozens of DSOs does not pay to parse them all on the
        // first diagnosis.
        modules_.push_back(std::move(m));
    }

    by_path_.clear();
    by_path_.reserve(modules_.size());
    for (auto& up : modules_) by_path_[up->path] = up.get();
}

size_t ModuleCache::warmup(MemReader& reader) {
    refresh(reader);
    size_t resident = 0;
    for (auto& up : modules_) {
        if (ensure_elf(*up)) {
            touch(up.get());
            ++resident;
        }
    }
    return resident;
}

ModuleInfo* ModuleCache::find_addr(uintptr_t addr) {
    for (auto& up : modules_) {
        if (up->contains(addr)) {
            if (!up->elf) ensure_elf(*up);
            touch(up.get());
            return up.get();
        }
    }
    return nullptr;
}

ModuleInfo* ModuleCache::find_path(const std::string& path) {
    auto it = by_path_.find(path);
    if (it == by_path_.end()) return nullptr;
    if (!it->second->elf) ensure_elf(*it->second);
    touch(it->second);
    return it->second;
}

} // namespace objdiag
