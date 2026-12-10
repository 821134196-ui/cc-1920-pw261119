// module_cache.h - per-process module registry with a bounded resident cache.
#ifndef OBJDIAG_MODULE_CACHE_H
#define OBJDIAG_MODULE_CACHE_H

#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "elf_image.h"
#include "mem_reader.h"

namespace objdiag {

struct ModuleInfo {
    std::string path;
    uintptr_t   load_bias = 0;   // runtime base for ET_DYN; 0 for ET_EXEC
    uintptr_t   start = 0;       // lowest mapped runtime address
    uintptr_t   end = 0;
    bool        is_executable = false;
    std::unique_ptr<ElfImage> elf;

    // Exact file-backed mapping intervals (not the merged [start,end) span,
    // which would overlap adjacent modules and misattribute addresses).
    std::vector<std::pair<uintptr_t, uintptr_t>> regions;

    // Runtime addresses of libstdc++ RTTI kind vtables (0 when unresolved).
    uintptr_t vti_class = 0;     // __class_type_info
    uintptr_t vti_si_class = 0;  // __si_class_type_info
    uintptr_t vti_vmi_class = 0; // __vmi_class_type_info

    uintptr_t to_runtime(uint64_t vaddr) const { return load_bias + vaddr; }
    bool contains(uintptr_t addr) const {
        for (const auto& iv : regions)
            if (addr >= iv.first && addr < iv.second) return true;
        return false;
    }
};

class ModuleCache {
public:
    explicit ModuleCache(size_t budget_bytes);

    // (Re)build the module list from the target's maps. Existing parsed
    // ElfImages are preserved for paths that remain mapped. New modules are
    // registered as lightweight shells; ELF images are parsed lazily on first
    // address attribution so a cold diagnosis only pays for the few modules it
    // actually touches.
    void refresh(MemReader& reader);

    // One-time indexing phase: parse the ELF image of every mapped module up
    // front. Intended to be called explicitly before a timing-critical sampling
    // loop, so per-sample latency never includes first-parse cost. Returns the
    // number of modules whose image is now resident.
    size_t warmup(MemReader& reader);

    // Find the module whose mapping contains addr; nullptr if anonymous.
    ModuleInfo* find_addr(uintptr_t addr);
    ModuleInfo* find_path(const std::string& path);

    const std::vector<std::unique_ptr<ModuleInfo>>& modules() const { return modules_; }

    size_t bytes_resident() const { return bytes_; }
    size_t budget() const { return budget_; }
    void clear();

private:
    void touch(ModuleInfo* m);
    bool ensure_elf(ModuleInfo& m);
    void evict_to_fit(size_t incoming);
    void resolve_rtti_kind_vtables(ModuleInfo& m);

    size_t budget_;
    size_t bytes_ = 0;
    std::vector<std::unique_ptr<ModuleInfo>> modules_;
    std::unordered_map<std::string, ModuleInfo*> by_path_;
    std::vector<ModuleInfo*> lru_; // front = most recently used
};

} // namespace objdiag

#endif
