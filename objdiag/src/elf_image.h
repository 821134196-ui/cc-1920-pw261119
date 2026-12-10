// elf_image.h - minimal read-only ELF64 parser for module metadata.
//
// Only what objdiag needs: program headers (load bias / vaddr<->offset),
// .dynsym + .dynstr (with GNU hash support) and a bounded dynsym lookup.
// The image is read from the on-disk module, not from target memory.
#ifndef OBJDIAG_ELF_IMAGE_H
#define OBJDIAG_ELF_IMAGE_H

#include <cstdint>
#include <string>
#include <vector>

namespace objdiag {

struct ElfSymbol {
    std::string name;
    uintptr_t   addr = 0;   // st_value (vaddr for ET_EXEC, relative for PIE/DSO)
    uintptr_t   size = 0;
    int         type = 0;
    bool        is_func = false;
    bool        is_object = false;
};

struct LoadSeg {
    uint64_t vaddr = 0;
    uint64_t filesz = 0;
    uint64_t memsz = 0;
    uint64_t offset = 0;
    int      flags = 0;
};

class ElfImage {
public:
    ElfImage() = default;
    ~ElfImage();

    // Parse an ELF64 little-endian file. Returns false on any structural
    // problem; the object stays empty and is reusable after a failed load.
    bool load(const std::string& path, std::string* err = nullptr);

    bool is_et_dyn() const { return et_dyn_; }
    const std::string& path() const { return path_; }
    const std::vector<LoadSeg>& loads() const { return loads_; }

    // File offset <-> virtual address (unbiased).
    bool vaddr_to_offset(uint64_t vaddr, uint64_t* off) const;
    bool offset_to_vaddr(uint64_t off, uint64_t* vaddr) const;

    // Find a dynamic symbol by exact name. O(1) via GNU hash when present,
    // linear scan otherwise. nullptr if absent.
    const ElfSymbol* find_dyn(const std::string& name) const;

    // Nearest function symbol at or before vaddr (for stripped-style
    // symbolization using whatever dynsym the image exports).
    const ElfSymbol* nearest_func(uint64_t vaddr) const;

    const std::vector<ElfSymbol>& dynsyms() const { return dynsyms_; }

private:
    bool parse_gnu_hash(const uint8_t* base, size_t size,
                        uint64_t table_vaddr, uint32_t nchain);
    uint32_t gnu_bucket(const std::string& name) const;

    std::string path_;
    std::vector<uint8_t> data_;
    std::vector<LoadSeg> loads_;
    std::vector<ElfSymbol> dynsyms_;
    std::vector<const ElfSymbol*> sorted_funcs_;
    // GNU hash tables (an image normally has one):
    struct GnuHash {
        uint32_t nbuckets = 0;
        uint32_t symoffset = 0;
        uint32_t bloom_size = 0;
        uint32_t bloom_shift = 0;
        uint64_t dynsym_vaddr = 0;
        uint64_t buckets_vaddr = 0;
        uint64_t chain_vaddr = 0;
    };
    std::vector<GnuHash> gnu_hashes_;
    bool et_dyn_ = false;
};

} // namespace objdiag

#endif
