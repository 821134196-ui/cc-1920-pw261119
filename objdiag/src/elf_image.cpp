#include "elf_image.h"

#include <algorithm>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace objdiag {
namespace {

constexpr uint16_t ET_DYN = 3;
constexpr uint32_t PT_LOAD = 1;
constexpr uint32_t PT_DYNAMIC = 2;
constexpr uint32_t DT_HASH = 4;
constexpr uint32_t DT_GNU_HASH = 0x6ffffef5;
constexpr uint32_t DT_SYMTAB = 6;
constexpr uint32_t DT_STRTAB = 5;
constexpr uint32_t DT_SYMENT = 11;
constexpr uint32_t DT_STRSZ = 10;
constexpr uint32_t DT_NULL = 0;
constexpr uint32_t STT_FUNC = 2;
constexpr uint32_t STT_OBJECT = 1;

struct Reader {
    const uint8_t* p;
    size_t n;
    bool ok = true;
    template <typename T> T get(size_t off) {
        T v{};
        if (off + sizeof(T) > n) { ok = false; return v; }
        std::memcpy(&v, p + off, sizeof(T));
        return v;
    }
};

} // namespace

ElfImage::~ElfImage() = default;

bool ElfImage::load(const std::string& path, std::string* err) {
    loads_.clear(); dynsyms_.clear(); sorted_funcs_.clear(); gnu_hashes_.clear();
    et_dyn_ = false; path_ = path;

    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) { if (err) *err = "open failed"; return false; }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 64) { ::close(fd); if (err)*err="stat/size"; return false; }
    data_.resize(static_cast<size_t>(st.st_size));
    size_t got = 0;
    while (got < data_.size()) {
        ssize_t r = ::read(fd, data_.data() + got, data_.size() - got);
        if (r <= 0) break;
        got += static_cast<size_t>(r);
    }
    ::close(fd);
    if (got != data_.size()) { if (err)*err="short read"; return false; }

    Reader r{data_.data(), data_.size(), true};
    if (r.get<uint32_t>(0) != 0x464c457f) { if (err)*err="bad ELF magic"; return false; }
    uint8_t ei_class = data_[4];
    uint8_t ei_data = data_[5];
    if (ei_class != 2) { if (err)*err="not ELF64"; return false; }
    if (ei_data != 1)  { if (err)*err="not little-endian"; return false; }

    const uint16_t e_type = r.get<uint16_t>(16);
    const uint16_t e_machine = r.get<uint16_t>(18);
    if (e_machine != 62) { if (err)*err="not x86-64"; return false; }
    et_dyn_ = (e_type == ET_DYN);
    const uint64_t e_phoff = r.get<uint64_t>(32);
    const uint16_t e_phentsize = r.get<uint16_t>(54);
    const uint16_t e_phnum = r.get<uint16_t>(56);

    if (!r.ok || e_phnum == 0 || e_phentsize < 56) { if (err)*err="bad phdrs"; return false; }
    uint64_t dyn_vaddr = 0, dyn_sz = 0;
    for (uint16_t i = 0; i < e_phnum; ++i) {
        size_t off = static_cast<size_t>(e_phoff) + i * e_phentsize;
        uint32_t p_type = r.get<uint32_t>(off);
        uint32_t p_flags = r.get<uint32_t>(off + 4);
        uint64_t p_offset = r.get<uint64_t>(off + 8);
        uint64_t p_vaddr = r.get<uint64_t>(off + 16);
        uint64_t p_filesz = r.get<uint64_t>(off + 32);
        uint64_t p_memsz = r.get<uint64_t>(off + 40);
        if (!r.ok) { if (err)*err="phdr OOB"; return false; }
        if (p_type == PT_LOAD) loads_.push_back({p_vaddr, p_filesz, p_memsz, p_offset, static_cast<int>(p_flags)});
        if (p_type == PT_DYNAMIC) { dyn_vaddr = p_vaddr; dyn_sz = p_filesz; }
    }
    if (loads_.empty()) { if (err)*err="no PT_LOAD"; return false; }

    if (dyn_vaddr == 0 || dyn_sz == 0) return true; // fully static/no dyn: still usable for maps
    uint64_t dyn_off = 0;
    if (!vaddr_to_offset(dyn_vaddr, &dyn_off)) { if (err)*err="dynamic OOB"; return false; }

    uint64_t strtab_v = 0, symtab_v = 0, gnu_hash_v = 0, hash_v = 0;
    uint64_t strsz = 0, syment = 0;
    for (uint64_t o = dyn_off; o + 16 <= data_.size();) {
        int64_t d_tag = static_cast<int64_t>(r.get<uint64_t>(o));
        uint64_t d_val = r.get<uint64_t>(o + 8);
        o += 16;
        if (d_tag == DT_NULL) break;
        switch (static_cast<uint32_t>(d_tag)) {
            case DT_STRTAB: strtab_v = d_val; break;
            case DT_SYMTAB: symtab_v = d_val; break;
            case DT_STRSZ:  strsz = d_val; break;
            case DT_SYMENT: syment = d_val; break;
            case DT_GNU_HASH: gnu_hash_v = d_val; break;
            case DT_HASH: hash_v = d_val; break;
            default: break;
        }
    }
    if (!r.ok || !strtab_v || !symtab_v) return true;
    if (syment == 0) syment = 24;
    uint64_t strtab_off = 0, symtab_off = 0;
    if (!vaddr_to_offset(strtab_v, &strtab_off) ||
        !vaddr_to_offset(symtab_v, &symtab_off)) { if (err)*err="dyn tables OOB"; return false; }
    if (strsz == 0 || strtab_off + strsz > data_.size()) { if (err)*err="bad strsz"; return false; }

    auto read_name = [&](uint32_t idx) -> std::string {
        uint64_t p = strtab_off + idx;
        if (p >= data_.size()) return {};
        size_t end = p;
        while (end < data_.size() && data_[end] != 0) ++end;
        return std::string(reinterpret_cast<const char*>(data_.data() + p), end - p);
    };

    // Determine dynsym count. Prefer GNU hash: nchain = symoffset +
    // (nbuckets - bucket[max]). SysV hash header gives nchain directly.
    size_t nsyms = 0;
    if (gnu_hash_v) {
        uint64_t gh_off = 0;
        if (!vaddr_to_offset(gnu_hash_v, &gh_off)) { if (err)*err="gnu hash OOB"; return false; }
        uint32_t nbuckets = r.get<uint32_t>(gh_off);
        uint32_t symoffset = r.get<uint32_t>(gh_off + 4);
        uint32_t bloom_size = r.get<uint32_t>(gh_off + 8);
        uint32_t bloom_shift = r.get<uint32_t>(gh_off + 12);
        if (!r.ok) { if (err)*err="gnu hash hdr"; return false; }
        // Layout: hdr(16) | bloom[bloom_size] (8 B each on ELF64)
        //         | buckets[nbuckets] (4 B) | chain (4 B per symbol >= symoffset).
        // The chain covers dynsym indices [symoffset, ndyn), so its entry count
        // equals ndyn - symoffset. Walk the highest non-empty bucket's chain to
        // its end marker to learn ndyn directly from the file.
        uint64_t buckets_off = gh_off + 16 + 8ULL * bloom_size;
        uint64_t chain_off = buckets_off + 4ULL * nbuckets;
        uint32_t max_bucket = 0;
        for (uint32_t b = 0; b < nbuckets; ++b)
            max_bucket = std::max(max_bucket, r.get<uint32_t>(buckets_off + 4 * b));
        if (max_bucket != 0) {
            uint32_t idx = max_bucket; // absolute dynsym index
            while (true) {
                uint32_t chain = r.get<uint32_t>(chain_off + 4 * (idx - symoffset));
                ++idx;
                if (chain & 1u) break; // end-of-chain marker
            }
            nsyms = idx;
        } else {
            nsyms = symoffset;
        }
        GnuHash gh;
        gh.nbuckets = nbuckets; gh.symoffset = symoffset;
        gh.bloom_size = bloom_size;
        gh.bloom_shift = bloom_shift;
        gh.dynsym_vaddr = symtab_v;
        gh.buckets_vaddr = gnu_hash_v + 16 + 8ULL * gh.bloom_size;
        gh.chain_vaddr = gh.buckets_vaddr + 4ULL * nbuckets;
        gnu_hashes_.push_back(gh);
    } else if (hash_v) {
        uint64_t h_off = 0;
        if (!vaddr_to_offset(hash_v, &h_off)) return true;
        uint32_t nbucket = r.get<uint32_t>(h_off);
        uint32_t nchain = r.get<uint32_t>(h_off + 4);
        (void)nbucket;
        nsyms = nchain;
    } else {
        // Last resort: walk until strtab is reached (valid for common layouts).
        nsyms = (strtab_off > symtab_off) ? (strtab_off - symtab_off) / syment : 0;
    }
    if (nsyms == 0 || nsyms > 4 * 1024 * 1024) return true;

    dynsyms_.reserve(nsyms);
    for (size_t i = 0; i < nsyms; ++i) {
        size_t so = symtab_off + i * 24;
        if (so + 24 > data_.size()) break;
        uint32_t st_name = r.get<uint32_t>(so);
        uint8_t  st_info = r.get<uint8_t>(so + 4);
        uint16_t st_shndx = r.get<uint16_t>(so + 6);
        uint64_t st_value = r.get<uint64_t>(so + 8);
        uint64_t st_size = r.get<uint64_t>(so + 16);
        if (!r.ok) break;
        ElfSymbol s;
        s.name = read_name(st_name);
        s.addr = st_value;
        s.size = st_size;
        s.type = st_info & 0xf;
        s.is_func = (s.type == STT_FUNC);
        s.is_object = (s.type == STT_OBJECT);
        (void)st_shndx;
        dynsyms_.push_back(std::move(s));
    }
    sorted_funcs_.reserve(dynsyms_.size());
    for (const auto& s : dynsyms_) if (s.is_func && s.addr) sorted_funcs_.push_back(&s);
    std::sort(sorted_funcs_.begin(), sorted_funcs_.end(),
              [](const ElfSymbol* a, const ElfSymbol* b) { return a->addr < b->addr; });
    return r.ok;
}

bool ElfImage::vaddr_to_offset(uint64_t vaddr, uint64_t* off) const {
    for (const auto& s : loads_) {
        if (vaddr >= s.vaddr && vaddr < s.vaddr + s.filesz) {
            *off = s.offset + (vaddr - s.vaddr);
            return *off < data_.size();
        }
    }
    return false;
}

bool ElfImage::offset_to_vaddr(uint64_t off, uint64_t* vaddr) const {
    for (const auto& s : loads_) {
        if (off >= s.offset && off < s.offset + s.filesz) {
            *vaddr = s.vaddr + (off - s.offset);
            return true;
        }
    }
    return false;
}

uint32_t ElfImage::gnu_bucket(const std::string& name) const {
    uint32_t h = 5381;
    for (unsigned char c : name) h = (h << 5) + h + c;
    return h;
}

const ElfSymbol* ElfImage::find_dyn(const std::string& name) const {
    if (!gnu_hashes_.empty() && !dynsyms_.empty()) {
        const GnuHash& gh = gnu_hashes_.front();
        if (gh.nbuckets == 0) return nullptr;
        uint32_t h = gnu_bucket(name);
        uint64_t b_off = 0, c_off = 0;
        if (!vaddr_to_offset(gh.buckets_vaddr, &b_off) ||
            !vaddr_to_offset(gh.chain_vaddr, &c_off)) return nullptr;
        Reader br{data_.data(), data_.size(), true};
        uint32_t symidx = br.get<uint32_t>(b_off + (h % gh.nbuckets) * 4);
        if (symidx == 0 || symidx >= dynsyms_.size()) {
            // Symbol may be one of the low indices excluded from GNU hashing;
            // fall through to a linear scan.
            symidx = 0;
            for (const auto& s : dynsyms_) if (s.name == name) return &s;
            return nullptr;
        }
        // chain[] is indexed relative to symoffset.
        while (symidx < dynsyms_.size()) {
            uint32_t chain = br.get<uint32_t>(
                c_off + 4 * (symidx - gh.symoffset));
            if ((chain & 1u) && ((chain >> 1) == (h >> 1))) {
                if (dynsyms_[symidx].name == name) return &dynsyms_[symidx];
            }
            if (chain & 1u) break;
            ++symidx;
        }
        // Hash miss: tolerate collisions/edge layouts with a linear fallback.
        for (const auto& s : dynsyms_) if (s.name == name) return &s;
        return nullptr;
    }
    for (const auto& s : dynsyms_) if (s.name == name) return &s;
    return nullptr;
}

const ElfSymbol* ElfImage::nearest_func(uint64_t vaddr) const {
    const ElfSymbol* best = nullptr;
    for (const ElfSymbol* s : sorted_funcs_) {
        if (s->addr <= vaddr) best = s;
        else break;
    }
    return best;
}

} // namespace objdiag
