// mem_reader.h - fault-safe memory reader built on process_vm_readv(2).
#ifndef OBJDIAG_MEM_READER_H
#define OBJDIAG_MEM_READER_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace objdiag {

struct MapRegion {
    uintptr_t   start = 0;
    uintptr_t   end = 0;
    bool        readable = false;
    bool        writable = false;
    bool        exec = false;
    bool        priv = false;
    uint64_t    offset = 0;
    std::string path;           // empty for anonymous
    bool        has_path = false;
};

class MemReader {
public:
    explicit MemReader(pid_t pid); // 0 or getpid() => local
    ~MemReader();

    pid_t pid() const { return pid_; }
    uint32_t syscall_count() const { return syscalls_; }

    // Returns true only if exactly len bytes were copied. Never throws,
    // never faults the caller (process_vm_readv returns EFAULT instead).
    bool read(uintptr_t addr, void* dst, size_t len);

    template <typename T>
    bool read_t(uintptr_t addr, T* out) {
        T tmp{};
        if (!read(addr, &tmp, sizeof(T))) return false;
        *out = tmp;
        return true;
    }
    bool read_ptr(uintptr_t addr, uintptr_t* out) { return read_t(addr, out); }

    // Batched disjoint reads in as few syscalls as possible: contiguous
    // (addr,len) runs are coalesced into one iovec array. Per-request
    // destination order is preserved. all_ok==true only if every range was
    // fully read; per-range booleans say which ones failed.
    bool read_batch(const std::vector<uintptr_t>& addrs,
                    const std::vector<size_t>& lens,
                    std::vector<uint8_t>& dst,
                    std::vector<bool>& ok);

    const std::vector<MapRegion>& maps();          // cached
    void reload_maps();
    const MapRegion* region_of(uintptr_t addr);    // cached lookup
    bool is_mapped(uintptr_t addr, size_t len = 1);

private:
    bool do_readv(uintptr_t remote, void* local, size_t len);

    pid_t pid_;
    uint32_t syscalls_ = 0;
    std::vector<MapRegion> maps_;
    bool maps_loaded_ = false;
};

} // namespace objdiag

#endif
