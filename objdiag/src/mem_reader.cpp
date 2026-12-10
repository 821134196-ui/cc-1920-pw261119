#include "mem_reader.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits.h>
#include <sys/uio.h>
#include <unistd.h>

namespace objdiag {
namespace {

// Chunk size for one process_vm_readv iovec element; huge ranges are split
// so a single faulting page cannot reject an oversized syscall wholesale.
constexpr size_t kChunk = 64 * 1024;
constexpr long kIovMax = 1024; // UIO_MAXIOV

} // namespace

MemReader::MemReader(pid_t pid) : pid_(pid == 0 ? getpid() : pid) {}
MemReader::~MemReader() = default;

bool MemReader::do_readv(uintptr_t remote, void* local, size_t len) {
    if (len == 0) return true;
    size_t done = 0;
    auto* out = static_cast<uint8_t*>(local);
    while (done < len) {
        size_t this_len = std::min(len - done, kChunk);
        struct iovec local_iov { out + done, this_len
        };
        struct iovec remote_iov { reinterpret_cast<void*>(remote + done), this_len
        };
        ssize_t n = process_vm_readv(pid_, &local_iov, 1, &remote_iov, 1, 0);
        ++syscalls_;
        if (n < 0) {
            if (errno == EINTR) continue;
            return false; // EFAULT, EPERM, ESRCH, ENOSYS ...
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return done == len;
}

bool MemReader::read(uintptr_t addr, void* dst, size_t len) {
    if (len == 0) return true;
    if (addr == 0) return false;
    return do_readv(addr, dst, len);
}

bool MemReader::read_batch(const std::vector<uintptr_t>& addrs,
                           const std::vector<size_t>& lens,
                           std::vector<uint8_t>& dst,
                           std::vector<bool>& ok) {
    ok.assign(addrs.size(), false);
    size_t total = 0;
    for (size_t l : lens) total += l;
    dst.assign(total, 0);
    if (addrs.empty()) return true;

    // Destination offsets for each request.
    std::vector<size_t> offsets(addrs.size());
    size_t running = 0;
    for (size_t i = 0; i < addrs.size(); ++i) { offsets[i] = running; running += lens[i]; }

    size_t i = 0;
    while (i < addrs.size()) {
        if (lens[i] == 0) { ok[i] = true; ++i; continue; }
        if (addrs[i] == 0) { ++i; continue; }

        // Assemble one batched syscall from consecutive valid requests.
        struct iovec liov[kIovMax];
        struct iovec riov[kIovMax];
        int niov = 0;
        size_t first = i;
        while (i < addrs.size() && niov < static_cast<int>(kIovMax)) {
            if (lens[i] == 0) { ok[i] = true; ++i; continue; }
            if (addrs[i] == 0) { ++i; continue; }
            size_t remaining = lens[i];
            size_t chunk_off = 0;
            while (remaining > 0 && niov < static_cast<int>(kIovMax)) {
                size_t c = std::min(remaining, kChunk);
                liov[niov] = {dst.data() + offsets[i] + chunk_off, c};
                riov[niov] = {reinterpret_cast<void*>(addrs[i] + chunk_off), c};
                ++niov;
                chunk_off += c;
                remaining -= c;
            }
            ++i;
        }
        if (niov == 0) continue;
        ssize_t n = process_vm_readv(pid_, liov, niov, riov, niov, 0);
        ++syscalls_;
        if (n >= 0) {
            for (size_t j = first; j < i; ++j) ok[j] = (lens[j] == 0 || addrs[j] != 0);
            continue;
        }
        if (errno == EINTR) { i = first; continue; }
        // Whole batch rejected (one EFAULT range poisons the call): fall back
        // to per-range reads so every other range still succeeds.
        for (size_t j = first; j < i; ++j) {
            if (lens[j] && addrs[j])
                ok[j] = do_readv(addrs[j], dst.data() + offsets[j], lens[j]);
        }
    }
    for (bool b : ok) if (!b) return false;
    return true;
}

void MemReader::reload_maps() {
    maps_.clear();
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/maps", static_cast<int>(pid_));
    int fd = ::open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { maps_loaded_ = true; return; }
    std::string buf;
    char chunk[4096];
    for (;;) {
        ssize_t r = ::read(fd, chunk, sizeof(chunk));
        if (r <= 0) break;
        buf.append(chunk, static_cast<size_t>(r));
    }
    ::close(fd);

    size_t pos = 0;
    while (pos < buf.size()) {
        size_t eol = buf.find('\n', pos);
        if (eol == std::string::npos) eol = buf.size();
        std::string line = buf.substr(pos, eol - pos);
        pos = eol + 1;
        MapRegion m;
        unsigned long start = 0, end = 0, foff = 0, inode = 0;
        char perms[8] = {};
        char dev[16] = {};
        char pathname[512] = {};
        int matched = std::sscanf(line.c_str(),
            "%lx-%lx %7s %lx %15s %lu %511[^\n]",
            &start, &end, perms, &foff, dev, &inode, pathname);
        if (matched < 6) continue;
        m.start = start; m.end = end; m.offset = foff;
        m.readable = perms[0] == 'r';
        m.writable = perms[1] == 'w';
        m.exec     = perms[2] == 'x';
        m.priv     = perms[3] == 'p';
        if (matched >= 7) {
            const char* p = pathname;
            while (*p == ' ') ++p;
            if (*p) { m.path = p; m.has_path = true; }
        }
        maps_.push_back(std::move(m));
    }
    maps_loaded_ = true;
}

const std::vector<MapRegion>& MemReader::maps() {
    if (!maps_loaded_) reload_maps();
    return maps_;
}

const MapRegion* MemReader::region_of(uintptr_t addr) {
    if (!maps_loaded_) reload_maps();
    // Maps are sorted; binary search.
    auto it = std::upper_bound(maps_.begin(), maps_.end(), addr,
        [](uintptr_t a, const MapRegion& m) { return a < m.start; });
    if (it == maps_.begin()) return nullptr;
    --it;
    if (addr < it->end) return &*it;
    return nullptr;
}

bool MemReader::is_mapped(uintptr_t addr, size_t len) {
    const MapRegion* m = region_of(addr);
    if (!m || !m->readable) return false;
    if (len > 1) {
        if (addr < m->start || addr + len - 1 >= m->end) return false;
    }
    return true;
}

} // namespace objdiag
