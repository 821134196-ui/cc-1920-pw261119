// objdiag_cli.cpp - command line front end for the object diagnostics library.
//
//   objdiag inspect [--pid PID] [--json] [--budget BYTES] [--slots N] ADDR
//   objdiag warmup [--pid PID] [--budget BYTES]
//   objdiag selftest
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "objdiag/objdiag.h"

using namespace objdiag;

namespace {

void print_human(const DiagResult& r) {
    std::printf("status      : %s", to_string(r.status));
    if (!r.status_reason.empty()) std::printf(" (%s)", r.status_reason.c_str());
    std::printf("\n");
    if (r.status != DiagStatus::Ok) {
        std::printf("input       : 0x%" PRIxPTR "\n", r.input_ptr);
        std::printf("elapsed     : %" PRIu64 " ns | readv syscalls: %u\n",
                    r.elapsed_ns, r.read_syscalls);
        return;
    }
    std::printf("confidence  : %s\n", to_string(r.confidence));
    std::printf("input ptr   : 0x%" PRIxPTR "  (base-class subobject)\n", r.input_ptr);
    std::printf("vptr        : 0x%" PRIxPTR "\n", r.vptr);
    std::printf("module      : %s\n", r.module_path.c_str());
    std::printf("module base : 0x%" PRIxPTR "  vtable off: 0x%" PRIxPTR "\n",
                r.module_base, r.vtable_module_off);
    std::printf("top offset  : %+td\n", static_cast<ptrdiff_t>(r.top_offset));
    std::printf("complete obj: 0x%" PRIxPTR "\n", r.complete_obj);
    std::printf("dynamic type: %s", r.type_demangled.c_str());
    if (r.type_demangled != r.type_name) std::printf("  [%s]", r.type_name.c_str());
    std::printf("\n");
    if (!r.bases.empty()) {
        std::printf("bases       :\n");
        for (const auto& b : r.bases) {
            std::printf("  - %-28s off=%-6d virt=%d public=%d\n",
                        b.demangled.c_str(), b.offset,
                        b.is_virtual ? 1 : 0, b.is_public ? 1 : 0);
        }
    }
    std::printf("vtable slots (%zu):\n", r.slots.size());
    for (const auto& s : r.slots) {
        std::printf("  [%2d] entry=0x%-12" PRIxPTR, s.index, s.entry_abs);
        if (s.is_thunk) {
            std::printf(" THUNK(%s this=%+d", s.thunk_virtual ? "virt" : "nonvirt",
                        s.thunk_this_adj);
            if (s.thunk_virtual) std::printf(" vcall=%d", s.thunk_vcall_adj);
            std::printf(") -> 0x%" PRIxPTR, s.final_abs);
        } else {
            std::printf(" -> 0x%" PRIxPTR, s.final_abs);
        }
        if (!s.demangled.empty()) std::printf("  %s", s.demangled.c_str());
        else if (!s.symbol.empty()) std::printf("  %s", s.symbol.c_str());
        std::printf("\n");
    }
    std::printf("elapsed     : %" PRIu64 " ns (%.3f ms) | readv: %u | cache: %" PRIu64 " B\n",
                r.elapsed_ns, static_cast<double>(r.elapsed_ns) / 1e6,
                r.read_syscalls, r.cache_bytes);
}

std::string json_escape(const std::string& in) {
    std::string o;
    o.reserve(in.size() + 2);
    for (char c : in) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            default: o += c;
        }
    }
    return o;
}

void print_json(const DiagResult& r) {
    std::printf("{");
    std::printf("\"status\":\"%s\",", to_string(r.status));
    std::printf("\"reason\":\"%s\",", json_escape(r.status_reason).c_str());
    std::printf("\"confidence\":\"%s\",", to_string(r.confidence));
    std::printf("\"input_ptr\":\"0x%" PRIxPTR "\",", r.input_ptr);
    std::printf("\"vptr\":\"0x%" PRIxPTR "\",", r.vptr);
    std::printf("\"module\":{\"path\":\"%s\",\"base\":\"0x%" PRIxPTR
                "\",\"vtable_off\":\"0x%" PRIxPTR "\"},",
                json_escape(r.module_path).c_str(), r.module_base, r.vtable_module_off);
    std::printf("\"top_offset\":%td,", static_cast<ptrdiff_t>(r.top_offset));
    std::printf("\"complete_object\":\"0x%" PRIxPTR "\",", r.complete_obj);
    std::printf("\"type\":{\"mangled\":\"%s\",\"demangled\":\"%s\"},",
                json_escape(r.type_name).c_str(),
                json_escape(r.type_demangled).c_str());
    std::printf("\"bases\":[");
    for (size_t i = 0; i < r.bases.size(); ++i) {
        const auto& b = r.bases[i];
        std::printf("%s{\"name\":\"%s\",\"demangled\":\"%s\",\"offset\":%d,"
                    "\"virtual\":%s,\"public\":%s}",
                    i ? "," : "", json_escape(b.name).c_str(),
                    json_escape(b.demangled).c_str(), b.offset,
                    b.is_virtual ? "true" : "false",
                    b.is_public ? "true" : "false");
    }
    std::printf("],\"slots\":[");
    for (size_t i = 0; i < r.slots.size(); ++i) {
        const auto& s = r.slots[i];
        std::printf("%s{\"index\":%d,\"entry\":\"0x%" PRIxPTR
                    "\",\"final\":\"0x%" PRIxPTR "\",\"thunk\":%s,"
                    "\"virtual_thunk\":%s,\"this_adjust\":%d,\"vcall_offset\":%d,"
                    "\"symbol\":\"%s\",\"demangled\":\"%s\"}",
                    i ? "," : "", s.index, s.entry_abs, s.final_abs,
                    s.is_thunk ? "true" : "false",
                    s.thunk_virtual ? "true" : "false",
                    s.thunk_this_adj, s.thunk_vcall_adj,
                    json_escape(s.symbol).c_str(),
                    json_escape(s.demangled).c_str());
    }
    std::printf("],\"elapsed_ns\":%" PRIu64 ",\"readv_syscalls\":%u,"
                "\"cache_bytes\":%" PRIu64 "}\n",
                r.elapsed_ns, r.read_syscalls, r.cache_bytes);
}

int cmd_warmup(pid_t pid, size_t budget) {
    Config cfg;
    cfg.cache_budget_bytes = budget;
    Diagnostics diag(cfg);
    WarmupInfo w = pid ? diag.warmup_pid(pid) : diag.warmup_local();
    std::printf("warmup status   : %s", to_string(w.status));
    if (!w.status_reason.empty()) std::printf(" (%s)", w.status_reason.c_str());
    std::printf("\n");
    std::printf("modules indexed : %zu\n", w.modules_indexed);
    std::printf("warmup elapsed  : %" PRIu64 " ns (%.3f ms, one-time; not per-sample)\n",
                w.elapsed_ns, static_cast<double>(w.elapsed_ns) / 1e6);
    std::printf("resident cache  : %" PRIu64 " B (%.2f MiB)\n",
                w.cache_bytes, static_cast<double>(w.cache_bytes) / (1024 * 1024));
    return w.status == DiagStatus::Ok ? 0 : 3;
}

int cmd_selftest() {
    struct Local {
        virtual ~Local() = default;
        virtual int ping(int) { return 1; }
    };
    Local obj;
    Diagnostics diag;
    DiagResult r = diag.diagnose_local(&obj);
    std::printf("selftest local diagnose: status=%s type=%s slots=%zu\n",
                to_string(r.status), r.type_demangled.c_str(), r.slots.size());
    if (r.status != DiagStatus::Ok) {
        std::printf("FAIL: %s\n", r.status_reason.c_str());
        return 2;
    }
    // Invalid pointer must not crash.
    DiagResult bad = diag.diagnose_local(reinterpret_cast<void*>(uintptr_t(0xdead0000)));
    std::printf("selftest invalid ptr   : status=%s\n", to_string(bad.status));
    if (bad.status == DiagStatus::Ok) {
        std::printf("FAIL: invalid pointer reported ok\n");
        return 2;
    }
    std::printf("selftest OK\n");
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr,
            "usage:\n"
            "  %s inspect [--pid PID] [--json] [--budget BYTES] [--slots N] ADDR\n"
            "  %s warmup [--pid PID] [--budget BYTES]\n"
            "  %s selftest\n",
            argv[0], argv[0], argv[0]);
        return 1;
    }
    std::string cmd = argv[1];
    if (cmd == "selftest") return cmd_selftest();

    pid_t pid = 0;
    bool json = false;
    size_t budget = 72ull * 1024 * 1024;
    size_t slots = 64;
    uintptr_t addr = 0;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--pid" && i + 1 < argc) pid = static_cast<pid_t>(std::atoi(argv[++i]));
        else if (a == "--json") json = true;
        else if (a == "--budget" && i + 1 < argc) budget = std::strtoull(argv[++i], nullptr, 0);
        else if (a == "--slots" && i + 1 < argc) slots = std::strtoull(argv[++i], nullptr, 0);
        else if (!a.empty() && a[0] == '-') { std::fprintf(stderr, "unknown flag %s\n", a.c_str()); return 1; }
        else addr = std::strtoull(a.c_str(), nullptr, 0);
    }

    if (cmd == "warmup") return cmd_warmup(pid, budget);
    if (cmd != "inspect") { std::fprintf(stderr, "unknown command %s\n", cmd.c_str()); return 1; }

    if (!addr) { std::fprintf(stderr, "missing ADDR\n"); return 1; }

    Config cfg;
    cfg.cache_budget_bytes = budget;
    cfg.max_slots = slots;
    Diagnostics diag(cfg);
    DiagResult r = pid ? diag.diagnose_pid(pid, addr) : diag.diagnose_local(reinterpret_cast<void*>(addr));
    if (json) print_json(r); else print_human(r);
    return r.status == DiagStatus::Ok ? 0 : 3;
}
