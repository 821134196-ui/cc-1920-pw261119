# objdiag — native plugin object diagnostics

Given a pointer to a **base-class subobject** — e.g. an `IService*` handed
across a plugin ABI boundary — recover, from a live process:

1. the **actual dynamic (most-derived) object type**, even from a stripped
   binary;
2. the **vptr / `this` adjustment** that maps the subobject back to the
   complete object (signed top-offset, plus per-thunk `this` and vcall
   adjustments);
3. the **final function address behind every virtual slot**, decoding both
   non-virtual (`_ZThnN_`) and virtual (`_ZTv0_nN_`) thunks at runtime.

The intended use is localizing call destinations for online crash tickets:
paste the pointer and target pid from a ticket, get back the concrete type and
the resolved function each slot actually reaches.

All target memory is read through `process_vm_readv(2)`. A bad address returns
an error status instead of a signal, and the target's threads are **never
stopped** (no `ptrace` attach, no SIGSTOP).

## Operating constraints and how they are met

| Constraint | Mechanism | Measured result |
|---|---|---|
| per-sample overhead ≤ 2 ms | fault-safe `process_vm_readv`, iovec-batched reads, warm module/Rtti cache | p50 ≈ 0.07 ms, p99 ≈ 0.2–0.3 ms, worst < 1.5 ms over 2000 samples (post-warmup) |
| resident cache ≤ 72 MiB | LRU-bounded module cache; parsed ELF images evicted against a byte budget | 2.3–4.6 MiB resident on the test target |
| never pause a business thread > 5 ms | no thread is ever stopped — reads return EFAULT rather than faulting | target `/proc/<pid>/stat` state never observed `t`/`T` across every sample |

### The warmup phase and why it is separate

Parsing a module's ELF image (program headers, GNU hash, dynsym) is one-time
file work, on the order of a millisecond per DSO. Charging that to the first
sample would make "every sample ≤ 2 ms" unachievable on a cold cache. The
library therefore splits the two phases explicitly:

* `Diagnostics::warmup_pid(pid)` — one-time indexing of every mapped module.
  Its cost is reported separately in `WarmupInfo.elapsed_ns` and is **not**
  counted against the per-sample budget. A long-lived daemon calls this once at
  attach/startup.
* `diagnose_pid(...)` / `diagnose_local(...)` — per-sample path. After warmup
  every call is served from the warm cache and meets the 2 ms budget.

Module shells are registered lazily and an ELF image is parsed only when an
address is first attributed to that module, so an unwarmed first diagnosis
touches only the few DSOs it actually needs rather than the whole process map.
That first (cold) call still includes indexing and is explicitly *not* held to
the per-sample budget; the verifier measures and prints it separately.

## Itanium C++ ABI assumptions (x86-64, GCC/Clang)

* LP64 vtable layout: `vptr[-2]` is the signed **top-offset** (subobject →
  complete object), `vptr[-1]` is the `std::type_info*`, `vptr[0..]` are the
  virtual function slots.
* RTTI kinds are identified by the kind vtable address matching the runtime
  address of `__class_type_info` / `__si_class_type_info` /
  `__vmi_class_type_info` resolved per module via the dynamic symbol table.
* `__vmi_class_type_info` base entries are 16 bytes
  (`type_info*` + `offset_flags`); the low 8 bits hold flags
  (bit 0 = virtual, bit 1 = public) and the signed offset is
  `int64_t(offset_flags) >> 8`. Non-virtual bases store the subobject byte
  offset; virtual bases store the negative vcall offset.
* Internal-linkage type names (anonymous namespaces) carry a leading `*`
  marker, which is accepted during validation and stripped before demangling.
* Thunks are decoded from real machine bytes, not symbol names, so they resolve
  in stripped images:
  * non-virtual: `add/sub rdi, imm` then a relative `jmp` (the `this`
    adjustment and final target are read straight from the instruction stream);
  * virtual: load vptr, add the vcall offset (`4c 8b 17; 49 03 7a/ba …`), then
    a relative `jmp`.
* Type info names live in loadable data and survive `strip --strip-all`, so
  dynamic types are recovered even when the function symbol table is gone.

## Components

| File | Responsibility |
|---|---|
| `src/mem_reader.*` | fault-safe `process_vm_readv` reads, `/proc/<pid>/maps` parsing, region lookup, syscall counting |
| `src/elf_image.*` | ELF64 parsing, GNU-hash dynamic symbol lookup, nearest-function symbolization |
| `src/module_cache.*` | per-pid module registry, load bias, exact mapping intervals, RTTI-kind vtable resolution, LRU byte-bounded cache, warmup |
| `src/rtti.*` | remote RTTI walk (class/si/vmi), base_info decoding, name validation and demangling |
| `src/thunk.*` | x86-64 non-virtual and virtual thunk byte decoding |
| `src/diagnostics.cpp` | the end-to-end pipeline and the public `Diagnostics` API |
| `src/objdiag_cli.cpp` | `inspect` / `warmup` / `selftest` command line |

## Build and test

```sh
make SYSROOT="$OBJDIAG_SYSROOT"        # build/libobjdiag.a and build/objdiag
bash tests/run_tests.sh                # full end-to-end verification
python3 -I tests/demo_cli.py           # live CLI demo against a stripped target
```

`run_tests.sh` builds a probe class hierarchy as a shared plugin `.so`, a PIE
target host (plus a `--strip-all` copy of both the executable and the plugin),
and a verifier that links the same hierarchy so an in-process diagnosis is the
golden reference. It asserts, on both the normal and stripped targets:

* recovered dynamic type, top-offset, slot count, thunk kind/adjustments and
  module-relative function identity match the local golden reference;
* explicit ABI offsets — second-base subobject at `+16`, virtual-base vcall
  offsets `-40` / `-48`, non-virtual thunk `this=-16`;
* complete-object reconstruction from a second-base pointer;
* invalid vptr, mapped-but-garbage slot, null/wild pointers and a dead pid are
  all rejected without crashing;
* the 2 ms per-sample and 72 MiB cache budgets, and that the target thread is
  never observed stopped;
* a deliberately tight 4 MiB cache still bounds residency and stays correct.

## CLI

```
objdiag inspect [--pid PID] [--json] [--budget BYTES] [--slots N] ADDR
objdiag warmup  [--pid PID] [--budget BYTES]
objdiag selftest
```

With no `--pid`, `inspect` diagnoses an object in the local process (still via
`process_vm_readv`, so a bad pointer cannot fault). `--json` emits machine
readable output for ticket tooling.

## Library API sketch

```cpp
using namespace objdiag;
Diagnostics diag(Config{/*cache_budget_bytes*/ 72ull << 20, /*max_slots*/ 64, true});

WarmupInfo w = diag.warmup_pid(pid);          // one-time indexing phase
DiagResult r = diag.diagnose_pid(pid, ptr);   // per-sample, <= 2 ms when warm
if (r.status == DiagStatus::Ok) {
    // r.type_demangled, r.top_offset, r.complete_obj,
    // r.bases[i].{demangled,offset,is_virtual,is_public},
    // r.slots[i].{entry_abs, final_abs, is_thunk, thunk_this_adj, ...}
}
```

Every failure mode is a non-throwing `DiagStatus` (`InvalidVptr`, `BadVtable`,
`BadRtti`, `UnreadableMemory`, …) with a human-readable `status_reason`.

## Permissions

`process_vm_readv` between processes requires same-UID tracer rights. Under
YAMA `ptrace_scope=1`, the target grants them with
`prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY)` (or the specific tracer pid); the
test target does this before exposing its address table. Local/self diagnosis
needs no special setup.
