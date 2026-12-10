// target_host.cpp - instrumented target process for objdiag verification.
//
// Allocates objects with the two distinct derived layouts, prints every
// base-class pointer a plugin boundary might hand out, grants same-uid
// ptrace access, then serves simple line commands on stdin:
//   probe        -> print current object/base addresses
//   invalid      -> install a bogus vptr (in an isolated scratch object)
//   restore      -> repair the scratch object
//   quit         -> exit
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <sys/prctl.h>
#include <unistd.h>

#include "probe_types.h"

using namespace probe;

int main() {
    // Same-uid diagnostic process may attach under YAMA scope 1.
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    auto* audio = new AudioPlugin();
    auto* video = new VideoPlugin();
    auto* mixed = new MixedPlugin();

    // Scratch object used for the invalid-vptr case (never used virtually).
    auto* scratch = new AudioPlugin();

    auto emit = [&](const char* tag) {
        IService* sA = audio;
        IService* sV = video;
        IEvent*   eV = video;
        IService* sM = mixed;
        IEvent*   eM = mixed;
        std::printf("%s pid=%d\n", tag, static_cast<int>(getpid()));
        std::printf("audio=%p svc_audio=%p\n", (void*)audio, (void*)sA);
        std::printf("video=%p svc_video=%p evt_video=%p\n",
                    (void*)video, (void*)sV, (void*)eV);
        std::printf("mixed=%p svc_mixed=%p evt_mixed=%p\n",
                    (void*)mixed, (void*)sM, (void*)eM);
        std::printf("scratch=%p sizeof_audio=%zu sizeof_video=%zu sizeof_mixed=%zu\n",
                    (void*)scratch, sizeof(AudioPlugin),
                    sizeof(VideoPlugin), sizeof(MixedPlugin));
        std::fflush(stdout);
    };

    emit("ready");

    std::string line;
    while (std::getline(std::cin, line)) {
        if (line == "quit") break;
        if (line == "probe") { emit("probe"); continue; }
        if (line == "invalid") {
            // Corrupt only the scratch object's vptr with a value outside any
            // module mapping (but inside a mapped page is NOT required: the
            // diagnostic must reject it without faulting).
            uintptr_t bogus = 0xdeadbeef00000000ULL;
            std::memcpy(reinterpret_cast<void*>(scratch), &bogus, sizeof(bogus));
            std::printf("invalid installed at %p\n", (void*)scratch);
            std::fflush(stdout);
            continue;
        }
        if (line == "restore") {
            // Reconstruct via a fresh temporary copy's vptr.
            AudioPlugin fresh;
            uintptr_t good = 0;
            std::memcpy(&good, &fresh, sizeof(good));
            std::memcpy(reinterpret_cast<void*>(scratch), &good, sizeof(good));
            std::printf("restored\n");
            std::fflush(stdout);
            continue;
        }
        if (line == "bad-obj") {
            // Point at an address that is mapped but whose first word cannot
            // be a legal vptr (stack canary-ish value).
            volatile uintptr_t fake = 0x1234567890abcdefULL;
            std::printf("fake_slot=%p\n", (void*)&fake);
            std::fflush(stdout);
            continue;
        }
    }

    delete audio; delete video; delete mixed; delete scratch;
    return 0;
}
