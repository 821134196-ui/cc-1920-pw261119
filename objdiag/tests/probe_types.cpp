#include "probe_types.h"

// A volatile sink gives every virtual function an observable effect so the
// compiler cannot collapse thunks/targets into bare 'ret' instructions. The
// shared plugin is built at -O0 as well to preserve the canonical Itanium
// thunk instruction sequences the diagnostic decoder validates.
namespace probe {
namespace {
volatile int g_sink;
}

PluginBase::~PluginBase() { g_sink = 1; }
int PluginBase::svc_call(int x) { g_sink = x + 1; return g_sink; }
void PluginBase::base_only() { g_sink = 2; }

AudioPlugin::~AudioPlugin() { g_sink = 3; }
int AudioPlugin::svc_call(int x) { g_sink = x + 2; return g_sink; }
void AudioPlugin::base_only() { g_sink = 4; }
void AudioPlugin::audio_specific() { g_sink = 5; }

VideoPlugin::~VideoPlugin() { g_sink = 6; }
int VideoPlugin::svc_call(int x) { g_sink = x + 3; return g_sink; }
void VideoPlugin::emit() { g_sink = 7; }
void VideoPlugin::base_only() { g_sink = 8; }
void VideoPlugin::video_specific() { g_sink = 9; }

MixedPlugin::~MixedPlugin() { g_sink = 10; }
int MixedPlugin::svc_call(int x) { g_sink = x + 4; return g_sink; }
void MixedPlugin::emit() { g_sink = 11; }

} // namespace probe
