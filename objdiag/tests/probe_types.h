// probe_types.h - plugin hierarchy used by target_host and the verifier.
#ifndef PROBE_TYPES_H
#define PROBE_TYPES_H

namespace probe {

struct IService {
    virtual ~IService() = default;
    virtual int svc_call(int) = 0;
};

struct IEvent {
    virtual ~IEvent() = default;
    virtual void emit() = 0;
};

// Virtual base: shared subobject reached via vcall offsets.
struct PluginBase : virtual IService {
    virtual ~PluginBase();
    int svc_call(int) override;
    virtual void base_only();
    int base_field = 0x11;
};

// Layout A: single non-virtual base chain + virtual IService.
struct AudioPlugin final : PluginBase {
    ~AudioPlugin() override;
    int svc_call(int) override;
    void base_only() override;
    virtual void audio_specific();
    int audio_field = 0x22;
};

// Layout B: second non-virtual base IEvent at a non-zero offset.
struct VideoPlugin final : PluginBase, IEvent {
    ~VideoPlugin() override;
    int svc_call(int) override;
    void emit() override;
    void base_only() override;
    virtual void video_specific();
    int video_field = 0x33;
};

// Two virtual interfaces (diamond-ish): every call crosses a virtual thunk.
struct MixedPlugin final : virtual IService, virtual IEvent {
    ~MixedPlugin() override;
    int svc_call(int) override;
    void emit() override;
    int mixed_field = 0x44;
};

} // namespace probe

#endif
