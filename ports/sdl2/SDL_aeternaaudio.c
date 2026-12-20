/* SPDX-License-Identifier: Zlib */
#include "../../SDL_internal.h"
#include "../../SDL_aeterna.h"
#include "SDL_audio.h"
#include "../SDL_audio_c.h"
#include "../SDL_sysaudio.h"
#include "SDL_timer.h"

struct SDL_PrivateAudioData {
    long stream;
    Uint8 *samples;
};

static int AET_OpenAudio(SDL_AudioDevice *_this, const char *name)
{
    struct SDL_PrivateAudioData *data;
    (void)name;
    if (_this->spec.freq != 22050 && _this->spec.freq != 44100 && _this->spec.freq != 48000) {
        _this->spec.freq = 48000;
    }
    _this->spec.channels = _this->spec.channels == 1 ? 1 : 2;
    _this->spec.format = AUDIO_S16LSB;
    _this->spec.samples = SDL_clamp(_this->spec.samples, 512, 2048);
    SDL_CalculateAudioSpec(&_this->spec);

    data = SDL_calloc(1, sizeof(*data));
    if (!data) {
        return SDL_OutOfMemory();
    }
    data->samples = SDL_malloc(_this->spec.size);
    if (!data->samples) {
        SDL_free(data);
        return SDL_OutOfMemory();
    }
    data->stream = oos_syscall2(AET_AUDIO_OPEN, _this->spec.freq, _this->spec.channels);
    if (data->stream < 0) {
        const long error = data->stream;
        SDL_free(data->samples);
        SDL_free(data);
        return SDL_SetError("AETERNA audio_open failed (%ld)", error);
    }
    _this->hidden = data;
    return 0;
}

static Uint8 *AET_GetAudioBuffer(SDL_AudioDevice *_this)
{
    return _this->hidden->samples;
}

static void AET_PlayAudio(SDL_AudioDevice *_this)
{
    struct SDL_PrivateAudioData *data = _this->hidden;
    size_t offset = 0;
    while (offset < _this->spec.size && !SDL_AtomicGet(&_this->shutdown)) {
        const long written = oos_syscall3(AET_AUDIO_WRITE, data->stream,
                                         (long)(data->samples + offset), _this->spec.size - offset);
        if (written < 0) {
            SDL_OpenedAudioDeviceDisconnected(_this);
            return;
        }
        if (!written) {
            SDL_Delay(10);
        } else {
            offset += (size_t)written;
        }
    }
}

static void AET_WaitAudio(SDL_AudioDevice *_this)
{
    const long target = _this->spec.freq / 20;
    while (!SDL_AtomicGet(&_this->shutdown)) {
        const long queued = oos_syscall1(AET_AUDIO_QUEUED, _this->hidden->stream);
        if (queued < 0) {
            SDL_OpenedAudioDeviceDisconnected(_this);
            return;
        }
        if (queued <= target) {
            return;
        }
        SDL_Delay(10);
    }
}

static void AET_CloseAudio(SDL_AudioDevice *_this)
{
    oos_syscall1(AET_AUDIO_CLOSE, _this->hidden->stream);
    SDL_free(_this->hidden->samples);
    SDL_free(_this->hidden);
}

static SDL_bool AET_InitAudio(SDL_AudioDriverImpl *impl)
{
    impl->OpenDevice = AET_OpenAudio;
    impl->GetDeviceBuf = AET_GetAudioBuffer;
    impl->PlayDevice = AET_PlayAudio;
    impl->WaitDevice = AET_WaitAudio;
    impl->CloseDevice = AET_CloseAudio;
    impl->OnlyHasDefaultOutputDevice = SDL_TRUE;
    return SDL_TRUE;
}

AudioBootStrap AETERNA_audio_bootstrap = {
    "aeterna", "AETERNA PCM output", AET_InitAudio, SDL_FALSE
};
