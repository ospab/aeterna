/* SPDX-License-Identifier: Zlib */
#ifndef SDL_aeterna_h_
#define SDL_aeterna_h_

#include <oos/sys.h>
#include <stdint.h>

enum {
    AET_SCREEN_ACQUIRE = 260,
    AET_SCREEN_RELEASE = 261,
    AET_KBD_MODE = 263,
    AET_KBD_EVENT = 264,
    AET_MOUSE_POLL = 265,
    AET_SCREEN_FLUSH_RECT = 266,
    AET_AUDIO_OPEN = 271,
    AET_AUDIO_WRITE = 272,
    AET_AUDIO_QUEUED = 273,
    AET_AUDIO_CLOSE = 274
};

struct AET_Screen {
    uint64_t address;
    uint32_t width, height, pitch, bpp;
    uint8_t red_shift, green_shift, blue_shift;
    uint8_t reserved[5];
};

struct AET_Mouse {
    int32_t dx, dy;
    uint32_t abs_x, abs_y;
    uint8_t buttons, absolute;
    int8_t wheel;
    uint8_t pad;
    uint32_t reserved;
};

SDL_COMPILE_TIME_ASSERT(aet_screen_size, sizeof(struct AET_Screen) == 32);
SDL_COMPILE_TIME_ASSERT(aet_mouse_size, sizeof(struct AET_Mouse) == 24);

#endif
