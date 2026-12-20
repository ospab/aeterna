/* SPDX-License-Identifier: Zlib */
#include "../../SDL_internal.h"
#include "../../SDL_aeterna.h"
#include "../../events/SDL_keyboard_c.h"
#include "../../events/SDL_mouse_c.h"
#include "../../events/scancodes_linux.h"
#include "../SDL_sysvideo.h"

typedef struct {
    struct AET_Screen screen;
    SDL_Window *window;
    Uint32 format;
    Uint8 buttons;
    SDL_bool screen_owned, keyboard_owned;
} AET_Video;

struct SDL_WindowData {
    Uint8 *pixels;
    int pitch;
    SDL_Rect bounds;
};

static void AET_VideoQuit(_THIS)
{
    AET_Video *video = _this->driverdata;
    if (video->keyboard_owned) {
        oos_syscall1(AET_KBD_MODE, 0);
        video->keyboard_owned = SDL_FALSE;
    }
    if (video->screen_owned) {
        oos_syscall0(AET_SCREEN_RELEASE);
        video->screen_owned = SDL_FALSE;
    }
}

static int AET_VideoInit(_THIS)
{
    AET_Video *video = _this->driverdata;
    struct AET_Screen *screen = &video->screen;
    SDL_DisplayMode mode;
    long result = oos_syscall1(AET_SCREEN_ACQUIRE, (long)screen);
    if (result < 0) {
        return SDL_SetError("AETERNA screen_acquire failed (%ld)", result);
    }
    video->screen_owned = SDL_TRUE;
    if (!screen->address || screen->bpp != 32 || !screen->width || !screen->height ||
        screen->width > SDL_MAX_SINT32 / 4 || screen->height > SDL_MAX_SINT32 ||
        screen->pitch < screen->width * 4 ||
        screen->red_shift > 24 || screen->green_shift > 24 || screen->blue_shift > 24) {
        return SDL_SetError("Unsupported AETERNA framebuffer geometry");
    }
    video->format = SDL_MasksToPixelFormatEnum(32, 255u << screen->red_shift,
                                             255u << screen->green_shift, 255u << screen->blue_shift, 0);
    if (video->format == SDL_PIXELFORMAT_UNKNOWN) {
        return SDL_SetError("Unsupported AETERNA framebuffer pixel format");
    }
    result = oos_syscall1(AET_KBD_MODE, 1);
    if (result < 0) {
        return SDL_SetError("AETERNA kbd_mode failed (%ld)", result);
    }
    video->keyboard_owned = SDL_TRUE;
    SDL_zero(mode);
    mode.w = screen->width;
    mode.h = screen->height;
    mode.format = video->format;
    return SDL_AddBasicVideoDisplay(&mode);
}

static int AET_CreateWindow(_THIS, SDL_Window *window)
{
    AET_Video *video = _this->driverdata;
    if (video->window) {
        return SDL_SetError("AETERNA supports one SDL window");
    }
    if (window->w > (int)video->screen.width || window->h > (int)video->screen.height) {
        return SDL_SetError("Window exceeds AETERNA framebuffer dimensions");
    }
    video->window = window;
    window->x = window->y = 0;
    return 0;
}

static void AET_ShowWindow(_THIS, SDL_Window *window)
{
    SDL_SetKeyboardFocus(window);
    SDL_SetMouseFocus(window);
}

static void AET_HideWindow(_THIS, SDL_Window *window)
{
    if (SDL_GetMouseFocus() == window) {
        SDL_SetMouseFocus(NULL);
    }
    if (SDL_GetKeyboardFocus() == window) {
        SDL_SetKeyboardFocus(NULL);
    }
}

static void AET_DestroyWindow(_THIS, SDL_Window *window)
{
    AET_Video *video = _this->driverdata;
    if (video->window == window) {
        video->window = NULL;
        video->buttons = 0;
    }
}

static void AET_DestroyFramebuffer(_THIS, SDL_Window *window)
{
    struct SDL_WindowData *data = window->driverdata;
    if (data) {
        SDL_free(data->pixels);
        SDL_free(data);
        window->driverdata = NULL;
    }
}

static int AET_CreateFramebuffer(_THIS, SDL_Window *window, Uint32 *format, void **pixels, int *pitch)
{
    AET_Video *video = _this->driverdata;
    struct SDL_WindowData *data;
    if (window->w <= 0 || window->h <= 0 ||
        window->w > (int)video->screen.width || window->h > (int)video->screen.height) {
        return SDL_SetError("Invalid AETERNA window surface dimensions");
    }
    data = SDL_calloc(1, sizeof(*data));
    if (!data) {
        return SDL_OutOfMemory();
    }
    data->bounds.w = window->w;
    data->bounds.h = window->h;
    data->pitch = window->w * 4;
    data->pixels = SDL_calloc(window->h, data->pitch);
    if (!data->pixels) {
        SDL_free(data);
        return SDL_OutOfMemory();
    }
    AET_DestroyFramebuffer(_this, window);
    window->driverdata = data;
    *format = video->format;
    *pixels = data->pixels;
    *pitch = data->pitch;
    return 0;
}

static int AET_UpdateFramebuffer(_THIS, SDL_Window *window, const SDL_Rect *rects, int count)
{
    AET_Video *video = _this->driverdata;
    struct SDL_WindowData *data = window->driverdata;
    Uint8 *framebuffer = (Uint8 *)(uintptr_t)video->screen.address;
    int i;
    for (i = 0; i < count; ++i) {
        SDL_Rect rect;
        int row;
        long result;
        if (!SDL_IntersectRect(&data->bounds, &rects[i], &rect)) {
            continue;
        }
        for (row = rect.y; row < rect.y + rect.h; ++row) {
            SDL_memcpy(framebuffer + (size_t)row * video->screen.pitch + (size_t)rect.x * 4,
                       data->pixels + (size_t)row * data->pitch + (size_t)rect.x * 4,
                       (size_t)rect.w * 4);
        }
        __asm__ __volatile__("sfence" ::: "memory");
        result = oos_syscall2(AET_SCREEN_FLUSH_RECT, (long)((Uint64)rect.y << 32 | (Uint32)rect.x),
                              (long)((Uint64)rect.h << 32 | (Uint32)rect.w));
        if (result < 0) {
            return SDL_SetError("AETERNA screen_flush_rect failed (%ld)", result);
        }
    }
    return 0;
}

static SDL_Scancode AET_Scancode(long event)
{
    static const SDL_Scancode extended[128] = {
        [0x1c] = SDL_SCANCODE_KP_ENTER, [0x1d] = SDL_SCANCODE_RCTRL,
        [0x35] = SDL_SCANCODE_KP_DIVIDE, [0x37] = SDL_SCANCODE_PRINTSCREEN,
        [0x38] = SDL_SCANCODE_RALT, [0x47] = SDL_SCANCODE_HOME,
        [0x48] = SDL_SCANCODE_UP, [0x49] = SDL_SCANCODE_PAGEUP,
        [0x4b] = SDL_SCANCODE_LEFT, [0x4d] = SDL_SCANCODE_RIGHT,
        [0x4f] = SDL_SCANCODE_END, [0x50] = SDL_SCANCODE_DOWN,
        [0x51] = SDL_SCANCODE_PAGEDOWN, [0x52] = SDL_SCANCODE_INSERT,
        [0x53] = SDL_SCANCODE_DELETE, [0x5b] = SDL_SCANCODE_LGUI,
        [0x5c] = SDL_SCANCODE_RGUI, [0x5d] = SDL_SCANCODE_APPLICATION
    };
    const unsigned code = event & 0x7f;
    if (event & 0x100) {
        return extended[code];
    }
    /* PC set-1 uses the same values as Linux key codes through F12. */
    return code <= 0x58 ? linux_scancode_table[code] : SDL_SCANCODE_UNKNOWN;
}

static void AET_PumpEvents(_THIS)
{
    static const Uint8 buttons[] = { SDL_BUTTON_LEFT, SDL_BUTTON_RIGHT, SDL_BUTTON_MIDDLE };
    AET_Video *video = _this->driverdata;
    SDL_Window *window = video->window;
    struct AET_Mouse mouse;
    long key;
    while ((key = oos_syscall0(AET_KBD_EVENT)) > 0) {
        SDL_Scancode code = AET_Scancode(key);
        if (window && SDL_GetKeyboardFocus() == window && code != SDL_SCANCODE_UNKNOWN) {
            SDL_SendKeyboardKey(key & 0x200 ? SDL_RELEASED : SDL_PRESSED, code);
        }
    }
    while (oos_syscall1(AET_MOUSE_POLL, (long)&mouse) > 0) {
        unsigned i;
        if (!window || SDL_GetMouseFocus() != window) {
            continue;
        }
        if (mouse.absolute) {
            const int x = (int)(((Uint64)SDL_min(mouse.abs_x, 65535) * video->screen.width) >> 16);
            const int y = (int)(((Uint64)SDL_min(mouse.abs_y, 65535) * video->screen.height) >> 16);
            SDL_SendMouseMotion(window, 0, 0, SDL_min(x, window->w - 1), SDL_min(y, window->h - 1));
        } else {
            SDL_SendMouseMotion(window, 0, 1, mouse.dx, -mouse.dy);
        }
        for (i = 0; i < SDL_arraysize(buttons); ++i) {
            const Uint8 mask = 1u << i;
            if ((video->buttons ^ mouse.buttons) & mask) {
                SDL_SendMouseButton(window, 0, mouse.buttons & mask ? SDL_PRESSED : SDL_RELEASED, buttons[i]);
            }
        }
        video->buttons = mouse.buttons;
        if (mouse.wheel) {
            SDL_SendMouseWheel(window, 0, 0, (float)mouse.wheel, SDL_MOUSEWHEEL_NORMAL);
        }
    }
}

static void AET_FreeVideo(SDL_VideoDevice *device)
{
    SDL_free(device->driverdata);
    SDL_free(device);
}

static SDL_VideoDevice *AET_CreateVideo(void)
{
    SDL_VideoDevice *device = SDL_calloc(1, sizeof(*device));
    if (!device) {
        SDL_OutOfMemory();
        return NULL;
    }
    device->driverdata = SDL_calloc(1, sizeof(AET_Video));
    if (!device->driverdata) {
        SDL_free(device);
        SDL_OutOfMemory();
        return NULL;
    }
    device->VideoInit = AET_VideoInit;
    device->VideoQuit = AET_VideoQuit;
    device->CreateSDLWindow = AET_CreateWindow;
    device->ShowWindow = AET_ShowWindow;
    device->HideWindow = AET_HideWindow;
    device->DestroyWindow = AET_DestroyWindow;
    device->CreateWindowFramebuffer = AET_CreateFramebuffer;
    device->UpdateWindowFramebuffer = AET_UpdateFramebuffer;
    device->DestroyWindowFramebuffer = AET_DestroyFramebuffer;
    device->PumpEvents = AET_PumpEvents;
    device->free = AET_FreeVideo;
    return device;
}

VideoBootStrap AETERNA_video_bootstrap = {
    "aeterna", "AETERNA framebuffer and raw input", AET_CreateVideo, NULL
};
