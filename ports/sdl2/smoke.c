/* SPDX-License-Identifier: Zlib */
#define SDL_MAIN_HANDLED
#include <SDL.h>
#include <stdio.h>
#include <string.h>

static int check_video(SDL_Window *window)
{
    SDL_Surface *surface = SDL_GetWindowSurface(window);
    SDL_Rect stripe = { 24, 24, 272, 152 };
    if (!surface) {
        return -1;
    }
    if (SDL_FillRect(surface, NULL, SDL_MapRGB(surface->format, 16, 40, 100)) < 0 ||
        SDL_UpdateWindowSurface(window) < 0 ||
        SDL_FillRect(surface, &stripe, SDL_MapRGB(surface->format, 25, 210, 130)) < 0 ||
        SDL_UpdateWindowSurfaceRects(window, &stripe, 1) < 0) {
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    SDL_bool interactive = SDL_FALSE, video_only = SDL_FALSE;
    SDL_Window *window = NULL;
    SDL_AudioDeviceID audio = 0;
    SDL_AudioSpec spec;
    Sint16 tone[4800];
    Uint32 start;
    SDL_bool key_down = SDL_FALSE, key_up = SDL_FALSE, mouse_motion = SDL_FALSE;
    SDL_bool button_down = SDL_FALSE, button_up = SDL_FALSE;
    int status = 1;
    size_t i;

    for (i = 1; i < (size_t)argc; ++i) {
        if (strcmp(argv[i], "--input") == 0) {
            interactive = SDL_TRUE;
        } else if (strcmp(argv[i], "--video-only") == 0) {
            video_only = SDL_TRUE;
        } else {
            fprintf(stderr, "usage: sdl2-smoke [--video-only] [--input]\n");
            return 2;
        }
    }
    SDL_SetMainReady();
    SDL_SetHint(SDL_HINT_VIDEODRIVER, "aeterna");
    SDL_SetHint(SDL_HINT_AUDIODRIVER, "aeterna");
    if (SDL_Init(SDL_INIT_VIDEO | (video_only ? 0 : SDL_INIT_AUDIO)) < 0) {
        goto failed;
    }
    window = SDL_CreateWindow("SDL2 smoke", 0, 0, 320, 200, SDL_WINDOW_SHOWN);
    if (!window || check_video(window) < 0) {
        goto failed;
    }
    printf("SDL2 smoke VIDEO PASS (%s)\n", SDL_GetCurrentVideoDriver());
    fflush(stdout);

    if (video_only) {
        goto input;
    }
    SDL_zero(spec);
    spec.freq = 48000;
    spec.format = AUDIO_S16LSB;
    spec.channels = 1;
    spec.samples = 1024;
    audio = SDL_OpenAudioDevice(NULL, 0, &spec, NULL, 0);
    if (!audio) {
        goto failed;
    }
    for (i = 0; i < SDL_arraysize(tone); ++i) {
        tone[i] = i % 100 < 50 ? 4000 : -4000;
    }
    if (SDL_QueueAudio(audio, tone, sizeof(tone)) < 0 ||
        SDL_GetQueuedAudioSize(audio) != sizeof(tone)) {
        goto failed;
    }
    SDL_PauseAudioDevice(audio, 0);
    start = SDL_GetTicks();
    while (SDL_GetQueuedAudioSize(audio) && SDL_GetTicks() - start < 2000) {
        SDL_Delay(10);
    }
    if (SDL_GetQueuedAudioSize(audio) || SDL_GetAudioDeviceStatus(audio) != SDL_AUDIO_PLAYING) {
        SDL_SetError("Audio queue did not drain on a connected device");
        goto failed;
    }
    SDL_Delay(250);
    if (SDL_GetAudioDeviceStatus(audio) != SDL_AUDIO_PLAYING) {
        SDL_SetError("Audio device disconnected during playback");
        goto failed;
    }
    printf("SDL2 smoke AUDIO PASS (%s, 4800 frames)\n", SDL_GetCurrentAudioDriver());
    fflush(stdout);

input:
    if (interactive) {
        SDL_Event event;
        printf("SDL2 smoke INPUT READY (press and release A, move mouse, click left)\n");
        fflush(stdout);
        start = SDL_GetTicks();
        while (SDL_GetTicks() - start < 15000) {
            while (SDL_PollEvent(&event)) {
                if (event.type == SDL_KEYDOWN && event.key.keysym.scancode == SDL_SCANCODE_A) {
                    key_down = SDL_TRUE;
                }
                if (event.type == SDL_KEYUP && event.key.keysym.scancode == SDL_SCANCODE_A) {
                    key_up = SDL_TRUE;
                }
                if (event.type == SDL_MOUSEMOTION && (event.motion.xrel || event.motion.yrel)) {
                    mouse_motion = SDL_TRUE;
                }
                if (event.type == SDL_MOUSEBUTTONDOWN && event.button.button == SDL_BUTTON_LEFT) {
                    button_down = SDL_TRUE;
                }
                if (event.type == SDL_MOUSEBUTTONUP && event.button.button == SDL_BUTTON_LEFT) {
                    button_up = SDL_TRUE;
                }
            }
            if (key_down && key_up && mouse_motion && button_down && button_up) {
                break;
            }
            SDL_Delay(10);
        }
        if (!(key_down && key_up && mouse_motion && button_down && button_up)) {
            SDL_SetError("Input timed out (key %d/%d, motion %d, button %d/%d)",
                         key_down, key_up, mouse_motion, button_down, button_up);
            goto failed;
        }
        puts("SDL2 smoke INPUT PASS");
    }
    status = 0;
    goto cleanup;

failed:
    fprintf(stderr, "SDL2 smoke FAIL: %s\n", SDL_GetError());
cleanup:
    if (audio) {
        SDL_CloseAudioDevice(audio);
    }
    if (window) {
        SDL_DestroyWindow(window);
    }
    SDL_Quit();
    if (!status) {
        puts(video_only ? "SDL2 smoke VIDEO/INPUT RUN PASS" : "SDL2 smoke PASS");
    }
    return status;
}
