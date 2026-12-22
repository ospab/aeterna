# SDL2 on AETERNA

The package installs SDL2 headers and the static library. The test binary is
kept in `$OOS_WORK/sdl2/src/sdl2-smoke` on the build host.
Build consumers with the AETERNA C SDK. Include `/usr/include/SDL2` and link
`-lSDL2 -lm`. The library registers `aeterna` for video and playback.

The framebuffer has one fixed display mode and one software window at the
screen origin. The application owns the framebuffer while SDL video is active.
Run it from the live console to give it access to the framebuffer. The desktop
session holds its own framebuffer lease. SDL pumps raw keyboard events and
mouse motion, buttons, and wheel events. Text composition and hardware
rendering are outside this backend.

Playback uses the kernel PCM stream. The SDL audio thread requires a
pthread-capable libc and kernel. The backend accepts mono or stereo at
22.05, 44.1, or 48 kHz, with signed 16-bit samples. SDL handles conversion
for applications that request a different format. QEMU can expose an AC97
device for playback.

Copy the test binary into `/tmp` in a disposable guest and run
`/tmp/sdl2-smoke --input`. The app paints a blue and
green pattern and queues a short tone. At `INPUT READY`, press and release
`A`, move the mouse, and click the left button. The app reports each stage
and exits with status 0 on success. Run
`/tmp/sdl2-smoke --video-only --input` on kernels without pthread support
to check the framebuffer and raw input separately.
