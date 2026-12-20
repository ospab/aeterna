/* SPDX-License-Identifier: AGPL-3.0-only */
/* A clipped premultiplied-alpha composite through the public Pixman API. */
#include <pixman.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int main(void)
{
    uint32_t src_pixels[4] = {
        UINT32_C(0x80800000), UINT32_C(0x80800000),
        UINT32_C(0x80800000), UINT32_C(0x80800000)
    };
    uint32_t dst_pixels[16];
    for (size_t i = 0; i < 16; i++)
        dst_pixels[i] = UINT32_C(0xff0000ff);

    pixman_image_t *src = pixman_image_create_bits(PIXMAN_a8r8g8b8, 2, 2, src_pixels, 8);
    pixman_image_t *dst = pixman_image_create_bits(PIXMAN_a8r8g8b8, 4, 4, dst_pixels, 16);
    pixman_region32_t clip;
    pixman_region32_init_rect(&clip, 2, 1, 2, 2);
    int status = 1;

    if (!src || !dst || !pixman_image_set_clip_region32(dst, &clip)) {
        fputs("pixman smoke: image or clip setup failed\n", stderr);
        goto out;
    }
    pixman_image_composite32(PIXMAN_OP_OVER, src, NULL, dst,
        0, 0, 0, 0, 1, 1, 2, 2);

    for (size_t y = 0; y < 4; y++) {
        for (size_t x = 0; x < 4; x++) {
            uint32_t expected = x == 2 && (y == 1 || y == 2)
                ? UINT32_C(0xff80007f) : UINT32_C(0xff0000ff);
            if (dst_pixels[y * 4 + x] != expected) {
                fputs("pixman smoke: clipped composite produced wrong pixels\n", stderr);
                goto out;
            }
        }
    }

    puts("pixman smoke: clipped OVER and all 16 pixels OK");
    status = 0;
out:
    if (dst)
        pixman_image_unref(dst);
    if (src)
        pixman_image_unref(src);
    pixman_region32_fini(&clip);
    return status;
}
