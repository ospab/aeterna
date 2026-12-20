/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <ft2build.h>
#include FT_FREETYPE_H
#include <hb.h>
#include <hb-ft.h>

static int shape_and_render(FT_Face face)
{
    const char *const shapers[] = {"ot", NULL};
    hb_font_t *font = hb_ft_font_create_referenced(face);
    hb_buffer_t *buffer = hb_buffer_create();
    unsigned int count;
    int result = 1;

    /* Arabic lam + alef forms a GSUB ligature in DejaVu Sans. */
    hb_buffer_add_utf8(buffer, "\xd9\x84\xd8\xa7", -1, 0, -1);
    hb_buffer_set_direction(buffer, HB_DIRECTION_RTL);
    hb_buffer_set_script(buffer, HB_SCRIPT_ARABIC);
    hb_buffer_set_language(buffer, hb_language_from_string("ar", -1));
    if (!hb_shape_full(font, buffer, NULL, 0, shapers)) {
        fputs("FAIL HarfBuzz OpenType shaping\n", stderr);
        goto out;
    }

    const hb_glyph_info_t *info = hb_buffer_get_glyph_infos(buffer, &count);
    const hb_glyph_position_t *pos = hb_buffer_get_glyph_positions(buffer, NULL);
    if (count != 1 || !pos || info[0].cluster != 0 || !info[0].codepoint ||
        info[0].codepoint == FT_Get_Char_Index(face, 0x0644) ||
        info[0].codepoint == FT_Get_Char_Index(face, 0x0627) ||
        pos[0].x_advance <= 0) {
        fprintf(stderr, "FAIL expected one advancing lam-alef ligature, got %u glyphs\n", count);
        goto out;
    }

    if (FT_Load_Glyph(face, info[0].codepoint, FT_LOAD_RENDER)) {
        fputs("FAIL FreeType glyph rasterization\n", stderr);
        goto out;
    }
    const FT_Bitmap *bitmap = &face->glyph->bitmap;
    if (!bitmap->buffer || bitmap->pixel_mode != FT_PIXEL_MODE_GRAY ||
        !bitmap->width || !bitmap->rows || bitmap->pitch < 0 ||
        (unsigned int)bitmap->pitch < bitmap->width) {
        fputs("FAIL expected a grayscale glyph bitmap\n", stderr);
        goto out;
    }

    unsigned int coverage = 0;
    for (unsigned int y = 0; y < bitmap->rows; ++y)
        for (unsigned int x = 0; x < bitmap->width; ++x)
            coverage += bitmap->buffer[y * (unsigned int)bitmap->pitch + x];
    if (!coverage) {
        fputs("FAIL empty glyph bitmap\n", stderr);
        goto out;
    }

    printf("TEXT_STACK_OK hb=%s glyph=%u advance=%d bitmap=%ux%u coverage=%u\n",
           hb_version_string(), info[0].codepoint, pos[0].x_advance,
           bitmap->width, bitmap->rows, coverage);
    result = 0;

out:
    hb_buffer_destroy(buffer);
    hb_font_destroy(font);
    return result;
}

int main(int argc, char **argv)
{
    FT_Library library;
    FT_Face face;
    int result = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: %s /path/to/DejaVuSans.ttf\n", argv[0]);
        return 2;
    }
    if (FT_Init_FreeType(&library)) {
        fputs("FAIL FreeType initialization\n", stderr);
        return 1;
    }
    if (FT_New_Face(library, argv[1], 0, &face)) {
        fprintf(stderr, "FAIL FreeType could not open %s\n", argv[1]);
    } else {
        if (FT_Set_Pixel_Sizes(face, 0, 32))
            fputs("FAIL FreeType pixel size\n", stderr);
        else
            result = shape_and_render(face);
        FT_Done_Face(face);
    }
    FT_Done_FreeType(library);
    return result;
}
