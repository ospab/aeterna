/* SPDX-License-Identifier: AGPL-3.0-only */
/* Offline fixture worker. Does not install browser or OS host bindings. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include "quickjs.h"

#define INPUT_MAX (64u * 1024u)
#define OUTPUT_MAX (16u * 1024u)

static int stopped(JSRuntime *rt, void *arg)
{
    const struct timespec *deadline = arg;
    struct timespec now;
    (void)rt;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 1;
    return now.tv_sec > deadline->tv_sec ||
        (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

int main(void)
{
    char *source = malloc(INPUT_MAX + 1u);
    if (!source) return 1;
    size_t n = 0;
    for (;;) {
        ssize_t got = read(STDIN_FILENO, source + n, INPUT_MAX + 1u - n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { free(source); return 1; }
        if (!got) break;
        n += (size_t)got;
        if (n > INPUT_MAX) { free(source); return 3; }
    }
    source[n] = '\0';

    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) { free(source); return 1; }
    deadline.tv_sec++;
    JSRuntime *rt = JS_NewRuntime();
    if (!rt) { free(source); return 1; }
    JS_SetMemoryLimit(rt, 8u * 1024u * 1024u);
    JS_SetMaxStackSize(rt, 128u * 1024u);
    JS_SetInterruptHandler(rt, stopped, &deadline);

    JSContext *ctx = JS_NewContext(rt);
    int status = 1;
    if (ctx) {
        JSValue result = JS_Eval(ctx, source, n, "surf-fixture.js", JS_EVAL_TYPE_GLOBAL);
        if (JS_IsException(result)) {
            JSValue exception = JS_GetException(ctx);
            JS_FreeValue(ctx, exception);
            status = 2;
        } else if (JS_IsString(result)) {
            size_t len;
            const char *out = JS_ToCStringLen(ctx, &len, result);
            if (out) {
                if (len > OUTPUT_MAX) status = 3;
                else if (fwrite(out, 1, len, stdout) == len && fflush(stdout) == 0) status = 0;
                JS_FreeCString(ctx, out);
            }
        } else {
            status = 3;
        }
        JS_FreeValue(ctx, result);
        JS_FreeContext(ctx);
    }
    JS_FreeRuntime(rt);
    free(source);
    return status;
}
