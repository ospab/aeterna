/* SPDX-License-Identifier: AGPL-3.0-only */
/* Isolated Surf worker. Does not install browser or OS host bindings. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "quickjs.h"

#define INPUT_MAX (64u * 1024u)
#define OUTPUT_MAX (16u * 1024u)

static const char fixture_entry[] = "surf-fixture.js";
static const char fixture_counter[] = "surf-fixture-counter.js";
static const char fixture_counter_source[] =
    "export function renderCount(event) {\n"
    "  const words = event === 'click' ? ['Imported', 'click', 'handled'] : ['Module', 'graph', 'loaded'];\n"
    "  return words.join(' ') + ': ' + Math.pow(2, 5);\n"
    "}\n";

/* The only edge in this immutable graph. Never derive an identifier from
 * untrusted paths or authorize aliases, traversal, or another origin. */
static char *fixture_normalize(JSContext *ctx, const char *from,
                               const char *specifier, void *opaque)
{
    (void)opaque;
    if (strcmp(from, fixture_entry) != 0 || strcmp(specifier, "./counter.js") != 0) {
        JS_ThrowReferenceError(ctx, "not a built-in fixture module");
        return NULL;
    }
    char *canonical = js_malloc(ctx, sizeof fixture_counter);
    if (canonical) memcpy(canonical, fixture_counter, sizeof fixture_counter);
    return canonical;
}

static JSModuleDef *fixture_load(JSContext *ctx, const char *name, void *opaque)
{
    (void)opaque;
    if (strcmp(name, fixture_counter) != 0) {
        JS_ThrowReferenceError(ctx, "not a built-in fixture module");
        return NULL;
    }
    JSValue compiled = JS_Eval(ctx, fixture_counter_source,
                               sizeof fixture_counter_source - 1u, fixture_counter,
                               JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
    if (JS_IsException(compiled)) return NULL;
    JSModuleDef *module = JS_VALUE_GET_PTR(compiled);
    JS_FreeValue(ctx, compiled); /* The module registry retains it. */
    return module;
}

static int stopped(JSRuntime *rt, void *arg)
{
    const struct timespec *deadline = arg;
    struct timespec now;
    (void)rt;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 1;
    return now.tv_sec > deadline->tv_sec ||
        (now.tv_sec == deadline->tv_sec && now.tv_nsec >= deadline->tv_nsec);
}

int main(int argc, char **argv)
{
    int graph = argc == 2 && strcmp(argv[1], "--fixture-graph") == 0;
    int module = graph || (argc == 2 && strcmp(argv[1], "--module") == 0);
    if (argc != 1 && !module) return 3;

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
    JS_SetCanBlock(rt, 0);
    JS_SetInterruptHandler(rt, stopped, &deadline);
    if (graph) JS_SetModuleLoaderFunc(rt, fixture_normalize, fixture_load, NULL);

    JSContext *ctx = JS_NewContext(rt);
    int status = 1;
    if (ctx) {
        JSValue result = JS_Eval(ctx, source, n, fixture_entry,
                                 module ? JS_EVAL_TYPE_MODULE : JS_EVAL_TYPE_GLOBAL);
        if (module && !JS_IsException(result)) {
            int complete = JS_PromiseState(ctx, result) == JS_PROMISE_FULFILLED;
            JS_FreeValue(ctx, result);
            // No pending job pump. Async modules are not supported.
            if (complete) {
                JSValue global = JS_GetGlobalObject(ctx);
                result = JS_GetPropertyStr(ctx, global, "__surfResult");
                JS_FreeValue(ctx, global);
            } else {
                result = JS_ThrowTypeError(ctx, "module did not complete synchronously");
            }
        }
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
