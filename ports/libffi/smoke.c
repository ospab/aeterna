/* SPDX-License-Identifier: AGPL-3.0-only */
#include <ffi.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>

#if !FFI_CLOSURES
#error AETERNA libffi must advertise closure support
#endif

struct result {
    uint64_t integer;
    double fraction;
};

static struct result mixed(uint64_t a, uint64_t b, uint64_t c, uint64_t d,
                           uint64_t e, uint64_t f, uint64_t g, double x)
{
    return (struct result){a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g, x * 2};
}

static double variadic(int count, ...)
{
    va_list args;
    va_start(args, count);
    int integer = va_arg(args, int);
    double fraction = va_arg(args, double);
    va_end(args);
    return count + integer * fraction;
}

static void mixed_callback(ffi_cif *cif, void *result, void **args, void *data)
{
    (void)cif;
    *(struct result *)result = mixed(*(uint64_t *)args[0], *(uint64_t *)args[1],
                                    *(uint64_t *)args[2], *(uint64_t *)args[3],
                                    *(uint64_t *)args[4], *(uint64_t *)args[5],
                                    *(uint64_t *)args[6], *(double *)args[7]);
    ((struct result *)result)->integer += *(uint64_t *)data;
}

static void win64_callback(ffi_cif *cif, void *result, void **args, void *data)
{
    (void)cif;
    *(double *)result = *(uint64_t *)args[0] + *(double *)args[1] +
                        *(uint64_t *)args[2] + *(uint64_t *)args[3] +
                        *(uint64_t *)args[4] + *(double *)data;
}

static int check_slot_limit(void)
{
    ffi_closure *slots[1024];
    void *first_code = NULL;
    void *code;
    for (size_t i = 0; i < sizeof(slots) / sizeof(slots[0]); ++i) {
        slots[i] = ffi_closure_alloc(sizeof(*slots[i]), &code);
        if (!slots[i])
            return 0;
        if (i == 0)
            first_code = code;
    }
    if (ffi_closure_alloc(sizeof(ffi_closure), &code) || code || errno != ENOMEM)
        return 0;

    ffi_closure_free(slots[0]);
    slots[0] = ffi_closure_alloc(sizeof(*slots[0]), &code);
    if (!slots[0] || code != first_code)
        return 0;
    for (size_t i = 0; i < sizeof(slots) / sizeof(slots[0]); ++i)
        ffi_closure_free(slots[i]);
    return 1;
}

int main(void)
{
    ffi_type *members[] = {&ffi_type_uint64, &ffi_type_double, NULL};
    ffi_type result_type = {.type = FFI_TYPE_STRUCT, .elements = members};
    ffi_type *types[] = {
        &ffi_type_uint64, &ffi_type_uint64, &ffi_type_uint64, &ffi_type_uint64,
        &ffi_type_uint64, &ffi_type_uint64, &ffi_type_uint64, &ffi_type_double
    };
    uint64_t integers[] = {1, 2, 3, 4, 5, 6, 7};
    double fraction = 1.25;
    void *values[] = {
        &integers[0], &integers[1], &integers[2], &integers[3],
        &integers[4], &integers[5], &integers[6], &fraction
    };
    ffi_cif cif;
    struct result result = {0};

    if (ffi_prep_cif(&cif, FFI_DEFAULT_ABI, 8, &result_type, types) != FFI_OK) {
        puts("libffi: mixed ffi_prep_cif failed");
        return 1;
    }
    ffi_call(&cif, FFI_FN(mixed), &result, values);
    if (result.integer != 140 || result.fraction != 2.5) {
        puts("libffi: mixed ffi_call returned incorrect values");
        return 1;
    }

    uint64_t bias = 9;
    void *code;
    ffi_closure *closure = ffi_closure_alloc(sizeof(*closure), &code);
    typedef struct result (*mixed_fn)(uint64_t, uint64_t, uint64_t, uint64_t,
                                     uint64_t, uint64_t, uint64_t, double);
    if (!closure || !code || (void *)closure == code ||
        ffi_prep_closure_loc(closure, &cif, mixed_callback, &bias, closure) != FFI_BAD_ARGTYPE ||
        ffi_prep_closure_loc(closure, &cif, mixed_callback, &bias, code) != FFI_OK) {
        puts("libffi: SysV closure setup failed");
        return 1;
    }
    result = ((mixed_fn)code)(1, 2, 3, 4, 5, 6, 7, fraction);
    ffi_closure_free(closure);
    if (result.integer != 149 || result.fraction != 2.5) {
        puts("libffi: SysV callback returned incorrect values");
        return 1;
    }

    ffi_type *var_types[] = {&ffi_type_sint, &ffi_type_sint, &ffi_type_double};
    int count = 2;
    int integer = 4;
    void *var_values[] = {&count, &integer, &fraction};
    double var_result = 0;
    if (ffi_prep_cif_var(&cif, FFI_DEFAULT_ABI, 1, 3, &ffi_type_double,
                         var_types) != FFI_OK) {
        puts("libffi: variadic ffi_prep_cif_var failed");
        return 1;
    }
    ffi_call(&cif, FFI_FN(variadic), &var_result, var_values);
    if (var_result != 7.0) {
        puts("libffi: variadic ffi_call returned an incorrect value");
        return 1;
    }

    puts("libffi: mixed and variadic ffi_call passed");

    ffi_type *win_types[] = {
        &ffi_type_uint64, &ffi_type_double, &ffi_type_uint64,
        &ffi_type_uint64, &ffi_type_uint64
    };
    if (ffi_prep_cif(&cif, FFI_WIN64, 5, &ffi_type_double, win_types) != FFI_OK) {
        puts("libffi: Win64 ffi_prep_cif failed");
        return 1;
    }
    closure = ffi_closure_alloc(sizeof(*closure), &code);
    if (!closure || ffi_prep_closure_loc(closure, &cif, win64_callback, &fraction, code) != FFI_OK) {
        puts("libffi: Win64 closure setup failed");
        return 1;
    }
    typedef double (__attribute__((ms_abi)) *win_fn)(uint64_t, double, uint64_t,
                                                     uint64_t, uint64_t);
    double win_result = ((win_fn)code)(1, 2.5, 3, 4, 5);
    ffi_closure_free(closure);
    if (win_result != 16.75 || !check_slot_limit()) {
        puts("libffi: Win64 callback or closure slot lifecycle failed");
        return 1;
    }
    puts("libffi: SysV and Win64 callbacks, slot exhaustion and reuse passed");
    return 0;
}
