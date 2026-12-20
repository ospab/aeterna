/* SPDX-License-Identifier: MIT */
#include <ffi.h>
#include <ffi_common.h>

#include <cpuid.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>

#define SLOT_COUNT 1024
#define CODE_STRIDE 32
#define STRINGIFY_INNER(value) #value
#define STRINGIFY(value) STRINGIFY_INNER(value)

typedef void (*closure_target)(void);

struct closure_slot {
    _Atomic(void *) closure;
    _Atomic(closure_target) target;
};

_Static_assert(sizeof(struct closure_slot) == 16, "trampoline slot size");
_Static_assert(offsetof(struct closure_slot, target) == 8, "trampoline target offset");
_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2, "trampolines require lock-free pointers");

static struct closure_slot ffi_aeterna_slots[SLOT_COUNT] __attribute__((used));
extern const unsigned char ffi_aeterna_code[] FFI_HIDDEN;

/*
 * Only r10 and r11 are clobbered. Both are volatile scratch registers in
 * SysV and Win64. The libffi dispatcher expects the closure in r10.
 * Load the published target before the closure pointer. The two aligned
 * pointer loads have acquire ordering on x86-64.
 */
__asm__(
    ".pushsection .text.ffi_aeterna_code,\"ax\",@progbits\n"
    ".p2align 5\n"
    ".globl ffi_aeterna_code\n"
    ".hidden ffi_aeterna_code\n"
    ".type ffi_aeterna_code,@function\n"
    "ffi_aeterna_code:\n"
    ".set .Lslot_offset,0\n"
    ".rept " STRINGIFY(SLOT_COUNT) "\n"
    "1: endbr64\n"
    "movq ffi_aeterna_slots+.Lslot_offset+8(%rip), %r11\n"
    "movq ffi_aeterna_slots+.Lslot_offset(%rip), %r10\n"
    "jmp *%r11\n"
    ".fill " STRINGIFY(CODE_STRIDE) "-(.-1b),1,0x90\n"
    ".set .Lslot_offset,.Lslot_offset+16\n"
    ".endr\n"
    ".size ffi_aeterna_code,.-ffi_aeterna_code\n"
    ".popsection\n"
);

void *ffi_closure_alloc(size_t size, void **code)
{
    if (!code) {
        errno = EINVAL;
        return NULL;
    }
    *code = NULL;
    if (size < sizeof(ffi_closure)) {
        errno = EINVAL;
        return NULL;
    }
    unsigned int eax, ebx, ecx, edx;
    if (!__get_cpuid(0x80000001, &eax, &ebx, &ecx, &edx) || !(edx & (1u << 20))) {
        errno = ENOTSUP;
        return NULL;
    }

    void *closure = calloc(1, size);
    if (!closure)
        return NULL;

    for (size_t i = 0; i < SLOT_COUNT; ++i) {
        void *empty = NULL;
        if (atomic_compare_exchange_strong_explicit(&ffi_aeterna_slots[i].closure,
                                                     &empty, closure,
                                                     memory_order_acq_rel,
                                                     memory_order_relaxed)) {
            *code = (void *)(ffi_aeterna_code + i * CODE_STRIDE);
            return closure;
        }
    }

    free(closure);
    errno = ENOMEM;
    return NULL;
}

ffi_status ffi_aeterna_prep_closure(ffi_closure *closure, ffi_cif *cif,
                                  void (*fun)(ffi_cif *, void *, void **, void *),
                                  void *user_data, void *codeloc,
                                  closure_target target)
{
    uintptr_t offset = (uintptr_t)codeloc - (uintptr_t)ffi_aeterna_code;
    if (!closure || !fun || offset >= SLOT_COUNT * CODE_STRIDE || offset % CODE_STRIDE)
        return FFI_BAD_ARGTYPE;

    struct closure_slot *slot = &ffi_aeterna_slots[offset / CODE_STRIDE];
    if (atomic_load_explicit(&slot->closure, memory_order_acquire) != closure)
        return FFI_BAD_ARGTYPE;

    closure->cif = cif;
    closure->fun = fun;
    closure->user_data = user_data;
    atomic_store_explicit(&slot->target, target, memory_order_release);
    return FFI_OK;
}

void ffi_closure_free(void *closure)
{
    if (!closure)
        return;

    for (size_t i = 0; i < SLOT_COUNT; ++i) {
        struct closure_slot *slot = &ffi_aeterna_slots[i];
        if (atomic_load_explicit(&slot->closure, memory_order_relaxed) == closure) {
            /* The caller has stopped using the callback before freeing it. */
            atomic_store_explicit(&slot->target, NULL, memory_order_relaxed);
            atomic_store_explicit(&slot->closure, NULL, memory_order_release);
            free(closure);
            return;
        }
    }
}
