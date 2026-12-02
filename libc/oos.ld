/* SPDX-License-Identifier: AGPL-3.0-only
   Linker script for C programs on ospab.os (static, non-PIE, loaded at 4 MiB).
   Like user/link.ld, with the pieces the C library needs: the ELF and program headers inside
   a loaded segment (the kernel passes AT_PHDR so that musl finds PT_TLS), .init/.fini, the
   init/fini arrays and the thread-local sections. Every segment starts on its own page. */
ENTRY(_start)

PHDRS
{
    phdr   PT_PHDR PHDRS FLAGS(4);
    hdr    PT_LOAD FILEHDR PHDRS FLAGS(4);
    text   PT_LOAD FLAGS(5);
    data   PT_LOAD FLAGS(6);
    tls    PT_TLS;
}

SECTIONS
{
    . = 0x400000 + SIZEOF_HEADERS;

    .rodata : {
        *(.rodata .rodata.*)
    } :hdr

    . = ALIGN(4096);

    .text : {
        *(.text._start)
        *(.text .text.*)
    } :text

    .init : { KEEP(*(.init)) } :text
    .fini : { KEEP(*(.fini)) } :text

    . = ALIGN(4096);

    .tdata : { *(.tdata .tdata.*) } :data :tls
    .tbss  : { *(.tbss .tbss.* .tcommon) } :data :tls

    .preinit_array : {
        PROVIDE_HIDDEN(__preinit_array_start = .);
        KEEP(*(.preinit_array))
        PROVIDE_HIDDEN(__preinit_array_end = .);
    } :data
    .init_array : {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*) .init_array))
        PROVIDE_HIDDEN(__init_array_end = .);
    } :data
    .fini_array : {
        PROVIDE_HIDDEN(__fini_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.fini_array.*) .fini_array))
        PROVIDE_HIDDEN(__fini_array_end = .);
    } :data

    .data : { *(.data .data.* .data.rel.ro .data.rel.ro.*) } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.note*)
    }
}
