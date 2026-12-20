/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Jump into the kernel with the ospab boot protocol registers (see ospab_proto.rs).
Shared by the UEFI and BIOS front-ends; both call it in 64-bit mode.

Hand-off trace (UEFI): when `trace` is not 0 it points at two identity-mapped pages, an IDT
and a data page (layout below). The trampoline then
  - loads that IDT, so an exception before the kernel has its own IDT paints the vector,
    RIP, CR2 and error code on the screen instead of a silent triple fault;
  - draws a 40x40 magenta block before switching to the kernel page tables and a white one
    after it (new CR3 and stack work), next to each other above the kernel's squares.
Everything the trampoline runs after the CR3 switch is in this one block, inside the two
pages the loader identity-maps.
*/
core::arch::global_asm!(
    ".global ospab_handoff",
    "ospab_handoff:",
    "cli",
    "mov r10, [rsp + 8]",           // 7th argument: trace page (0 = none)
    "test r10, r10",
    "jz 2f",
    "sub rsp, 16",                  // IDTR = { limit 4095, base trace }
    "mov word ptr [rsp], 4095",
    "mov [rsp + 2], r10",
    "lidt [rsp]",
    "add rsp, 16",
    "mov r11, [r10 + 4096]",        // block before the switch (identity address)
    "mov eax, 0x00FF00FF",
    "call ospab_trace_block",
    "2:",
    "mov cr3, rcx",
    "mov rsp, r8",
    "push 0",
    "test r10, r10",
    "jz 3f",
    "mov r11, [r10 + 4112]",        // block after the switch (HHDM address)
    "mov eax, 0x00FFFFFF",
    "call ospab_trace_block",
    "3:",
    "mov rax, r9",
    "xor ebx, ebx",
    "xor ecx, ecx",
    "xor ebp, ebp",
    "xor r8d, r8d",
    "xor r9d, r9d",
    "xor r10d, r10d",
    "xor r11d, r11d",
    "xor r12d, r12d",
    "xor r13d, r13d",
    "xor r14d, r14d",
    "xor r15d, r15d",
    "jmp rax",

    // 40x40 block of colour eax at r11; pitch at [r10 + 4104]. Clobbers r11-r15.
    "ospab_trace_block:",
    "test r11, r11",
    "jz 5f",
    "mov r12, [r10 + 4104]",
    "mov r13d, 40",
    "4:",
    "mov r14, r11",
    "mov r15d, 40",
    "6:",
    "mov dword ptr [r14], eax",
    "add r14, 4",
    "dec r15d",
    "jnz 6b",
    "add r11, r12",
    "dec r13d",
    "jnz 4b",
    "5:",
    "ret",

    // Exception stubs: same frame for all (vector, error code, then the CPU's RIP, CS, ...).
    ".irp n, 0,1,2,3,4,5,6,7,9,15,16,18,19,20,22,23,24,25,26,27,28,31",
    "ospab_fault_\\n:",
    "push 0",
    "push \\n",
    "jmp ospab_fault_common",
    ".endr",
    ".irp n, 8,10,11,12,13,14,17,21,29,30",
    "ospab_fault_\\n:",
    "push \\n",
    "jmp ospab_fault_common",
    ".endr",

    // Paint the fault: (vector + 1) red squares, then RIP, CR2 and the error code as rows of
    // 64 bits (white = 1, grey = 0, most significant bit on the left, gap every 8 bits).
    "ospab_fault_common:",
    "cli",
    "mov r12, [rsp]",               // vector
    "mov r14, [rsp + 8]",           // error code
    "mov r13, [rsp + 16]",          // RIP
    "mov r15, cr2",
    "sub rsp, 16",
    "sidt [rsp]",
    "mov rbx, [rsp + 2]",
    "add rsp, 16",
    "mov r8, [rbx + 4104]",         // pitch
    "mov rbp, [rbx + 4120]",        // fault area, HHDM address (kernel page tables)
    "mov rax, cr3",
    "cmp rax, [rbx + 4136]",
    "je 7f",
    "mov rbp, [rbx + 4128]",        // fault area, identity address (loader page tables)
    "7:",
    "test rbp, rbp",
    "jz 9f",
    "lea rax, [r12 + 1]",
    "mov rdi, rbp",
    "8:",
    "push rax",
    "push rdi",
    "mov esi, 24",
    "mov edx, 24",
    "mov ecx, 0x00FF2020",
    "call ospab_trace_rect",
    "pop rdi",
    "pop rax",
    "add rdi, 128",
    "dec rax",
    "jnz 8b",
    "imul r10, r8, 40",
    "lea rdi, [rbp + r10]",
    "mov rax, r13",
    "call ospab_trace_bits",
    "imul r10, r8, 60",
    "lea rdi, [rbp + r10]",
    "mov rax, r15",
    "call ospab_trace_bits",
    "imul r10, r8, 80",
    "lea rdi, [rbp + r10]",
    "mov rax, r14",
    "call ospab_trace_bits",
    "9:",
    "hlt",
    "jmp 9b",

    // 64 cells of 12x12 for the bits of rax at rdi. Clobbers rax, rcx, rdx, rsi, rdi, r9-r11.
    "ospab_trace_bits:",
    "push r12",
    "mov r12d, 64",
    "10:",
    "mov ecx, 0x00404040",
    "shl rax, 1",
    "jnc 11f",
    "mov ecx, 0x00FFFFFF",
    "11:",
    "push rax",
    "push rdi",
    "mov esi, 12",
    "mov edx, 12",
    "call ospab_trace_rect",
    "pop rdi",
    "pop rax",
    "add rdi, 64",
    "dec r12d",
    "jz 12f",
    "test r12d, 7",
    "jnz 10b",
    "add rdi, 32",
    "jmp 10b",
    "12:",
    "pop r12",
    "ret",

    // Rectangle: rdi address, esi width, edx height, ecx colour, r8 pitch. Clobbers rdi, edx, r9, r10.
    "ospab_trace_rect:",
    "13:",
    "mov r9, rdi",
    "mov r10d, esi",
    "14:",
    "mov dword ptr [r9], ecx",
    "add r9, 4",
    "dec r10d",
    "jnz 14b",
    "add rdi, r8",
    "dec edx",
    "jnz 13b",
    "ret",

    ".balign 8",
    ".global ospab_fault_table",
    "ospab_fault_table:",
    ".irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
    ".quad ospab_fault_\\n",
    ".endr",
);

extern "sysv64" {
    /// RDI = BootInfo phys, RSI = magic, RDX = HHDM, RCX = PML4, R8 = stack top, R9 = entry,
    /// stack = trace page (0 = none).
    pub fn ospab_handoff(info: u64, magic: u64, hhdm: u64, cr3: u64, stack: u64, entry: u64, trace: u64) -> !;
}

extern "C" {
    /// Addresses of the 32 exception stubs above, by vector.
    pub static ospab_fault_table: [u64; 32];
}

/// Data page of the hand-off trace (offsets from the trace base; the IDT is the first page).
pub const TRACE_PRE_MARK: usize = 4096;
pub const TRACE_PITCH: usize = 4104;
pub const TRACE_POST_MARK: usize = 4112;
pub const TRACE_FAULT_HHDM: usize = 4120;
pub const TRACE_FAULT_PHYS: usize = 4128;
pub const TRACE_KERNEL_CR3: usize = 4136;

/// Turn on EFER.NXE (the kernel tables use NX bits), then enter the kernel.
///
/// # Safety
/// `pml4` must map this code (identity), the stack and the kernel; interrupts are disabled.
/// `trace` is 0 or a hand-off trace page pair identity-mapped in `pml4` (see above).
pub unsafe fn enter_kernel(info: u64, magic: u64, hhdm: u64, pml4: u64, stack_top: u64, entry: u64, trace: u64) -> ! {
    let (lo, hi): (u32, u32);
    core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") lo, out("edx") hi);
    core::arch::asm!("wrmsr", in("ecx") 0xC000_0080u32, in("eax") lo | (1 << 11), in("edx") hi);
    ospab_handoff(info, magic, hhdm, pml4, stack_top, entry, trace)
}
