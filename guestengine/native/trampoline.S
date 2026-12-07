// OpenPhone Phase 2 (M2.2) — entry-point trampoline.
//
//   guest_jump_to_entry(stack, entry)
//     x86_64:  rdi = new stack pointer, rsi = entry address
//     aarch64: x0  = new stack pointer, x1  = entry address
//
// Switches SP to the freshly built initial stack, clears the frame
// pointer / link register, and jumps to the guest entry point. Never
// returns. The entry point is the guest _start (interpreter when the
// program has PT_INTERP, else the program itself); it expects the
// standard initial stack layout (argc/argv/envp/auxv) and no arguments
// in registers (x86-64: %rdx = rtld_fini, passed as 0).
//
//   guest_entry_shim()
//     Entered by a jump from a patched guest _start (see
//     install_entry_shim in elf_loader.cpp): the guest linker has just
//     relocated everything and jumped to the executable entry, which
//     the loader overwrote with a jump here. Entered with the initial
//     stack in SP and (x86-64) rtld_fini in %rdx, exactly as _start
//     would have been entered. Saves that state, calls
//     guest_entry_shim_install() (which restores the original _start
//     bytes and installs the GOT hooks, and returns the original entry
//     address), restores SP/%rdx, and jumps to the real _start. Only
//     SP and %rdx are meaningful at _start entry, so only those two
//     are preserved.

    .text
    .globl guest_jump_to_entry
    .globl guest_entry_shim

#if defined(__aarch64__)
    .type guest_jump_to_entry, %function
guest_jump_to_entry:
    mov     sp, x0
    mov     x29, #0
    mov     x30, #0
    mov     x0, #0
    br      x1
#elif defined(__x86_64__)
    .type guest_jump_to_entry, %function
guest_jump_to_entry:
    mov     %rdi, %rsp
    xor     %rbp, %rbp
    xor     %rdx, %rdx
    jmp     *%rsi
#else
    .error "guest_jump_to_entry: unsupported architecture"
#endif
    .size guest_jump_to_entry, .-guest_jump_to_entry

#if defined(__aarch64__)
    .type guest_entry_shim, %function
guest_entry_shim:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      guest_entry_shim_install
    ldp     x29, x30, [sp], #16
    br      x0
#elif defined(__x86_64__)
    .type guest_entry_shim, %function
guest_entry_shim:
    push    %rdx
    push    %rbp
    mov     %rsp, %rbp
    call    guest_entry_shim_install
    mov     %rbp, %rsp
    pop     %rbp
    pop     %rdx
    jmp     *%rax
#else
    .error "guest_entry_shim: unsupported architecture"
#endif
    .size guest_entry_shim, .-guest_entry_shim

    // Never mark the stack executable.
    .section .note.GNU-stack,"",@progbits
