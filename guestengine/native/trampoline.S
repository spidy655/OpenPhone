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

    .text
    .globl guest_jump_to_entry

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

    // Never mark the stack executable.
    .section .note.GNU-stack,"",@progbits
