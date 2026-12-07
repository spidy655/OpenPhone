/* No libc: raw syscalls only, dynamic PIE with no DT_NEEDED. */
static long sys3(long n, long a, long b, long c) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
void _start(void) {
    const char msg[] = "GUEST-HELLO-NOSTD\n";
    sys3(1, 1, (long)msg, (long)sizeof(msg) - 1);
    sys3(231, 42, 0, 0); /* exit_group(42) */
    __builtin_unreachable();
}
