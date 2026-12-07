// OpenPhone Phase 2 (M2.3) — non-exiting guest for the run timeout test.
// Sleeps 60s, then exits 42. Built as static-PIE so the timeout test
// exercises the plain run_program path.
#include <unistd.h>

int main(void) {
    sleep(60);
    return 42;
}
