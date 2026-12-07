// Tiny shared library for the relocation test: a function pointer
// initialised to a function (needs a RELATIVE / GLOB_DAT relocation
// applied by the loader) plus an exported function the test calls
// through the pointer after load_library().
int test_add_impl(int a, int b) { return a + b; }

typedef int (*add_fn)(int, int);
add_fn test_add_ptr = test_add_impl;

int test_call_via_ptr(int a, int b) { return test_add_ptr(a, b); }
