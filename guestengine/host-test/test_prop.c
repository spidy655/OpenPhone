// OpenPhone Phase 2 (M2.2, part A) — "real" __system_property_get for
// the shim guest, standing in for bionic libc's implementation.
//
// Host glibc has no __system_property_get, so the shim guest cannot
// import it from libc.so.6 the way a real AOSP binary imports it from
// bionic libc. This tiny library provides the unhooked implementation
// (always "not found"); the guest links against it, so its call goes
// through the PLT/GOT and the shim can patch the GOT slot to the
// PropertyStore hook. Defining the stub inside the executable would
// make the call direct (no GOT slot) and unhookable.
int __system_property_get(const char* name, char* value) {
    (void)name;
    if (value) value[0] = 0;
    return 0;  // not found (unhooked behaviour)
}
