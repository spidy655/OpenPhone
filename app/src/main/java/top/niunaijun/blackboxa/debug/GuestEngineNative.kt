package top.niunaijun.blackboxa.debug

import android.content.Context

/**
 * OpenPhone Phase 2 (M2.3) — JNI wrapper for the guest engine.
 *
 * Clean-room: no VPhoneGaGa code/ROM/library, no GrapheneOS image/code.
 * The native side (guestengine/native/) is a clean-room ELF loader +
 * user-space Binder stub, proven on a Linux host (see
 * docs/PHASE2-M2.2.md and docs/PHASE2-M2.3.md): it runs dynamic PIE
 * guests through the guest linker and static-PIE guests, and
 * cross-compiles for arm64-android API 29. Since M2.3 the native
 * library (libguestengine.so) is built into the APK by the Gradle
 * ndkBuild step (app/src/main/cpp/Android.mk), so [isAvailable] is
 * true in a normal build; it stays false only if the native build is
 * skipped.
 *
 * Native contract (guest_engine_jni.cpp):
 *   nativeBootGuest(rootfs, prog, args, timeoutSeconds) -> String
 *     "OK:<exit-code>"        guest ran and exited — the JNI layer
 *                               may append " [traps: ...]" after it,
 *                               so callers must parse the leading
 *                               "OK:<code>" only (exact-match on the
 *                               whole string misclassified OK:42 as
 *                               an error on the 2026-12-08 phone test)
 *     "ERR:<phase>:<message>" loader / binder / run failure
 *     "ERR:RUN:timeout:<secs>" guest still running after <secs>s
 *                              (killed); for init this means it stayed
 *                              up — the boot signal, not a crash
 *     phases: LOADER, BINDER, INIT, RUN
 */
object GuestEngineNative {

    /** True once libguestengine.so loaded; false when the native build is missing. */
    val isAvailable: Boolean

    init {
        var loaded = false
        try {
            System.loadLibrary("guestengine")
            loaded = true
        } catch (e: UnsatisfiedLinkError) {
            DebugLog.log(
                "GUESTENGINE",
                "op=nativeLoad result=UNAVAILABLE reason=${e.message}"
            )
        }
        isAvailable = loaded
    }

    @JvmStatic
    external fun nativeBootGuest(
        rootfs: String,
        prog: String,
        args: Array<String>,
        timeoutSeconds: Int
    ): String
}

/**
 * GuestEngine implementation backed by the native loader. Walks the
 * boot phases and debug-logs each one, so a phone test produces the
 * same 0-to-100 log the host test does.
 *
 * Boot flow (M2.4, staged so a failure points at the broken layer):
 *   1. Extract the bundled rootfs ([GuestRootfs]) if needed.
 *   2. Probe: run /system/bin/guestprobe (15s bound). It checks from
 *      inside the guest that __system_property_get returns "10" and
 *      that /init.rc + /system/build.prop open from the rootfs. Exit
 *      42 = the whole loader + linker + hook + redirect + property
 *      chain works. Any other result stops here: running init on a
 *      broken chain would only produce noise. (The probe's mount
 *      test only runs with an explicit "--mount-test" argument — the
 *      2026-12-08 phone test proved this device kills mount() with
 *      SECCOMP_RET_KILL, so the normal flow never attempts it.)
 *   3. Guest init: run /system/bin/guest-init (NOT the stock AOSP
 *      init) with a 30s bound and the result-file path as argv[1].
 *      The stock init cannot boot under the app seccomp KILL filter
 *      — its first work is mount()/mknod() — so the custom
 *      guest-mode init (guestengine/native/guest_init.c) verifies
 *      property 10 + build.prop + virtual /dev/binder and then sleeps
 *      forever, issuing no blocked syscall. A timeout here plus a
 *      result file saying "release=10" is the M2.4 boot signal. If
 *      init exits by itself, its exit code is logged and returned
 *      as an error.
 *
 * This engine never runs automatically and never touches the Phase 1
 * container launch path; it is only invoked from the manual test
 * entry in Settings.
 */
class RealGuestEngine(private val appContext: Context) : GuestEngine {

    private val phases = mutableMapOf<Int, GuestEngine.BootPhase>()

    private fun setPhase(instanceId: Int, phase: GuestEngine.BootPhase) {
        phases[instanceId] = phase
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=phase phase=$phase"
        )
    }

    private fun runNative(
        rootfs: String,
        prog: String,
        args: Array<String>,
        timeoutSeconds: Int
    ): String {
        return try {
            GuestEngineNative.nativeBootGuest(rootfs, prog, args, timeoutSeconds)
        } catch (e: UnsatisfiedLinkError) {
            "ERR:LOADER:libguestengine.so failed to load: ${e.message}"
        }
    }

    override fun bootInstance(instanceId: Int): GuestEngine.Result {
        if (!GuestEngineNative.isAvailable) {
            setPhase(instanceId, GuestEngine.BootPhase.FAILED)
            DebugLog.log(
                "GUESTENGINE",
                "instance=$instanceId op=boot result=NOT_AVAILABLE " +
                    "reason=libguestengine.so not packaged yet"
            )
            return GuestEngine.Result.NotImplemented
        }
        setPhase(instanceId, GuestEngine.BootPhase.LOADER)
        val rootfsDir = GuestRootfs.prepare(appContext)
        if (rootfsDir == null) {
            setPhase(instanceId, GuestEngine.BootPhase.FAILED)
            DebugLog.log(
                "GUESTENGINE",
                "instance=$instanceId op=boot result=ERROR detail=rootfs prepare failed"
            )
            return GuestEngine.Result.Error(
                GuestEngine.BootPhase.FAILED,
                "guest rootfs prepare failed (see GUESTROOTFS log)"
            )
        }
        val rootfs = rootfsDir.absolutePath
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=boot rootfs=$rootfs"
        )

        // Stage 1: probe.
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=probe prog=$rootfs/system/bin/guestprobe timeout=15"
        )
        val probe = runNative(rootfs, "$rootfs/system/bin/guestprobe", emptyArray(), 15)
        // Result parsing must be robust to trailing fields: the JNI
        // layer appends " [traps: ...]" to every result (see
        // guest_engine_jni.cpp), so "OK:42 [traps: installed;]" is a
        // PASS, not an error. The 2026-12-08 phone test (rootfs
        // m2.4-1) proved the exact-match `when (probe)` below used to
        // be wrong: the probe returned OK:42 and the flow classified
        // it as ERROR and never ran guest-init. Parse only the
        // leading "OK:<code>" and ignore anything after it.
        val probeCode = Regex("^OK:(\\d+)").find(probe)?.groupValues?.get(1)?.toIntOrNull()
        when (probeCode) {
            42 -> DebugLog.log(
                "GUESTENGINE",
                "instance=$instanceId op=probe result=PASS detail=$probe " +
                    "meaning=guest property is 10 and rootfs redirect works"
            )
            // Probe with "--mount-test" (diagnostic only, not used by
            // the normal flow): 45 means the mount test also passed
            // — the SIGSYS trap handler is installed and emulating
            // mount() on this phone. On a KILL-filter device the
            // probe dies with SIGSYS instead (see PHASE2-SIGSYS.md).
            45 -> DebugLog.log(
                "GUESTENGINE",
                "instance=$instanceId op=probe result=PASS detail=$probe " +
                    "meaning=guest property is 10, rootfs redirect works, AND mount() survived via the SIGSYS trap handler"
            )
            46 -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=probe result=FAIL detail=$probe " +
                        "meaning=property and redirect OK but mount() was refused — trap handler did not emulate it"
                )
                return GuestEngine.Result.Error(
                    GuestEngine.BootPhase.FAILED,
                    "probe: mount() refused, trap handler did not emulate ($probe)"
                )
            }
            43 -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=probe result=FAIL detail=$probe " +
                        "meaning=guest property ro.build.version.release is not 10"
                )
                return GuestEngine.Result.Error(
                    GuestEngine.BootPhase.FAILED,
                    "probe: guest property is not 10 ($probe)"
                )
            }
            44 -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=probe result=FAIL detail=$probe " +
                        "meaning=rootfs redirect or rootfs file open failed"
                )
                return GuestEngine.Result.Error(
                    GuestEngine.BootPhase.FAILED,
                    "probe: rootfs redirect/open failed ($probe)"
                )
            }
            else -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=probe result=ERROR detail=$probe"
                )
                return GuestEngine.Result.Error(
                    GuestEngine.BootPhase.FAILED,
                    "probe failed: $probe"
                )
            }
        }

        // Stage 2: custom guest-mode init, 30s bound. The stock AOSP
        // init cannot boot under the app seccomp KILL filter (its
        // first work is mount()/mknod()); guest-init verifies the
        // guest world and sleeps forever instead. argv[1] is the
        // result-file path inside the app's files dir (a host path,
        // so it falls through the rootfs redirect to the real fs).
        setPhase(instanceId, GuestEngine.BootPhase.INIT)
        val resultFile = java.io.File(rootfs, "guest-init-result.txt")
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=bootInit prog=$rootfs/system/bin/guest-init " +
                "resultFile=${resultFile.absolutePath} timeout=30"
        )
        val result = runNative(
            rootfs,
            "$rootfs/system/bin/guest-init",
            arrayOf(resultFile.absolutePath),
            30
        )
        return when {
            result.startsWith("ERR:RUN:timeout:") -> {
                // Init never exits on its own: still running after 30s
                // is the boot signal — but only together with the
                // result file proving it verified release 10.
                val verdict = try {
                    if (resultFile.exists()) resultFile.readText().trim().replace("\n", " ")
                    else "MISSING"
                } catch (e: Exception) {
                    "UNREADABLE:${e.javaClass.simpleName}"
                }
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=boot result=OK detail=$result " +
                        "guestInitVerdict=$verdict " +
                        "meaning=guest init stayed up for 30s (boot-to-shell signal)"
                )
                if (verdict.contains("release=10")) {
                    GuestEngine.Result.Ok(GuestEngine.BootPhase.INIT)
                } else {
                    setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                    GuestEngine.Result.Error(
                        GuestEngine.BootPhase.FAILED,
                        "guest init stayed up but did not verify release 10 " +
                            "(verdict=$verdict)"
                    )
                }
            }
            result.startsWith("OK:") -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=boot result=ERROR detail=$result " +
                        "meaning=guest init exited by itself (expected to stay up)"
                )
                GuestEngine.Result.Error(
                    GuestEngine.BootPhase.FAILED,
                    "guest init exited by itself: $result"
                )
            }
            result.startsWith("ERR:BINDER:") -> {
                setPhase(instanceId, GuestEngine.BootPhase.BINDER)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=boot result=ERROR phase=BINDER detail=$result"
                )
                GuestEngine.Result.Error(GuestEngine.BootPhase.BINDER, result)
            }
            else -> {
                setPhase(instanceId, GuestEngine.BootPhase.FAILED)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=boot result=ERROR detail=$result"
                )
                GuestEngine.Result.Error(GuestEngine.BootPhase.FAILED, result)
            }
        }
    }

    override fun stopInstance(instanceId: Int): GuestEngine.Result {
        phases[instanceId] = GuestEngine.BootPhase.IDLE
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=stop result=NOT_IMPLEMENTED phase=IDLE"
        )
        return GuestEngine.Result.NotImplemented
    }

    override fun bootPhase(instanceId: Int): GuestEngine.BootPhase =
        phases[instanceId] ?: GuestEngine.BootPhase.IDLE

    override fun launchGuestApp(instanceId: Int, packageName: String): GuestEngine.Result {
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=launchGuestApp pkg=$packageName result=NOT_IMPLEMENTED"
        )
        return GuestEngine.Result.NotImplemented
    }
}
