package top.niunaijun.blackboxa.debug

/**
 * OpenPhone Phase 2 (M2.2) — JNI wrapper for the guest engine.
 *
 * Clean-room: no VPhoneGaGa code/ROM/library, no GrapheneOS image/code.
 * The native side (guestengine/native/) is a clean-room ELF loader +
 * user-space Binder stub, proven on a Linux host (see
 * docs/PHASE2-M2.2.md): it runs dynamic PIE guests through the system
 * ld.so and static-PIE guests, and cross-compiles for arm64-android
 * API 29. It is NOT wired into the Gradle build yet on purpose: the
 * Phase 1 container engine must keep building unchanged. The native
 * library (libguestengine.so) is compiled standalone by the CI
 * workflow guestengine.yml; until it is packaged into the APK,
 * [isAvailable] is false and [RealGuestEngine] refuses to boot.
 *
 * Native contract (guest_engine_jni.cpp):
 *   nativeBootGuest(rootfs, prog, args) -> String
 *     "OK:<exit-code>"        guest ran and exited
 *     "ERR:<phase>:<message>" loader / binder / run failure
 *     phases: LOADER, BINDER, INIT, RUN
 */
object GuestEngineNative {

    /** True once libguestengine.so loaded; false until it ships in the APK. */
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
        args: Array<String>
    ): String
}

/**
 * GuestEngine implementation backed by the native loader. Walks the
 * boot phases and debug-logs each one, so a phone test produces the
 * same 0-to-100 log the host test does. Guest init is NOT booted yet:
 * the native side runs one program (e.g. /system/bin/linker64 or a
 * test guest) and returns; wiring real guest init (with syscall
 * interposition for /dev/binder, /dev/ashmem, /dev/__properties__) is
 * the next M2.2 step after the loader is proven on device.
 */
class RealGuestEngine : GuestEngine {

    private val phases = mutableMapOf<Int, GuestEngine.BootPhase>()

    private fun setPhase(instanceId: Int, phase: GuestEngine.BootPhase) {
        phases[instanceId] = phase
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=phase phase=$phase"
        )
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
        // The guest rootfs is not populated yet (no AOSP 10 image is
        // bundled); this call is a placeholder until the M2.2 image
        // step lands. It is never reached in the current APK because
        // isAvailable is false until the library ships.
        val rootfs = "/data/data/top.niunaijun.blackboxa/files/guest"
        val result = try {
            GuestEngineNative.nativeBootGuest(rootfs, "$rootfs/system/bin/init", emptyArray())
        } catch (e: UnsatisfiedLinkError) {
            "ERR:LOADER:libguestengine.so failed to load: ${e.message}"
        }
        return when {
            result.startsWith("OK:") -> {
                setPhase(instanceId, GuestEngine.BootPhase.INIT)
                DebugLog.log(
                    "GUESTENGINE",
                    "instance=$instanceId op=boot result=OK detail=$result"
                )
                GuestEngine.Result.Ok(GuestEngine.BootPhase.INIT)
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
