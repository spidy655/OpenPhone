package top.niunaijun.blackboxa.debug

/**
 * OpenPhone Phase 2 — real AOSP guest engine skeleton (design only).
 *
 * Clean-room: no VPhoneGaGa code/ROM/library, no GrapheneOS image/code.
 * The guest is an AOSP Android 10 (android-10.0.0_r41, Cuttlefish
 * aosp_cf_arm64_phone) userspace — init, zygote, system_server — run
 * on the shared host kernel via our own user-space kernel
 * (see docs/PHASE2-BOOT-SPEC.md and PLAN.md "Phase 2").
 *
 * Status: STUB. Nothing boots a guest yet. Every call only logs and
 * returns NotImplemented. The Phase 1 container engine is untouched
 * and remains the only working guest path.
 */
interface GuestEngine {

    /** Boot phases in order; see docs/PHASE2-BOOT-SPEC.md. */
    enum class BootPhase {
        IDLE, LOADER, BINDER, INIT, ZYGOTE, SYSTEM_SERVER, LAUNCHER, READY, FAILED
    }

    sealed class Result {
        data class Ok(val phase: BootPhase = BootPhase.READY) : Result()
        data class Error(val phase: BootPhase, val message: String) : Result()
        object NotImplemented : Result()
    }

    fun bootInstance(instanceId: Int): Result
    fun stopInstance(instanceId: Int): Result
    fun bootPhase(instanceId: Int): BootPhase
    fun launchGuestApp(instanceId: Int, packageName: String): Result
}

/** Stub implementation: logs every call, performs no guest work yet. */
class StubGuestEngine : GuestEngine {

    private val phases = mutableMapOf<Int, GuestEngine.BootPhase>()

    override fun bootInstance(instanceId: Int): GuestEngine.Result {
        phases[instanceId] = GuestEngine.BootPhase.FAILED
        DebugLog.log(
            "GUESTENGINE",
            "instance=$instanceId op=boot result=NOT_IMPLEMENTED phase=FAILED"
        )
        return GuestEngine.Result.NotImplemented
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
