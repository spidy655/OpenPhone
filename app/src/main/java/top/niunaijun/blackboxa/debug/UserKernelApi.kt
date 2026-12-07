package top.niunaijun.blackboxa.debug

/**
 * OpenPhone's own clean-room "user kernel" interface.
 *
 * This is NOT VPhoneGaGa's libuserkernel and contains none of its code.
 * It defines the operations a future AOSP-guest engine (real Android 10
 * guest with its own init/system_server on the host kernel) will need:
 * instance boot/stop, binder transactions, virtual device and filesystem
 * requests, input injection and render-surface handoff.
 *
 * Every call is recorded in the local debug log (timestamp, instance,
 * operation, result). During user tests these logs show exactly which
 * operations a guest needs, in which order, and where they fail — that
 * evidence guides building our own user-space kernel step by step.
 *
 * MVP status: stub. The current container engine does not route through
 * this interface yet; calls return [Result.NotImplemented] and are logged.
 */
interface UserKernelApi {

    sealed class Result {
        data class Ok(val value: String = "") : Result()
        data class Error(val code: Int, val message: String) : Result()
        object NotImplemented : Result()
    }

    fun bootInstance(instanceId: Int, guestVersion: String): Result
    fun stopInstance(instanceId: Int): Result
    fun binderTransact(instanceId: Int, service: String, code: Int): Result
    fun deviceRequest(instanceId: Int, device: String, operation: String): Result
    fun fsRequest(instanceId: Int, path: String, operation: String): Result
    fun injectInput(instanceId: Int, eventType: String, x: Float, y: Float): Result
    fun renderSurface(instanceId: Int, width: Int, height: Int): Result
}

/** Stub implementation: logs every call, performs no guest work yet. */
class StubUserKernel : UserKernelApi {

    private fun call(op: String, instanceId: Int, details: String): UserKernelApi.Result {
        val result = UserKernelApi.Result.NotImplemented
        DebugLog.log(
            "USERKERNEL",
            "instance=$instanceId op=$op $details result=NOT_IMPLEMENTED"
        )
        return result
    }

    override fun bootInstance(instanceId: Int, guestVersion: String) =
        call("boot", instanceId, "guest=$guestVersion")

    override fun stopInstance(instanceId: Int) =
        call("stop", instanceId, "")

    override fun binderTransact(instanceId: Int, service: String, code: Int) =
        call("binder", instanceId, "service=$service code=$code")

    override fun deviceRequest(instanceId: Int, device: String, operation: String) =
        call("device", instanceId, "device=$device operation=$operation")

    override fun fsRequest(instanceId: Int, path: String, operation: String) =
        call("fs", instanceId, "path=$path operation=$operation")

    override fun injectInput(instanceId: Int, eventType: String, x: Float, y: Float) =
        call("input", instanceId, "type=$eventType x=$x y=$y")

    override fun renderSurface(instanceId: Int, width: Int, height: Int) =
        call("render", instanceId, "size=${width}x$height")
}
