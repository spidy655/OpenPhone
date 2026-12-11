package top.niunaijun.blackboxa.debug

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * OpenPhone local debug log.
 *
 * Records a timestamped, start-to-finish report of OpenPhone's own work
 * (app start, instance/guest-app install/launch/remove, permission results,
 * guest-root toggle, engine errors and crashes) so a user report can be
 * debugged without guesswork.
 *
 * Privacy: stored ONLY in the app's private files dir on this device.
 * Contains event names, package names, instance ids and device/Android
 * version info. No account data, no message/content data, no identifiers
 * beyond the device model. It never leaves the device unless the user
 * explicitly exports/shares it from Settings.
 *
 * Format (one event per line):
 *   2026-12-07T00:21:08.123+03:30 [EVENT] key=value key=value
 */
object DebugLog {
    private const val TAG = "OpenPhoneDebug"
    private const val FILE_NAME = "openphone-debug.log"
    private const val MAX_BYTES = 2L * 1024 * 1024 // rotate at 2 MB

    @Volatile private var logFile: File? = null
    private val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US)

    @Synchronized
    fun init(context: Context) {
        if (logFile != null) return
        val f = File(context.filesDir, FILE_NAME)
        logFile = f
        val prev = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            // Name the guest app that crashed (this handler is installed
            // in guest processes too), so a report like "MT Manager
            // crashed" is identifiable in the exported log.
            val pkg = try {
                top.niunaijun.blackbox.app.BActivityThread.getAppPackageName()
            } catch (e: Exception) {
                null
            } ?: context.packageName
            log(
                "CRASH",
                "pkg=$pkg process=${android.app.Application.getProcessName()} " +
                    "thread=${thread.name} error=${error.javaClass.simpleName}: ${error.message}"
            )
            log("CRASH_STACK", error.stackTraceToString().replace('\n', ' ').take(4000))
            prev?.uncaughtException(thread, error)
        }
        log(
            "APP_START",
            "android=${Build.VERSION.RELEASE} sdk=${Build.VERSION.SDK_INT} " +
                "device=${Build.MANUFACTURER} ${Build.MODEL} abi=${Build.SUPPORTED_ABIS.firstOrNull()}"
        )
    }

    @Synchronized
    fun log(event: String, details: String = "") {
        val line = "${fmt.format(Date())} [$event] $details".trimEnd()
        Log.i(TAG, line)
        try {
            val f = logFile ?: return
            if (f.exists() && f.length() > MAX_BYTES) {
                val old = File(f.parentFile, "$FILE_NAME.1")
                if (old.exists()) old.delete()
                f.renameTo(old)
            }
            f.appendText(line + "\n")
        } catch (e: Exception) {
            Log.w(TAG, "debug log write failed: ${e.message}")
        }
    }

    fun readAll(): String = try {
        val f = logFile
        if (f == null || !f.exists()) "(debug log is empty)" else f.readText()
    } catch (e: Exception) {
        "(could not read debug log: ${e.message})"
    }

    @Synchronized
    fun clear() {
        try {
            logFile?.let { if (it.exists()) it.delete() }
            logFile?.parentFile?.let { File(it, "$FILE_NAME.1").delete() }
        } catch (e: Exception) {
            Log.w(TAG, "debug log clear failed: ${e.message}")
        }
        log("LOG_CLEARED")
    }
}
