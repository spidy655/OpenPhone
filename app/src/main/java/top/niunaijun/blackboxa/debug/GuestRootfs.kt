package top.niunaijun.blackboxa.debug

import android.content.Context
import android.system.Os
import java.io.File
import java.io.FileOutputStream
import java.util.zip.ZipInputStream

/**
 * OpenPhone Phase 2 (M2.3) — minimal AOSP 10 guest rootfs delivery.
 *
 * The rootfs ships inside the APK as app/src/main/assets/guest-rootfs.zip
 * (stored in git as guest-rootfs.zip.b64, the repo's *.b64 convention —
 * CI decodes it before the Gradle build; the decoded .zip is
 * gitignored). It is the minimal boot-to-shell set extracted from the
 * official Google GSI aosp_arm64-QP1A.190771.020 (see
 * guestengine/tools/make-rootfs.sh for the exact file list and sizes):
 * guest init + linker64 + the 40-lib DT_NEEDED closure + build.prop +
 * init .rc files + sepolicy + the guest probe. ~11.8 MB extracted,
 * ~4.0 MB in the APK. The whole 1.5 GB system.img is never shipped.
 *
 * Extraction happens on first use (or after a version bump) into the
 * app's private files dir — never automatically at app start, only
 * when the Phase 2 test in Settings asks for it. Phase 1 is untouched.
 *
 * Two extraction details that matter:
 *  - ZipInputStream does not restore Unix symlinks, so the four
 *    symlinks in the zip (init, system/bin/linker64,
 *    system/bin/getprop, default.prop) are recreated explicitly with
 *    Os.symlink() after extraction. Without this the loader would try
 *    to map a text file ("system/bin/init") as an ELF.
 *  - ZipInputStream does not restore exec bits either; the loader only
 *    mmaps files (it never execve()s them), but the known binaries are
 *    still marked executable for robustness.
 */
object GuestRootfs {

    const val ASSET_NAME = "guest-rootfs.zip"

    /** Bump when the rootfs content changes; forces re-extraction. */
    const val VERSION = "m2.4-1"

    private const val DIR_NAME = "guest-rootfs"
    private const val MARKER_NAME = ".version"

    /** Symlinks inside the zip: link path -> target (relative to the link's dir). */
    private val SYMLINKS = mapOf(
        "init" to "system/bin/init",
        "system/bin/linker64" to "bootstrap/linker64",
        "system/bin/getprop" to "toolbox",
        "default.prop" to "system/etc/prop.default"
    )

    private val EXECUTABLES = listOf(
        "system/bin/init",
        "system/bin/bootstrap/linker64",
        "system/bin/sh",
        "system/bin/toolbox",
        "system/bin/guestprobe",
        "system/bin/guest-init"
    )

    fun rootfsDir(context: Context): File = File(context.filesDir, DIR_NAME)

    /**
     * Returns the extracted rootfs dir, or null (with a DebugLog entry)
     * when the asset is missing or extraction fails. Never throws.
     */
    fun prepare(context: Context): File? {
        val dir = rootfsDir(context)
        val marker = File(dir, MARKER_NAME)
        if (marker.exists() && marker.readText().trim() == VERSION &&
            File(dir, "system/bin/init").exists() &&
            File(dir, "system/bin/bootstrap/linker64").exists()
        ) {
            DebugLog.log(
                "GUESTROOTFS",
                "op=prepare result=REUSE version=$VERSION dir=${dir.absolutePath}"
            )
            return dir
        }
        DebugLog.log(
            "GUESTROOTFS",
            "op=prepare result=EXTRACT version=$VERSION dir=${dir.absolutePath}"
        )
        return try {
            if (dir.exists()) dir.deleteRecursively()
            dir.mkdirs()
            var entries = 0
            var bytes = 0L
            context.assets.open(ASSET_NAME).use { raw ->
                ZipInputStream(raw).use { zin ->
                    var entry = zin.nextEntry
                    while (entry != null) {
                        val out = File(dir, entry.name)
                        if (!out.canonicalPath.startsWith(dir.canonicalPath + File.separator)) {
                            throw IllegalStateException(
                                "zip entry escapes rootfs: ${entry.name}"
                            )
                        }
                        if (entry.isDirectory) {
                            out.mkdirs()
                        } else {
                            out.parentFile?.mkdirs()
                            FileOutputStream(out).use { fos -> zin.copyTo(fos) }
                            bytes += out.length()
                            entries++
                        }
                        zin.closeEntry()
                        entry = zin.nextEntry
                    }
                }
            }
            // ZipInputStream drops symlinks (they arrive as regular
            // files holding the target path): recreate them.
            for ((link, target) in SYMLINKS) {
                val linkFile = File(dir, link)
                // Removes the extracted placeholder (a regular file
                // holding the target path); no-op when absent.
                linkFile.delete()
                Os.symlink(target, linkFile.absolutePath)
            }
            for (rel in EXECUTABLES) {
                File(dir, rel).setExecutable(true, false)
            }
            val init = File(dir, "system/bin/init")
            val linker = File(dir, "system/bin/bootstrap/linker64")
            if (!init.exists() || init.length() < 100_000 || !linker.exists()) {
                throw IllegalStateException("extracted rootfs failed sanity check")
            }
            marker.writeText(VERSION)
            DebugLog.log(
                "GUESTROOTFS",
                "op=prepare result=OK version=$VERSION entries=$entries bytes=$bytes " +
                    "dir=${dir.absolutePath}"
            )
            dir
        } catch (e: Exception) {
            DebugLog.log(
                "GUESTROOTFS",
                "op=prepare result=ERROR version=$VERSION " +
                    "error=${e.javaClass.simpleName}: ${e.message}"
            )
            try {
                if (dir.exists()) dir.deleteRecursively()
            } catch (ignored: Exception) {
            }
            null
        }
    }
}
