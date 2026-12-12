package top.niunaijun.blackboxa.data

import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.lifecycle.MutableLiveData
import top.niunaijun.blackbox.BlackBoxCore
import top.niunaijun.blackbox.core.env.BEnvironment
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.app.AppManager
import top.niunaijun.blackboxa.bean.GmsBean
import top.niunaijun.blackboxa.bean.GmsInstallBean
import top.niunaijun.blackboxa.debug.DebugLog
import top.niunaijun.blackboxa.util.getString
import java.io.File
import java.util.zip.ZipFile


class GmsRepository {

    private companion object {
        const val MAX_APK_BYTES = 400L * 1024 * 1024
    }


    fun getGmsInstalledList(mInstalledLiveData: MutableLiveData<List<GmsBean>>) {
        val userList = arrayListOf<GmsBean>()

        BlackBoxCore.get().users.forEach {
            val userId = it.id
            val userName =
                AppManager.mRemarkSharedPreferences.getString("Remark$userId", "User $userId") ?: ""
            val isInstalled = BlackBoxCore.get().isInstallGms(userId)
            val bean = GmsBean(userId, userName, isInstalled)
            userList.add(bean)
        }

        mInstalledLiveData.postValue(userList)
    }

    fun installGms(
        userID: Int,
        mUpdateInstalledLiveData: MutableLiveData<GmsInstallBean>
    ) {
        val installResult = BlackBoxCore.get().installGms(userID)
            ?: top.niunaijun.blackbox.entity.pm.InstallResult()
                .installError("install service returned null result")

        val result = if (installResult.success) {
            getString(R.string.install_success)
        } else {
            getString(R.string.install_fail, installResult.msg)
        }

        val bean = GmsInstallBean(userID,installResult.success,result)
        mUpdateInstalledLiveData.postValue(bean)
    }

    /**
     * User-supplied GApps import. OpenPhone never bundles Google binaries:
     * the user picks their own files — individual GApps APKs, or a whole
     * GApps recovery zip (NikGapps / MindTheGapps style; NikGapps nests a
     * zip per app, handled recursively). Every APK found is validated
     * (known Google package, arm64-compatible native libs if any) and
     * installed into the guest user. Play Integrity still fails in the
     * virtual environment — that is stated in the UI.
     */
    fun importGApps(
        context: Context,
        userID: Int,
        uris: List<Uri>,
        mUpdateInstalledLiveData: MutableLiveData<GmsInstallBean>
    ) {
        var installed = 0
        var skipped = 0
        val candidates = mutableListOf<Pair<File, String>>()
        try {
            for (uri in uris) {
                val input = context.contentResolver.openInputStream(uri)
                if (input == null) {
                    skipped++
                    continue
                }
                val picked = File.createTempFile("gapps-picked-", ".bin", context.cacheDir)
                try {
                    input.use { ins -> picked.outputStream().use { ins.copyTo(it) } }
                    collectApks(context, picked, uri.lastPathSegment ?: "import", 0, candidates)
                } finally {
                    picked.delete()
                }
            }
            // Install framework/services before the store so first-run
            // checks inside the guest see a coherent set.
            // Package name from the binary manifest when the host PM
            // returns null archive info (minSdk > host SDK, e.g. Android
            // 17 NikGapps GSF/overlay minSdk 37 on Android 16) — otherwise
            // those two are unrecognisable and get skipped pkg=null.
            val ordered = candidates.sortedBy { (apk, _) ->
                when (BlackBoxCore.get().getApkPackageName(apk)) {
                    "com.google.android.gsf" -> 0
                    "com.google.android.gms" -> 1
                    "com.android.vending" -> 2
                    else -> 3
                }
            }
            val seen = mutableSetOf<String>()
            for ((apk, entryName) in ordered) {
                val archiveInfo = context.packageManager
                    .getPackageArchiveInfo(apk.absolutePath, 0)
                val pkg = archiveInfo?.packageName
                    ?: BlackBoxCore.get().getApkPackageName(apk)
                if (archiveInfo == null) {
                    DebugLog.log(
                        "GMS_IMPORT",
                        "user=$userID archiveInfo=null entry=$entryName pkg=$pkg " +
                            "hostSdk=${Build.VERSION.SDK_INT} " +
                            "action=install-as-system-anyway"
                    )
                }
                if (pkg == null) {
                    DebugLog.log(
                        "GMS_IMPORT",
                        "user=$userID skipped=unreadable-manifest entry=$entryName"
                    )
                    skipped++
                    continue
                }
                if (!seen.add(pkg)) {
                    DebugLog.log("GMS_IMPORT", "user=$userID skipped=duplicate pkg=$pkg entry=$entryName")
                    skipped++
                    continue
                }
                // One candidate failing must never abort the rest of the
                // set (Android 16 core: GSF installed, then an NPE on the
                // next package stopped the whole import at 1 installed).
                try {
                    if (installCandidate(userID, apk, entryName, pkg)) installed++ else skipped++
                } catch (e: Exception) {
                    DebugLog.log(
                        "GMS_IMPORT",
                        "user=$userID failed pkg=$pkg entry=$entryName " +
                            "error=${e.javaClass.simpleName}: ${e.message}"
                    )
                    skipped++
                }
            }
        } catch (e: Exception) {
            DebugLog.log("GMS_IMPORT", "user=$userID error=${e.javaClass.simpleName}: ${e.message}")
        } finally {
            candidates.forEach { it.first.delete() }
        }
        val success = installed > 0
        val msg = getString(
            R.string.gms_import_done,
            installed.toString(),
            skipped.toString()
        )
        DebugLog.log("GMS_IMPORT", "user=$userID done installed=$installed skipped=$skipped")
        mUpdateInstalledLiveData.postValue(GmsInstallBean(userID, success, msg))
    }

    /**
     * Reads one picked file: an APK is taken as-is; a zip is walked for
     * .apk entries (priv-app and app paths in GApps zips), recursing into
     * nested zips (NikGapps AppSet nested zips). Extracted APKs go to temp
     * files with generated names — entry names are never used as paths.
     * Everything streams through temp files; a 200 MB NikGapps zip is
     * never held in memory.
     */
    private fun collectApks(
        context: Context,
        file: File,
        sourceName: String,
        depth: Int,
        out: MutableList<Pair<File, String>>
    ) {
        val zip = try {
            ZipFile(file)
        } catch (e: Exception) {
            null
        }
        if (zip == null) {
            val tmp = File.createTempFile("gapps-import-", ".apk", context.cacheDir)
            file.copyTo(tmp, overwrite = true)
            out.add(tmp to sourceName)
            return
        }
        zip.use {
            val names = zip.entries().toList().map { it.name }
            val apkEntries = names.count { it.endsWith(".apk", ignoreCase = true) }
            // An APK is itself a zip; tell them apart by
            // AndroidManifest.xml at the root (APK) vs priv-app and app
            // entries (GApps zip).
            if ("AndroidManifest.xml" in names && apkEntries == 0) {
                val tmp = File.createTempFile("gapps-import-", ".apk", context.cacheDir)
                file.copyTo(tmp, overwrite = true)
                out.add(tmp to sourceName)
                return
            }
            DebugLog.log("GMS_IMPORT", "zip=$sourceName depth=$depth apkEntries=$apkEntries")
            for (entry in zip.entries()) {
                val name = entry.name
                when {
                    entry.isDirectory -> Unit
                    name.endsWith(".apk", ignoreCase = true) -> {
                        if (entry.size > MAX_APK_BYTES) {
                            DebugLog.log("GMS_IMPORT", "skipped=too-large entry=$name")
                        } else {
                            val tmp = File.createTempFile(
                                "gapps-import-", ".apk", context.cacheDir
                            )
                            zip.getInputStream(entry).use { ins ->
                                tmp.outputStream().use { ins.copyTo(it) }
                            }
                            out.add(tmp to name)
                        }
                    }
                    name.endsWith(".zip", ignoreCase = true) && depth < 3 -> {
                        val nested = File.createTempFile(
                            "gapps-nested-", ".zip", context.cacheDir
                        )
                        try {
                            zip.getInputStream(entry).use { ins ->
                                nested.outputStream().use { ins.copyTo(it) }
                            }
                            collectApks(context, nested, name, depth + 1, out)
                        } finally {
                            nested.delete()
                        }
                    }
                    name.endsWith(".xml", ignoreCase = true) &&
                        (name.contains("permissions") || name.contains("sysconfig")) -> {
                        try {
                            val bytes = zip.getInputStream(entry).use { it.readBytes() }
                            val base = name.substringAfterLast('/')
                                .replace("___", "_")
                            val dir = File(
                                BEnvironment.getVirtualRoot(),
                                if (name.contains("sysconfig")) {
                                    "system/etc/sysconfig"
                                } else {
                                    "system/etc/permissions"
                                }
                            )
                            dir.mkdirs()
                            File(dir, base).writeBytes(bytes)
                            val text = String(bytes, Charsets.UTF_8)
                            val pkgs = Regex("package=\"([^\"]+)\"")
                                .findAll(text).map { it.groupValues[1] }
                                .distinct().toList()
                            DebugLog.log(
                                "GMS_IMPORT",
                                "xml=$name stored=${dir.name}/$base packages=$pkgs"
                            )
                        } catch (e: Exception) {
                            DebugLog.log("GMS_IMPORT", "xml=$name error=${e.message}")
                        }
                    }
                    name.endsWith(".tar.lz", ignoreCase = true) ||
                        name.endsWith(".tar", ignoreCase = true) ||
                        name.endsWith(".tgz", ignoreCase = true) ->
                        DebugLog.log(
                            "GMS_IMPORT",
                            "skipped=tar-archive entry=$name (OpenGApps tar.lz not supported; use NikGapps/MindTheGapps zip)"
                        )
                }
            }
        }
    }

    private fun installCandidate(userID: Int, apk: File, entryName: String, pkg: String): Boolean {
        if (!BlackBoxCore.get().isGooglePackage(pkg)) {
            DebugLog.log("GMS_IMPORT", "user=$userID skipped=not-google-package pkg=$pkg entry=$entryName")
            return false
        }
        if (!isArm64Compatible(apk)) {
            DebugLog.log("GMS_IMPORT", "user=$userID skipped=abi pkg=$pkg entry=$entryName")
            return false
        }
        val result = BlackBoxCore.get().installPackageAsSystem(apk, userID)
        if (result == null) {
            DebugLog.log("GMS_IMPORT", "user=$userID failed pkg=$pkg msg=install service returned null result")
            return false
        }
        return if (result.success) {
            DebugLog.log("GMS_IMPORT", "user=$userID installed pkg=$pkg system=true privApp=system/priv-app/$pkg/base.apk")
            true
        } else {
            DebugLog.log("GMS_IMPORT", "user=$userID failed pkg=$pkg msg=${result.msg}")
            false
        }
    }

    /** No native libs, or arm64-v8a libs present, counts as compatible. */
    private fun isArm64Compatible(apk: File): Boolean {
        return try {
            ZipFile(apk).use { zip ->
                var hasLib = false
                var hasArm64 = false
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val name = entries.nextElement().name
                    if (name.startsWith("lib/")) {
                        hasLib = true
                        if (name.startsWith("lib/arm64-v8a/")) hasArm64 = true
                    }
                }
                !hasLib || hasArm64 || Build.SUPPORTED_ABIS.contains("armeabi-v7a")
            }
        } catch (e: Exception) {
            false
        }
    }

    fun uninstallGms(
        userID: Int,
        mUpdateInstalledLiveData: MutableLiveData<GmsInstallBean>
    ) {
        var isSuccess = false
        if (BlackBoxCore.get().isInstallGms(userID)) {
            isSuccess = BlackBoxCore.get().uninstallGms(userID)
        }

        val result = if (isSuccess) {
            getString(R.string.uninstall_success)
        } else {
            getString(R.string.uninstall_fail)
        }

        val bean = GmsInstallBean(userID,isSuccess,result)

        mUpdateInstalledLiveData.postValue(bean)
    }
}