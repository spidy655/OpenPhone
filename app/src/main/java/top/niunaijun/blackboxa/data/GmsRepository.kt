package top.niunaijun.blackboxa.data

import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.lifecycle.MutableLiveData
import top.niunaijun.blackbox.BlackBoxCore
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.app.AppManager
import top.niunaijun.blackboxa.bean.GmsBean
import top.niunaijun.blackboxa.bean.GmsInstallBean
import top.niunaijun.blackboxa.debug.DebugLog
import top.niunaijun.blackboxa.util.getString
import java.io.File
import java.util.zip.ZipFile


class GmsRepository {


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
     * the user picks their own APK files, each one is validated (known
     * Google package, arm64-compatible native libs if any) and installed
     * into the guest user as a system-style package. Play Integrity still
     * fails in the virtual environment — that is stated in the UI.
     */
    fun importGApps(
        context: Context,
        userID: Int,
        uris: List<Uri>,
        mUpdateInstalledLiveData: MutableLiveData<GmsInstallBean>
    ) {
        var installed = 0
        var skipped = 0
        val pm = context.packageManager
        for (uri in uris) {
            var tmp: File? = null
            try {
                tmp = File.createTempFile("gapps-import-", ".apk", context.cacheDir)
                val input = context.contentResolver.openInputStream(uri)
                if (input == null) {
                    skipped++
                    continue
                }
                input.use { ins -> tmp.outputStream().use { out -> ins.copyTo(out) } }

                val info = pm.getPackageArchiveInfo(tmp.absolutePath, 0)
                val pkg = info?.packageName
                if (pkg == null || !BlackBoxCore.get().isGooglePackage(pkg)) {
                    DebugLog.log("GMS_IMPORT", "user=$userID skipped=not-google-package pkg=$pkg")
                    skipped++
                    continue
                }
                if (!isArm64Compatible(tmp)) {
                    DebugLog.log("GMS_IMPORT", "user=$userID skipped=abi pkg=$pkg")
                    skipped++
                    continue
                }
                val result = BlackBoxCore.get().installPackageAsUser(tmp, userID)
                if (result.success) {
                    installed++
                    DebugLog.log("GMS_IMPORT", "user=$userID installed pkg=$pkg")
                } else {
                    skipped++
                    DebugLog.log(
                        "GMS_IMPORT",
                        "user=$userID failed pkg=$pkg msg=${result.msg}"
                    )
                }
            } catch (e: Exception) {
                skipped++
                DebugLog.log("GMS_IMPORT", "user=$userID error=${e.javaClass.simpleName}: ${e.message}")
            } finally {
                tmp?.delete()
            }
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