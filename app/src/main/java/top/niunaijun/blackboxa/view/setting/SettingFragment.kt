package top.niunaijun.blackboxa.view.setting

import android.os.Bundle
import androidx.preference.Preference
import androidx.preference.SwitchPreferenceCompat
import androidx.appcompat.app.AlertDialog
import androidx.preference.PreferenceFragmentCompat
import top.niunaijun.blackbox.BlackBoxCore
import top.niunaijun.blackbox.core.GuestRoot
import top.niunaijun.blackbox.core.env.BEnvironment
import java.io.File
import top.niunaijun.blackboxa.R
import top.niunaijun.blackboxa.app.AppManager
import top.niunaijun.blackboxa.util.toast
import top.niunaijun.blackboxa.view.gms.GmsManagerActivity
import top.niunaijun.blackboxa.debug.DebugLog
import top.niunaijun.blackboxa.debug.GuestEngine
import top.niunaijun.blackboxa.debug.RealGuestEngine
import android.content.Intent

class SettingFragment : PreferenceFragmentCompat() {

    override fun onCreatePreferences(savedInstanceState: Bundle?, rootKey: String?) {
        setPreferencesFromResource(R.xml.setting, rootKey)

        initGms()

        invalidHideState {
            val daemonPreference: Preference = (findPreference("daemon_enable")!!)
            val mDaemonEnable = AppManager.mBlackBoxLoader.daemonEnable()
            daemonPreference.setDefaultValue(mDaemonEnable)
            daemonPreference
        }

        invalidHideState {
            val vpnPreference: Preference = (findPreference("use_vpn_network")!!)
            val mUseVpnNetwork = AppManager.mBlackBoxLoader.useVpnNetwork()
            vpnPreference.setDefaultValue(mUseVpnNetwork)
            vpnPreference
        }

        invalidHideState {
            val disableFlagSecurePreference: Preference = (findPreference("disable_flag_secure")!!)
            val mDisableFlagSecure = AppManager.mBlackBoxLoader.disableFlagSecure()
            disableFlagSecurePreference.setDefaultValue(mDisableFlagSecure)
            disableFlagSecurePreference
        }

        initGuestRoot()
        initVerboseLog()
        initRootSelfTest()
        initDebugLog()
        initAospGuestTest()
    }

    private fun initGms() {
        val gmsManagerPreference: Preference = (findPreference("gms_manager")!!)

        // Always reachable: even with no Google services on the host, the
        // user can import their own GApps APKs in the GMS Manager
        // (long-press a user there).
        if (!BlackBoxCore.get().isSupportGms) {
            gmsManagerPreference.summary = getString(R.string.no_gms)
        }
        gmsManagerPreference.setOnPreferenceClickListener {
            GmsManagerActivity.start(requireContext())
            true
        }
    }

    private fun invalidHideState(block: () -> Preference) {
        val pref = block()
        pref.setOnPreferenceChangeListener { preference, newValue ->
            val tmpHide = (newValue == true)
            when (preference.key) {
                "daemon_enable" -> {
                    AppManager.mBlackBoxLoader.invalidDaemonEnable(tmpHide)
                }
                "use_vpn_network" -> {
                    AppManager.mBlackBoxLoader.invalidUseVpnNetwork(tmpHide)
                }
                "disable_flag_secure" -> {
                    AppManager.mBlackBoxLoader.invalidDisableFlagSecure(tmpHide)
                }
            }

            toast(R.string.restart_module)
            return@setOnPreferenceChangeListener true
        }
    }
    /**
     * Per-app guest root is toggled from the app list (long-press a guest
     * app -> "Root access"); enforcement lives in the engine
     * (Bcore GuestRoot + IOCore). This Settings entry only explains it.
     */
    private fun initGuestRoot() {
        findPreference<Preference>("guest_root_info")?.setOnPreferenceClickListener {
            AlertDialog.Builder(requireContext())
                .setTitle(R.string.guest_root)
                .setMessage(R.string.guest_root_info)
                .setPositiveButton(R.string.done, null)
                .show()
            true
        }
    }

    /**
     * Root self-test: runs the exact probes MiXplorer/MT Manager use
     * against the virtual su (su -c id, interactive id + ls /data/data,
     * ls /data/app) and logs pass/fail per probe as [ROOT] lines, so a
     * phone test is decisive instead of guessing which app step fails.
     * Runs from the host app process against the same native su binary
     * guest apps exec; guest-process exec translation is logged
     * separately as [ROOT] exec lines by ExecHook.
     */
    /** Verbose diagnostic log: default ON so root/MT/GMS failures
     * actually show in the exported log. Takes effect for guest apps
     * after restarting them. */
    private fun initVerboseLog() {
        val pref = findPreference<SwitchPreferenceCompat>("verbose_log") ?: return
        pref.isChecked = GuestRoot.isVerbose()
        pref.setOnPreferenceChangeListener { _, newValue ->
            GuestRoot.setVerbose(newValue as Boolean)
            true
        }
    }

    private fun initRootSelfTest() {
        findPreference<Preference>("root_self_test")?.setOnPreferenceClickListener {
            Thread {
                val results = mutableListOf<String>()
                fun probe(name: String, ok: Boolean, detail: String) {
                    val line = "selftest probe=$name result=" +
                        (if (ok) "PASS" else "FAIL") + " detail=" + detail
                    DebugLog.log("ROOT", line)
                    results.add((if (ok) "PASS " else "FAIL ") + name + ": " + detail)
                }
                try {
                    val rootBin = GuestRoot.ensureSu()
                    val nativeSu = GuestRoot.nativeSuFile()
                    val su = GuestRoot.suFile()
                    probe(
                        "native-su-present",
                        nativeSu != null && nativeSu.exists() && nativeSu.canExecute(),
                        "nativeSu=" + (nativeSu?.absolutePath ?: "MISSING") +
                            " rootbin=" + rootBin.absolutePath
                    )
                    val env = arrayOf(
                        "OPENPHONE_VROOT=" + BEnvironment.getVirtualRoot().absolutePath,
                        "OPENPHONE_GUEST_USER=0",
                        "OPENPHONE_GUEST_PKG=selftest",
                        "OPENPHONE_DEBUG_LOG=" +
                            File(requireContext().filesDir, "openphone-debug.log").absolutePath,
                        "PATH=" + rootBin.absolutePath + ":/system/bin:/system/xbin"
                    )
                    fun runSu(args: List<String>, stdin: String? = null): Pair<Int, String> {
                        val proc = Runtime.getRuntime().exec(
                            (listOf(su.absolutePath) + args).toTypedArray(), env
                        )
                        if (stdin != null) {
                            proc.outputStream.use { it.write(stdin.toByteArray()) }
                        } else {
                            proc.outputStream.close()
                        }
                        val out = proc.inputStream.bufferedReader().readText()
                        val err = proc.errorStream.bufferedReader().readText()
                        val code = proc.waitFor()
                        return code to (out + err).trim().replace("\n", " | ")
                    }
                    val (c1, o1) = runSu(listOf("-c", "id"))
                    probe("su-c-id", c1 == 0 && o1.contains("uid=0(root)"), "exit=$c1 out=$o1")
                    val (c2, o2) = runSu(listOf("-c", "ls /data/data"))
                    probe("su-c-ls-data-data", c2 == 0, "exit=$c2 out=" + o2.take(200))
                    val (c3, o3) = runSu(listOf("-c", "ls /data/app"))
                    probe("su-c-ls-data-app", c3 == 0, "exit=$c3 out=" + o3.take(200))
                    val (c4, o4) = runSu(
                        emptyList(),
                        "id\nls /data/data\nexit\n"
                    )
                    probe(
                        "su-interactive",
                        o4.contains("uid=0(root)"),
                        "exit=$c4 out=" + o4.take(200)
                    )
                    val (c5, o5) = runSu(listOf("-v"))
                    probe("su-version", c5 == 0 && o5.isNotEmpty(), "exit=$c5 out=$o5")
                    // MiXplorer-style: after su -v it canonicalises the
                    // su path (rootbin/su symlink -> native helper under
                    // /data/app/~~...) and execs THAT path, and also
                    // execvp("su") via PATH. Both must work; the first
                    // was mangled by path re-translation (errno=2).
                    fun runCmd(cmd: Array<String>): Pair<Int, String> {
                        val proc = Runtime.getRuntime().exec(cmd, env)
                        proc.outputStream.close()
                        val out = proc.inputStream.bufferedReader().readText()
                        val err = proc.errorStream.bufferedReader().readText()
                        return proc.waitFor() to (out + err).trim().replace("\n", " | ")
                    }
                    val canonical = su.canonicalPath
                    // Each remaining probe isolated: one exception must
                    // not mask the others (previously the execvp
                    // EACCES replaced the whole tail with one
                    // "exception" probe).
                    try {
                        val (c6, o6) = runCmd(arrayOf(canonical, "-c", "id"))
                        probe(
                            "su-canonical-exec",
                            c6 == 0 && o6.contains("uid=0(root)"),
                            "canonical=$canonical exit=$c6 out=$o6"
                        )
                    } catch (e: Exception) {
                        probe("su-canonical-exec", false, e.toString())
                    }
                    try {
                        // Bare `su` via PATH. Runtime.exec("su") does
                        // its own PATH search ignoring the env PATH
                        // (EACCES from a host candidate); a shell does
                        // the lookup the way guest apps' execvp does
                        // after ExecHook translation.
                        val (c7, o7) = runCmd(
                            arrayOf("/system/bin/sh", "-c", "exec su -c id")
                        )
                        probe(
                            "su-path-execvp",
                            c7 == 0 && o7.contains("uid=0(root)"),
                            "exit=$c7 out=$o7"
                        )
                    } catch (e: Exception) {
                        probe("su-path-execvp", false, e.toString())
                    }
                    try {
                        // Exact MiXplorer session: su -M /system/bin/sh,
                        // then commands on stdin.
                        val (c8, o8) = runSu(
                            listOf("-M", "/system/bin/sh"),
                            "id\nls /data/data\nexit\n"
                        )
                        probe(
                            "su-M-sh-interactive",
                            c8 == 0 && o8.contains("uid=0(root)"),
                            "exit=$c8 out=" + o8.take(200)
                        )
                    } catch (e: Exception) {
                        probe("su-M-sh-interactive", false, e.toString())
                    }
                    try {
                        // MiXplorer helper form: host-style install path
                        // of a guest app's native lib inside su shell.
                        // Use our own su helper as the "guest lib":
                        // place it under a fake guest app lib dir, then
                        // exec it via /data/app/~~rand/<pkg>-rand/lib/...
                        val fakeLibDir = File(
                            BEnvironment.getVirtualRoot(),
                            "data/app/com.openphone.selftest/lib"
                        )
                        fakeLibDir.mkdirs()
                        val fakeLib = File(fakeLibDir, "libselftest.so")
                        if (nativeSu != null) {
                            nativeSu.copyTo(fakeLib, overwrite = true)
                            fakeLib.setExecutable(true, false)
                        }
                        val (c9, o9) = runSu(
                            listOf("-M", "/system/bin/sh"),
                            "\"/data/app/~~AbCdEf==/com.openphone.selftest-XyZ==/lib/arm64/libselftest.so\" -v\nexit\n"
                        )
                        probe(
                            "su-lib-path-exec",
                            c9 == 0 && o9.contains("MAGISK"),
                            "exit=$c9 out=" + o9.take(200)
                        )
                    } catch (e: Exception) {
                        probe("su-lib-path-exec", false, e.toString())
                    }
                } catch (e: Exception) {
                    probe("exception", false, e.javaClass.simpleName + ": " + e.message)
                }
                activity?.runOnUiThread {
                    AlertDialog.Builder(requireContext())
                        .setTitle(R.string.root_self_test)
                        .setMessage(results.joinToString("\n\n"))
                        .setPositiveButton(R.string.done, null)
                        .show()
                }
            }.start()
            true
        }
    }

    /**
     * Phase 2 (M2.3) manual test entry: "Test AOSP guest boot".
     * Runs the guest probe, then AOSP 10 guest init, on a background
     * thread and writes every phase + result to the existing debug
     * log. Manual only — it never runs at app start — and it never
     * touches the Phase 1 guest launch path.
     */
    private fun initAospGuestTest() {
        findPreference<Preference>("aosp_guest_boot_test")?.setOnPreferenceClickListener {
            DebugLog.log("GUESTENGINE", "op=testBoot result=STARTED source=settings")
            toast(R.string.aosp_guest_boot_test_started)
            Thread {
                val result = try {
                    RealGuestEngine(requireContext().applicationContext).bootInstance(0)
                } catch (e: Exception) {
                    DebugLog.log(
                        "GUESTENGINE",
                        "op=testBoot result=EXCEPTION " +
                            "error=${e.javaClass.simpleName}: ${e.message}"
                    )
                    GuestEngine.Result.Error(
                        GuestEngine.BootPhase.FAILED,
                        "exception: ${e.message}"
                    )
                }
                val msg = when (result) {
                    is GuestEngine.Result.Ok ->
                        getString(R.string.aosp_guest_boot_test_done, result.phase.name)
                    is GuestEngine.Result.Error ->
                        getString(R.string.aosp_guest_boot_test_failed, result.message)
                    GuestEngine.Result.NotImplemented ->
                        getString(R.string.aosp_guest_boot_test_unavailable)
                }
                DebugLog.log("GUESTENGINE", "op=testBoot result=DONE detail=$msg")
                activity?.runOnUiThread { toast(msg) }
            }.start()
            true
        }
    }

    private fun initDebugLog() {
        findPreference<Preference>("debug_log_export")?.setOnPreferenceClickListener {
            val text = DebugLog.readAll().takeLast(100_000)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, "OpenPhone debug log")
                putExtra(Intent.EXTRA_TEXT, text)
            }
            startActivity(Intent.createChooser(intent, getString(R.string.debug_log_export)))
            true
        }
        findPreference<Preference>("debug_log_clear")?.setOnPreferenceClickListener {
            DebugLog.clear()
            toast(R.string.debug_log_cleared)
            true
        }
    }

}
