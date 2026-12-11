package top.niunaijun.blackboxa.view.setting

import android.os.Bundle
import androidx.preference.Preference
import androidx.preference.SwitchPreferenceCompat
import androidx.appcompat.app.AlertDialog
import androidx.preference.PreferenceFragmentCompat
import top.niunaijun.blackbox.BlackBoxCore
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
