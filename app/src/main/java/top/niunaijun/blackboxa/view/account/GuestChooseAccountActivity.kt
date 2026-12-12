package top.niunaijun.blackboxa.view.account

import android.accounts.AccountManager
import android.accounts.AuthenticatorDescription
import android.accounts.IAccountManagerResponse
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import top.niunaijun.blackbox.BlackBoxCore
import top.niunaijun.blackbox.core.GuestRoot
import top.niunaijun.blackbox.core.system.accounts.IBAccountManagerService
import top.niunaijun.blackbox.fake.frameworks.BAccountManager

/**
 * Guest-side replacement for the framework's
 * android.accounts.ChooseTypeAndAccountActivity.
 *
 * That activity does not exist inside the guest space, so the intent
 * used to fall through to the HOST ActivityManager and the host picker
 * ran against the host AccountManager: "add account" inside the guest
 * silently did nothing. This activity runs in the host process but
 * drives the VIRTUAL account service for the guest user, so the
 * authenticator that answers is the guest's own GMS.
 */
class GuestChooseAccountActivity : Activity() {

    private var userId = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        userId = intent?.getIntExtra("_B_|_UserId", 0) ?: 0
        GuestRoot.logEvent("GMS_ACCOUNT", "guest picker opened user=$userId")

        val service: IBAccountManagerService? = try {
            BAccountManager.get().getService()
        } catch (t: Throwable) {
            GuestRoot.logEvent("GMS_ACCOUNT", "guest picker service FAILED $t")
            null
        }
        if (service == null) {
            fail("account service unavailable")
            return
        }

        val types: Array<AuthenticatorDescription> = try {
            service.getAuthenticatorTypes(userId) ?: emptyArray()
        } catch (t: Throwable) {
            GuestRoot.logEvent("GMS_ACCOUNT", "guest picker types FAILED $t")
            emptyArray()
        }

        // AccountManager.EXTRA_ALLOWABLE_ACCOUNT_TYPES_STRING_ARRAY is a
        // hidden constant, so the literal value is used here.
        val allowed = intent?.getStringArrayExtra("allowableAccountTypes")
        val visible = if (allowed == null || allowed.isEmpty()) {
            types.toList()
        } else {
            types.filter { allowed.contains(it.type) }
        }

        if (visible.isEmpty()) {
            fail("no account types available in the guest")
            return
        }
        if (visible.size == 1) {
            startAddAccount(service, visible[0].type)
            return
        }

        val labels = visible.map { it.type }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Add account")
            .setItems(labels) { _, which -> startAddAccount(service, labels[which]) }
            .setOnCancelListener { finish() }
            .show()
    }

    private fun startAddAccount(service: IBAccountManagerService, accountType: String) {
        GuestRoot.logEvent("GMS_ACCOUNT", "guest picker addAccount type=$accountType user=$userId")
        val response = object : IAccountManagerResponse.Stub() {
            override fun onResult(result: Bundle?) {
                runOnUiThread { handleResult(result) }
            }

            override fun onError(errorCode: Int, errorMessage: String?) {
                GuestRoot.logEvent(
                    "GMS_ACCOUNT",
                    "guest picker addAccount ERROR code=$errorCode msg=$errorMessage"
                )
                runOnUiThread { fail(errorMessage ?: "add account failed") }
            }
        }
        try {
            service.addAccount(response, accountType, null, null, true, null, userId)
        } catch (t: Throwable) {
            GuestRoot.logEvent("GMS_ACCOUNT", "guest picker addAccount FAILED $t")
            fail("add account failed")
        }
    }

    private fun handleResult(result: Bundle?) {
        val intent = result?.getParcelable<Intent>(AccountManager.KEY_INTENT)
        if (intent != null) {
            GuestRoot.logEvent("GMS_ACCOUNT", "guest picker launching sign-in activity")
            try {
                BlackBoxCore.get().startActivity(intent, userId)
            } catch (t: Throwable) {
                GuestRoot.logEvent("GMS_ACCOUNT", "guest picker sign-in launch FAILED $t")
                fail("could not start sign-in")
                return
            }
            finish()
            return
        }
        val name = result?.getString(AccountManager.KEY_ACCOUNT_NAME)
        Toast.makeText(this, if (name != null) "Account added" else "No account added", Toast.LENGTH_SHORT)
            .show()
        finish()
    }

    private fun fail(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        finish()
    }
}
