package top.niunaijun.blackbox.core;

import android.system.Os;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.FileWriter;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.FileUtils;

/**
 * OpenPhone per-app guest root.
 *
 * "Root" here is VIRTUAL root inside the OpenPhone guest space only. It
 * never roots the host phone and never touches the host filesystem outside
 * OpenPhone's own virtual root (blackbox/): a root-enabled guest app can
 * see and modify the virtual /data (other guest apps' data as installed in
 * the virtual space, virtual /data/app, virtual /data/adb) through the IO
 * redirect layer and through a virtual {@code su} shell script.
 *
 * Per-app, default OFF. When OFF for an app, root is completely absent for
 * that app: every known su/Magisk path is redirected to a non-existent
 * fake path (see IOCore.hideRoot), no su is put on PATH, and su exec fails
 * like on a normal unrooted phone.
 *
 * Config lives in <virtualRoot>/system/guest-root.conf, one line per app:
 *   <userId>:<packageName>=1
 * The file is read fresh on every guest process start (IOCore.enableRedirect)
 * so toggling takes effect after restarting the guest app, with no
 * multi-process SharedPreferences cache to go stale.
 */
public class GuestRoot {
    private static final String TAG = "GuestRoot";

    /** su locations guest apps probe for; single source of truth. */
    public static final String[] SU_PATHS = {
            "/system/xbin/su",
            "/system/bin/su",
            "/sbin/su",
            "/su/bin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
    };

    /** Extra root artefacts hidden when root is OFF for an app. */
    public static final String[] ROOT_ARTIFACT_PATHS = {
            "/system/app/Superuser.apk",
            "/system/priv-app/Superuser.apk",
            "/system/bin/magisk",
            "/system/xbin/magisk",
            "/sbin/magisk",
            "/data/adb/magisk",
            "/data/adb/modules",
            "/data/adb/post-fs-data.d",
            "/data/adb/service.d",
            "/sbin/.magisk",
            "/cache/.disable_magisk",
            "/dev/.magisk_unblock",
            "/system/etc/init/magisk.rc",
            "/system/addon.d/99-magisk.sh",
    };

    private GuestRoot() {
    }

    private static File configFile() {
        return new File(BEnvironment.getSystemDir(), "guest-root.conf");
    }

    private static synchronized Map<String, Boolean> readConfig() {
        Map<String, Boolean> map = new LinkedHashMap<>();
        File f = configFile();
        if (!f.exists()) {
            return map;
        }
        try (BufferedReader reader = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                int eq = line.lastIndexOf('=');
                if (eq > 0) {
                    map.put(line.substring(0, eq), "1".equals(line.substring(eq + 1).trim()));
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "read guest-root.conf failed: " + e.getMessage());
        }
        return map;
    }

    public static boolean isEnabled(int userId, String packageName) {
        if (packageName == null) {
            return false;
        }
        Boolean v = readConfig().get(userId + ":" + packageName);
        return v != null && v;
    }

    public static synchronized void setEnabled(int userId, String packageName, boolean enabled) {
        Map<String, Boolean> map = readConfig();
        String key = userId + ":" + packageName;
        if (enabled) {
            map.put(key, true);
        } else {
            map.remove(key);
        }
        try {
            FileUtils.mkdirs(BEnvironment.getSystemDir());
            try (FileWriter writer = new FileWriter(configFile(), false)) {
                writer.write("# OpenPhone per-app guest root. Lines: <userId>:<package>=1\n");
                for (Map.Entry<String, Boolean> e : map.entrySet()) {
                    if (Boolean.TRUE.equals(e.getValue())) {
                        writer.write(e.getKey() + "=1\n");
                    }
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "write guest-root.conf failed: " + e.getMessage());
        }
        logEvent("GUEST_ROOT", "package=" + packageName + " user=" + userId + " enabled=" + enabled);
    }

    /**
     * Libc file hooks (open/stat/access/readlink) in guest processes.
     *
     * DEFAULT OFF. With them on, guest apps stopped binding at all on
     * the 2026-12-12 phone test (every process died right after
     * enableRedirect), so they are opt-in: write "1" into
     * <virtualRoot>/system/native-fs-hooks.conf to enable them for
     * native root-probe consistency testing.
     */
    public static boolean nativeFsHooks() {
        try {
            File f = new File(BEnvironment.getSystemDir(), "native-fs-hooks.conf");
            if (f.exists()) {
                try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                    String line = r.readLine();
                    if (line != null && "1".equals(line.trim())) return true;
                }
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    /** Directory holding the virtual su, put first on PATH for root apps. */
    public static File rootBinDir() {
        return new File(BEnvironment.getVirtualRoot(), "rootbin");
    }

    /**
     * The native su helper shipped in the APK as libopenphonesu.so and
     * extracted to nativeLibraryDir — the one place an app may exec its
     * own binaries from on modern Android. Null when not present.
     */
    public static File nativeSuFile() {
        try {
            String dir = BlackBoxCore.getContext().getApplicationInfo().nativeLibraryDir;
            if (dir != null) {
                File f = new File(dir, "libopenphonesu.so");
                if (f.exists()) {
                    return f;
                }
            }
        } catch (Exception e) {
            logEvent("ROOT", "nativeSuFile FAILED err=" + e);
        }
        // Used to return null silently; the caller then wrote a shell
        // script into app data, which SELinux/W^X never lets an
        // untrusted app exec on Android 15+ — root looked "enabled"
        // but nothing worked.
        logEvent("ROOT", "FATAL native su MISSING (libopenphonesu.so not in nativeLibraryDir)"
                + " - per-app root cannot work");
        return null;
    }

    /**
     * Path guest su paths resolve to: rootbin/su inside the virtual
     * root (a symlink to the native helper, created by ensureSu).
     * Resolving straight to the native helper under /data/app/~~...
     * made the exec/path translation re-process an already-real host
     * path and mangle it; a /blackbox/ path is idempotent everywhere.
     */
    public static File suFile() {
        ensureSu();
        return new File(rootBinDir(), "su");
    }

    /**
     * Makes the virtual su reachable: rootbin/su and rootbin/busybox
     * symlinks to the native helper (so PATH lookup and /system/xbin/su
     * redirects land on an exec-able binary), falling back to the old
     * shell script only when the native helper is missing. The su runs
     * as the host app uid — like every guest process — which is exactly
     * why it can reach the whole virtual space and nothing outside
     * OpenPhone's virtual root for translated prefixes.
     */
    public static File ensureSu() {
        File dir = rootBinDir();
        FileUtils.mkdirs(dir);
        File nativeSu = nativeSuFile();
        if (nativeSu != null) {
            linkSu(new File(dir, "su"), nativeSu);
            linkSu(new File(dir, "busybox"), nativeSu);
            return dir;
        }
        logEvent("ROOT", "ensureSu falling back to a shell script; it cannot be exec'd"
                + " from app data on modern Android, expect root to fail");
        File su = new File(dir, "su");
        String vroot = BEnvironment.getVirtualRoot().getAbsolutePath();
        String script = suScript(vroot);
        try {
            String existing = su.exists() ? FileUtils.readToString(su.getAbsolutePath()) : null;
            if (!script.equals(existing)) {
                FileUtils.writeToFile(script.getBytes("UTF-8"), su);
            }
            //noinspection ResultOfMethodCallIgnored
            su.setExecutable(true, false);
            //noinspection ResultOfMethodCallIgnored
            su.setReadable(true, false);
        } catch (Exception e) {
            Log.w(TAG, "ensureSu failed: " + e.getMessage());
        }
        return dir;
    }

    private static void linkSu(File link, File target) {
        try {
            String current = null;
            try {
                current = Os.readlink(link.getAbsolutePath());
            } catch (Exception ignored) {
            }
            if (target.getAbsolutePath().equals(current)) {
                return;
            }
            //noinspection ResultOfMethodCallIgnored
            link.delete();
            Os.symlink(target.getAbsolutePath(), link.getAbsolutePath());
        } catch (Exception e) {
            Log.w(TAG, "linkSu " + link + " failed: " + e.getMessage());
        }
    }

    private static String suScript(String vroot) {
        return "#!/system/bin/sh\n"
                + "# OpenPhone virtual su. Root inside the OpenPhone guest space only;\n"
                + "# this does not root the phone and cannot reach host files outside\n"
                + "# OpenPhone's virtual root for the translated prefixes below.\n"
                + "VROOT='" + vroot + "'\n"
                + "U=\"${OPENPHONE_GUEST_USER:-0}\"\n"
                + "USERDIR=\"$VROOT/data/user/$U\"\n"
                + "export PATH=\"$VROOT/rootbin:$PATH\"\n"
                + "translate() {\n"
                + "  printf '%s' \"$1\" | sed \\\n"
                + "    -e \"s|/data/user/0/|$USERDIR/|g\" \\\n"
                + "    -e \"s|/data/user_de/0/|$VROOT/data/user_de/$U/|g\" \\\n"
                + "    -e \"s|/data/data/|$USERDIR/|g\" \\\n"
                + "    -e \"s|/data/app/|$VROOT/data/app/|g\" \\\n"
                + "    -e \"s|/data/adb|$VROOT/data/adb|g\" \\\n"
                + "    -e \"s|/data/misc/profiles|$VROOT/profiles|g\" \\\n"
                + "    -e \"s|/system/xbin/su|$VROOT/rootbin/su|g\" \\\n"
                + "    -e \"s|/system/bin/su|$VROOT/rootbin/su|g\" \\\n"
                + "    -e \"s|/sbin/su|$VROOT/rootbin/su|g\"\n"
                + "}\n"
                + "run_cmd() {\n"
                + "  case \"$1\" in\n"
                + "    id|\"id \"*)\n"
                + "      echo \"uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0\" ;;\n"
                + "    whoami) echo \"root\" ;;\n"
                + "    exit|\"exit \"*) exit 0 ;;\n"
                + "    \"\") ;;\n"
                + "    *) eval \"$(translate \"$1\")\" ;;\n"
                + "  esac\n"
                + "}\n"
                + "# Drop a leading user name (su root / su shell ...).\n"
                + "case \"$1\" in root|shell|system) shift ;; esac\n"
                + "if [ \"$1\" = \"-c\" ]; then\n"
                + "  shift\n"
                + "  run_cmd \"$*\"\n"
                + "  exit $?\n"
                + "fi\n"
                + "case \"$1\" in\n"
                + "  -v|--version) echo \"OpenPhone virtual su 1.0\"; exit 0 ;;\n"
                + "  -h|--help) echo \"usage: su [-c command]\"; exit 0 ;;\n"
                + "esac\n"
                + "if [ $# -gt 0 ]; then\n"
                + "  run_cmd \"$*\"\n"
                + "  exit $?\n"
                + "fi\n"
                + "while IFS= read -r line; do\n"
                + "  run_cmd \"$line\"\n"
                + "done\n"
                + "exit 0\n";
    }

    /**
     * Appends to the same local debug log the app UI exports
     * (filesDir/openphone-debug.log), so root grants/denials from guest
     * processes show up in the user's exported log. Best-effort only.
     */
    /* Verbose diagnostic logging (user request 2026-12-12: raise log
     * level so root/MT/GMS problems actually show). Default ON; toggle
     * in Settings -> Verbose diagnostic log. Stored in
     * <virtualRoot>/system/verbose-log.conf ("0" = off, absent = on). */
    private static Boolean sVerboseCache = null;

    public static boolean isVerbose() {
        if (sVerboseCache != null) return sVerboseCache;
        boolean v = true;
        try {
            File f = new File(BEnvironment.getSystemDir(), "verbose-log.conf");
            if (f.exists()) {
                try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                    String line = r.readLine();
                    if (line != null && "0".equals(line.trim())) v = false;
                }
            }
        } catch (Throwable ignored) {
        }
        sVerboseCache = v;
        return v;
    }

    public static void setVerbose(boolean on) {
        sVerboseCache = on;
        try {
            FileUtils.mkdirs(BEnvironment.getSystemDir());
            try (FileWriter w = new FileWriter(
                    new File(BEnvironment.getSystemDir(), "verbose-log.conf"), false)) {
                w.write(on ? "1\n" : "0\n");
            }
        } catch (Throwable ignored) {
        }
        logEvent("VERBOSE", "diagnostic log " + (on ? "ON" : "OFF"));
    }

    /** Verbose-only log line; guarded so logging never crashes guest. */
    public static void logVerbose(String event, String details) {
        try {
            if (isVerbose()) logEvent(event, details);
        } catch (Throwable ignored) {
        }
    }

    public static void logEvent(String event, String details) {
        try {
            Log.i(TAG, "[" + event + "] " + details);
        } catch (Throwable ignored) {
        }
        try {
            File logFile = new File(BlackBoxCore.getContext().getFilesDir(), "openphone-debug.log");
            String ts = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US).format(new Date());
            try (FileWriter writer = new FileWriter(logFile, true)) {
                writer.write(ts + " [" + event + "] " + details + "\n");
            }
        } catch (Exception ignored) {
            // Debug log is best-effort; never break guest launch for it.
        }
    }
}
