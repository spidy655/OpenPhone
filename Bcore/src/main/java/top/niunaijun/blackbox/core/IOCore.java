package top.niunaijun.blackbox.core;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Environment;
import android.os.Process;
import android.text.TextUtils;

import java.io.File;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import top.niunaijun.blackbox.BlackBoxCore;

import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.TrieTree;


@SuppressLint("SdCardPath")
public class IOCore {
    public static final String TAG = "IOCore";

    private static final IOCore sIOCore = new IOCore();
    private static final TrieTree mTrieTree = new TrieTree();
    private static final TrieTree sBlackTree = new TrieTree();
    private final Map<String, String> mRedirectMap = new LinkedHashMap<>();

    private static final Map<String, Map<String, String>> sCachePackageRedirect = new HashMap<>();

    public static IOCore get() {
        return sIOCore;
    }

    
    /** Forget every rule (Java + native). Called at the start of each
     * enableRedirect so a re-bind in a live process picks up the new
     * root state instead of silently keeping the old "-fake" rules. */
    public void resetRedirects() {
        mRedirectMap.clear();
        mTrieTree.clear();
        sBlackTree.clear();
        try {
            NativeCore.clearIORules();
        } catch (Throwable ignored) {
        }
    }

    public void addRedirect(String origPath, String redirectPath) {
        if (TextUtils.isEmpty(origPath) || TextUtils.isEmpty(redirectPath))
            return;
        // No "already present" early return: a second bind must be able
        // to REPLACE a rule (root toggled on after the process started
        // root-off kept the "-fake" mapping and root never appeared).
        mTrieTree.add(origPath);
        mRedirectMap.put(origPath, redirectPath);
        File redirectFile = new File(redirectPath);
        if (!redirectFile.exists()) {
            FileUtils.mkdirs(redirectPath);
        }
        NativeCore.addIORule(origPath, redirectPath);
    }

    public void addBlackRedirect(String path) {
        if (TextUtils.isEmpty(path))
            return;
        sBlackTree.add(path);
    }

    /** Already-real host paths must never be re-translated (idempotent):
     * the broad guest rules (/data/app, /data/data, /data/user/0)
     * otherwise capture real host paths such as the native su helper
     * under /data/app/~~.../top.niunaijun.blackbox-... and mangle them. */
    static boolean isAlreadyRealPath(String path) {
        return path.contains("/blackbox/")
                || path.startsWith("/data/app/~~")
                || path.contains("/top.niunaijun.blackbox/")
                || path.contains("/top.niunaijun.blackbox-");
    }

    /**
     * Guest-presented native lib path -> real extracted lib.
     * MiXplorer runs its helper as
     * /data/app/~~<rand>/com.mixplorer.silver-<rand>/lib/arm64/libmixr.so
     * (host-style install path); that file does not exist in the guest
     * space — libs are extracted to <vroot>/data/app/<pkg>/lib/<file>
     * (priv-apps: <vroot>/system/priv-app/<pkg>/lib/<file>). The su
     * shell got exit 127 and every root file op silently failed.
     * General for any guest package; host package excluded.
     * Returns null when not such a path / no candidate exists.
     */
    static String resolveGuestLibPath(String path) {
        try {
            if (path == null || !path.startsWith("/data/app/")) return null;
            String[] seg = path.split("/");
            // ["", "data", "app", ("~~rand"|"<pkg>-rand"), ["<pkg>-rand"], "lib", ...]
            int i = 3;
            if (i < seg.length && seg[i].startsWith("~~")) i++;
            if (i >= seg.length) return null;
            String dir = seg[i++];
            int dash = dir.indexOf('-');
            String pkg = dash > 0 ? dir.substring(0, dash) : dir;
            if (pkg.isEmpty() || pkg.equals(BlackBoxCore.getHostPkg())) return null;
            if (i >= seg.length || !"lib".equals(seg[i])) return null;
            i++;
            if (i < seg.length && (seg[i].equals("arm64") || seg[i].equals("arm")
                    || seg[i].equals("x86_64") || seg[i].equals("x86"))) i++;
            if (i >= seg.length) return null;
            StringBuilder rest = new StringBuilder();
            for (; i < seg.length; i++) {
                if (rest.length() > 0) rest.append('/');
                rest.append(seg[i]);
            }
            File vroot = BEnvironment.getVirtualRoot();
            String[] candidates = {
                    new File(vroot, "data/app/" + pkg + "/lib/" + rest).getAbsolutePath(),
                    new File(vroot, "data/app/" + pkg + "/lib/arm64/" + rest).getAbsolutePath(),
                    new File(vroot, "system/priv-app/" + pkg + "/lib/" + rest).getAbsolutePath(),
                    new File(vroot, "system/priv-app/" + pkg + "/lib/arm64/" + rest).getAbsolutePath(),
            };
            for (String c : candidates) {
                if (new File(c).exists()) {
                    GuestRoot.logVerbose("ROOT", "lib-path resolve orig=" + path
                            + " resolved=" + c);
                    return c;
                }
            }
            // Apps with extractNativeLibs=false (MT Manager) keep libs
            // inside base.apk (lib/arm64-v8a/<file>); nothing was ever
            // extracted, so every candidate missed. Extract on demand
            // into the guest lib dir and resolve to that.
            String extracted = extractLibFromApk(vroot, pkg, rest.toString());
            if (extracted != null) {
                GuestRoot.logVerbose("ROOT", "lib-path resolve orig=" + path
                        + " resolved=" + extracted + " (extracted from base.apk)");
                return extracted;
            }
            GuestRoot.logVerbose("ROOT", "lib-path resolve FAILED orig=" + path
                    + " pkg=" + pkg + " candidates=" + java.util.Arrays.toString(candidates));
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String extractLibFromApk(File vroot, String pkg, String rest) {
        try {
            if (rest.contains("..")) return null;
            java.util.List<File> apkList = new java.util.ArrayList<>();
            apkList.add(new File(vroot, "data/app/" + pkg + "/base.apk"));
            apkList.add(new File(vroot, "system/priv-app/" + pkg + "/base.apk"));
            // Cloned-from-host apps (MT, MiXplorer) have no guest
            // base.apk copy: their sourceDir is the host install
            // path, and extraction missed every time (lib-path
            // resolve FAILED in phone log 2026-12-12).
            try {
                android.content.pm.ApplicationInfo ai = BlackBoxCore
                        .getBPackageManager().getApplicationInfo(pkg, 0,
                                BlackBoxCore.getUserId());
                if (ai != null && ai.sourceDir != null) {
                    apkList.add(new File(ai.sourceDir));
                }
            } catch (Throwable ignored) {
            }
            File[] apks = apkList.toArray(new File[0]);
            String[] entries = android.os.Process.is64Bit()
                    ? new String[]{"lib/arm64-v8a/" + rest, "lib/arm64/" + rest}
                    : new String[]{"lib/armeabi-v7a/" + rest, "lib/armeabi/" + rest};
            for (File apk : apks) {
                if (!apk.isFile()) continue;
                try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(apk)) {
                    for (String entryName : entries) {
                        java.util.zip.ZipEntry entry = zip.getEntry(entryName);
                        if (entry == null) continue;
                        File out = new File(vroot, "data/app/" + pkg + "/lib/" + rest);
                        File parent = out.getParentFile();
                        if (parent != null) parent.mkdirs();
                        File tmp = new File(out.getAbsolutePath() + ".tmp");
                        try (java.io.InputStream in = zip.getInputStream(entry);
                             java.io.OutputStream os = new java.io.FileOutputStream(tmp)) {
                            byte[] buf = new byte[65536];
                            int n;
                            while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
                        }
                        out.setWritable(true);
                        if (!tmp.renameTo(out)) {
                            tmp.delete();
                            return null;
                        }
                        out.setExecutable(true, false);
                        out.setReadable(true, false);
                        return out.getAbsolutePath();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** Extract lib/<abi>/*.so from the app's APK into
     * <vroot>/data/app/<pkg>/lib/ (only missing files), so the su
     * shell's native lib-path resolver finds root helpers. */
    static void ensureGuestLibsExtracted(String pkg, ApplicationInfo ai) {
        try {
            if (ai == null || ai.sourceDir == null) return;
            File apk = new File(ai.sourceDir);
            if (!apk.isFile()) return;
            File libDir = new File(BEnvironment.getVirtualRoot(),
                    "data/app/" + pkg + "/lib");
            int extracted = 0, present = 0;
            try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(apk)) {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en =
                        zip.entries();
                while (en.hasMoreElements()) {
                    java.util.zip.ZipEntry e = en.nextElement();
                    String name = e.getName();
                    if (e.isDirectory() || !name.startsWith("lib/")
                            || !name.endsWith(".so")) continue;
                    String[] seg = name.split("/");
                    if (seg.length != 3) continue;
                    // Only the ABI this process can actually dlopen.
                    // Both ABIs used to be written to the same flat
                    // file name, so zip entry order decided which one
                    // won and a 32-bit ELF could end up in a 64-bit
                    // process (MT Manager: System.loadLibrary failed
                    // before the first frame).
                    if (!seg[1].equals(preferredAbi())) continue;
                    File out = new File(libDir, seg[2]);
                    if (out.isFile() && out.length() == e.getSize()) {
                        present++;
                        continue;
                    }
                    libDir.mkdirs();
                    File tmp = new File(out.getAbsolutePath() + ".tmp");
                    try (java.io.InputStream in = zip.getInputStream(e);
                         java.io.OutputStream os =
                                 new java.io.FileOutputStream(tmp)) {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) > 0) os.write(buf, 0, n);
                    }
                    out.setWritable(true);
                    if (tmp.renameTo(out)) {
                        out.setExecutable(true, false);
                        out.setReadable(true, false);
                        extracted++;
                    } else {
                        tmp.delete();
                    }
                }
            }
            GuestRoot.logVerbose("ROOT", "guest libs pkg=" + pkg
                    + " extracted=" + extracted + " present=" + present
                    + " dir=" + libDir.getAbsolutePath());
        } catch (Throwable t) {
            GuestRoot.logEvent("ROOT", "guest libs extract FAILED pkg="
                    + pkg + " error=" + t);
        }
    }

    /** ABI this guest process can load. */
    private static String preferredAbi() {
        return android.os.Process.is64Bit() ? "arm64-v8a" : "armeabi-v7a";
    }

    public String redirectPath(String path) {
        if (TextUtils.isEmpty(path))
            return path;
        String lib = resolveGuestLibPath(path);
        if (lib != null) return lib;
        if (isAlreadyRealPath(path)) {
            return path;
        }
        String search = sBlackTree.search(path);
        if (!TextUtils.isEmpty(search))
            return search;

        String key = mTrieTree.search(path);
        if (!TextUtils.isEmpty(key)
                && (path.length() == key.length() || path.charAt(key.length()) == '/')) {
            // Prefix-only replacement (String.replace hit every
            // occurrence and corrupted paths containing the target
            // substring later on).
            path = Objects.requireNonNull(mRedirectMap.get(key)) + path.substring(key.length());
        }

        return path;
    }

    public File redirectPath(File path) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr));
    }

    public String redirectPath(String path, Map<String, String> rule) {
        if (TextUtils.isEmpty(path))
            return path;

        
        if (isAlreadyRealPath(path))
            return path;
        String key = mTrieTree.search(path);
        if (!TextUtils.isEmpty(key) && rule.get(key) != null
                && (path.length() == key.length() || path.charAt(key.length()) == '/'))
            path = rule.get(key) + path.substring(key.length());

        return path;
    }

    public File redirectPath(File path, Map<String, String> rule) {
        if (path == null)
            return null;
        String pathStr = path.getAbsolutePath();
        return new File(redirectPath(pathStr, rule));
    }

    

    public void enableRedirect(Context context) {
        Map<String, String> rule = new LinkedHashMap<>();
        Set<String> blackRule = new HashSet<>();
        String packageName = context.getPackageName();

        // A re-bind (or a root toggle) must start from a clean rule set.
        resetRedirects();

        ApplicationInfo packageInfo;
        try {
            packageInfo = BlackBoxCore.getBPackageManager().getApplicationInfo(packageName, PackageManager.GET_META_DATA, BlackBoxCore.getUserId());
        } catch (Throwable t) {
            // Never leave the process without env/root state just
            // because the virtual PM lookup failed: fall back to the
            // context's own ApplicationInfo and log it.
            GuestRoot.logEvent("ROOT", "getApplicationInfo FAILED pkg=" + packageName + " err=" + t);
            packageInfo = context.getApplicationInfo();
        }

        try {
            int systemUserId = BlackBoxCore.getHostUserId();
            rule.put(String.format("/data/data/%s/lib", packageName), packageInfo.nativeLibraryDir);
            rule.put(String.format("/data/user/%d/%s/lib", systemUserId, packageName), packageInfo.nativeLibraryDir);

            rule.put(String.format("/data/data/%s", packageName), packageInfo.dataDir);
            rule.put(String.format("/data/user/%d/%s", systemUserId, packageName), packageInfo.dataDir);

            
            File profilesRoot = new File(BEnvironment.getVirtualRoot(), "profiles");
            FileUtils.mkdirs(profilesRoot.getAbsolutePath());
            
            rule.put("/data/misc/profiles", profilesRoot.getAbsolutePath());

            File profilesCurDir = new File(profilesRoot, String.format("cur/%d/%s", BlackBoxCore.getUserId(), packageName));
            File profilesRefDir = new File(profilesRoot, String.format("ref/%d/%s", BlackBoxCore.getUserId(), packageName));
            FileUtils.mkdirs(profilesCurDir.getAbsolutePath());
            FileUtils.mkdirs(profilesRefDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/cur/%d/%s", BlackBoxCore.getUserId(), packageName), profilesCurDir.getAbsolutePath());
            rule.put(String.format("/data/misc/profiles/ref/%d/%s", BlackBoxCore.getUserId(), packageName), profilesRefDir.getAbsolutePath());

            if (BlackBoxCore.getContext().getExternalCacheDir() != null && context.getExternalCacheDir() != null) {
                File external = BEnvironment.getExternalUserDir(BlackBoxCore.getUserId());

                
                rule.put("/sdcard", external.getAbsolutePath());
                rule.put(String.format("/storage/emulated/%d", systemUserId), external.getAbsolutePath());

                blackRule.add("/sdcard/Pictures");
                blackRule.add(String.format("/storage/emulated/%d/Pictures", systemUserId));
            }
            // Per-app guest root (OpenPhone): default OFF.
            // OFF = root completely absent for this app: every su/Magisk
            // path is hidden, whatever the old global hide-root setting
            // said. ON = virtual root inside the guest space only (see
            // GuestRoot): su is visible and executable, and the virtual
            // /data tree (other guest apps, /data/app, /data/adb) opens up.
            int guestUserId = BlackBoxCore.getUserId();
            boolean rootOn = GuestRoot.isEnabled(guestUserId, packageName);
            // Always export root state + log path so native hooks and
            // the su helper can log [ROOT] lines for every guest process,
            // on or off. ExecHook only installs when ROOT=1 (see
            // ExecHook.cpp): root-off apps get no exec hook at all.
            try {
                android.system.Os.setenv("OPENPHONE_GUEST_ROOT", rootOn ? "1" : "0", true);
                android.system.Os.setenv("OPENPHONE_GUEST_PKG", packageName, true);
                android.system.Os.setenv("OPENPHONE_HOST_PKG", BlackBoxCore.getHostPkg(), true);
                android.system.Os.setenv("OPENPHONE_NATIVE_FS_HOOKS",
                        GuestRoot.nativeFsHooks() ? "1" : "0", true);
                android.system.Os.setenv("OPENPHONE_GUEST_USER", String.valueOf(guestUserId), true);
                android.system.Os.setenv("OPENPHONE_VROOT",
                        BEnvironment.getVirtualRoot().getAbsolutePath(), true);
                android.system.Os.setenv("OPENPHONE_SU_PATH",
                        new File(GuestRoot.rootBinDir(), "su").getAbsolutePath(), true);
                android.system.Os.setenv("OPENPHONE_VERBOSE",
                        GuestRoot.isVerbose() ? "1" : "0", true);
                android.system.Os.setenv("OPENPHONE_DEBUG_LOG",
                        new File(BlackBoxCore.getContext().getFilesDir(),
                                "openphone-debug.log").getAbsolutePath(), true);
            } catch (Exception e) {
                e.printStackTrace();
            }
            // Native libs must be extracted for EVERY guest app, not
            // only root-enabled ones: cloned apps (FLAG_SYSTEM) never
            // got a lib copy and System.loadLibrary() failed before
            // the first frame (MT Manager).
            ensureGuestLibsExtracted(packageName, packageInfo);
            if (rootOn) {
                guestRoot(rule, guestUserId, packageName);
            } else {
                hideRoot(rule);
                GuestRoot.logEvent("SU_DENY",
                        "package=" + packageName + " user=" + guestUserId + " root=off su=hidden");
            }
            // Comprehensive [ROOT] process-start line: toggle state,
            // PATH the guest process actually sees, su binary presence.
            try {
                File nativeSu = GuestRoot.nativeSuFile();
                GuestRoot.logEvent("ROOT", "process-start package=" + packageName
                        + " user=" + guestUserId + " root=" + (rootOn ? "on" : "off")
                        + " pid=" + Process.myPid()
                        + " path=" + android.system.Os.getenv("PATH")
                        + " nativeSu=" + (nativeSu == null ? "MISSING"
                                : nativeSu.getAbsolutePath()
                                        + " exists=" + nativeSu.exists()
                                        + " executable=" + nativeSu.canExecute())
                        + " rootbinSu=" + new File(GuestRoot.rootBinDir(), "su").exists()
                        + " verbose=" + GuestRoot.isVerbose()
                        + " nativeFsHooks=" + GuestRoot.nativeFsHooks()
                        + " javaPathPatched=" + javaPathPatched
                        + " rules=" + rule.size());
                GuestRoot.logVerbose("ROOT", "guest identity pkg=" + packageName
                        + " nativeLibraryDir=" + packageInfo.nativeLibraryDir
                        + " sourceDir=" + packageInfo.sourceDir
                        + " dataDir=" + packageInfo.dataDir);
            } catch (Exception ignored) {
            }
            proc(rule);
            guestIdentity(rule, packageName);
        } catch (Throwable e) {
            // Previously this only went to logcat, so the exported debug
            // log showed NO [ROOT] process-start line at all and the
            // failure was invisible.
            e.printStackTrace();
            GuestRoot.logEvent("ROOT", "enableRedirect FAILED pkg=" + packageName + " err=" + e);
        }
        for (String key : rule.keySet()) {
            get().addRedirect(key, rule.get(key));
        }
        for (String s : blackRule) {
            get().addBlackRedirect(s);
        }
        NativeCore.enableIO();
    }

    /**
     * Root OFF for this app: redirect every known su/Magisk location to a
     * non-existent "-fake" sibling so existence checks, listings and exec
     * all fail exactly like on a normal unrooted phone. No su is added to
     * PATH and no root property is faked.
     */
    private void hideRoot(Map<String, String> rule) {
        for (String path : GuestRoot.SU_PATHS) {
            rule.put(path, path + "-fake");
        }
        for (String path : GuestRoot.ROOT_ARTIFACT_PATHS) {
            rule.put(path, path + "-fake");
        }
    }

    /**
     * Root ON for this app: virtual root inside the guest space only.
     * su paths resolve to the OpenPhone native virtual su, rootbin goes
     * first on PATH so Runtime.exec("su") finds it, and the virtual /data
     * tree opens up (other guest apps' data, installed guest APKs in
     * /data/app, virtual /data/adb). Nothing here points at host paths
     * outside the virtual root.
     */
    private void guestRoot(Map<String, String> rule, int guestUserId, String packageName) {
        File rootBin = GuestRoot.ensureSu();
        String su = GuestRoot.suFile().getAbsolutePath();
        for (String path : GuestRoot.SU_PATHS) {
            rule.put(path, su);
        }
        File vroot = BEnvironment.getVirtualRoot();
        File adb = new File(vroot, "data/adb");
        FileUtils.mkdirs(adb);
        // Broad virtual-/data rules. They are inserted after the per-app
        // rules above, and the Java redirect trie now prefers the longest
        // prefix, so /data/data/<own pkg> still resolves to the app's own
        // data dir exactly as before.
        rule.put("/data/data", BEnvironment.getUserDir(guestUserId).getAbsolutePath());
        rule.put("/data/user/0", BEnvironment.getUserDir(guestUserId).getAbsolutePath());
        rule.put("/data/user_de/0",
                new File(vroot, "data/user_de/" + guestUserId).getAbsolutePath());
        rule.put("/data/app", BEnvironment.getAppRootDir().getAbsolutePath());
        rule.put("/data/adb", adb.getAbsolutePath());
        try {
            String path = android.system.Os.getenv("PATH");
            android.system.Os.setenv("PATH",
                    rootBin.getAbsolutePath() + (path == null ? "" : ":" + path), true);
            patchJavaPath(rootBin.getAbsolutePath());
            android.system.Os.setenv("OPENPHONE_GUEST_USER", String.valueOf(guestUserId), true);
            android.system.Os.setenv("OPENPHONE_VROOT", vroot.getAbsolutePath(), true);
            android.system.Os.setenv("OPENPHONE_GUEST_PKG", packageName, true);
            android.system.Os.setenv("OPENPHONE_DEBUG_LOG",
                    new File(BlackBoxCore.getContext().getFilesDir(),
                            "openphone-debug.log").getAbsolutePath(), true);
        } catch (Exception e) {
            e.printStackTrace();
        }
        GuestRoot.logEvent("SU_GRANT",
                "package=" + packageName + " user=" + guestUserId
                        + " root=on su=" + su + " scope=guest-space-only");
    }

    /**
     * java.lang.ProcessEnvironment caches the C environment once, in its
     * static initialiser, so Os.setenv("PATH") is invisible to
     * Runtime.exec()/ProcessBuilder and a bare `su` was never found in
     * <vroot>/rootbin. Patch the Java-visible map as well.
     */
    private static volatile boolean javaPathPatched = false;

    private static void patchJavaPath(String rootBin) {
        try {
            Class<?> pe = Class.forName("java.lang.ProcessEnvironment");
            for (String fieldName : new String[]{"theEnvironment", "theCaseInsensitiveEnvironment"}) {
                try {
                    java.lang.reflect.Field f = pe.getDeclaredField(fieldName);
                    f.setAccessible(true);
                    Object value = f.get(null);
                    if (!(value instanceof Map)) continue;
                    @SuppressWarnings("unchecked")
                    Map<String, String> env = (Map<String, String>) value;
                    String cur = env.get("PATH");
                    if (cur == null) {
                        cur = android.system.Os.getenv("PATH");
                    }
                    env.put("PATH", rootBin + (cur == null ? "" : ":" + cur));
                    javaPathPatched = true;
                } catch (Throwable ignored) {
                }
            }
        } catch (Throwable t) {
            GuestRoot.logEvent("ROOT", "java PATH patch FAILED err=" + t);
        }
    }

    /**
     * Consistent guest identity in /proc for apps whose native
     * anti-virtualisation check aborts on sight of the host (MT
     * Manager: [GUEST_EXIT] via=abort ~2s after launch, root off,
     * no Java crash; cmdline already shows the guest process name).
     * /proc/self/maps and /proc/self/status are the remaining places
     * naming the host package / stub process. Serve sanitised copies
     * (same addresses/permissions, host paths rewritten to the
     * guest's own) for MT only, so other apps keep the real files.
     * If MT still aborts, [GUEST_EXIT] callerLib names the checker.
     */
    private void guestIdentity(Map<String, String> rule, String packageName) {
        // MT Manager only: redirecting /proc/self/{maps,status} for every
        // guest app is not needed and ART reads those files during
        // start-up, so a stale or partial snapshot can break binding.
        if (!"bin.mt.plus".equals(packageName)) return;
        try {
            int pid = Process.myPid();
            File dir = BEnvironment.getProcDir(pid);
            String hostPkg = BlackBoxCore.getHostPkg();
            File maps = new File(dir, "maps");
            StringBuilder out = new StringBuilder();
            try (java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.FileReader("/proc/self/maps"))) {
                String line;
                while ((line = br.readLine()) != null) {
                    out.append(line.replace(hostPkg, packageName)
                            .replace("/blackbox/", "/data/")).append('\n');
                }
            }
            FileUtils.writeToFile(out.toString().getBytes("UTF-8"), maps);
            File status = new File(dir, "status");
            StringBuilder st = new StringBuilder();
            try (java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.FileReader("/proc/self/status"))) {
                String line;
                while ((line = br.readLine()) != null) {
                    if (line.startsWith("Name:")) {
                        line = "Name:\t" + packageName;
                    }
                    st.append(line.replace(hostPkg, packageName)).append('\n');
                }
            }
            FileUtils.writeToFile(st.toString().getBytes("UTF-8"), status);
            rule.put("/proc/self/maps", maps.getAbsolutePath());
            rule.put("/proc/" + pid + "/maps", maps.getAbsolutePath());
            rule.put("/proc/self/status", status.getAbsolutePath());
            rule.put("/proc/" + pid + "/status", status.getAbsolutePath());
            GuestRoot.logEvent("GUEST_IDENTITY",
                    "pkg=" + packageName + " maps/status sanitised");
        } catch (Exception e) {
            GuestRoot.logEvent("GUEST_IDENTITY",
                    "pkg=" + packageName + " FAILED " + e);
        }
    }

    private void proc(Map<String, String> rule) {
        int appPid = BlackBoxCore.getAppPid();
        int pid = Process.myPid();
        String selfProc = "/proc/self/";
        String proc = "/proc/" + pid + "/";

        String cmdline = new File(BEnvironment.getProcDir(appPid), "cmdline").getAbsolutePath();
        rule.put(proc + "cmdline", cmdline);
        rule.put(selfProc + "cmdline", cmdline);
    }
}
