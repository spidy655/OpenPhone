package top.niunaijun.blackbox.core.system.pm.installer;


import java.io.File;
import java.io.IOException;

import top.niunaijun.blackbox.core.env.BEnvironment;
import top.niunaijun.blackbox.core.system.pm.BPackageSettings;
import top.niunaijun.blackbox.entity.pm.InstallOption;
import top.niunaijun.blackbox.utils.FileUtils;
import top.niunaijun.blackbox.utils.NativeUtils;


public class CopyExecutor implements Executor {

    /** Real cause of the last copy failure, for install error reporting. */
    public static volatile String lastError;

    /**
     * Copy over a previous install. The installed base.apk is marked
     * read-only after install, so a plain copy on re-import/reinstall
     * failed with Permission denied and the whole install reported the
     * generic "install apk error" (NikGapps re-import: 4 previously
     * installed packages all failed). Make the destination writable and
     * remove it first so replace/upgrade in place works.
     */
    private static void replaceCopy(File origFile, File newFile) throws IOException {
        FileUtils.mkdirs(newFile.getParentFile());
        if (newFile.exists()) {
            newFile.setWritable(true);
            if (!newFile.delete()) {
                throw new IOException("cannot replace existing " + newFile.getAbsolutePath());
            }
        }
        FileUtils.copyFile(origFile, newFile);
        newFile.setReadOnly();
    }

    @Override
    public int exec(BPackageSettings ps, InstallOption option, int userId) {
        try {
            // FLAG_SYSTEM (clone-from-host, e.g. MT Manager) used to
            // fall through both branches and got NO native lib copy at
            // all, so the guest had no loadable .so and the app died
            // with UnsatisfiedLinkError before its first frame.
            if (option.isFlag(InstallOption.FLAG_VIRTUAL_SYSTEM)) {
                NativeUtils.copyNativeLib(new File(ps.pkg.baseCodePath), BEnvironment.getPrivAppLibDir(ps.pkg.packageName));
            } else {
                NativeUtils.copyNativeLib(new File(ps.pkg.baseCodePath), BEnvironment.getAppLibDir(ps.pkg.packageName));
            }
        } catch (Exception e) {
            e.printStackTrace();
            lastError = "copyNativeLib " + ps.pkg.packageName + ": " + e;
            return -1;
        }
        if (option.isFlag(InstallOption.FLAG_VIRTUAL_SYSTEM)) {
            // System app inside the virtual space: APK lives in the
            // virtual priv-app area, outside guest data, so clear-data
            // and uninstalling guest user apps never touch it.
            File origFile = new File(ps.pkg.baseCodePath);
            File newFile = BEnvironment.getPrivAppBaseApk(ps.pkg.packageName);
            try {
                replaceCopy(origFile, newFile);
                ps.pkg.baseCodePath = newFile.getAbsolutePath();
            } catch (IOException e) {
                e.printStackTrace();
                lastError = "copy priv-app apk " + ps.pkg.packageName
                        + " -> " + newFile.getAbsolutePath() + ": " + e;
                return -1;
            }
        } else if (option.isFlag(InstallOption.FLAG_STORAGE)) {
            
            File origFile = new File(ps.pkg.baseCodePath);
            File newFile = BEnvironment.getBaseApkDir(ps.pkg.packageName);
            try {
                if (option.isFlag(InstallOption.FLAG_URI_FILE)) {
                    if (newFile.exists()) {
                        newFile.setWritable(true);
                        newFile.delete();
                    }
                    boolean b = FileUtils.renameTo(origFile, newFile);
                    if (!b) {
                        replaceCopy(origFile, newFile);
                    } else {
                        newFile.setReadOnly();
                    }
                } else {
                    replaceCopy(origFile, newFile);
                }
                
                ps.pkg.baseCodePath = newFile.getAbsolutePath();
            } catch (IOException e) {
                e.printStackTrace();
                return -1;
            }
        } else if (option.isFlag(InstallOption.FLAG_SYSTEM)) {
            
        }
        return 0;
    }
}
