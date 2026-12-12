package top.niunaijun.blackbox.utils;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Minimal binary AndroidManifest.xml reader: extracts the {@code package}
 * attribute of the root {@code <manifest>} element directly from the AXML
 * string pool, without going through the host PackageManager.
 *
 * Needed for GApps import: the host PM returns null archive info when an
 * APK's minSdk exceeds the host SDK (e.g. Android 17 NikGapps
 * GoogleServicesFramework / GmsCoreOverlay, minSdk 37, on an Android 16
 * phone), so the package name was unknown and the allowlist check skipped
 * them as "not-google-package pkg=null". Parsing the manifest ourselves
 * recognises them before that check.
 */
public final class ApkManifestParser {

    private ApkManifestParser() {
    }

    /** Package name from the APK's manifest, or null if unreadable. */
    public static String parsePackageName(File apk) {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry("AndroidManifest.xml");
            if (entry == null) return null;
            byte[] data;
            try (InputStream in = zip.getInputStream(entry)) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                data = out.toByteArray();
            }
            return parsePackageName(data);
        } catch (Throwable t) {
            return null;
        }
    }

    static String parsePackageName(byte[] axml) {
        try {
            if (axml.length < 8 || u16(axml, 0) != 0x0003) return null; // RES_XML_TYPE
            List<String> pool = null;
            int offset = u16(axml, 2); // header size
            while (offset + 8 <= axml.length) {
                int type = u16(axml, offset);
                int headerSize = u16(axml, offset + 2);
                long chunkSize = u32(axml, offset + 4);
                if (chunkSize < 8 || offset + chunkSize > axml.length) break;
                if (type == 0x0001) { // RES_STRING_POOL_TYPE
                    pool = parseStringPool(axml, offset, headerSize);
                } else if (type == 0x0102 && pool != null) { // START_ELEMENT
                    String pkg = packageAttribute(axml, offset, pool);
                    if (pkg != null) return pkg;
                    // First start element is <manifest>; if it has no
                    // package attribute there is nothing more to find.
                    return null;
                }
                offset += (int) chunkSize;
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String packageAttribute(byte[] d, int chunk, List<String> pool) {
        // ResXMLTree_node (16) + ResXMLTree_attrExt: ns, name,
        // attributeStart, attributeSize, attributeCount, ...
        int attrExt = chunk + 16;
        int attributeStart = u16(d, attrExt + 8);
        int attributeSize = u16(d, attrExt + 10);
        int attributeCount = u16(d, attrExt + 12);
        int attrs = attrExt + attributeStart;
        for (int i = 0; i < attributeCount; i++) {
            int a = attrs + i * attributeSize;
            if (a + 20 > d.length) break;
            int nameIdx = (int) u32(d, a + 4);
            if (!"package".equals(poolGet(pool, nameIdx))) continue;
            int rawValue = (int) u32(d, a + 8);
            String value = poolGet(pool, rawValue);
            if (value != null && !value.isEmpty()) return value;
            // Typed value fallback: dataType 0x03 = string, data = pool index.
            int dataType = d[a + 15] & 0xFF;
            if (dataType == 0x03) return poolGet(pool, (int) u32(d, a + 16));
            return null;
        }
        return null;
    }

    private static List<String> parseStringPool(byte[] d, int chunk, int headerSize) {
        int stringCount = (int) u32(d, chunk + 8);
        int flags = (int) u32(d, chunk + 16);
        int stringsStart = (int) u32(d, chunk + 20);
        boolean utf8 = (flags & 0x100) != 0;
        List<String> pool = new ArrayList<>(stringCount);
        int offsetsBase = chunk + headerSize;
        for (int i = 0; i < stringCount; i++) {
            int rel = (int) u32(d, offsetsBase + i * 4);
            int pos = chunk + stringsStart + rel;
            pool.add(utf8 ? readUtf8(d, pos) : readUtf16(d, pos));
        }
        return pool;
    }

    private static String readUtf8(byte[] d, int pos) {
        // u8 char count, u8 byte count (each possibly 2 bytes), then bytes.
        int[] p = {pos};
        readLen8(d, p);
        int byteLen = readLen8(d, p);
        return new String(d, p[0], byteLen, StandardCharsets.UTF_8);
    }

    private static int readLen8(byte[] d, int[] p) {
        int len = d[p[0]++] & 0xFF;
        if ((len & 0x80) != 0) {
            len = ((len & 0x7F) << 8) | (d[p[0]++] & 0xFF);
        }
        return len;
    }

    private static String readUtf16(byte[] d, int pos) {
        int len = u16(d, pos);
        pos += 2;
        if ((len & 0x8000) != 0) {
            len = ((len & 0x7FFF) << 16) | u16(d, pos);
            pos += 2;
        }
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) sb.append((char) u16(d, pos + i * 2));
        return sb.toString();
    }

    private static String poolGet(List<String> pool, int idx) {
        return idx >= 0 && idx < pool.size() ? pool.get(idx) : null;
    }

    private static int u16(byte[] d, int off) {
        return (d[off] & 0xFF) | ((d[off + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] d, int off) {
        return (d[off] & 0xFFL) | ((d[off + 1] & 0xFFL) << 8)
                | ((d[off + 2] & 0xFFL) << 16) | ((d[off + 3] & 0xFFL) << 24);
    }
}
