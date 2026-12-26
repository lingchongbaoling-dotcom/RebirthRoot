package com.rebirthroot;

import android.os.Build;
import java.util.Locale;

/**
 * Exact device/kernel profiles. A rooted engine is only allowed when both the
 * device codename and kernel release select a profile whose exploit is
 * enabled for this app build.
 */
final class DeviceProfile {
    static final String PONG_KERNEL =
            "5.10.209-android12-9-00028-g311c5c219885-ab11932596";
    static final String TETRIS_KERNEL =
            "6.1.115-android14-11-g633e4ea1ae11-ab12529694";
    static final String NEO10_KERNEL =
            "6.6.127-android15-8-g9219fdbf541a-ab16467006-4k";

    static final DeviceProfile PONG = new DeviceProfile(
            "pong-641-202410-1615",
            "Nothing Phone 2 \"Pong\"",
            "Pong",
            "5.10.209-1615",
            PONG_KERNEL,
            "pwn_stage",
            "pwn_stage_143466",
            true);

    static final DeviceProfile TETRIS = new DeviceProfile(
            "tetris-202412-1606",
            "CMF Phone 1 \"Tetris\"",
            "Tetris",
            "6.1.115-1606",
            TETRIS_KERNEL,
            "profiles/tetris-kal-202412-1606/pwn_stage",
            null,
            false);

    static final DeviceProfile NEO10 = new DeviceProfile(
            "iqoo-neo10-6.6.127",
            "iQOO Neo 10 \"I2405\"",
            "I2405",
            "6.6.127-16467006",
            NEO10_KERNEL,
            "pwn_stage",
           "pwn_stage_143466",

            true);

    final String id;
    final String label;
    final String codename;
    final String kernelRelease;
    final String expectedBuild;
    final String exploitAsset;
    final String exploitAsset143466;
    final boolean exploitEnabled;

    private DeviceProfile(String id, String label, String codename, String kernelRelease,
            String expectedBuild, String exploitAsset,
            String exploitAsset143466, boolean exploitEnabled) {
        this.id = id;
        this.label = label;
        this.codename = codename;
        this.kernelRelease = kernelRelease;
        this.expectedBuild = expectedBuild;
        this.exploitAsset = exploitAsset;
        this.exploitAsset143466 = exploitAsset143466;
        this.exploitEnabled = exploitEnabled;
    }

    static DeviceProfile current() {
        String kernel = lower(System.getProperty("os.version"));
        if (NEO10_KERNEL.equals(kernel) && matchesDevice("I2405")) return NEO10;
        if (PONG_KERNEL.equals(kernel) && matchesDevice("Pong")) return PONG;
        if (TETRIS_KERNEL.equals(kernel) && matchesDevice("Tetris")) return TETRIS;
        return null;
    }

    private static boolean matchesDevice(String codename) {
        String wanted = lower(codename);
        String device = lower(Build.DEVICE);
        String product = lower(Build.PRODUCT);
        return wanted.equals(device) || wanted.equals(product)
                || device.startsWith(wanted)
                || product.startsWith(wanted);
    }

    private static String lower(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT);
    }

    boolean hasExploitProfile() {
        return exploitEnabled && exploitAsset != null && !exploitAsset.isEmpty();
    }

    String exploitAssetForMethod(String methodId) {
        if (RootMethod.CVE_2026_143466.id.equals(methodId)) {
            return exploitAsset143466;
        }
        return exploitAsset;
    }

    boolean supportsMethod(String methodId) {
        if (!exploitEnabled) return false;
        String asset = exploitAssetForMethod(methodId);
        return asset != null && !asset.isEmpty();
    }
}
