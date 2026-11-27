package com.dirora.license;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Machine identity (fingerprint, hashed hardware components, VM detection) and platform names. */
public final class Machine {
    private Machine() {}

    private static final List<String> VM_MARKERS = List.of("vmware", "virtualbox", "kvm", "qemu", "xen", "hyper-v", "virtual machine",
            "parallels", "bochs", "bhyve", "google compute engine", "amazon ec2", "openstack");

    /** What the app tells the shop: salted hashes of hardware components and the VM flag. */
    public record HardwareInfo(Map<String, String> components, boolean virtual) {}

    /** Salted SHA-256 of one hardware value (the raw value never leaves the machine). */
    public static String hashComponent(String salt, String name, String value) {
        String v = value.trim().toLowerCase(Locale.ROOT);
        String in = name.isEmpty() ? salt + ":" + v : salt + ":" + name + ":" + v;
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(in.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** SHA-256 of the OS machine id salted with {@code salt}: 64 hex characters. */
    public static String fingerprint(String salt) {
        return hashComponent(salt, "", machineId());
    }

    private static String os() { return System.getProperty("os.name").toLowerCase(Locale.ROOT); }

    private static String run(String... cmd) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }

    private static String read(String f) {
        try {
            Path p = Path.of(f);
            return Files.isReadable(p) ? Files.readString(p) : "";
        } catch (IOException e) {
            return "";
        }
    }

    static String machineId() {
        String os = os();
        if (os.contains("win")) {
            Matcher m = Pattern.compile("MachineGuid\\s+REG_SZ\\s+(\\S+)").matcher(run("reg", "query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"));
            if (m.find()) return m.group(1);
        } else if (os.contains("mac")) {
            Matcher m = Pattern.compile("\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"").matcher(run("ioreg", "-rd1", "-c", "IOPlatformExpertDevice"));
            if (m.find()) return m.group(1);
        } else {
            for (String f : new String[] {"/etc/machine-id", "/var/lib/dbus/machine-id"}) {
                String v = read(f).trim();
                if (!v.isEmpty()) return v;
            }
        }
        throw new IllegalStateException("machine id not found");
    }

    public static boolean looksVirtual(String s) {
        String l = s.toLowerCase(Locale.ROOT);
        return VM_MARKERS.stream().anyMatch(l::contains);
    }

    public static boolean isVirtual() {
        String os = os();
        if (os.contains("linux")) {
            for (String f : new String[] {"/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor"}) {
                if (looksVirtual(read(f))) return true;
            }
            if (Files.exists(Path.of("/.dockerenv"))) return true;
            String cg = read("/proc/1/cgroup");
            return List.of("docker", "kubepods", "containerd", "lxc").stream().anyMatch(cg::contains);
        }
        if (os.contains("mac")) return run("sysctl", "-n", "kern.hv_vmm_present").trim().equals("1");
        if (os.contains("win")) {
            for (String v : new String[] {"SystemProductName", "SystemManufacturer"}) {
                if (looksVirtual(run("reg", "query", "HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", "/v", v))) return true;
            }
        }
        return false;
    }

    private static String primaryMac() {
        try {
            List<NetworkInterface> ifs = new ArrayList<>(Collections.list(NetworkInterface.getNetworkInterfaces()));
            ifs.sort((a, b) -> a.getName().compareTo(b.getName()));
            for (NetworkInterface n : ifs) {
                String name = n.getName().toLowerCase(Locale.ROOT);
                if (n.isLoopback() || name.startsWith("docker") || name.startsWith("veth") || name.startsWith("br-") || name.startsWith("virbr")) continue;
                byte[] mac = n.getHardwareAddress();
                if (mac == null || mac.length == 0) continue;
                boolean zero = true;
                for (byte b : mac) zero &= b == 0;
                if (!zero) return HexFormat.ofDelimiter(":").formatHex(mac);
            }
        } catch (SocketException e) {
            // none
        }
        return "";
    }

    private static String cpuModel() {
        String os = os();
        if (os.contains("linux")) {
            for (String l : read("/proc/cpuinfo").split("\n")) {
                if ((l.startsWith("model name") || l.startsWith("Hardware")) && l.indexOf(':') > 0) return l.substring(l.indexOf(':') + 1).trim();
            }
        } else if (os.contains("mac")) {
            return run("sysctl", "-n", "machdep.cpu.brand_string").trim();
        } else if (os.contains("win")) {
            Matcher m = Pattern.compile("REG_SZ\\s+(.+)").matcher(run("reg", "query", "HKLM\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "/v", "ProcessorNameString"));
            if (m.find()) return m.group(1).trim();
        }
        return "";
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (IOException e) {
            return "";
        }
    }

    /** Hashed components (machine_id, hostname, mac, cpu, os) and the VM flag. */
    public static HardwareInfo collect(String salt) {
        Map<String, String> comps = new LinkedHashMap<>();
        java.util.function.BiConsumer<String, String> add = (name, value) -> {
            if (value != null && !value.isBlank()) comps.put(name, hashComponent(salt, name, value));
        };
        try {
            add.accept("machine_id", machineId());
        } catch (IllegalStateException e) {
            // not readable
        }
        add.accept("hostname", hostname());
        add.accept("mac", primaryMac());
        add.accept("cpu", cpuModel() + "|" + Runtime.getRuntime().availableProcessors());
        add.accept("os", os() + "|" + System.getProperty("os.arch").toLowerCase(Locale.ROOT));
        return new HardwareInfo(comps, isVirtual());
    }

    public static String platform() {
        String os = os();
        if (os.contains("win")) return "windows";
        if (os.contains("mac")) return "macos";
        if (os.contains("linux")) return "linux";
        return "any";
    }

    public static String arch() {
        return switch (System.getProperty("os.arch").toLowerCase(Locale.ROOT)) {
            case "amd64", "x86_64" -> "x64";
            case "aarch64", "arm64" -> "arm64";
            case "x86", "i386", "i686" -> "x86";
            default -> "any";
        };
    }

    static String hostLabel() { return hostname(); }
}
