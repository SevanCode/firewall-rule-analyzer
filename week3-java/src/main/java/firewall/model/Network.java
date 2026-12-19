package firewall.model;

public class Network {

    private final long ipv4Address;
    private final long networkAddress;
    private final int prefixLength;
    private final long subnetMask;
    private final long lastAddress;

    private static final long IPV4_MASK = 0xFFFFFFFFL;

    private static long ipToLong(String ip) {
        if (ip == null) {
            throw new IllegalArgumentException("Invalid IP address");
        }

        String[] octets = ip.split("\\.", -1);
        long value = 0;
        if (octets.length != 4) {
            throw new IllegalArgumentException("Invalid IP address");
        }
        for (String octet : octets) {
            if (!octet.matches("0|[1-9][0-9]{0,2}")) {
                throw new IllegalArgumentException("Invalid IP address");
            }
            int integer = Integer.parseInt(octet);
            if (integer < 0 || integer > 255) {
                throw new IllegalArgumentException("Invalid IP address");
            }
            value = (value << 8) | integer;
        }

        return value;
    }

    private static String longToIp(long value) {
        StringBuilder stringBuilder = new StringBuilder();
        for (int i = 3; i >= 0; i--) {
            stringBuilder.append((value >>> (i * 8)) & 0xFFL);
            if (i != 0) {
                stringBuilder.append(".");
            }
        }

        return stringBuilder.toString();
    }

    public Network(String cidr) {
        if (cidr == null) {
            throw new IllegalArgumentException("Invalid network");
        }
        String[] parts = cidr.split("/", -1);
        if (parts.length > 2) {
            throw new IllegalArgumentException("Invalid CIDR notation");
        }
        this.ipv4Address = ipToLong(parts[0]);
        if (parts.length == 1) {

            this.prefixLength = 32;
        } else {
            if (!parts[1].matches("[0-9]{1,2}")) {
                throw new IllegalArgumentException("Invalid prefix length");
            }
            this.prefixLength = Integer.parseInt(parts[1]);
        }
        if (prefixLength < 0 || prefixLength > 32) {
            throw new IllegalArgumentException("Invalid prefix length");
        }
        this.subnetMask = (IPV4_MASK << (32 - prefixLength)) & IPV4_MASK;
        this.networkAddress = ipv4Address & subnetMask;
        this.lastAddress = networkAddress | (IPV4_MASK ^ subnetMask);
    }

    public long getNetworkAddress() {
        return this.networkAddress;
    }

    public long getLastAddress() {
        return this.lastAddress;
    }

    public int getPrefixLength() {
        return this.prefixLength;
    }

    public long size() {
        return this.lastAddress - this.networkAddress + 1;
    }

    public boolean contains(String ip) {
        return this.networkAddress == (ipToLong(ip) & this.subnetMask);
    }

    public boolean covers(Network other) {

        return this.networkAddress <= other.networkAddress
                && other.lastAddress <= this.lastAddress;
    }

    public boolean overlaps(Network other) {

        return !(this.networkAddress > other.lastAddress
                || this.lastAddress < other.networkAddress);
    }

    @Override
    public String toString() {
        return longToIp(networkAddress) + "/" + this.prefixLength;
    }
}