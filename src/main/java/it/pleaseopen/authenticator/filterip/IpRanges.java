package it.pleaseopen.authenticator.filterip;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

import org.jboss.logging.Logger;

/** Address matching shared by the three IP filters. */
final class IpRanges {

    private static final Logger LOG = Logger.getLogger(IpRanges.class);

    private IpRanges() {
    }

    /**
     * Tells whether an address belongs to a list of addresses and ranges ("low-high", bounds included)
     * separated by "##", the separator of Keycloak for multivalued settings. An entry that cannot be decoded
     * is logged and matches nothing.
     *
     * <p>An unknown source address matches nothing either. Keycloak gives a null address for an IPv6 client
     * described by a Forwarded header (seen with 26.8.4 and KC_PROXY_HEADERS=forwarded), and InetAddress decodes
     * a null or empty address as the loopback address.
     */
    static boolean contains(String allowedIps, String ipSource) {
        if (ipSource == null || ipSource.isEmpty()) {
            LOG.warn("Filter IP - unknown source address, no range can match");
            return false;
        }
        for (String range : allowedIps.split("##")) {
            try {
                byte[] source = InetAddress.getByName(ipSource).getAddress();
                if (range.contains("-")) {
                    String[] bounds = range.split("-");
                    if (isBetween(source, InetAddress.getByName(bounds[0]).getAddress(), InetAddress.getByName(bounds[1]).getAddress())) {
                        return true;
                    }
                } else if (Arrays.equals(source, InetAddress.getByName(range).getAddress())) {
                    return true;
                }
            } catch (UnknownHostException e) {
                LOG.error("unable to decode ip address", e);
            }
        }
        return false;
    }

    /**
     * Compares all the bytes: 4 for IPv4, 16 for IPv6. The lengths must be equal, so that an IPv6 address never
     * matches an IPv4 range. InetAddress turns IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) into IPv4 ones.
     */
    private static boolean isBetween(byte[] source, byte[] low, byte[] high) {
        return source.length == low.length && source.length == high.length
                && Arrays.compareUnsigned(source, low) >= 0 && Arrays.compareUnsigned(source, high) <= 0;
    }
}
