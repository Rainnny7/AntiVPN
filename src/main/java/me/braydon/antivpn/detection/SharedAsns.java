package me.braydon.antivpn.detection;

import lombok.NonNull;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.Set;

/**
 * The ASNs of networks that third-party VPN lists include, but that ordinary people connect from.
 * <p>
 * Loaded from the bundled {@code shared-asns.txt}. Likely-VPN matches are ignored on these.
 * </p>
 *
 * @author Braydon
 */
@Component
public class SharedAsns {
    private static final String RESOURCE = "shared-asns.txt";
    
    @NonNull private final Set<Long> asns;
    
    @Autowired
    public SharedAsns() throws IOException {
        this(HostingAsns.load(RESOURCE).keySet());
    }
    
    SharedAsns(@NonNull Set<Long> asns) {
        this.asns = Set.copyOf(asns);
    }
    
    /**
     * Check if ordinary people connect from the given ASN.
     *
     * @param asn the ASN, null if unknown
     * @return true if shared, otherwise false
     */
    public boolean contains(Long asn) {
        return asn != null && asns.contains(asn);
    }
}
