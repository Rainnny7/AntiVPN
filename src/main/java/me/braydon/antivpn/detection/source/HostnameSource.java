package me.braydon.antivpn.detection.source;

import lombok.NonNull;
import me.braydon.antivpn.detection.Category;
import me.braydon.antivpn.detection.Confidence;
import me.braydon.antivpn.detection.DetectionSource;

import java.time.Duration;
import java.util.List;

/**
 * A VPN provider that publishes server hostnames, which are resolved over DNS.
 * <p>
 * A lookup may only return some of a hostname's addresses, and servers rotate,
 * so addresses are kept for 14 days after they were last seen.
 * </p>
 *
 * @author Braydon
 */
public abstract class HostnameSource extends DetectionSource {
    @NonNull private final String domain;
    private final double maxFailureRatio;
    
    /**
     * @param domain          the domain every server hostname must be under
     * @param maxFailureRatio the share of hostnames that may fail to resolve
     */
    protected HostnameSource(@NonNull String id, @NonNull String name, @NonNull Duration refreshInterval,
                             @NonNull String domain, double maxFailureRatio) {
        super(id, name, Category.VPN, Confidence.CONFIRMED, refreshInterval);
        this.domain = domain;
        this.maxFailureRatio = maxFailureRatio;
    }
    
    @Override
    public Duration getRetention() {
        return Duration.ofDays(14L);
    }
    
    @Override @NonNull
    public List<String> fetch() throws Exception {
        return HostnameResolver.resolve(super.getName(), HostnameResolver.underDomain(this.fetchHostnames(), this.domain),
            this.maxFailureRatio);
    }
    
    /**
     * Fetch the server hostnames from upstream.
     *
     * @return the hostnames, not yet checked against the domain
     * @throws Exception if the fetch fails
     */
    @NonNull
    protected abstract List<String> fetchHostnames() throws Exception;
}
