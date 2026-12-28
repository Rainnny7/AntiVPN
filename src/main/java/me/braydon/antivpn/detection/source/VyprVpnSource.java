package me.braydon.antivpn.detection.source;

import lombok.NonNull;
import me.braydon.antivpn.common.WebRequest;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

/**
 * VyprVPN servers, from the hostnames in VyprVPN's
 * server address support article, resolved over DNS.
 *
 * @author Braydon
 */
@Component
public final class VyprVpnSource extends HostnameSource {
    private static final String ENDPOINT = "https://support.vyprvpn.com/hc/en-us/articles/360037728912-What-are-the-VyprVPN-server-addresses";
    /**
     * Only numbered server names, so the page's links to the CDN-hosted website are skipped.
     */
    private static final Pattern SERVER = Pattern.compile("(?<![a-z0-9.-])[a-z]{2}[0-9]+\\.vyprvpn\\.com(?![a-z0-9-])");
    
    public VyprVpnSource() {
        super("vyprvpn", "VyprVPN", Duration.ofHours(12L), "vyprvpn.com", 0.25);
    }
    
    @Override @NonNull
    protected List<String> fetchHostnames() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the support article, taking every server hostname.
     *
     * @param html the article
     * @return the server hostnames
     */
    @NonNull
    public static List<String> parse(@NonNull String html) {
        return SERVER.matcher(html).results().map(MatchResult::group).distinct().toList();
    }
}
