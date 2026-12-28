package me.braydon.antivpn.detection.source;

import lombok.NonNull;
import me.braydon.antivpn.common.WebRequest;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.List;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

/**
 * PrivateVPN servers, from the hostnames on PrivateVPN's
 * server list page, resolved over DNS.
 *
 * @author Braydon
 */
@Component
public final class PrivateVpnSource extends HostnameSource {
    private static final String ENDPOINT = "https://privatevpn.com/serverlist/";
    private static final Pattern SERVER = Pattern.compile("(?<![a-z0-9.-])[a-z]{2}-[a-z]{3}\\.pvdata\\.host(?![a-z0-9-])");
    
    public PrivateVpnSource() {
        super("privatevpn", "PrivateVPN", Duration.ofHours(12L), "pvdata.host", 0.25);
    }
    
    @Override @NonNull
    protected List<String> fetchHostnames() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the server list page, taking every server hostname.
     *
     * @param html the page
     * @return the server hostnames
     */
    @NonNull
    public static List<String> parse(@NonNull String html) {
        return SERVER.matcher(html).results().map(MatchResult::group).distinct().toList();
    }
}
