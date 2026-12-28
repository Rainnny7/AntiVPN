package me.braydon.antivpn.detection.source;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import lombok.NonNull;
import me.braydon.antivpn.AntiVPN;
import me.braydon.antivpn.common.WebRequest;
import me.braydon.antivpn.detection.Category;
import me.braydon.antivpn.detection.Confidence;
import me.braydon.antivpn.detection.DetectionSource;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * AirVPN servers, from AirVPN's public status API.
 * <p>
 * The API has the entry addresses. Traffic leaves from a different address,
 * which is resolved from each server's exit hostname. Exit addresses can
 * change, so addresses are kept for 14 days after they were last seen.
 * </p>
 *
 * @author Braydon
 */
@Component
public final class AirVpnSource extends DetectionSource {
    private static final String ENDPOINT = "https://airvpn.org/api/status/";
    private static final String EXIT_DOMAIN = "airservers.org";
    
    public AirVpnSource() {
        super("airvpn", "AirVPN", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(6L));
    }
    
    @Override
    public Duration getRetention() {
        return Duration.ofDays(14L);
    }
    
    @Override @NonNull
    public List<String> fetch() throws Exception {
        Servers servers = parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
        List<String> entries = new ArrayList<>(servers.entryAddresses());
        entries.addAll(HostnameResolver.resolve(super.getName(),
            HostnameResolver.underDomain(servers.exitHostnames(), EXIT_DOMAIN), 0.25));
        return entries;
    }
    
    /**
     * Parse the status response, taking the entry addresses
     * and the exit hostname of every server.
     *
     * @param json the status response
     * @return the servers
     */
    @NonNull
    public static Servers parse(@NonNull String json) {
        List<String> entryAddresses = new ArrayList<>();
        List<String> exitHostnames = new ArrayList<>();
        for (JsonElement element : AntiVPN.GSON.fromJson(json, JsonObject.class).getAsJsonArray("servers")) {
            JsonObject server = element.getAsJsonObject();
            for (String family : new String[] { "ip_v4_in", "ip_v6_in" }) {
                for (int i = 1; i <= 4; i++) {
                    JsonElement value = server.get(family + i);
                    if (value != null && !value.isJsonNull() && !value.getAsString().isBlank()) {
                        entryAddresses.add(value.getAsString());
                    }
                }
            }
            JsonElement name = server.get("public_name");
            if (name != null && !name.isJsonNull() && name.getAsString().matches("[A-Za-z0-9-]+")) {
                exitHostnames.add(name.getAsString().toLowerCase(Locale.ROOT) + "_exit." + EXIT_DOMAIN);
            }
        }
        return new Servers(entryAddresses, exitHostnames);
    }
    
    /**
     * The servers in a status response.
     *
     * @param entryAddresses the addresses clients connect to
     * @param exitHostnames  the hostnames of the addresses traffic leaves from
     */
    public record Servers(@NonNull List<String> entryAddresses, @NonNull List<String> exitHostnames) {}
}
