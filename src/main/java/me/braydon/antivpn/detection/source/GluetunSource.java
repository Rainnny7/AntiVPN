package me.braydon.antivpn.detection.source;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import lombok.NonNull;
import me.braydon.antivpn.AntiVPN;
import me.braydon.antivpn.common.WebRequest;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Servers of a provider without a public server list, from the hostnames in
 * <a href="https://github.com/qdm12/gluetun">Gluetun's</a> server data, resolved over DNS.
 * <p>
 * The data is pinned to a release tag, so the hostname list is frozen: servers the
 * provider adds under new hostnames are only picked up once the tag is bumped.
 * </p>
 *
 * @author Braydon
 */
public abstract class GluetunSource extends HostnameSource {
    private static final String ENDPOINT = "https://raw.githubusercontent.com/qdm12/gluetun/v3.41.1/internal/storage/servers.json";
    
    /**
     * The key of the provider in the server data.
     */
    @NonNull private final String provider;
    
    protected GluetunSource(@NonNull String provider, @NonNull String name, @NonNull String domain) {
        // Frozen hostnames die off over time, so more failures than usual are allowed
        super(provider, name, Duration.ofHours(6L), domain, 0.5);
        this.provider = provider;
    }
    
    @Override @NonNull
    protected List<String> fetchHostnames() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).timeout(Duration.ofSeconds(60L)).build().sendAsString(), this.provider);
    }
    
    /**
     * Parse the server data, taking the hostname of every server of the provider.
     *
     * @param json     the server data
     * @param provider the key of the provider
     * @return the server hostnames
     */
    @NonNull
    public static List<String> parse(@NonNull String json, @NonNull String provider) {
        List<String> hostnames = new ArrayList<>();
        JsonObject root = AntiVPN.GSON.fromJson(json, JsonObject.class);
        for (JsonElement server : root.getAsJsonObject(provider).getAsJsonArray("servers")) {
            JsonElement hostname = server.getAsJsonObject().get("hostname");
            if (hostname != null && !hostname.isJsonNull()) {
                hostnames.add(hostname.getAsString());
            }
        }
        return hostnames;
    }
}
