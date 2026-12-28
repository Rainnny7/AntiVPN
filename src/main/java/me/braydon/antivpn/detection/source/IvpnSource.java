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

/**
 * IVPN servers, from IVPN's public server API.
 *
 * @author Braydon
 */
@Component
public final class IvpnSource extends DetectionSource {
    private static final String ENDPOINT = "https://api.ivpn.net/v5/servers.json";
    
    public IvpnSource() {
        super("ivpn", "IVPN", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(12L));
    }
    
    @Override @NonNull
    public List<String> fetch() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the server list, taking the {@code host} address
     * of every WireGuard and OpenVPN host.
     *
     * @param json the server list
     * @return the server addresses
     */
    @NonNull
    public static List<String> parse(@NonNull String json) {
        List<String> entries = new ArrayList<>();
        JsonObject root = AntiVPN.GSON.fromJson(json, JsonObject.class);
        for (String protocol : new String[] { "wireguard", "openvpn" }) {
            for (JsonElement location : root.getAsJsonArray(protocol)) {
                for (JsonElement host : location.getAsJsonObject().getAsJsonArray("hosts")) {
                    JsonElement address = host.getAsJsonObject().get("host");
                    if (address != null && !address.isJsonNull() && !address.getAsString().isBlank()) {
                        entries.add(address.getAsString());
                    }
                }
            }
        }
        return entries;
    }
}
