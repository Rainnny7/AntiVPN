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
 * PrivadoVPN servers, from the server list PrivadoVPN exports for its apps.
 *
 * @author Braydon
 */
@Component
public final class PrivadoVpnSource extends DetectionSource {
    private static final String ENDPOINT = "https://privadovpn.com/apps/servers_export.json";
    
    public PrivadoVpnSource() {
        super("privadovpn", "PrivadoVPN", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(12L));
    }
    
    @Override @NonNull
    public List<String> fetch() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the server list, taking the {@code ip} of each server.
     *
     * @param json the server list
     * @return the server addresses
     */
    @NonNull
    public static List<String> parse(@NonNull String json) {
        List<String> entries = new ArrayList<>();
        for (JsonElement server : AntiVPN.GSON.fromJson(json, JsonObject.class).getAsJsonArray("servers")) {
            JsonElement ip = server.getAsJsonObject().get("ip");
            if (ip != null && !ip.isJsonNull() && !ip.getAsString().isBlank()) {
                entries.add(ip.getAsString());
            }
        }
        return entries;
    }
}
