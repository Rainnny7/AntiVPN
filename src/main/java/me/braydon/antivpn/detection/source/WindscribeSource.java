package me.braydon.antivpn.detection.source;

import com.google.gson.JsonArray;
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
 * Windscribe servers, from the server list the Windscribe apps use.
 *
 * @author Braydon
 */
@Component
public final class WindscribeSource extends DetectionSource {
    private static final String ENDPOINT = "https://assets.windscribe.com/serverlist/mob-v2/1/1";
    
    public WindscribeSource() {
        super("windscribe", "Windscribe", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(6L));
    }
    
    @Override @NonNull
    public List<String> fetch() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the server list, taking the addresses of
     * every node in every group of every location.
     *
     * @param json the server list
     * @return the node addresses
     */
    @NonNull
    public static List<String> parse(@NonNull String json) {
        List<String> entries = new ArrayList<>();
        for (JsonElement location : AntiVPN.GSON.fromJson(json, JsonObject.class).getAsJsonArray("data")) {
            JsonArray groups = location.getAsJsonObject().getAsJsonArray("groups");
            if (groups == null) {
                continue;
            }
            for (JsonElement group : groups) {
                JsonArray nodes = group.getAsJsonObject().getAsJsonArray("nodes");
                if (nodes == null) {
                    continue;
                }
                for (JsonElement node : nodes) {
                    for (String key : new String[] { "ip", "ip2", "ip3" }) {
                        JsonElement value = node.getAsJsonObject().get(key);
                        if (value != null && !value.isJsonNull() && !value.getAsString().isBlank()) {
                            entries.add(value.getAsString());
                        }
                    }
                }
            }
        }
        return entries;
    }
}
