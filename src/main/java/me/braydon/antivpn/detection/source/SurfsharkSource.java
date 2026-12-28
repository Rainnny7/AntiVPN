package me.braydon.antivpn.detection.source;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import lombok.NonNull;
import me.braydon.antivpn.AntiVPN;
import me.braydon.antivpn.common.WebRequest;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Surfshark servers, from Surfshark's public cluster
 * list with each cluster hostname resolved over DNS.
 *
 * @author Braydon
 */
@Component
public final class SurfsharkSource extends HostnameSource {
    private static final String ENDPOINT = "https://api.surfshark.com/v4/server/clusters/generic";
    
    public SurfsharkSource() {
        // Only fails if nothing resolves, retention covers the clusters that didn't
        super("surfshark", "Surfshark", Duration.ofHours(1L), "surfshark.com", 1.0);
    }
    
    @Override @NonNull
    protected List<String> fetchHostnames() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).build().sendAsString());
    }
    
    /**
     * Parse the cluster list, taking the {@code connectionName} of each cluster.
     *
     * @param json the cluster list
     * @return the cluster hostnames
     */
    @NonNull
    public static List<String> parse(@NonNull String json) {
        Set<String> hostnames = new LinkedHashSet<>();
        for (JsonElement element : AntiVPN.GSON.fromJson(json, JsonArray.class)) {
            JsonElement connectionName = element.getAsJsonObject().get("connectionName");
            if (connectionName != null && !connectionName.isJsonNull() && !connectionName.getAsString().isBlank()) {
                hostnames.add(connectionName.getAsString());
            }
        }
        return new ArrayList<>(hostnames);
    }
}
