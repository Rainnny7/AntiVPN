package me.braydon.antivpn.detection.source;

import lombok.NonNull;
import me.braydon.antivpn.common.WebRequest;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * IPVanish servers, from the {@code remote} hostname of every
 * OpenVPN config IPVanish publishes, resolved over DNS.
 *
 * @author Braydon
 */
@Component
public final class IpVanishSource extends HostnameSource {
    private static final String ENDPOINT = "https://configs.ipvanish.com/openvpn/v2.6.0-0/configs.zip";
    private static final Pattern REMOTE = Pattern.compile("(?m)^[ \\t]*remote[ \\t]+(\\S+)");
    private static final int MAX_ENTRIES = 10_000;
    private static final int MAX_ENTRY_BYTES = 64 * 1024;
    
    public IpVanishSource() {
        super("ipvanish", "IPVanish", Duration.ofHours(24L), "ipvanish.com", 0.25);
    }
    
    @Override @NonNull
    protected List<String> fetchHostnames() throws Exception {
        return parse(WebRequest.builder().url(ENDPOINT).timeout(Duration.ofSeconds(60L)).build()
            .send(HttpResponse.BodyHandlers.ofByteArray()));
    }
    
    /**
     * Parse the config archive in memory, taking the
     * {@code remote} hostname of every {@code .ovpn} file.
     *
     * @param archive the zip file
     * @return the server hostnames
     * @throws IOException if the archive is unreadable, or has too many or too large files
     */
    @NonNull
    public static List<String> parse(byte[] archive) throws IOException {
        Set<String> hostnames = new LinkedHashSet<>();
        try (ZipInputStream zip = new ZipInputStream(new ByteArrayInputStream(archive))) {
            int entries = 0;
            for (ZipEntry entry = zip.getNextEntry(); entry != null; entry = zip.getNextEntry()) {
                if (++entries > MAX_ENTRIES) {
                    throw new IOException("More than " + MAX_ENTRIES + " files in the archive");
                }
                // Every file is read here, as skipping one would inflate it without a limit
                byte[] content = zip.readNBytes(MAX_ENTRY_BYTES + 1);
                if (content.length > MAX_ENTRY_BYTES) {
                    throw new IOException("File in the archive is too large: " + entry.getName());
                }
                if (!entry.getName().endsWith(".ovpn")) {
                    continue;
                }
                Matcher matcher = REMOTE.matcher(new String(content, StandardCharsets.UTF_8));
                while (matcher.find()) {
                    hostnames.add(matcher.group(1));
                }
            }
        }
        return new ArrayList<>(hostnames);
    }
}
