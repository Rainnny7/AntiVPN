package me.braydon.antivpn.detection.source;

import me.braydon.antivpn.detection.Category;
import me.braydon.antivpn.detection.Confidence;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * Proton VPN exit and entry addresses, from the lists in
 * <a href="https://github.com/tn3w/ProtonVPN-IPs">tn3w/ProtonVPN-IPs</a>.
 *
 * @author Braydon
 */
@Component
public final class ProtonVpnSource extends PlainListSource {
    public ProtonVpnSource() {
        super("protonvpn", "Proton VPN", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(6L),
            "https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_ips.txt",
            "https://raw.githubusercontent.com/tn3w/ProtonVPN-IPs/master/protonvpn_entry_ips.txt");
    }
}
