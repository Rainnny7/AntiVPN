package me.braydon.antivpn.detection.source;

import me.braydon.antivpn.detection.Category;
import me.braydon.antivpn.detection.Confidence;
import org.springframework.stereotype.Component;

import java.time.Duration;

/**
 * OVPN servers, from the list in
 * <a href="https://github.com/Joe12387/open-source-vpn-ip-lists">Joe12387/open-source-vpn-ip-lists</a>.
 *
 * @author Braydon
 */
@Component
public final class OvpnSource extends PlainListSource {
    public OvpnSource() {
        super("ovpn", "OVPN", Category.VPN, Confidence.CONFIRMED, Duration.ofHours(24L),
            "https://raw.githubusercontent.com/Joe12387/open-source-vpn-ip-lists/master/ovpn.txt");
    }
}
