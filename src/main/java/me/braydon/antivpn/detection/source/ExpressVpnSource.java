package me.braydon.antivpn.detection.source;

import org.springframework.stereotype.Component;

/**
 * ExpressVPN servers, from the frozen hostname list described in {@link GluetunSource}.
 *
 * @author Braydon
 */
@Component
public final class ExpressVpnSource extends GluetunSource {
    public ExpressVpnSource() {
        super("expressvpn", "ExpressVPN", "expressnetw.com");
    }
}
