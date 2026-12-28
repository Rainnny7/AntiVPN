package me.braydon.antivpn.detection.source;

import org.springframework.stereotype.Component;

/**
 * CyberGhost servers, from the frozen hostname list described in {@link GluetunSource}.
 *
 * @author Braydon
 */
@Component
public final class CyberGhostSource extends GluetunSource {
    public CyberGhostSource() {
        super("cyberghost", "CyberGhost", "cg-dialup.net");
    }
}
