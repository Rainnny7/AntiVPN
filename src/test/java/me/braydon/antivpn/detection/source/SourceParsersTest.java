package me.braydon.antivpn.detection.source;

import me.braydon.antivpn.Fixtures;
import me.braydon.antivpn.detection.SourceGuard;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SourceParsersTest {
    private static void assertAllValid(List<String> entries) {
        SourceGuard.Result result = SourceGuard.check(entries, 0, 0.5, 0.01);
        assertThat(result.isRejected()).isFalse();
        assertThat(result.invalid()).isZero();
        assertThat(result.unsafe()).isEmpty();
    }
    
    @Test
    void parsesNordVpn() {
        List<String> entries = NordVpnSource.parse(Fixtures.read("nordvpn.json"));
        
        assertThat(entries).containsExactly("89.35.28.131", "89.34.98.195", "195.206.180.3", "2a0d:5600:24:44::4", "185.216.34.227");
        assertAllValid(entries);
    }
    
    @Test
    void parsesPia() {
        List<String> entries = PiaSource.parse(Fixtures.read("pia.txt"));
        
        assertThat(entries).containsExactlyInAnyOrder("37.19.197.230", "37.19.197.168", "37.19.197.219", "37.19.197.220", "212.102.57.138");
        assertAllValid(entries);
    }
    
    @Test
    void parsesMullvadSkippingBridgesAndInactiveRelays() {
        List<String> entries = MullvadSource.parse(Fixtures.read("mullvad.json"));
        
        assertThat(entries).containsExactly("103.124.165.2", "2a04:27c0:0:e::f001", "185.213.154.66");
        assertAllValid(entries);
    }
    
    @Test
    void parsesSurfsharkHostnames() {
        assertThat(SurfsharkSource.parse(Fixtures.read("surfshark.json")))
            .containsExactly("al-tia.prod.surfshark.com", "de-fra.prod.surfshark.com");
    }
    
    @Test
    void parsesTor() {
        List<String> entries = PlainListSource.parse(Fixtures.read("tor.txt"));
        
        assertThat(entries).hasSize(5).contains("171.25.193.25", "2001:67c:e60:c0c:192:42:116:16");
        assertAllValid(entries);
    }
    
    @Test
    void parsesPlainListsWithComments() {
        assertThat(PlainListSource.parse("# header\n1.2.3.0/24 ; SBL123\n\n  5.6.7.8  \n2001:db9::/32 # comment\r\n9.9.9.9,extra"))
            .containsExactly("1.2.3.0/24", "5.6.7.8", "2001:db9::/32", "9.9.9.9");
    }
    
    @Test
    void parsesSpamhausDropSkippingMetadata() {
        List<String> entries = SpamhausDropSource.parse(Fixtures.read("spamhaus-drop-v4.json"));
        
        assertThat(entries).containsExactly("1.10.16.0/20", "1.19.0.0/16", "2.56.192.0/22");
        assertAllValid(entries);
    }
    
    @Test
    void parsesAws() {
        List<String> entries = AwsSource.parse(Fixtures.read("aws.json"));
        
        assertThat(entries).containsExactly("3.4.12.4/32", "3.5.140.0/22", "2600:1f14::/35");
        assertAllValid(entries);
    }
    
    @Test
    void parsesGcp() {
        List<String> entries = GcpSource.parse(Fixtures.read("gcp.json"));
        
        assertThat(entries).containsExactly("34.1.208.0/20", "34.35.0.0/16", "2600:1900:8000::/44");
        assertAllValid(entries);
    }
    
    @Test
    void parsesICloudPrivateRelay() {
        List<String> entries = ICloudPrivateRelaySource.parse(Fixtures.read("icloud-private-relay.csv"));
        
        assertThat(entries).containsExactly("172.224.226.0/27", "172.224.226.32/31", "104.28.0.0/24", "2a02:26f7:b3c0:4000::/64");
        assertAllValid(entries);
    }
    
    @Test
    void parsesX4b() {
        List<String> entries = PlainListSource.parse(Fixtures.read("x4b.txt"));
        
        assertThat(entries).hasSize(4);
        assertAllValid(entries);
    }
    
    @Test
    void parsesIpVanishRemotesFromConfigArchive() throws IOException {
        byte[] archive = zip(Map.of(
            "ipvanish-US-Dallas-dal-c38.ovpn", "client\nremote dal-c38.ipvanish.com 443\nremote-cert-tls server\n",
            "ca.ipvanish.com.crt", "remote ignored.ipvanish.com 443\n"
        ));
        
        assertThat(IpVanishSource.parse(archive)).containsExactly("dal-c38.ipvanish.com");
    }
    
    @Test
    void rejectsOversizedIpVanishFiles() throws IOException {
        byte[] archive = zip(Map.of("huge.txt", "a".repeat(100_000)));
        
        assertThatThrownBy(() -> IpVanishSource.parse(archive)).isInstanceOf(IOException.class);
    }
    
    @Test
    void parsesAirVpnEntriesAndExitHostnames() {
        AirVpnSource.Servers servers = AirVpnSource.parse(Fixtures.read("airvpn.json"));
        
        assertThat(servers.entryAddresses()).hasSize(16).contains("185.156.175.170", "2001:ac8:28:8:c4d0:d13a:3b31:4d");
        assertThat(servers.exitHostnames()).containsExactly("achernar_exit.airservers.org", "achird_exit.airservers.org");
        assertAllValid(servers.entryAddresses());
    }
    
    @Test
    void parsesWindscribe() {
        List<String> entries = WindscribeSource.parse(Fixtures.read("windscribe.json"));
        
        assertThat(entries).containsExactly("198.44.137.19", "198.44.137.20", "198.44.137.21",
            "198.44.137.35", "198.44.137.36", "198.44.137.37");
        assertAllValid(entries);
    }
    
    @Test
    void parsesExpressVpnHostnames() {
        assertThat(GluetunSource.parse(Fixtures.read("gluetun.json"), "expressvpn"))
            .containsExactly("albania-ca-version-2.expressnetw.com", "algeria-ca-version-2.expressnetw.com");
    }
    
    @Test
    void parsesCyberGhostHostnames() {
        assertThat(GluetunSource.parse(Fixtures.read("gluetun.json"), "cyberghost"))
            .containsExactly("87-1-al.cg-dialup.net", "97-1-al.cg-dialup.net");
    }
    
    @Test
    void parsesProtonVpn() {
        List<String> entries = PlainListSource.parse(Fixtures.read("protonvpn.txt"));
        
        assertThat(entries).containsExactly("2.58.241.66", "5.253.204.162", "23.109.47.201");
        assertAllValid(entries);
    }
    
    @Test
    void parsesPrivadoVpn() {
        List<String> entries = PrivadoVpnSource.parse(Fixtures.read("privadovpn.json"));
        
        assertThat(entries).containsExactly("85.12.5.56", "91.148.246.64", "91.148.246.73");
        assertAllValid(entries);
    }
    
    @Test
    void parsesIvpn() {
        List<String> entries = IvpnSource.parse(Fixtures.read("ivpn.json"));
        
        assertThat(entries).containsExactly("149.22.83.100", "149.22.83.97");
        assertAllValid(entries);
    }
    
    @Test
    void parsesOvpn() {
        List<String> entries = PlainListSource.parse(Fixtures.read("ovpn.txt"));
        
        assertThat(entries).containsExactly("5.181.234.131", "37.120.206.163", "37.120.208.35");
        assertAllValid(entries);
    }
    
    @Test
    void parsesPrivateVpnHostnames() {
        assertThat(PrivateVpnSource.parse(Fixtures.read("privatevpn.html")))
            .containsExactly("se-sto.pvdata.host", "us-nyc.pvdata.host");
    }
    
    @Test
    void parsesVyprVpnHostnamesSkippingTheWebsite() {
        assertThat(VyprVpnSource.parse(Fixtures.read("vyprvpn.html")))
            .containsExactly("us1.vyprvpn.com", "eu1.vyprvpn.com");
    }
    
    @Test
    void onlyKeepsHostnamesUnderTheProviderDomain() {
        assertThat(HostnameResolver.underDomain(List.of("A1.example.com", "a1.example.com", "example.com",
            "evilexample.com", "a1.example.com.evil.net", "a b.example.com", "1.2.3.4"), "example.com"))
            .containsExactly("a1.example.com");
    }
    
    @Test
    void resolvesHostnamesDroppingReservedAddresses() throws Exception {
        List<String> entries = HostnameResolver.resolve("Test", List.of("a", "b", "c", "d"), 0.25,
            hostname -> hostname.equals("d") ? List.of("127.0.0.1") : List.of("89.35.28.131", "10.0.0.1"));
        
        assertThat(entries).containsExactly("89.35.28.131");
    }
    
    @Test
    void failsWhenTooManyHostnamesDoNotResolve() {
        assertThatThrownBy(() -> HostnameResolver.resolve("Test", List.of("a", "b", "c", "d"), 0.25, hostname -> {
            if (hostname.compareTo("b") > 0) {
                throw new UnknownHostException(hostname);
            }
            return List.of("89.35.28.131");
        })).isInstanceOf(IOException.class).hasMessageContaining("2 of 4");
    }
    
    private static byte[] zip(Map<String, String> files) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(output)) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                zip.putNextEntry(new ZipEntry(file.getKey()));
                zip.write(file.getValue().getBytes(StandardCharsets.UTF_8));
            }
        }
        return output.toByteArray();
    }
}
