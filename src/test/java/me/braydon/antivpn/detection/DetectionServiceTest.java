package me.braydon.antivpn.detection;

import inet.ipaddr.IPAddress;
import me.braydon.antivpn.common.IPUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.scheduling.TaskScheduler;

import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class DetectionServiceTest {
    @TempDir Path snapshotDirectory;
    
    private DetectionProperties properties;
    private FakeSource vpn;
    private FakeSource rotating;
    private FakeSource slow;
    
    @BeforeEach
    void setUp() {
        properties = new DetectionProperties();
        properties.setSchedulingEnabled(false);
        properties.setSnapshotDirectory(snapshotDirectory);
        vpn = new FakeSource("fake-vpn", Category.VPN, null, List.of("198.51.99.0/24", "2a04:27c0::/32"));
        rotating = new FakeSource("fake-dns", Category.VPN, Duration.ofDays(14L), List.of("45.1.1.1"));
    }
    
    private DetectionService service() {
        @SuppressWarnings("unchecked")
        ObjectProvider<TaskScheduler> scheduler = mock(ObjectProvider.class);
        DetectionService service = new DetectionService(List.of(vpn, rotating), properties, new SnapshotStore(properties),
            new HostingAsns(Map.of(14061L, "DigitalOcean")), new SharedAsns(Set.of(46868L)), scheduler);
        service.initialize();
        return service;
    }
    
    private static IPAddress ip(String input) {
        return IPUtils.parseAddress(input).orElseThrow();
    }
    
    @Test
    void matchesAfterARefresh() {
        DetectionService service = service();
        assertThat(service.lookup(ip("198.51.99.7"), null)).isEmpty();
        
        assertThat(service.refresh("fake-vpn")).isTrue();
        
        assertThat(service.lookup(ip("198.51.99.7"), null))
            .containsExactly(new Detection("fake-vpn", "fake-vpn", Category.VPN, Confidence.CONFIRMED, "198.51.99.0/24"));
        assertThat(service.lookup(ip("2a04:27c0::1"), null)).hasSize(1);
        assertThat(service.lookup(ip("198.51.98.7"), null)).isEmpty();
    }
    
    @Test
    void matchesHostingAsns() {
        DetectionService service = service();
        
        assertThat(service.lookup(ip("45.55.1.1"), 14061L))
            .containsExactly(new Detection("hosting-asn", "DigitalOcean", Category.HOSTING, Confidence.LIKELY, "AS14061"));
        assertThat(service.lookup(ip("45.55.1.1"), 7018L)).isEmpty();
    }
    
    @Test
    void ignoresLikelyVpnMatchesOnSharedNetworks() throws Exception {
        vpn = new FakeSource("fake-list", Category.VPN, Confidence.LIKELY, null, List.of("198.51.99.0/24"), Duration.ofHours(1L));
        rotating = new FakeSource("fake-provider", Category.VPN, null, List.of("198.51.99.8"));
        DetectionService service = service();
        service.refresh("fake-list");
        service.refresh("fake-provider");
        
        assertThat(service.lookup(ip("198.51.99.7"), 46868L)).isEmpty();
        assertThat(service.lookup(ip("198.51.99.7"), 9009L)).hasSize(1);
        assertThat(service.lookup(ip("198.51.99.7"), null)).hasSize(1);
        assertThat(service.lookup(ip("198.51.99.8"), 46868L)).extracting(Detection::source).containsExactly("fake-provider");
        assertThat(new SharedAsns().contains(36183L)).isTrue(); // The bundled list
    }
    
    @Test
    void keepsLastGoodDataWhenAFetchFails() {
        DetectionService service = service();
        service.refresh("fake-vpn");
        
        vpn.failure = new IllegalStateException("upstream is down");
        assertThat(service.refresh("fake-vpn")).isFalse();
        
        assertThat(service.lookup(ip("198.51.99.7"), null)).hasSize(1);
        assertThat(service.findState("fake-vpn").orElseThrow().getLastError()).contains("upstream is down");
    }
    
    @Test
    void keepsLastGoodDataWhenARefreshShrinksTooMuch() {
        vpn.entries = new ArrayList<>();
        for (int i = 0; i < 100; i++) {
            vpn.entries.add("45.0.0." + (i + 1));
        }
        DetectionService service = service();
        service.refresh("fake-vpn");
        
        vpn.entries = List.of("45.0.0.1");
        assertThat(service.refresh("fake-vpn")).isFalse();
        
        assertThat(service.lookup(ip("45.0.0.50"), null)).hasSize(1);
    }
    
    @Test
    void acceptsAShrunkListOnceTheOldDataIsStale() {
        DetectionService service = service();
        service.apply("fake-vpn", List.of("45.0.0.1", "45.0.0.2", "45.0.0.3", "45.0.0.4"), Instant.now().minus(Duration.ofDays(30L)));
        
        assertThat(service.apply("fake-vpn", List.of("45.0.0.1"), Instant.now())).isTrue();
        
        assertThat(service.lookup(ip("45.0.0.1"), null)).hasSize(1);
        assertThat(service.lookup(ip("45.0.0.2"), null)).isEmpty();
    }
    
    @Test
    void retriesFailedRefreshesSooner() {
        properties.setSchedulingEnabled(true);
        slow = new FakeSource("fake-slow", Category.VPN, null, List.of("45.2.2.2"), Duration.ofHours(24L));
        slow.failure = new IllegalStateException("upstream is down");
        TaskScheduler taskScheduler = mock(TaskScheduler.class);
        @SuppressWarnings("unchecked")
        ObjectProvider<TaskScheduler> scheduler = mock(ObjectProvider.class);
        when(scheduler.getObject()).thenReturn(taskScheduler);
        new DetectionService(List.of(slow), properties, new SnapshotStore(properties), new HostingAsns(Map.of()), new SharedAsns(Set.of()), scheduler).initialize();
        ArgumentCaptor<Runnable> task = ArgumentCaptor.forClass(Runnable.class);
        ArgumentCaptor<Instant> start = ArgumentCaptor.forClass(Instant.class);
        
        verify(taskScheduler).schedule(task.capture(), start.capture());
        task.getValue().run();
        verify(taskScheduler, times(2)).schedule(task.capture(), start.capture());
        assertThat(start.getValue()).isBefore(Instant.now().plus(Duration.ofHours(1L)));
        
        slow.failure = null;
        task.getValue().run();
        verify(taskScheduler, times(3)).schedule(task.capture(), start.capture());
        assertThat(start.getValue()).isAfter(Instant.now().plus(Duration.ofHours(23L)));
    }
    
    @Test
    void ignoresStaleSources() {
        DetectionService service = service();
        service.apply("fake-vpn", List.of("198.51.99.0/24"), Instant.now().minus(Duration.ofDays(30L)));
        
        assertThat(service.lookup(ip("198.51.99.7"), null)).isEmpty();
        assertThat(service.isStale(service.findState("fake-vpn").orElseThrow(), Instant.now())).isTrue();
    }
    
    @Test
    void accumulatesEntriesWithinTheRetention() {
        DetectionService service = service();
        Instant now = Instant.now();
        service.apply("fake-dns", List.of("45.1.1.1"), now.minus(Duration.ofDays(20L)));
        service.apply("fake-dns", List.of("45.1.1.2"), now.minus(Duration.ofDays(5L)));
        service.apply("fake-dns", List.of("45.1.1.3"), now);
        
        assertThat(service.lookup(ip("45.1.1.1"), null)).isEmpty(); // expired
        assertThat(service.lookup(ip("45.1.1.2"), null)).hasSize(1);
        assertThat(service.lookup(ip("45.1.1.3"), null)).hasSize(1);
    }
    
    @Test
    void restoresFromSnapshotsAfterARestart() {
        service().refresh("fake-vpn");
        
        vpn.failure = new IllegalStateException("offline");
        DetectionService restarted = service();
        
        assertThat(restarted.lookup(ip("198.51.99.7"), null)).hasSize(1);
    }
    
    @Test
    void bumpsTheGenerationWhenDataChanges() {
        DetectionService service = service();
        long before = service.getGeneration();
        
        service.refresh("fake-vpn");
        
        assertThat(service.getGeneration()).isGreaterThan(before);
    }
    
    @Test
    void skipsDisabledSources() {
        properties.setDisabledSources(List.of("fake-vpn"));
        DetectionService service = service();
        
        assertThat(service.findState("fake-vpn")).isEmpty();
        assertThat(service.findState("fake-dns")).isPresent();
    }
    
    private static final class FakeSource extends DetectionSource {
        private final Duration retention;
        private List<String> entries;
        private RuntimeException failure;
        
        FakeSource(String id, Category category, Duration retention, List<String> entries) {
            this(id, category, retention, entries, Duration.ofHours(1L));
        }
        
        FakeSource(String id, Category category, Duration retention, List<String> entries, Duration refreshInterval) {
            this(id, category, Confidence.CONFIRMED, retention, entries, refreshInterval);
        }
        
        FakeSource(String id, Category category, Confidence confidence, Duration retention, List<String> entries, Duration refreshInterval) {
            super(id, id, category, confidence, refreshInterval);
            this.retention = retention;
            this.entries = entries;
        }
        
        @Override
        public List<String> fetch() {
            if (failure != null) {
                throw failure;
            }
            return entries;
        }
        
        @Override
        public Duration getRetention() {
            return retention;
        }
    }
}
