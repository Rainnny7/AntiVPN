package me.braydon.antivpn.detection.source;

import lombok.NonNull;
import lombok.experimental.UtilityClass;
import lombok.extern.slf4j.Slf4j;
import me.braydon.antivpn.common.IPUtils;

import java.io.IOException;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.regex.Pattern;

/**
 * Resolves the server hostnames of a provider over DNS.
 *
 * @author Braydon
 */
@UtilityClass
@Slf4j(topic = "HostnameResolver")
final class HostnameResolver {
    /**
     * How many hostnames are looked up at once, kept low to be gentle on the resolver.
     */
    private static final int CONCURRENCY = 16;
    
    /**
     * The most hostnames a single fetch may look up, far above what any provider has.
     */
    private static final int MAX_HOSTNAMES = 10_000;
    
    /**
     * How long all lookups of a single fetch may take together.
     */
    private static final Duration TIMEOUT = Duration.ofMinutes(5L);
    
    private static final Pattern HOSTNAME = Pattern.compile("[a-z0-9_-]+(\\.[a-z0-9_-]+)+");
    
    /**
     * Keep the hostnames that are under the given domain. Hostnames come
     * from upstream, so anything else must never be looked up.
     *
     * @param hostnames the hostnames
     * @param domain    the domain the provider's servers are under
     * @return the lowercase, distinct hostnames under the domain
     */
    @NonNull
    static List<String> underDomain(@NonNull Collection<String> hostnames, @NonNull String domain) {
        Set<String> accepted = new LinkedHashSet<>();
        for (String hostname : hostnames) {
            String normalized = hostname.toLowerCase(Locale.ROOT);
            if (normalized.endsWith("." + domain) && HOSTNAME.matcher(normalized).matches()) {
                accepted.add(normalized);
            }
        }
        return new ArrayList<>(accepted);
    }
    
    /**
     * Resolve every hostname to its public addresses.
     *
     * @param provider        the provider, for logging
     * @param hostnames       the hostnames
     * @param maxFailureRatio the share of hostnames that may fail to resolve
     * @return the addresses of every hostname that resolved
     * @throws IOException if there are no hostnames, none resolve, or too many fail,
     *                     so a partial result never replaces good data
     */
    @NonNull
    static List<String> resolve(@NonNull String provider, @NonNull List<String> hostnames,
                                double maxFailureRatio) throws IOException, InterruptedException {
        return resolve(provider, hostnames, maxFailureRatio, IPUtils::resolveHostname);
    }
    
    @NonNull
    static List<String> resolve(@NonNull String provider, @NonNull List<String> hostnames,
                                double maxFailureRatio, @NonNull Lookup lookup) throws IOException, InterruptedException {
        if (hostnames.isEmpty() || hostnames.size() > MAX_HOSTNAMES) {
            throw new IOException("Unexpected amount of " + provider + " hostnames: " + hostnames.size());
        }
        List<Callable<List<String>>> tasks = new ArrayList<>(hostnames.size());
        for (String hostname : hostnames) {
            tasks.add(() -> lookup.resolve(hostname).stream()
                .filter(address -> IPUtils.parse(address).filter(parsed -> !IPUtils.isReserved(parsed)).isPresent())
                .toList());
        }
        Set<String> addresses = new LinkedHashSet<>();
        int failures = 0;
        try (ExecutorService executor = Executors.newFixedThreadPool(CONCURRENCY, Thread.ofVirtual().factory())) {
            // Lookups still unfinished at the deadline are cancelled and count as failures
            for (Future<List<String>> future : executor.invokeAll(tasks, TIMEOUT.toMillis(), TimeUnit.MILLISECONDS)) {
                if (future.state() != Future.State.SUCCESS || future.resultNow().isEmpty()) {
                    failures++;
                    continue;
                }
                addresses.addAll(future.resultNow());
            }
        }
        if (failures == hostnames.size() || failures > hostnames.size() * maxFailureRatio) {
            throw new IOException(String.format("Failed to resolve %s of %s %s hostnames", failures, hostnames.size(), provider));
        }
        if (failures > 0) {
            log.info("Failed to resolve {} of {} {} hostnames", failures, hostnames.size(), provider);
        }
        return new ArrayList<>(addresses);
    }
    
    /**
     * Looks up the addresses of one hostname.
     */
    @FunctionalInterface
    interface Lookup {
        @NonNull
        List<String> resolve(@NonNull String hostname) throws Exception;
    }
}
