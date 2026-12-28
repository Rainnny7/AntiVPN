package me.braydon.antivpn.metric.impl;

import com.influxdb.client.domain.WritePrecision;
import com.influxdb.client.write.Point;
import lombok.NonNull;
import me.braydon.antivpn.metric.MetricTracker;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

/**
 * @author Braydon
 */
public final class DatabaseTracker extends MetricTracker {
    private final ConcurrentHashMap<DatabaseType, ResponseTimes> responseTimes = new ConcurrentHashMap<>(); // Response times
    private final AtomicInteger cacheHits = new AtomicInteger(), cacheMisses = new AtomicInteger(); // Cache stats
    
    public DatabaseTracker() {
        super(TimeUnit.SECONDS.toMillis(5L));
    }
    
    /**
     * Execute this tracker.
     * <p>
     * This method will only
     * be invoked at the given
     * interval for this tracker.
     * </p>
     *
     * @see Point for point
     */
    @Override
    public void track(@NonNull List<Point> chain) {
        // Response times
        for (DatabaseType databaseType : DatabaseType.values()) {
            ResponseTimes responseTimes = this.responseTimes.remove(databaseType);
            long averageResponseTime = responseTimes == null ? 0L : responseTimes.total() / responseTimes.count();
            chain.add(Point.measurement("databaseResponseTimes")
                          .addTag("type", databaseType.name())
                          .addField("value", averageResponseTime));
        }
        
        // Cache stats
        BiFunction<String, Integer, Point> getCachePoint = (tag, value) -> Point.measurement("cache")
                                                                               .addTag("type", tag)
                                                                               .addField("value", value)
                                                                               .time(Instant.now().toEpochMilli(), WritePrecision.MS);
        chain.add(getCachePoint.apply("HIT", cacheHits.getAndSet(0)));
        chain.add(getCachePoint.apply("MISS", cacheMisses.getAndSet(0)));
    }
    
    /**
     * Update the response time for a database.
     *
     * @param type the type of database
     * @param time the response time
     * @see DatabaseType for database
     */
    public void submitResponseTime(@NonNull DatabaseType type, long time) {
        // Only totals are kept, as nothing drains them when InfluxDB is disabled
        responseTimes.merge(type, new ResponseTimes(1L, time), (current, added) ->
            new ResponseTimes(current.count() + added.count(), current.total() + added.total()));
    }
    
    /**
     * Submit a cache hit to this tracker.
     */
    public void submitCacheHit() {
        cacheHits.incrementAndGet();
    }
    
    /**
     * Submit a cache miss to this tracker.
     */
    public void submitCacheMiss() {
        cacheMisses.incrementAndGet();
    }
    
    /**
     * The databases to keep track of.
     */
    public enum DatabaseType {
        MARIADB,
        REDIS,
        INFLUXDB
    }
    
    /**
     * The response times submitted since the last interval.
     *
     * @param count the amount of responses
     * @param total the total response time
     */
    private record ResponseTimes(long count, long total) {}
}
