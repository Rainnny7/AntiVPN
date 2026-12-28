package me.braydon.antivpn.common;

import lombok.Getter;
import lombok.Setter;

import java.util.concurrent.TimeUnit;

/**
 * This class represents a rate limiter with a token bucket algorithm.
 *
 * @author the cool ai man named ChatGPT
 */
public class RateLimiter {
    @Setter @Getter private int maxTokens; // the maximum number of tokens in the bucket
    private final TimeUnit refillIntervalTimeUnit; // the time unit for the refill interval
    private long tokens; // the current number of tokens in the bucket
    private long lastRefillTimestamp; // the timestamp of the last bucket refill
    
    /**
     * Creates a new rate limiter with the specified parameters.
     *
     * @param maxTokens              the maximum number of tokens in the bucket
     * @param refillIntervalTimeUnit the time unit for the refill interval
     */
    public RateLimiter(int maxTokens, TimeUnit refillIntervalTimeUnit) {
        this.maxTokens = maxTokens;
        this.refillIntervalTimeUnit = refillIntervalTimeUnit;
        this.tokens = maxTokens; // initially the bucket is full
        lastRefillTimestamp = System.currentTimeMillis(); // initial timestamp is the current time
    }
    
    /**
     * Attempts to acquire a token from the bucket. Never blocks.
     *
     * @return true if a token was acquired, false otherwise
     */
    public synchronized boolean tryAcquire() {
        refill(); // refill the bucket if needed
        if (tokens <= 0) {
            return false;
        }
        tokens--;
        return true;
    }
    
    /**
     * Refills the bucket with tokens based on the time elapsed since the last refill.
     */
    private void refill() {
        long currentTime = System.currentTimeMillis(); // Get the current time
        long intervalMillis = refillIntervalTimeUnit.toMillis(1L);
        long tokensToAdd = (currentTime - lastRefillTimestamp) * maxTokens / intervalMillis; // Calculate how many tokens should be added based on the elapsed time and the refill interval
        if (tokensToAdd <= 0L) {
            return; // Keep the timestamp, otherwise frequent calls would never accumulate a whole token
        }
        if (tokens + tokensToAdd >= maxTokens) {
            tokens = maxTokens;
            lastRefillTimestamp = currentTime;
        } else {
            tokens += tokensToAdd;
            lastRefillTimestamp += tokensToAdd * intervalMillis / maxTokens; // Only consume the time used by the added tokens
        }
    }
}