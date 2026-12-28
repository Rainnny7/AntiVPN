package me.braydon.antivpn.service;

import inet.ipaddr.IPAddress;
import jakarta.annotation.PostConstruct;
import lombok.NonNull;
import lombok.extern.slf4j.Slf4j;
import me.braydon.antivpn.common.Countries;
import me.braydon.antivpn.common.IPUtils;
import me.braydon.antivpn.common.IpRangeIndex;
import me.braydon.antivpn.exception.impl.APIException;
import me.braydon.antivpn.model.Allowlist;
import me.braydon.antivpn.model.Blacklist;
import me.braydon.antivpn.model.ListAction;
import me.braydon.antivpn.model.ListChange;
import me.braydon.antivpn.repository.AllowlistRepository;
import me.braydon.antivpn.repository.BlacklistRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Operator-managed blacklists and allowlists.
 * <p>
 * Entries are cached in memory and reloaded
 * whenever a list is modified through this service.
 * </p>
 *
 * @author Braydon
 */
@Service
@Slf4j(topic = "Policy Lists")
public class PolicyListService {
    @NonNull private final BlacklistRepository blacklistRepository;
    @NonNull private final AllowlistRepository allowlistRepository;
    
    /**
     * Incremented whenever a list changes.
     */
    @NonNull private final AtomicLong version = new AtomicLong();
    
    @NonNull private volatile Lists lists = new Lists(Set.of(), Set.of(), IpRangeIndex.empty(), Set.of());
    
    public PolicyListService(@NonNull BlacklistRepository blacklistRepository, @NonNull AllowlistRepository allowlistRepository) {
        this.blacklistRepository = blacklistRepository;
        this.allowlistRepository = allowlistRepository;
    }
    
    /**
     * Reload every list from the database.
     */
    @PostConstruct
    public synchronized void reload() {
        Set<String> asnBlacklist = new HashSet<>(), countryBlacklist = new HashSet<>(), allowRanges = new HashSet<>();
        Set<Long> allowAsns = new HashSet<>();
        for (Blacklist blacklist : blacklistRepository.findAll()) {
            for (String entry : blacklist.getEntries()) {
                switch (blacklist.getType()) {
                    case ASN -> parseAsn(entry).ifPresent(asn -> asnBlacklist.add(String.valueOf(asn)));
                    case COUNTRY -> {
                        countryBlacklist.add(entry.trim().toLowerCase(Locale.ROOT));
                        // From before entries were checked, "UK" for example never matches
                        if (!Countries.parseCode(entry).filter(entry::equalsIgnoreCase).isPresent()) {
                            log.warn("Country blacklist entry '{}' isn't a country code and may match nothing, remove it and add the code", entry);
                        }
                    }
                }
            }
        }
        for (Allowlist allowlist : allowlistRepository.findAll()) {
            for (String entry : allowlist.getEntries()) {
                switch (allowlist.getType()) {
                    case IP_RANGE -> allowRanges.add(entry);
                    case ASN -> parseAsn(entry).ifPresent(allowAsns::add);
                }
            }
        }
        lists = new Lists(Set.copyOf(asnBlacklist), Set.copyOf(countryBlacklist), IpRangeIndex.of(allowRanges), Set.copyOf(allowAsns));
        version.incrementAndGet();
        log.info("Loaded {} ASN and {} country blacklist entries, {} range and {} ASN allowlist entries",
            asnBlacklist.size(), countryBlacklist.size(), allowRanges.size(), allowAsns.size());
    }
    
    /**
     * Check if the given address is allowlisted.
     *
     * @param address the address
     * @param asn     the ASN of the address, null if unknown
     * @return true if allowlisted, otherwise false
     */
    public boolean isAllowlisted(@NonNull IPAddress address, Long asn) {
        Lists lists = this.lists;
        return lists.allowRanges().contains(address) || (asn != null && lists.allowAsns().contains(asn));
    }
    
    /**
     * Get the blacklists matching the given ASN and country.
     *
     * @param asn         the ASN, null if unknown
     * @param countryCode the country ISO code, null if unknown
     * @param countryName the country name, null if unknown
     * @return the matching blacklists
     */
    @NonNull
    public Set<Blacklist.BlacklistType> getBlacklists(Long asn, String countryCode, String countryName) {
        Lists lists = this.lists;
        Set<Blacklist.BlacklistType> matched = EnumSet.noneOf(Blacklist.BlacklistType.class);
        if (asn != null && lists.asnBlacklist().contains(String.valueOf(asn))) {
            matched.add(Blacklist.BlacklistType.ASN);
        }
        if ((countryCode != null && lists.countryBlacklist().contains(countryCode.toLowerCase(Locale.ROOT)))
            || (countryName != null && lists.countryBlacklist().contains(countryName.toLowerCase(Locale.ROOT)))) {
            matched.add(Blacklist.BlacklistType.COUNTRY);
        }
        return matched;
    }
    
    /**
     * Add, remove or toggle the given entry of a blacklist.
     *
     * @param type   the type of blacklist
     * @param entry  the entry
     * @param action what to do with the entry
     * @return what changed
     * @throws APIException if the entry is invalid
     */
    public synchronized ListChange modifyBlacklist(@NonNull Blacklist.BlacklistType type, @NonNull String entry, @NonNull ListAction action) {
        Blacklist blacklist = blacklistRepository.findByType(type);
        if (blacklist == null) {
            blacklist = new Blacklist();
            blacklist.setType(type);
            blacklist.setEntries(new HashSet<>());
        }
        Set<String> entries = blacklist.getEntries();
        ListChange change = switch (type) {
            case ASN -> modify(entries, String.valueOf(parseAsn(entry).orElseThrow(() -> invalid("Invalid ASN: " + entry))), action);
            case COUNTRY -> modifyCountries(entries, entry.trim(), action);
        };
        if (change == ListChange.ADDED || change == ListChange.REMOVED) {
            blacklistRepository.save(blacklist);
            reload();
        }
        return change;
    }
    
    /**
     * Add, remove or toggle the given entry of an allowlist.
     *
     * @param type   the type of allowlist
     * @param entry  the entry
     * @param action what to do with the entry
     * @return what changed
     * @throws APIException if the entry is invalid
     */
    public synchronized ListChange modifyAllowlist(@NonNull Allowlist.AllowlistType type, @NonNull String entry, @NonNull ListAction action) {
        String normalized = switch (type) {
            case IP_RANGE -> {
                IPAddress address = IPUtils.parse(entry).orElseThrow(() -> invalid("Invalid IP address or CIDR block: " + entry));
                yield (address.isPrefixed() ? address.toPrefixBlock() : address).toCanonicalString();
            }
            case ASN -> String.valueOf(parseAsn(entry).orElseThrow(() -> invalid("Invalid ASN: " + entry)));
        };
        Allowlist allowlist = allowlistRepository.findByType(type);
        if (allowlist == null) {
            allowlist = new Allowlist();
            allowlist.setType(type);
            allowlist.setEntries(new HashSet<>());
        }
        ListChange change = modify(allowlist.getEntries(), normalized, action);
        if (change == ListChange.ADDED || change == ListChange.REMOVED) {
            allowlistRepository.save(allowlist);
            reload();
        }
        return change;
    }
    
    /**
     * Get every blacklist.
     *
     * @return the blacklists
     */
    @NonNull
    public List<Blacklist> getAllBlacklists() {
        return blacklistRepository.findAll();
    }
    
    /**
     * Get every allowlist.
     *
     * @return the allowlists
     */
    @NonNull
    public List<Allowlist> getAllAllowlists() {
        return allowlistRepository.findAll();
    }
    
    /**
     * Get the current version of the lists.
     *
     * @return the version
     */
    public long getVersion() {
        return version.get();
    }
    
    /**
     * Parse an ASN, accepting "13335" and "AS13335".
     *
     * @param input the input
     * @return the ASN, empty if invalid
     */
    @NonNull
    public static Optional<Long> parseAsn(@NonNull String input) {
        String trimmed = input.trim();
        if (trimmed.regionMatches(true, 0, "AS", 0, 2)) {
            trimmed = trimmed.substring(2);
        }
        try {
            long asn = Long.parseLong(trimmed);
            return asn > 0L && asn <= 4_294_967_295L ? Optional.of(asn) : Optional.empty();
        } catch (NumberFormatException ex) {
            return Optional.empty();
        }
    }
    
    @NonNull
    private static ListChange modify(@NonNull Set<String> entries, @NonNull String entry, @NonNull ListAction action) {
        if (action == ListAction.ADD) {
            return entries.add(entry) ? ListChange.ADDED : ListChange.ALREADY_LISTED;
        }
        if (entries.remove(entry)) {
            return ListChange.REMOVED;
        }
        if (action == ListAction.REMOVE) {
            return ListChange.NOT_LISTED;
        }
        entries.add(entry);
        return ListChange.ADDED;
    }
    
    /**
     * Modify countries, which are stored as their code. Older entries may still be names,
     * so changing a country also clears out any other way it's listed.
     */
    @NonNull
    private static ListChange modifyCountries(@NonNull Set<String> entries, @NonNull String entry, @NonNull ListAction action) {
        Optional<String> code = Countries.parseCode(entry);
        if (code.isEmpty()) {
            // Entries from before they were checked can still be removed
            if (action != ListAction.ADD && entries.removeIf(entry::equalsIgnoreCase)) {
                return ListChange.REMOVED;
            }
            throw invalid("Unknown country: " + entry + ", use its two letter code such as GB");
        }
        if (action == ListAction.ADD && entries.contains(code.get())) {
            return ListChange.ALREADY_LISTED;
        }
        boolean removed = entries.removeIf(existing -> Countries.parseCode(existing).equals(code));
        if (action != ListAction.ADD && removed) {
            return ListChange.REMOVED;
        }
        if (action == ListAction.REMOVE) {
            return ListChange.NOT_LISTED;
        }
        entries.add(code.get());
        return ListChange.ADDED;
    }
    
    @NonNull
    private static APIException invalid(@NonNull String message) {
        return new APIException(HttpStatus.BAD_REQUEST, message);
    }
    
    private record Lists(@NonNull Set<String> asnBlacklist, @NonNull Set<String> countryBlacklist,
                         @NonNull IpRangeIndex allowRanges, @NonNull Set<Long> allowAsns) {}
}
