package me.braydon.antivpn.service;

import me.braydon.antivpn.common.IPUtils;
import me.braydon.antivpn.exception.impl.APIException;
import me.braydon.antivpn.model.Allowlist;
import me.braydon.antivpn.model.Blacklist;
import me.braydon.antivpn.model.ListAction;
import me.braydon.antivpn.model.ListChange;
import me.braydon.antivpn.repository.AllowlistRepository;
import me.braydon.antivpn.repository.BlacklistRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PolicyListServiceTest {
    private final List<Blacklist> blacklists = new ArrayList<>();
    private final List<Allowlist> allowlists = new ArrayList<>();
    private PolicyListService service;
    
    @BeforeEach
    void setUp() {
        BlacklistRepository blacklistRepository = mock(BlacklistRepository.class);
        when(blacklistRepository.findAll()).thenAnswer(invocation -> List.copyOf(blacklists));
        when(blacklistRepository.findByType(any())).thenAnswer(invocation -> blacklists.stream()
            .filter(blacklist -> blacklist.getType() == invocation.getArgument(0)).findFirst().orElse(null));
        when(blacklistRepository.save(any())).thenAnswer(invocation -> {
            Blacklist blacklist = invocation.getArgument(0);
            if (!blacklists.contains(blacklist)) {
                blacklists.add(blacklist);
            }
            return blacklist;
        });
        
        AllowlistRepository allowlistRepository = mock(AllowlistRepository.class);
        when(allowlistRepository.findAll()).thenAnswer(invocation -> List.copyOf(allowlists));
        when(allowlistRepository.findByType(any())).thenAnswer(invocation -> allowlists.stream()
            .filter(allowlist -> allowlist.getType() == invocation.getArgument(0)).findFirst().orElse(null));
        when(allowlistRepository.save(any())).thenAnswer(invocation -> {
            Allowlist allowlist = invocation.getArgument(0);
            if (!allowlists.contains(allowlist)) {
                allowlists.add(allowlist);
            }
            return allowlist;
        });
        
        service = new PolicyListService(blacklistRepository, allowlistRepository);
        service.reload();
    }
    
    @Test
    void parsesAsns() {
        assertThat(PolicyListService.parseAsn("13335")).contains(13335L);
        assertThat(PolicyListService.parseAsn(" AS13335 ")).contains(13335L);
        assertThat(PolicyListService.parseAsn("as4294967295")).contains(4_294_967_295L);
        assertThat(PolicyListService.parseAsn("0")).isEmpty();
        assertThat(PolicyListService.parseAsn("4294967296")).isEmpty();
        assertThat(PolicyListService.parseAsn("-5")).isEmpty();
        assertThat(PolicyListService.parseAsn("AS")).isEmpty();
        assertThat(PolicyListService.parseAsn("cloudflare")).isEmpty();
    }
    
    @Test
    void togglesAsnBlacklist() {
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "AS14061", ListAction.TOGGLE)).isEqualTo(ListChange.ADDED);
        assertThat(service.getBlacklists(14061L, null, null)).containsExactly(Blacklist.BlacklistType.ASN);
        
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "14061", ListAction.TOGGLE)).isEqualTo(ListChange.REMOVED);
        assertThat(service.getBlacklists(14061L, null, null)).isEmpty();
    }
    
    @Test
    void matchesCountriesByCodeOrName() {
        service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "GB", ListAction.TOGGLE);
        service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "Sweden", ListAction.TOGGLE);
        
        assertThat(service.getBlacklists(null, "gb", "United Kingdom")).containsExactly(Blacklist.BlacklistType.COUNTRY);
        assertThat(service.getBlacklists(null, "SE", "sweden")).containsExactly(Blacklist.BlacklistType.COUNTRY);
        assertThat(service.getBlacklists(null, "US", "United States")).isEmpty();
        assertThat(service.getBlacklists(null, null, null)).isEmpty();
    }
    
    @Test
    void removesCountriesIgnoringCase() {
        service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "GB", ListAction.TOGGLE);
        
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "gb", ListAction.TOGGLE)).isEqualTo(ListChange.REMOVED);
        assertThat(service.getBlacklists(null, "GB", "United Kingdom")).isEmpty();
    }
    
    @Test
    void storesCountriesAsTheirCode() {
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, " uk ", ListAction.ADD)).isEqualTo(ListChange.ADDED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "United Kingdom", ListAction.ADD)).isEqualTo(ListChange.ALREADY_LISTED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "the netherlands", ListAction.ADD)).isEqualTo(ListChange.ADDED);
        assertThat(blacklists.getFirst().getEntries()).containsExactlyInAnyOrder("GB", "NL");
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "UK", ListAction.REMOVE)).isEqualTo(ListChange.REMOVED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "UK", ListAction.REMOVE)).isEqualTo(ListChange.NOT_LISTED);
        assertThatThrownBy(() -> service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "Atlantis", ListAction.ADD)).isInstanceOf(APIException.class);
    }
    
    @Test
    void replacesOrRemovesOlderCountryEntries() {
        Blacklist blacklist = new Blacklist();
        blacklist.setType(Blacklist.BlacklistType.COUNTRY);
        blacklist.setEntries(new HashSet<>(Set.of("UK", "Sweden", "Atlantis")));
        blacklists.add(blacklist);
        service.reload();
        assertThat(service.getBlacklists(null, "SE", "Sweden")).containsExactly(Blacklist.BlacklistType.COUNTRY); // Still works
        
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "GB", ListAction.ADD)).isEqualTo(ListChange.ADDED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "SE", ListAction.REMOVE)).isEqualTo(ListChange.REMOVED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "atlantis", ListAction.REMOVE)).isEqualTo(ListChange.REMOVED);
        assertThat(blacklist.getEntries()).containsExactly("GB");
    }
    
    @Test
    void addingOrRemovingTwiceChangesNothing() {
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "AS14061", ListAction.ADD)).isEqualTo(ListChange.ADDED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "14061", ListAction.ADD)).isEqualTo(ListChange.ALREADY_LISTED);
        assertThat(service.getBlacklists(14061L, null, null)).containsExactly(Blacklist.BlacklistType.ASN);
        
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "14061", ListAction.REMOVE)).isEqualTo(ListChange.REMOVED);
        assertThat(service.modifyBlacklist(Blacklist.BlacklistType.ASN, "14061", ListAction.REMOVE)).isEqualTo(ListChange.NOT_LISTED);
        assertThat(service.getBlacklists(14061L, null, null)).isEmpty();
    }
    
    @Test
    void rejectsInvalidEntries() {
        assertThatThrownBy(() -> service.modifyBlacklist(Blacklist.BlacklistType.ASN, "nope", ListAction.TOGGLE)).isInstanceOf(APIException.class);
        assertThatThrownBy(() -> service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, " ", ListAction.TOGGLE)).isInstanceOf(APIException.class);
        assertThatThrownBy(() -> service.modifyAllowlist(Allowlist.AllowlistType.IP_RANGE, "999.0.0.0/8", ListAction.TOGGLE)).isInstanceOf(APIException.class);
        assertThatThrownBy(() -> service.modifyAllowlist(Allowlist.AllowlistType.ASN, "AS0", ListAction.TOGGLE)).isInstanceOf(APIException.class);
    }
    
    @Test
    void allowlistsRangesAndAsns() {
        service.modifyAllowlist(Allowlist.AllowlistType.IP_RANGE, "89.35.28.0/24", ListAction.TOGGLE);
        service.modifyAllowlist(Allowlist.AllowlistType.ASN, "AS1221", ListAction.TOGGLE);
        
        assertThat(service.isAllowlisted(IPUtils.parseAddress("89.35.28.131").orElseThrow(), null)).isTrue();
        assertThat(service.isAllowlisted(IPUtils.parseAddress("89.35.29.1").orElseThrow(), null)).isFalse();
        assertThat(service.isAllowlisted(IPUtils.parseAddress("1.128.0.1").orElseThrow(), 1221L)).isTrue();
        assertThat(allowlists.getFirst().getEntries()).contains("89.35.28.0/24");
    }
    
    @Test
    void normalizesAllowlistedRanges() {
        service.modifyAllowlist(Allowlist.AllowlistType.IP_RANGE, "89.35.28.77/24", ListAction.TOGGLE);
        
        assertThat(allowlists.getFirst().getEntries()).containsExactly("89.35.28.0/24");
    }
    
    @Test
    void bumpsTheVersionOnChanges() {
        long before = service.getVersion();
        
        service.modifyBlacklist(Blacklist.BlacklistType.COUNTRY, "GB", ListAction.TOGGLE);
        
        assertThat(service.getVersion()).isGreaterThan(before);
    }
}
