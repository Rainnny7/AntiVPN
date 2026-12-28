package me.braydon.antivpn.controller;

import lombok.NonNull;
import lombok.extern.slf4j.Slf4j;
import me.braydon.antivpn.common.AuthUtils;
import me.braydon.antivpn.common.Countries;
import me.braydon.antivpn.model.APIKey;
import me.braydon.antivpn.model.Blacklist;
import me.braydon.antivpn.model.ListAction;
import me.braydon.antivpn.model.ListChange;
import me.braydon.antivpn.service.PolicyListService;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * @author Braydon
 */
@RestController
@RequestMapping(value = "/blacklist", produces = MediaType.APPLICATION_JSON_VALUE)
@Slf4j(topic = "Blacklist Controller")
public final class BlacklistController {
    @NonNull private final PolicyListService policyListService;
    
    public BlacklistController(@NonNull PolicyListService policyListService) {
        this.policyListService = policyListService;
    }
    
    /**
     * Modify the blacklist.
     * <p>
     * Without an action, the given entry is added to
     * the blacklist if it doesn't exist, and removed if it does.
     * </p>
     *
     * @param type  the type of blacklist to modify
     * @param entry the entry to add/remove to/from the blacklist
     * @param action whether to add, remove or toggle the entry
     * @return the json response
     * @see Blacklist for blacklist
     * @see Blacklist.BlacklistType for blacklist type
     */
    @PostMapping("/modify")
    public ResponseEntity<Map<String, String>> blacklist(@RequestParam @NonNull Blacklist.BlacklistType type,
                                                         @RequestParam @NonNull String entry,
                                                         @RequestParam(defaultValue = "TOGGLE") @NonNull ListAction action) {
        AuthUtils.validatePermissions(APIKey.Permission.MANAGE_BLACKLIST); // Validate permissions
        ListChange change = policyListService.modifyBlacklist(type, entry, action);
        String stored = type == Blacklist.BlacklistType.COUNTRY ? Countries.parseCode(entry).orElse(entry.trim()) : entry.trim();
        return ResponseEntity.ok(Map.of(
            "blacklist", type.name(),
            "message", String.format("Entry '%s' %s", stored, change.getDescription())
        ));
    }
    
    /**
     * List all blacklists.
     *
     * @return the json response
     * @see Blacklist for blacklist
     */
    @GetMapping("/list")
    public ResponseEntity<List<Blacklist>> list() {
        AuthUtils.validatePermissions(APIKey.Permission.MANAGE_BLACKLIST); // Validate permissions
        return ResponseEntity.ok(policyListService.getAllBlacklists());
    }
}
