package me.braydon.antivpn.model;

import lombok.Getter;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;

/**
 * What modifying an operator list did.
 *
 * @author Braydon
 */
@RequiredArgsConstructor @Getter
public enum ListChange {
    ADDED("was added"),
    REMOVED("was removed"),
    ALREADY_LISTED("is already listed"),
    NOT_LISTED("is not listed");
    
    /**
     * The end of the sentence shown to the operator.
     */
    @NonNull private final String description;
}
