package me.braydon.antivpn.model;

/**
 * What to do with an entry of an operator list.
 *
 * @author Braydon
 */
public enum ListAction {
    /**
     * Add the entry if it isn't listed, otherwise remove it.
     */
    TOGGLE,
    ADD,
    REMOVE
}
