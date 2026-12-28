package me.braydon.antivpn.common;

import lombok.NonNull;
import lombok.experimental.UtilityClass;

import java.text.Normalizer;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Turns what people call a country into its ISO code.
 *
 * @author Braydon
 */
@UtilityClass
public final class Countries {
    /**
     * ISO codes by code and by English name.
     */
    private static final Map<String, String> CODES = new HashMap<>();
    
    static {
        for (String code : Locale.getISOCountries()) {
            CODES.put(simplify(code), code);
            CODES.put(simplify(Locale.of("", code).getDisplayCountry(Locale.ENGLISH)), code);
        }
        CODES.put("xk", "XK"); // Not an ISO code, but what MaxMind uses for Kosovo
        CODES.put("kosovo", "XK");
        CODES.put("uk", "GB");
        CODES.put("usa", "US");
        CODES.put("turkey", "TR");
    }
    
    /**
     * Get the ISO code of a country, ignoring case and accents.
     *
     * @param input the code or English name, such as "GB", "UK" or "United Kingdom"
     * @return the two letter code, empty if unknown
     */
    @NonNull
    public static Optional<String> parseCode(@NonNull String input) {
        return Optional.ofNullable(CODES.get(simplify(input)));
    }
    
    @NonNull
    private static String simplify(@NonNull String input) {
        return Normalizer.normalize(input.trim(), Normalizer.Form.NFD)
            .replaceAll("\\p{M}", "")
            .toLowerCase(Locale.ROOT)
            .replaceFirst("^the ", "");
    }
}
