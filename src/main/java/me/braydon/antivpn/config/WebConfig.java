package me.braydon.antivpn.config;

import lombok.NonNull;
import me.braydon.antivpn.model.ListAction;
import org.springframework.context.annotation.Configuration;
import org.springframework.format.FormatterRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.Locale;

/**
 * Configures how request parameters are read.
 *
 * @author Braydon
 */
@Configuration
public class WebConfig implements WebMvcConfigurer {
    @Override
    public void addFormatters(@NonNull FormatterRegistry registry) {
        // Lets clients send "add" as well as "ADD"
        registry.addConverter(String.class, ListAction.class, action -> ListAction.valueOf(action.trim().toUpperCase(Locale.ROOT)));
    }
}
