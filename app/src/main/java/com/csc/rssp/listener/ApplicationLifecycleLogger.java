package com.csc.rssp.listener;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.web.servlet.context.ServletWebServerInitializedEvent;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Slf4j
@Component
public class ApplicationLifecycleLogger {

    private final Environment environment;
    private int serverPort;

    public ApplicationLifecycleLogger(Environment environment) {
        this.environment = environment;
    }

    @EventListener
    public void onWebServerInitialized(ServletWebServerInitializedEvent event) {
        this.serverPort = event.getWebServer().getPort();
    }

    @EventListener
    public void onApplicationReady(ApplicationReadyEvent event) {
        String[] profiles = environment.getActiveProfiles();
        String activeProfile = profiles.length > 0 ? String.join(", ", profiles) : "default";
        String dbUrl = environment.getProperty("spring.datasource.url", "N/A");
        boolean tlsEnabled = Boolean.TRUE.equals(environment.getProperty("server.ssl.enabled", Boolean.class, false));
        String baseUrl = environment.getProperty("csc.rssp.base-url", "N/A");

        log.info("""

                ========================================
                  CSC RSSP Server Started
                  Version  : 2.2.0.0
                  Profile  : {}
                  Port     : {}
                  TLS      : {}
                  Database : {}
                  Base URL : {}
                ========================================""",
                activeProfile, serverPort,
                tlsEnabled ? "enabled" : "disabled",
                dbUrl, baseUrl);
    }

    @EventListener
    public void onContextClosed(ContextClosedEvent event) {
        String[] profiles = environment.getActiveProfiles();
        String activeProfile = profiles.length > 0 ? String.join(", ", profiles) : "default";
        log.info("CSC RSSP Server shutting down (profile={})", activeProfile);
    }
}
