package com.csc.rssp.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableAsync;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.Executor;

/**
 * INF-006: Async configuration for audit log persistence.
 * A dedicated small thread pool isolates audit I/O from the request-handling threads.
 */
@Configuration
@EnableAsync
public class AsyncConfig {

    /**
     * Thread pool used exclusively by AuditLogService#logRequest.
     * Core size 2, max 4 — keeps DB write pressure low while handling bursts.
     * Queue capacity 500 prevents memory growth under sustained load.
     */
    @Bean(name = "auditLogExecutor")
    public Executor auditLogExecutor() {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(4);
        executor.setQueueCapacity(500);
        executor.setThreadNamePrefix("audit-log-");
        executor.setWaitForTasksToCompleteOnShutdown(true);
        executor.setAwaitTerminationSeconds(10);
        executor.initialize();
        return executor;
    }
}
