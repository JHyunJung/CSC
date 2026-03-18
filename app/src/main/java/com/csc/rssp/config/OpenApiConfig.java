package com.csc.rssp.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.info.License;
import io.swagger.v3.oas.models.security.OAuthFlow;
import io.swagger.v3.oas.models.security.OAuthFlows;
import io.swagger.v3.oas.models.security.Scopes;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * BE-007 — OpenAPI 3.0 / Swagger UI configuration.
 * Documents all CSC API V2.2 endpoints.
 */
@Configuration
public class OpenApiConfig {

    private final CscRsspProperties rsspProperties;
    private final CscOAuth2Properties oauth2Properties;

    @Autowired
    public OpenApiConfig(CscRsspProperties rsspProperties, CscOAuth2Properties oauth2Properties) {
        this.rsspProperties = rsspProperties;
        this.oauth2Properties = oauth2Properties;
    }

    @Bean
    public OpenAPI cscOpenApi() {
        String baseUrl = rsspProperties.baseUrl();
        String issuer = oauth2Properties.issuer();

        return new OpenAPI()
                .info(new Info()
                        .title("CSC API V2.2 RSSP")
                        .description("Cloud Signature Consortium API V2.2.0.0 — Remote Signing Service Provider")
                        .version("2.2.0.0")
                        .contact(new Contact()
                                .name("CSC RSSP Server")
                                .url(baseUrl))
                        .license(new License()
                                .name("CSC API V2.2.0.0")
                                .url("https://cloudsignatureconsortium.org/")))
                .addSecurityItem(new SecurityRequirement().addList("oauth2"))
                .addSecurityItem(new SecurityRequirement().addList("basicAuth"))
                .components(new Components()
                        .addSecuritySchemes("oauth2",
                                new SecurityScheme()
                                        .type(SecurityScheme.Type.OAUTH2)
                                        .flows(new OAuthFlows()
                                                .authorizationCode(new OAuthFlow()
                                                        .authorizationUrl(issuer + "/csc/v2/oauth2/authorize")
                                                        .tokenUrl(issuer + "/csc/v2/oauth2/token")
                                                        .scopes(new Scopes()
                                                                .addString("service", "Access to service-level APIs")
                                                                .addString("credential", "Access to credential-specific APIs")
                                                                .addString("credential-creation", "Access to credential creation")
                                                                .addString("credential-deletion", "Access to credential deletion")))))
                        .addSecuritySchemes("basicAuth",
                                new SecurityScheme()
                                        .type(SecurityScheme.Type.HTTP)
                                        .scheme("basic")));
    }
}
