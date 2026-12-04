package com.logicwarez.authz.rbac;

import javax.sql.DataSource;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.springframework.beans.factory.InitializingBean;

/**
 * Applies the RBAC migrations at startup with a private Flyway instance. It is not a bean of type Flyway:
 * otherwise Spring Boot's auto-configuration would turn off the application's Flyway.
 */
public class RbacSchemaMigrator implements InitializingBean {

    private final DataSource dataSource;
    private final RbacProperties.Flyway properties;
    private final String schema;

    public RbacSchemaMigrator(DataSource dataSource, RbacProperties.Flyway properties, String schema) {
        this.dataSource = dataSource;
        this.properties = properties;
        this.schema = schema == null || schema.isBlank() ? null : schema;
    }

    @Override
    public void afterPropertiesSet() {
        if (!properties.enabled()) {
            return;
        }
        FluentConfiguration flyway = Flyway.configure()
                .dataSource(dataSource)
                .locations(properties.locations().toArray(String[]::new))
                .table(properties.table())
                .outOfOrder(properties.outOfOrder())
                // Schema already used by the application: start from scratch without rejecting a non-empty schema
                .baselineOnMigrate(true)
                .baselineVersion("0");
        if (schema != null) {
            // Schema created if missing; history and tables in that schema (search_path of the migrations)
            flyway.schemas(schema).defaultSchema(schema);
        }
        flyway.load().migrate();
    }
}
