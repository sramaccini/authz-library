package com.logicwarez.authz.session;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.ResourceLoader;
import org.springframework.data.redis.serializer.RedisSerializer;

/** Serialization of sessions on Redis that does not fail on attributes from another version. */
@AutoConfiguration
@ConditionalOnClass(RedisSerializer.class)
public class SessionAutoConfiguration {

    /** Name under which Spring Session Data Redis looks up the attribute serializer. */
    public static final String SESSION_SERIALIZER = "springSessionDefaultRedisSerializer";

    @Bean(SESSION_SERIALIZER)
    @ConditionalOnMissingBean(name = SESSION_SERIALIZER)
    RedisSerializer<Object> springSessionDefaultRedisSerializer(ResourceLoader resourceLoader) {
        return new TolerantSessionSerializer(resourceLoader.getClassLoader());
    }
}
