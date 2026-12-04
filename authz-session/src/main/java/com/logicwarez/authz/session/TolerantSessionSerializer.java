package com.logicwarez.authz.session;

import java.util.concurrent.atomic.AtomicBoolean;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.serializer.JdkSerializationRedisSerializer;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.data.redis.serializer.SerializationException;

/**
 * Java serialization of session attributes on Redis, like Spring Session's default one, except that an
 * unreadable attribute (renamed class or another serialVersionUID, written by another version of the
 * application) becomes null instead of failing the request with 500. Spring Session drops null attributes:
 * without a {@link SessionContext} the session counts as absent (401, or a new login on /bff/login).
 */
public class TolerantSessionSerializer implements RedisSerializer<Object> {

    private static final Logger log = LoggerFactory.getLogger(TolerantSessionSerializer.class);

    private final JdkSerializationRedisSerializer delegate;
    private final AtomicBoolean warned = new AtomicBoolean();

    public TolerantSessionSerializer(ClassLoader classLoader) {
        this.delegate = new JdkSerializationRedisSerializer(classLoader);
    }

    @Override
    public byte[] serialize(Object value) {
        return delegate.serialize(value);
    }

    @Override
    public Object deserialize(byte[] bytes) {
        try {
            return delegate.deserialize(bytes);
        } catch (SerializationException e) {
            // An old attribute stays in Redis until the session expires: warn only once
            if (warned.compareAndSet(false, true)) {
                log.warn("Unreadable session attribute, ignored (written by another version?): {}",
                        e.getMostSpecificCause().toString());
            } else {
                log.debug("Unreadable session attribute, ignored: {}", e.getMostSpecificCause().toString());
            }
            return null;
        }
    }
}
