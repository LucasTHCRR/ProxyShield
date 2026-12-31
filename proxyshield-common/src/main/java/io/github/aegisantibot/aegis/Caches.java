package io.github.aegisantibot.aegis;

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;

final class Caches {
	static final int MAX_ENTRIES = 100_000;

	private Caches() {}

	static Ticker ticker(LongSupplier clock) {
		return () -> TimeUnit.MILLISECONDS.toNanos(clock.getAsLong());
	}

	static <V> Cache<String, V> expiring(LongSupplier clock, long millis, boolean afterAccess) {
		Caffeine<Object, Object> builder = Caffeine.newBuilder().maximumSize(MAX_ENTRIES).ticker(ticker(clock));
		long duration = Math.max(1L, millis);
		return (afterAccess ? builder.expireAfterAccess(duration, TimeUnit.MILLISECONDS) : builder.expireAfterWrite(duration, TimeUnit.MILLISECONDS)).build();
	}
}
