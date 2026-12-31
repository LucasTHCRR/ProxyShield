package io.github.aegisantibot.aegis;

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Expiry;

public class IPBlocklist {
	private final LongSupplier clock;
	private final Cache<String, Long> bans;
	
	public IPBlocklist() {
		this(System::currentTimeMillis);
	}
	
	public IPBlocklist(LongSupplier clock) {
		this.clock = clock;
		this.bans = Caffeine.newBuilder().maximumSize(Caches.MAX_ENTRIES).ticker(Caches.ticker(clock)).expireAfter(new Expiry<String, Long>() {
			public long expireAfterCreate(String key, Long until, long currentTime) {
				return TimeUnit.MILLISECONDS.toNanos(Math.max(1L, until - clock.getAsLong()));
			}
			public long expireAfterUpdate(String key, Long until, long currentTime, long currentDuration) {
				return expireAfterCreate(key, until, currentTime);
			}
			public long expireAfterRead(String key, Long until, long currentTime, long currentDuration) {
				return currentDuration;
			}
		}).build();
	}
	
	public void ban(String ip, long duration) {
		if (ip == null || duration <= 0L) { return; }
		long until = clock.getAsLong() + duration;
		Long current = bans.getIfPresent(ip);
		if (current != null && current >= until) { return; }
		bans.put(ip, until);
	}
	
	public long remaining(String ip) {
		if (ip == null) { return 0L; }
		Long until = bans.getIfPresent(ip);
		return until != null ? Math.max(0L, until - clock.getAsLong()) : 0L;
	}
	
	public int size() {
		bans.cleanUp();
		return (int) bans.estimatedSize();
	}
	
	public void cleanup() {
		bans.cleanUp();
	}
	
	public void clear() {
		bans.invalidateAll();
	}
}
