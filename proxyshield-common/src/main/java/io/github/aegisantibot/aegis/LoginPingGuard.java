package io.github.aegisantibot.aegis;

import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

// Ping waehrend des Logins: Encryption Request bis Encryption Response
public class LoginPingGuard {
	public static class Settings {
		public boolean enable = true;
		public boolean onlyUnderAttack = true;
		public long maxPing = 450L;
		public int minRandomScore = 3;
	}

	public record Result(long ping, boolean flagged) {}

	private final LongSupplier nanos;
	private final AttackMode attack;
	private final Cache<Object, Long> pending = Caffeine.newBuilder().weakKeys().expireAfterWrite(30, TimeUnit.SECONDS).maximumSize(Caches.MAX_ENTRIES).build();
	private volatile Settings settings = new Settings();

	public LoginPingGuard(AttackMode attack) {
		this(System::nanoTime, attack);
	}

	public LoginPingGuard(LongSupplier nanos, AttackMode attack) {
		this.nanos = nanos;
		this.attack = attack;
	}

	public void apply(Settings settings) {
		this.settings = settings != null ? settings : new Settings();
	}

	public Settings settings() {
		return settings;
	}

	public void requestSent(Object connection) {
		if (connection != null && settings.enable) { pending.put(connection, nanos.getAsLong()); }
	}

	// -1 = keine Messung (Offline-Mode oder Request nicht gesehen)
	public long responseReceived(Object connection) {
		if (connection == null) { return -1L; }
		Long sent = pending.getIfPresent(connection);
		if (sent == null) { return -1L; }
		pending.invalidate(connection);
		return TimeUnit.NANOSECONDS.toMillis(nanos.getAsLong() - sent);
	}

	// Ping allein kickt nie, nur zusammen mit einem zufaellig wirkenden Namen
	public Result check(long ping, String nick, boolean known) {
		Settings current = settings;
		if (!current.enable || ping < 0L || known || nick == null) { return new Result(ping, false); }
		if (current.onlyUnderAttack && !attack.underAttack()) { return new Result(ping, false); }
		boolean slow = ping > current.maxPing;
		boolean random = NicknameGuard.randomScore(nick) >= current.minRandomScore;
		return new Result(ping, slow && random);
	}

	public void forget(Object connection) {
		if (connection != null) { pending.invalidate(connection); }
	}

	public void cleanup() {
		pending.cleanUp();
	}

	public void clear() {
		pending.invalidateAll();
	}
}
