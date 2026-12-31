
package io.github.aegisantibot.aegis;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

public class AttackMode {
	public static class Settings {
		public boolean enable = true;
		public int loginsPerSecond = 10;
		public long duration = 120_000L;
	}
	
	private final LongSupplier clock;
	private final RateCounter logins = new RateCounter();
	private final AtomicLong until = new AtomicLong();
	private final AtomicBoolean announced = new AtomicBoolean();
	private volatile Settings settings = new Settings();
	private volatile boolean manual = false;
	
	public AttackMode() {
		this(System::currentTimeMillis);
	}
	
	public AttackMode(LongSupplier clock) {
		this.clock = clock;
	}
	
	public void apply(Settings settings) {
		this.settings = settings != null ? settings : new Settings();
	}
	
	public void recordLogin() {
		Settings current = settings;
		if (!current.enable) { return; }
		long now = clock.getAsLong();
		if (logins.hit(now) >= current.loginsPerSecond) {
			this.raise(now, now + current.duration, false);
		}
	}
	
	public void extend(long untilMillis) {
		this.raise(clock.getAsLong(), untilMillis, true);
	}
	
	private void raise(long now, long target, boolean silent) {
		long previous = until.getAndAccumulate(target, Math::max);
		if (previous <= now) { announced.set(silent); }
	}
	
	public boolean underAttack() {
		return manual || clock.getAsLong() < until.get();
	}
	
	public void setManual(boolean value) {
		this.manual = value;
		if (!value) {
			until.set(0L);
			announced.set(false);
		}
	}
	
	public boolean isManual() {
		return manual;
	}
	
	public long remaining() {
		if (manual) { return -1L; }
		return Math.max(0L, until.get() - clock.getAsLong());
	}
	
	public boolean consumeAnnouncement() {
		if (manual || !this.underAttack()) { return false; }
		return announced.compareAndSet(false, true);
	}
	
	public void clear() {
		until.set(0L);
		manual = false;
		announced.set(false);
	}
}
