package io.github.aegisantibot.aegis;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;

public class PingGuard {
	public static class Settings {
		public boolean enable = true;
		public int perSecond = 20;
		public long duration = 120_000L;
		public boolean enterAttack = true;
		public boolean hideIcon = true;
		public int ipLimit = 8;
		public long ipWindow = 10_000L;
		public long block = 300_000L;
		public java.util.List<String> whitelist = new java.util.ArrayList<>();
	}
	
	private final LongSupplier clock;
	private final AttackMode attack;
	private final IPBlocklist blocklist;
	private final RateCounter rate = new RateCounter();
	private final AtomicLong until = new AtomicLong();
	private final AtomicBoolean announced = new AtomicBoolean();
	private final LongAdder blocked = new LongAdder();
	private volatile Settings settings;
	private volatile Cache<String, AtomicInteger> perIp;
	
	public PingGuard(AttackMode attack, IPBlocklist blocklist) { 
		this(System::currentTimeMillis, attack, blocklist);
	}
	
	public PingGuard(LongSupplier clock, AttackMode attack, IPBlocklist blocklist) {
		this.clock = clock;
		this.attack = attack;
		this.blocklist = blocklist;
		this.apply(new Settings());
	}
	
	public void apply(Settings settings) {
		Settings next = settings != null ? settings : new Settings();
		this.perIp = Caches.expiring(clock, next.ipWindow, false);
		this.settings = next;
	}
	
	public boolean record(String ip, boolean known) {
		Settings current = settings;
		if (!current.enable) { return false; }
		long now = clock.getAsLong();
		
		if (rate.hit(now) >= current.perSecond) {
			long target = now + current.duration;
			long previous = until.getAndAccumulate(target, Math::max);
			if (previous <= now) { announced.set(false); }
			if (current.enterAttack) { attack.extend(target); }
		}
		if (known || ip == null || whitelisted(current, ip)) { return false; }
		
		if (perIp.get(ip, k -> new AtomicInteger()).incrementAndGet() <= current.ipLimit) { return false; }
		blocklist.ban(ip, current.block);
		blocked.increment();
		return true;
	}
	
	// IP oder Praefix, z.B. 51.89.
	private static boolean whitelisted(Settings current, String ip) {
		for (String entry : current.whitelist) {
			if (entry != null && !entry.isEmpty() && ip.startsWith(entry)) { return true; }
		}
		return false;
	}

	public boolean underAttack() {
		return clock.getAsLong() < until.get();
	}
	
	public boolean hideIcon() {
		return settings.hideIcon && (attack.isManual() || this.underAttack());
	}
	
	public boolean consumeAnnouncement() {
		if (!this.underAttack()) { return false; }
		return announced.compareAndSet(false, true);
	}
	
	public long drainBlocked() {
		return blocked.sumThenReset();
	}
	
	public void cleanup() {
		perIp.cleanUp();
	}
	
	public void clear() {
		perIp.invalidateAll();
		until.set(0L);
		announced.set(false);
	}
}
