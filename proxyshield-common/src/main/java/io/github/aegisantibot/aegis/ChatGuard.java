package io.github.aegisantibot.aegis;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;

// gleicher Text von vielen neuen Spielern = Bot-Spam
public class ChatGuard {
	public static class Settings {
		public boolean enable = true;
		public boolean commands = true;
		public int minLetters = 8;
		public int distinct = 4;
		// ohne wechselnde Zahlen erst ab so vielen Spielern
		public int distinctSame = 12;
		public long window = 20_000L;
		public long block = 300_000L;
		public long ipBlock = 600_000L;
	}

	private static final int MAX_SENDERS = 64;

	private final LongSupplier clock;
	private final IPBlocklist blocklist;
	private final LongAdder flagged = new LongAdder();
	private final ConcurrentLinkedQueue<String> purge = new ConcurrentLinkedQueue<>();
	private volatile Settings settings;
	private volatile Cache<String, Set<String>> senders;
	private volatile Cache<String, Set<String>> variants;
	private volatile Cache<String, Boolean> blocked;

	public ChatGuard(IPBlocklist blocklist) {
		this(System::currentTimeMillis, blocklist);
	}

	public ChatGuard(LongSupplier clock, IPBlocklist blocklist) {
		this.clock = clock;
		this.blocklist = blocklist;
		this.apply(new Settings());
	}

	public void apply(Settings settings) {
		Settings next = settings != null ? settings : new Settings();
		this.senders = Caches.expiring(clock, next.window, false);
		this.variants = Caches.expiring(clock, next.window, false);
		this.blocked = Caches.expiring(clock, next.block, false);
		this.settings = next;
	}

	public Settings settings() {
		return settings;
	}

	// true = Spieler rauswerfen
	public boolean inspect(String sender, String ip, String text, boolean command, boolean known) {
		Settings current = settings;
		if (!current.enable || known || sender == null || text == null) { return false; }
		if (command && !current.commands) { return false; }
		String key = normalize(text, command);
		if (key.length() < current.minLetters) { return false; }

		if (blocked.getIfPresent(key) == null) {
			Set<String> names = senders.get(key, k -> ConcurrentHashMap.newKeySet());
			if (names.size() < MAX_SENDERS) { names.add(sender.toLowerCase()); }
			Set<String> numbers = variants.get(key, k -> ConcurrentHashMap.newKeySet());
			if (numbers.size() < MAX_SENDERS) { numbers.add(digitsOf(text)); }
			int needed = numbers.size() >= 2 ? current.distinct : current.distinctSame;
			if (names.size() < needed) { return false; }
			blocked.put(key, Boolean.TRUE);
			// fruehere Absender desselben Texts auch raus
			purge.addAll(names);
		}
		flagged.increment();
		if (ip != null) { blocklist.ban(ip, current.ipBlock); }
		return true;
	}

	// nur Buchstaben bleiben; Befehle bekommen / als Praefix
	public static String normalize(String text, boolean command) {
		String lower = text.toLowerCase();
		StringBuilder builder = new StringBuilder(lower.length() + 1);
		if (command) { builder.append('/'); }
		for (int i = 0; i < lower.length(); i++) {
			char c = lower.charAt(i);
			if (Character.isLetter(c)) { builder.append(c); }
		}
		return builder.toString();
	}

	private static String digitsOf(String text) {
		StringBuilder builder = new StringBuilder();
		for (int i = 0; i < text.length(); i++) {
			char c = text.charAt(i);
			if (c >= '0' && c <= '9') { builder.append(c); }
		}
		return builder.toString();
	}

	public List<String> drainPurge() {
		List<String> result = new ArrayList<>();
		String name;
		while ((name = purge.poll()) != null) { result.add(name); }
		return result;
	}

	public long drainFlagged() {
		return flagged.sumThenReset();
	}

	public void cleanup() {
		senders.cleanUp();
		variants.cleanUp();
		blocked.cleanUp();
	}

	public void clear() {
		senders.invalidateAll();
		variants.invalidateAll();
		blocked.invalidateAll();
	}
}
