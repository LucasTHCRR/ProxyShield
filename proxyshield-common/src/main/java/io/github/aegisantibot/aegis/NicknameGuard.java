package io.github.aegisantibot.aegis;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;

public class NicknameGuard {
	public enum Reason { FORMAT, BLACKLIST, FAMILY, PATTERN, SIGNATURE, RANDOM, ROTATION, LATENCY, CHAT }
	public record Verdict(Reason reason, String detail) {}

	public static class Settings {
		public List<Pattern> whitelist = new ArrayList<>();
		public Pattern format = null;
		public List<Pattern> blacklist = new ArrayList<>();
		
		public boolean rotationEnable = true;
		public boolean rotationOnlyUnderAttack = false;
		public int rotationDistinct = 5;
		public long rotationWindow = 60_000L;
		// ohne Angriff nur bei zufaellig wirkenden Namen
		public int rotationCalmMinScore = 2;
		// ohne Angriff erst ab so vielen verschiedenen auffaelligen Namen sperren
		public int rotationCalmBanNames = 3;

		public boolean familiesEnable = true;
		public boolean familiesOnlyUnderAttack = true;
		public int familiesPrefixLength = 6;
		public int familiesMinLetters = 5;
		public int familiesDistinct = 4;
		public long familiesWindow = 30_000L;
		public long familiesBlock = 600_000L;
		public Set<String> familiesIgnore = new HashSet<>();

		public boolean patternEnable = true;
		public boolean patternOnlyUnderAttack = false;
		public int patternMinDigits = 2;
		public int patternDistinct = 4;
		public int patternDistinctCalm = 8;
		public long patternWindow = 30_000L;
		public long patternBlock = 600_000L;

		public boolean signatureEnable = true;
		public boolean signatureOnlyUnderAttack = true;
		public int signatureDistinct = 6;
		public long signatureWindow = 30_000L;
		public long signatureBlock = 300_000L;

		public boolean randomEnable = false;
		public boolean randomOnlyUnderAttack = true;
		public int randomMinScore = 4;

		public boolean banIp = true;
		public boolean rotationBanOnlyUnderAttack = true;
		public long memory = 3_600_000L;
		// eingelassene Namen so lange merken, um sie nachtraeglich rauszuwerfen
		public boolean purgeEnable = true;
		public long purgeWindow = 120_000L;
		public TreeMap<Integer, Long> sameProgression = new TreeMap<>();
		public TreeMap<Integer, Long> differentProgression = new TreeMap<>();
	}

	private static final int MAX_NICK = 64;
	private static final int MAX_NICKS_PER_WINDOW = 64;
	private static final Pattern CASE_SHAPE = Pattern.compile("[a-z][A-Z][a-z]?[A-Z]");
	private static final double LOG2 = Math.log(2);

	private static final class Offender {
		int violations;
		final Set<String> nicks = new HashSet<>();
	}
	
	private record State(Settings settings, Cache<String, Set<String>> rotations, Cache<String, Set<String>> families, Cache<String, Boolean> familyBlocks, Cache<String, Set<String>> signatures, Cache<String, Boolean> signatureBlocks, Cache<String, Set<String>> patterns, Cache<String, Boolean> patternBlocks, Cache<String, Offender> offenders, Cache<String, Set<String>> recent) {
		List<Cache<?, ?>> all() {
			return List.of(rotations, families, familyBlocks, signatures, signatureBlocks, patterns, patternBlocks, offenders, recent);
		}
	}

	private final LongSupplier clock;
	private final AttackMode attack;
	private final IPBlocklist blocklist;
	private final AtomicLongArray counters = new AtomicLongArray(Reason.values().length);
	private final ConcurrentLinkedQueue<String> purge = new ConcurrentLinkedQueue<>();
	private volatile State state;

	public NicknameGuard(AttackMode attack, IPBlocklist blocklist) {
		this(System::currentTimeMillis, attack, blocklist);
	}
	
	public NicknameGuard(LongSupplier clock, AttackMode attack, IPBlocklist blocklist) {
		this.clock = clock;
		this.attack = attack;
		this.blocklist = blocklist;
		this.apply(new Settings());
	}

	public void apply(Settings settings) {
		Settings next = settings != null ? settings : new Settings();
		this.state = new State(next, Caches.expiring(clock, next.rotationWindow, false), Caches.expiring(clock, next.familiesWindow, false), Caches.expiring(clock, next.familiesBlock, false), Caches.expiring(clock, next.signatureWindow, false), Caches.expiring(clock, next.signatureBlock, false), Caches.expiring(clock, next.patternWindow, false), Caches.expiring(clock, next.patternBlock, false), Caches.expiring(clock, next.memory, true), Caches.expiring(clock, next.purgeWindow, false));
	}
	
	public Settings settings() {
		return state.settings();
	}

	public Verdict inspect(String nick, String ip, boolean known) {
		if (nick == null) { return null; }
		State current = state;
		Settings settings = current.settings();

		if (nick.length() > MAX_NICK) { return this.flag(Reason.FORMAT, "too long"); }
		for (Pattern pattern : settings.whitelist) {
			if (pattern.matcher(nick).matches()) { return null; }
		}
		if (settings.format != null && !settings.format.matcher(nick).matches()) { return this.flag(Reason.FORMAT, "invalid characters or length"); }
		for (Pattern pattern : settings.blacklist) {
			if (pattern.matcher(nick).find()) { return this.flag(Reason.BLACKLIST, pattern.pattern()); }
		}
		if (known) { return null; }

		boolean underAttack = attack.underAttack();
		String lower = nick.toLowerCase();
		
		if (settings.rotationEnable && ip != null && (underAttack || !settings.rotationOnlyUnderAttack) && this.track(current.rotations(), ip, lower, settings.rotationDistinct) && (underAttack || randomScore(nick) >= settings.rotationCalmMinScore)) {
			return this.flag(Reason.ROTATION, "ip used many nicknames");
		}

		if (settings.familiesEnable && (underAttack || !settings.familiesOnlyUnderAttack)) {
			String stem = stem(lower);
			if (stem.length() >= Math.max(1, settings.familiesMinLetters)) {
				String key = stem.substring(0, Math.min(settings.familiesPrefixLength, stem.length()));
				if (!settings.familiesIgnore.contains(key) && this.flagged(current.familyBlocks(), current.families(), key, lower, settings.familiesDistinct, "f:" + key)) {
					return this.flag(Reason.FAMILY, key);
				}
			}
		}

		if (settings.patternEnable && (underAttack || !settings.patternOnlyUnderAttack)) {
			String key = pattern(lower, settings.patternMinDigits);
			if (key != null && !settings.familiesIgnore.contains(key) && this.flagged(current.patternBlocks(), current.patterns(), key, lower, underAttack ? settings.patternDistinct : settings.patternDistinctCalm, "p:" + key)) {
				return this.flag(Reason.PATTERN, key);
			}
		}

		if (settings.signatureEnable && (underAttack || !settings.signatureOnlyUnderAttack) && nick.length() >= 6) {
			String key = lower.charAt(0) + "*" + lower.charAt(lower.length()-1);
			if (this.flagged(current.signatureBlocks(), current.signatures(), key, lower, settings.signatureDistinct, null)) {
				return this.flag(Reason.SIGNATURE, key);
			}
		}

		if (settings.randomEnable && (underAttack || !settings.randomOnlyUnderAttack)) {
			int score = randomScore(nick);
			if (score >= settings.randomMinScore) { return this.flag(Reason.RANDOM, "score " + score); }
		}
		return null;
	}

	private Verdict flag(Reason reason, String detail) {
		counters.incrementAndGet(reason.ordinal());
		return new Verdict(reason, detail);
	}

	public Map<Reason, Long> drainCounters() {
		Map<Reason, Long> result = new EnumMap<>(Reason.class);
		for (Reason reason : Reason.values()) {
			long value = counters.getAndSet(reason.ordinal(), 0L);
			if (value > 0L) { result.put(reason, value); }
		}
		return result;
	}

	private boolean track(Cache<String, Set<String>> windows, String key, String nick, int distinct) {
		Set<String> names = windows.get(key, k -> ConcurrentHashMap.newKeySet());
		if (names.size() < MAX_NICKS_PER_WINDOW) { names.add(nick); }
		return names.size() >= distinct;
	}
	
	private boolean flagged(Cache<String, Boolean> blocks, Cache<String, Set<String>> windows, String key, String nick, int distinct, String recentKey) {
		if (blocks.getIfPresent(key) != null) { return true; }
		if (!this.track(windows, key, nick, distinct)) { return false; }
		blocks.put(key, Boolean.TRUE);
		if (recentKey != null) { this.queuePurge(recentKey); }
		return true;
	}

	private void queuePurge(String recentKey) {
		if (!state.settings().purgeEnable) { return; }
		Set<String> names = state.recent().getIfPresent(recentKey);
		if (names == null) { return; }
		purge.addAll(names);
		state.recent().invalidate(recentKey);
	}

	// Name kam durch alle Checks, fuer spaeteres Rauswerfen merken
	public void admitted(String nick, String ip) {
		if (nick == null) { return; }
		State current = state;
		Settings settings = current.settings();
		String lower = nick.toLowerCase();
		if (ip != null) { this.remember(current, "i:" + ip, lower); }
		String key = pattern(lower, settings.patternMinDigits);
		if (key != null) { this.remember(current, "p:" + key, lower); }
		String stem = stem(lower);
		if (stem.length() >= Math.max(1, settings.familiesMinLetters)) {
			this.remember(current, "f:" + stem.substring(0, Math.min(settings.familiesPrefixLength, stem.length())), lower);
		}
	}

	private void remember(State current, String key, String lower) {
		Set<String> names = current.recent().get(key, k -> ConcurrentHashMap.newKeySet());
		if (names.size() < MAX_NICKS_PER_WINDOW) { names.add(lower); }
	}

	// Namen, die schon drin sind und jetzt raus muessen
	public List<String> drainPurge() {
		List<String> result = new ArrayList<>();
		String nick;
		while ((nick = purge.poll()) != null) { result.add(nick); }
		return result;
	}

	public long punish(String ip, String nick, boolean rotating) {
		if (ip == null) { return 0L; }
		State current = state;
		Settings settings = current.settings();
		Offender offender = current.offenders().get(ip, k -> new Offender());
		long duration;
		int names;
		synchronized (offender) {
			offender.violations++;
			if (nick != null && offender.nicks.size() < 16) {
				offender.nicks.add(nick.toLowerCase());
			}
			if (rotating) {
				offender.nicks.add(" rotation");
			}
			duration = pick(offender.nicks.size() > 1 ? settings.differentProgression : settings.sameProgression, offender.violations);
			names = offender.nicks.size() - (offender.nicks.contains(" rotation") ? 1 : 0);
		}
		// Rotation ohne Angriff: erst bei mehreren auffaelligen Namen sperren, geteilte IPs schonen
		if (rotating && settings.rotationBanOnlyUnderAttack && !attack.underAttack() && names < settings.rotationCalmBanNames) { return 0L; }
		if (duration > 0L && settings.banIp) {
			blocklist.ban(ip, duration);
			this.queuePurge("i:" + ip);
		}
		return duration;
	}

	private static long pick(TreeMap<Integer, Long> table, int violations) {
		if (table == null || table.isEmpty()) { return 0L; }
		Map.Entry<Integer, Long> entry = table.floorEntry(violations);
		if (entry == null) { entry = table.firstEntry(); }
		return entry.getValue();
	}

	public void cleanup() {
		for (Cache<?, ?> cache : state.all()) { cache.cleanUp(); }
	}

	public void clear() {
		for (Cache<?, ?> cache : state.all()) { cache.invalidateAll(); }
	}

	// Buchstaben-Teil + Anzahl End-Ziffern, z.B. bot_123 -> bot_#3
	public static String pattern(String lower, int minDigits) {
		int end = lower.length();
		int digits = 0;
		while (end > 0 && Character.isDigit(lower.charAt(end-1))) { end--; digits++; }
		if (digits < Math.max(1, minDigits) || end < 2) { return null; }
		String head = lower.substring(0, end);
		int letters = 0;
		for (int i = 0; i < head.length(); i++) {
			char c = head.charAt(i);
			if (Character.isDigit(c)) { return null; }
			if (c >= 'a' && c <= 'z') { letters++; }
		}
		if (letters < 2) { return null; }
		return head + "#" + digits;
	}

	public static String stem(String lower) {
		StringBuilder builder = new StringBuilder(lower.length());
		for (int i = 0; i < lower.length(); i++) {
			char c = lower.charAt(i);
			if (c >= 'a' && c <= 'z') { builder.append(c); }
		}
		return builder.toString();
	}

	public static int randomScore(String nick) {
		int start = 0;
		int end = nick.length();
		while (start < end && nick.charAt(start) == '.') { start++; }
		while (end > start && nick.charAt(end-1) == '.') { end--; }
		int length = end - start;
		if (length < 6) { return 0; }
		
		String s = nick.substring(start, end);
		int flips = 0;
		int switches = 0;
		int letters = 0;
		int vowels = 0;
		boolean underscore = false;
		for (int i = 0; i < length; i++) {
			char a = s.charAt(i);
			boolean letter = Character.isLetter(a);
			if (a == '_') { underscore = true; }
			if (letter) {
				letters++;
				if ("aeiouAEIOU".indexOf(a) >= 0) { vowels++; }
			}
			if (i + 1 >= length) { continue; }
			char b = s.charAt(i+1);
			boolean next = Character.isLetter(b);
			if (letter != next && Character.isLetterOrDigit(a) && Character.isLetterOrDigit(b)) { switches++; }
			if (i > 0 && letter && next && Character.isLowerCase(a) != Character.isLowerCase(b)) { flips++; }
		}
		
		int score = 0;
		if (flips >= 3) { score += 2; }
		if (switches >= 3) { score += 2; }
		if (length >= 9 && entropy(s, length) > 0.93) { score += 1; }
		if (letters > 0 && (double) vowels / letters < 0.2) { score += 1; }
		if (!underscore && CASE_SHAPE.matcher(s).find()) { score += 1; }
		return score;
	}
	
	private static double entropy(String s, int length) {
		char[] chars = s.toLowerCase().toCharArray();
		Arrays.sort(chars);
		double entropy = 0.0;
		int run = 1;
		for (int i = 1; i <= chars.length; i++) {
			if (i < chars.length && chars[i] == chars[i-1]) {
				run++;
				continue;
			}
			double p = (double) run / length;
			entropy -= p * (Math.log(p) / LOG2);
			run = 1;
		}
		return entropy / (Math.log(length) / LOG2);
	}

	public static List<Pattern> compile(List<String> regexes, Consumer<String> onError) {
		List<Pattern> result = new ArrayList<>();
		if (regexes == null) { return result; }
		for (String regex : regexes) {
			if (regex == null || regex.isBlank()) { continue; }
			try {
				result.add(Pattern.compile(regex));
			} catch (Throwable ex) {
				if (onError != null) { onError.accept(regex); }
			}
		}
		return Collections.unmodifiableList(result);
	}
}
