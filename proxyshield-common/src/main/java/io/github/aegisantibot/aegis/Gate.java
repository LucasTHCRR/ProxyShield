package io.github.aegisantibot.aegis;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

import com.github.benmanes.caffeine.cache.Cache;

import io.github.aegisantibot.aegis.NicknameGuard.Reason;
import io.github.aegisantibot.aegis.NicknameGuard.Verdict;

// alle Entscheidungen ohne Netzwerk, damit sie testbar sind
public class Gate {
	public enum Action { ALLOW, REJECT, BLOCKED, VERIFY }
	public enum Counter { VERIFY, PURGE, IDLE, CLIENT, CAPTCHA, CAPTCHA_FAILED }
	public enum ChatResult { PASS, HIDE, KICK, SOLVED }
	public record Decision(Action action, String detail, long duration) {}
	public record Kick(Object session, String nick, String ip, String reason, boolean verify) {}

	public static class Settings {
		public boolean nicknameEnable = true;
		// bei Angriff muessen neue Spieler einmal neu verbinden
		public boolean verifyEnable = true;
		public long verifyMinDelay = 1_500L;
		public long verifyWindow = 120_000L;
		public long verifyRemember = 86_400_000L;
		// beim Angriffsstart muessen so frisch Eingeloggte auch neu verbinden
		public long recentWindow = 15_000L;
		// keine Bewegung nach dem Spawn
		public boolean idleEnable = true;
		public boolean idleOnlyUnderAttack = true;
		public long idleTimeout = 45_000L;
		// gleiche Client-Einstellungen bei vielen neuen Spielern
		public boolean clientEnable = true;
		public int clientDistinct = 8;
		public long clientWindow = 30_000L;
		public long clientBlock = 300_000L;
		// Einstellungen, die bekannte Spieler nutzen, nie sperren
		public int clientKnownExempt = 2;
		public long clientKnownMemory = 86_400_000L;
		// Karten-Captcha fuer Neue waehrend eines Angriffs
		public boolean captchaEnable = true;
		public boolean captchaOnlyUnderAttack = true;
		public int captchaLength = 4;
		public int captchaTries = 3;
		public long captchaTimeout = 90_000L;
	}

	private static final Decision ALLOWED = new Decision(Action.ALLOW, null, 0L);
	private static final long STUCK = 300_000L;

	private static final class Session {
		final String ip;
		final String nick;
		final boolean known;
		final long joined;
		final boolean attack;
		volatile long play;
		volatile boolean moved;
		volatile String client;
		volatile boolean kicked;
		volatile String captcha;
		volatile long captchaSince;
		volatile int captchaFails;

		Session(String ip, String nick, boolean known, long joined, boolean attack) {
			this.ip = ip;
			this.nick = nick;
			this.known = known;
			this.joined = joined;
			this.attack = attack;
		}
	}

	private final LongSupplier clock;
	private final AttackMode attack;
	private final IPBlocklist blocklist;
	private final NicknameGuard guard;
	private final ChatGuard chat;
	private final ConcurrentLinkedQueue<Kick> kicks = new ConcurrentLinkedQueue<>();
	private final Map<Object, Session> sessions = new ConcurrentHashMap<>();
	private final Map<String, Object> byNick = new ConcurrentHashMap<>();
	private final Map<Counter, LongAdder> counters = new EnumMap<>(Counter.class);
	private volatile Settings settings;
	private volatile Cache<String, Long> pending;
	private volatile Cache<String, Boolean> verified;
	private volatile Cache<String, Set<String>> clients;
	private volatile Cache<String, Boolean> clientBlocks;
	private volatile Cache<String, Set<String>> knownClients;
	private volatile Cache<String, Boolean> humans;
	private volatile boolean wasAttack;

	public Gate(LongSupplier clock, AttackMode attack, IPBlocklist blocklist, NicknameGuard guard, ChatGuard chat) {
		this.clock = clock;
		this.attack = attack;
		this.blocklist = blocklist;
		this.guard = guard;
		this.chat = chat;
		for (Counter counter : Counter.values()) { counters.put(counter, new LongAdder()); }
		this.apply(new Settings());
	}

	public void apply(Settings settings) {
		Settings next = settings != null ? settings : new Settings();
		this.pending = Caches.expiring(clock, next.verifyWindow, false);
		this.verified = Caches.expiring(clock, next.verifyRemember, false);
		this.clients = Caches.expiring(clock, next.clientWindow, false);
		this.clientBlocks = Caches.expiring(clock, next.clientBlock, false);
		this.knownClients = Caches.expiring(clock, next.clientKnownMemory, true);
		this.humans = Caches.expiring(clock, next.verifyRemember, false);
		this.settings = next;
	}

	public Settings settings() {
		return settings;
	}

	public Decision login(Object session, String ip, String nick, boolean known) {
		long now = clock.getAsLong();
		attack.recordLogin();
		this.checkAttack(now);
		if (ip == null) { return ALLOWED; }

		long remaining = blocklist.remaining(ip);
		if (remaining > 0L) { return new Decision(Action.BLOCKED, "blocked", remaining); }
		if (nick == null) { return ALLOWED; }

		Settings current = settings;
		if (current.nicknameEnable) {
			Verdict verdict = guard.inspect(nick, ip, known);
			if (verdict != null) {
				long duration = guard.punish(ip, nick, verdict.reason() == Reason.ROTATION);
				this.collect();
				return new Decision(Action.REJECT, verdict.reason().name().toLowerCase() + " [" + verdict.detail() + "]", duration);
			}
		}
		boolean underAttack = attack.underAttack();
		if (!known && current.verifyEnable && underAttack && !this.verify(ip, nick, now)) {
			counters.get(Counter.VERIFY).increment();
			return new Decision(Action.VERIFY, "reconnect check", 0L);
		}

		guard.admitted(nick, ip);
		Session previous = sessions.put(session, new Session(ip, nick, known, now, underAttack));
		if (previous != null) { byNick.remove(previous.nick.toLowerCase(), session); }
		byNick.put(nick.toLowerCase(), session);
		return ALLOWED;
	}

	private static String key(String ip, String nick) {
		return ip + "|" + nick.toLowerCase();
	}

	private boolean verify(String ip, String nick, long now) {
		if (verified.getIfPresent(ip) != null) { return true; }
		String key = key(ip, nick);
		Long first = pending.getIfPresent(key);
		if (first != null && now - first >= settings.verifyMinDelay) {
			pending.invalidate(key);
			verified.put(ip, Boolean.TRUE);
			return true;
		}
		// erster Versuch oder zu schnell wieder da: Uhr neu starten
		pending.put(key, now);
		return false;
	}

	// Angriff hat gerade begonnen: frisch eingeloggte Neue muessen auch neu verbinden
	private void checkAttack(long now) {
		boolean active = attack.underAttack();
		if (active && !wasAttack && settings.verifyEnable) {
			for (Map.Entry<Object, Session> entry : sessions.entrySet()) {
				Session session = entry.getValue();
				if (session.known || now - session.joined > settings.recentWindow || verified.getIfPresent(session.ip) != null) { continue; }
				pending.put(key(session.ip, session.nick), now);
				this.kick(entry.getKey(), session, "joined right before the attack", true);
			}
		}
		wasAttack = active;
	}

	// gibt den Captcha-Code zurueck, wenn der Spieler einen loesen muss
	public String play(Object session) {
		return this.play(session, false);
	}

	// solved: schon einmal geloest (SolvedStore), dann nie wieder
	public String play(Object session, boolean solved) {
		Session state = sessions.get(session);
		if (state == null) { return null; }
		long now = clock.getAsLong();
		if (state.play == 0L) { state.play = now; }
		Settings current = settings;
		if (solved || !current.captchaEnable || state.known || state.kicked || state.captcha != null || humans.getIfPresent(state.ip) != null) { return null; }
		if (current.captchaOnlyUnderAttack && !state.attack && !attack.underAttack()) { return null; }
		StringBuilder code = new StringBuilder();
		java.util.concurrent.ThreadLocalRandom random = java.util.concurrent.ThreadLocalRandom.current();
		for (int i = 0; i < Math.max(3, current.captchaLength); i++) { code.append(random.nextInt(10)); }
		state.captcha = code.toString();
		state.captchaSince = now;
		counters.get(Counter.CAPTCHA).increment();
		return state.captcha;
	}

	public String captcha(Object session) {
		Session state = sessions.get(session);
		return state == null || state.kicked ? null : state.captcha;
	}

	public void moved(Object session) {
		Session state = sessions.get(session);
		if (state != null) { state.moved = true; }
	}

	public void client(Object session, String fingerprint) {
		Session state = sessions.get(session);
		if (state == null || fingerprint == null) { return; }
		state.client = fingerprint;
		Settings current = settings;
		if (state.known) {
			Set<String> names = knownClients.get(fingerprint, k -> ConcurrentHashMap.newKeySet());
			if (names.size() < current.clientKnownExempt) { names.add(state.nick.toLowerCase()); }
			return;
		}
		if (!current.clientEnable || !(state.attack || attack.underAttack())) { return; }
		Set<String> regulars = knownClients.getIfPresent(fingerprint);
		if (regulars != null && regulars.size() >= current.clientKnownExempt) { return; }

		if (clientBlocks.getIfPresent(fingerprint) == null) {
			Set<String> names = clients.get(fingerprint, k -> ConcurrentHashMap.newKeySet());
			if (names.size() < 256) { names.add(state.nick.toLowerCase()); }
			if (names.size() < current.clientDistinct) { return; }
			clientBlocks.put(fingerprint, Boolean.TRUE);
			long now = clock.getAsLong();
			for (Map.Entry<Object, Session> entry : sessions.entrySet()) {
				Session other = entry.getValue();
				if (other.known || !fingerprint.equals(other.client) || now - other.joined > current.clientWindow) { continue; }
				counters.get(Counter.CLIENT).increment();
				this.kick(entry.getKey(), other, "same client settings as a bot wave", false);
			}
			return;
		}
		counters.get(Counter.CLIENT).increment();
		this.kick(session, state, "same client settings as a bot wave", false);
	}

	public ChatResult chat(Object session, String text, boolean command) {
		Session state = sessions.get(session);
		if (state == null || state.kicked) { return ChatResult.PASS; }
		String code = state.captcha;
		if (code != null) {
			// solange das Captcha offen ist, geht nichts in den Chat
			// Antwort im Chat oder per /captcha <code>, Leerzeichen egal
			String answer = text == null ? null : command ? (text.regionMatches(true, 0, "captcha ", 0, 8) ? text.substring(8) : null) : text;
			if (answer != null && answer.replaceAll("\\s", "").equals(code)) {
				state.captcha = null;
				humans.put(state.ip, Boolean.TRUE);
				return ChatResult.SOLVED;
			}
			if (answer != null && ++state.captchaFails >= settings.captchaTries) {
				counters.get(Counter.CAPTCHA_FAILED).increment();
				guard.punish(state.ip, state.nick, false);
				this.kick(session, state, "wrong captcha", false);
				this.collect();
			}
			return ChatResult.HIDE;
		}
		boolean kick = chat.inspect(state.nick, state.ip, text, command, state.known);
		if (kick) { state.kicked = true; }
		this.collect();
		return kick ? ChatResult.KICK : ChatResult.PASS;
	}

	public void tick() {
		long now = clock.getAsLong();
		this.checkAttack(now);
		Settings current = settings;
		boolean active = attack.underAttack();
		for (Map.Entry<Object, Session> entry : sessions.entrySet()) {
			Session session = entry.getValue();
			if (session.play == 0L) {
				if (now - session.joined > STUCK) { this.left(entry.getKey()); }
				continue;
			}
			if (session.captcha != null && !session.kicked && now - session.captchaSince >= current.captchaTimeout) {
				counters.get(Counter.CAPTCHA_FAILED).increment();
				guard.punish(session.ip, session.nick, false);
				this.kick(entry.getKey(), session, "captcha not solved", false);
				continue;
			}
			if (!current.idleEnable || session.known || session.moved || session.kicked || now - session.play < current.idleTimeout) { continue; }
			if (current.idleOnlyUnderAttack && !session.attack && !active) { continue; }
			counters.get(Counter.IDLE).increment();
			guard.punish(session.ip, session.nick, false);
			this.kick(entry.getKey(), session, "no movement after spawn", false);
		}
		this.collect();
	}

	// Namen aus den Guards, die schon drin sind und raus muessen
	public void collect() {
		while (true) {
			List<String> names = guard.drainPurge();
			List<String> spam = chat.drainPurge();
			if (names.isEmpty() && spam.isEmpty()) { return; }
			for (String nick : names) { this.purge(nick, "same name pattern as a bot wave", false); }
			for (String nick : spam) { this.purge(nick, "chat spam", true); }
		}
	}

	private void purge(String nick, String reason, boolean spam) {
		Object key = byNick.get(nick);
		if (key == null) { return; }
		Session session = sessions.get(key);
		if (session == null || session.known || session.kicked) { return; }
		if (spam) {
			blocklist.ban(session.ip, chat.settings().ipBlock);
		} else {
			guard.punish(session.ip, session.nick, false);
		}
		counters.get(Counter.PURGE).increment();
		this.kick(key, session, reason, false);
	}

	private void kick(Object key, Session session, String reason, boolean verify) {
		if (session.kicked) { return; }
		session.kicked = true;
		kicks.add(new Kick(key, session.nick, session.ip, reason, verify));
	}

	public List<Kick> drainKicks() {
		List<Kick> result = new ArrayList<>();
		Kick kick;
		while ((kick = kicks.poll()) != null) { result.add(kick); }
		return result;
	}

	public void left(Object session) {
		Session state = sessions.remove(session);
		if (state != null) { byNick.remove(state.nick.toLowerCase(), session); }
	}

	public boolean isVerified(String ip) {
		return ip != null && verified.getIfPresent(ip) != null;
	}

	public Map<Counter, Long> drainCounters() {
		Map<Counter, Long> result = new EnumMap<>(Counter.class);
		for (Map.Entry<Counter, LongAdder> entry : counters.entrySet()) {
			long value = entry.getValue().sumThenReset();
			if (value > 0L) { result.put(entry.getKey(), value); }
		}
		return result;
	}

	public void cleanup() {
		pending.cleanUp();
		verified.cleanUp();
		clients.cleanUp();
		clientBlocks.cleanUp();
		knownClients.cleanUp();
		humans.cleanUp();
	}

	public void clear() {
		pending.invalidateAll();
		verified.invalidateAll();
		clients.invalidateAll();
		clientBlocks.invalidateAll();
		knownClients.invalidateAll();
		humans.invalidateAll();
		sessions.clear();
		byNick.clear();
		kicks.clear();
		wasAttack = false;
	}
}
