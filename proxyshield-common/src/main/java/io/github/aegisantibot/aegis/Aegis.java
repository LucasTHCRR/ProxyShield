package io.github.aegisantibot.aegis;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.logging.Level;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.event.PacketListenerAbstract;
import com.github.retrooper.packetevents.event.PacketListenerPriority;
import com.github.retrooper.packetevents.event.PacketReceiveEvent;
import com.github.retrooper.packetevents.event.PacketSendEvent;
import com.github.retrooper.packetevents.event.UserConnectEvent;
import com.github.retrooper.packetevents.event.UserDisconnectEvent;
import com.github.retrooper.packetevents.protocol.ConnectionState;
import com.github.retrooper.packetevents.protocol.component.ComponentTypes;
import com.github.retrooper.packetevents.protocol.item.ItemStack;
import com.github.retrooper.packetevents.protocol.item.type.ItemTypes;
import com.github.retrooper.packetevents.protocol.packettype.PacketType;
import com.github.retrooper.packetevents.protocol.packettype.PacketTypeCommon;
import com.github.retrooper.packetevents.protocol.player.User;
import com.github.retrooper.packetevents.wrapper.PacketWrapper;
import com.github.retrooper.packetevents.wrapper.configuration.client.WrapperConfigClientPluginMessage;
import com.github.retrooper.packetevents.wrapper.configuration.client.WrapperConfigClientSettings;
import com.github.retrooper.packetevents.wrapper.login.client.WrapperLoginClientLoginStart;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatCommand;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatCommandUnsigned;
import com.github.retrooper.packetevents.wrapper.play.client.WrapperPlayClientChatMessage;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerMapData;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerSetPlayerInventory;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerSetSlot;
import com.github.retrooper.packetevents.wrapper.play.server.WrapperPlayServerWindowItems;
import com.github.retrooper.packetevents.protocol.chat.LastSeenMessages;
import com.github.retrooper.packetevents.util.crypto.MessageSignData;
import com.github.retrooper.packetevents.wrapper.status.server.WrapperStatusServerResponse;

import io.github.aegisantibot.aegis.NicknameGuard.Reason;

public class Aegis extends PacketListenerAbstract {
	public static class Settings {
		public AttackMode.Settings attack = new AttackMode.Settings();
		public PingGuard.Settings ping = new PingGuard.Settings();
		public NicknameGuard.Settings nickname = new NicknameGuard.Settings();
		public LoginPingGuard.Settings loginPing = new LoginPingGuard.Settings();
		public ChatGuard.Settings chat = new ChatGuard.Settings();
		public Gate.Settings gate = new Gate.Settings();
		public boolean nicknameEnable = true;
		public boolean ignoreKnown = true;
		// lokale SQL-Datenbank fuer geloeste Captchas, z. B. "jdbc:sqlite:plugins/X/aegis.db"
		public String captchaStore = null;
		public boolean verbose = false;
		public boolean summary = true;
		public long summaryInterval = 10_000L;
		public String threadName = "Aegis";

		// streng: mehr Checks auch ohne Angriff
		public static Settings strict() {
			Settings settings = new Settings();
			settings.nickname.randomEnable = true;
			settings.nickname.familiesOnlyUnderAttack = false;
			settings.nickname.signatureOnlyUnderAttack = false;
			settings.nickname.patternDistinctCalm = 5;
			settings.chat.distinct = 3;
			return settings;
		}

		// locker: nur waehrend Angriffen
		public static Settings relaxed() {
			Settings settings = new Settings();
			settings.nickname.rotationOnlyUnderAttack = true;
			settings.nickname.patternOnlyUnderAttack = true;
			settings.chat.distinct = 6;
			settings.ping.ipLimit = 20;
			return settings;
		}
	}

	private static final String WRAPPERS = "com.github.retrooper.packetevents.wrapper.";
	private static final String VERIFY = "\u0000verify";
	private static final Constructor<?> DISCONNECT;
	private static final Constructor<?> CONFIG_DISCONNECT;
	private static final Constructor<?> PLAY_DISCONNECT;
	private static final Method TEXT;

	static {
		Method text = null;
		try {
			text = Class.forName("net.kyori.adventure.text.Component").getMethod("text", String.class);
		} catch (Throwable ig) {}
		TEXT = text;
		DISCONNECT = disconnectWrapper("login.server.WrapperLoginServerDisconnect");
		CONFIG_DISCONNECT = disconnectWrapper("configuration.server.WrapperConfigServerDisconnect");
		PLAY_DISCONNECT = disconnectWrapper("play.server.WrapperPlayServerDisconnect");
	}

	private static Constructor<?> disconnectWrapper(String name) {
		try {
			for (Constructor<?> candidate : Class.forName(WRAPPERS + name).getConstructors()) {
				if (candidate.getParameterCount() != 1) { continue; }
				Class<?> type = candidate.getParameterTypes()[0];
				if (type == String.class || type.getName().endsWith(".Component")) { return candidate; }
			}
		} catch (Throwable ig) {}
		return null;
	}

	private final AegisHooks hooks;
	private final AttackMode attackMode = new AttackMode();
	private final IPBlocklist blocklist = new IPBlocklist();
	private final NicknameGuard guard = new NicknameGuard(attackMode, blocklist);
	private final PingGuard pings = new PingGuard(attackMode, blocklist);
	private final LoginPingGuard loginPings = new LoginPingGuard(attackMode);
	private final ChatGuard chat = new ChatGuard(blocklist);
	private final Gate gate = new Gate(System::currentTimeMillis, attackMode, blocklist, guard, chat);
	private final Cache<Object, String> brands = Caffeine.newBuilder().weakKeys().expireAfterWrite(60, TimeUnit.SECONDS).build();
	private final Map<User, Captcha> captchas = new java.util.concurrent.ConcurrentHashMap<>();
	private final java.util.Set<User> authenticated = java.util.concurrent.ConcurrentHashMap.newKeySet();
	private volatile SolvedStore store;
	private String storeUrl;

	private static final class Captcha {
		final int mapId = 1_000_000 + java.util.concurrent.ThreadLocalRandom.current().nextInt(1_000_000);
		final byte[] pixels;
		final ItemStack item;
		final long created = System.currentTimeMillis();
		volatile long sent;
		// was der Server wirklich in Slot 36 hat, kommt nach dem Loesen zurueck
		volatile ItemStack original = ItemStack.EMPTY;

		Captcha(String code) {
			this.pixels = CaptchaImage.render(code, new java.util.Random());
			this.item = ItemStack.builder().type(ItemTypes.FILLED_MAP).amount(1).component(ComponentTypes.MAP_ID, mapId).build();
		}
	}
	private final Map<String, LongAdder> totals = new java.util.concurrent.ConcurrentHashMap<>();
	private final LongAdder bannedConnections = new LongAdder();
	private final LongAdder latencyRejected = new LongAdder();
	private final Cache<String, Object> contents = Caffeine.newBuilder().maximumSize(512).expireAfterWrite(10, TimeUnit.MINUTES).build();
	private final Cache<Object, String> nicks = Caffeine.newBuilder().weakKeys().expireAfterWrite(30, TimeUnit.SECONDS).build();
	private volatile Settings settings = new Settings();
	private volatile boolean enabled = false;
	private volatile Method removeFavicon;
	private volatile Method setComponent;
	private ScheduledExecutorService scheduler;

	public Aegis(AegisHooks hooks) {
		super(PacketListenerPriority.LOW);
		this.hooks = hooks;
	}

	public synchronized void start(Settings settings) {
		this.apply(settings);
		if (!enabled) {
			PacketEvents.getAPI().getEventManager().registerListener(this);
			enabled = true;
		}
	}

	public synchronized void apply(Settings settings) {
		Settings next = settings != null ? settings : new Settings();
		attackMode.apply(next.attack);
		pings.apply(next.ping);
		guard.apply(next.nickname);
		loginPings.apply(next.loginPing);
		chat.apply(next.chat);
		next.gate.nicknameEnable = next.nicknameEnable;
		gate.apply(next.gate);
		this.settings = next;
		contents.invalidateAll();
		this.openStore(next.captchaStore);

		if (scheduler != null) { scheduler.shutdownNow(); }
		scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
			Thread thread = new Thread(r, next.threadName);
			thread.setDaemon(true);
			return thread;
		});
		scheduler.scheduleWithFixedDelay(this::cleanup, 30L, 30L, TimeUnit.SECONDS);
		scheduler.scheduleWithFixedDelay(this::tick, 1L, 1L, TimeUnit.SECONDS);
		if (next.summary) {
			long interval = Math.max(1000L, next.summaryInterval);
			scheduler.scheduleWithFixedDelay(this::summary, interval, interval, TimeUnit.MILLISECONDS);
		}
	}

	public synchronized void stop() {
		if (scheduler != null) {
			scheduler.shutdownNow();
			scheduler = null;
		}
		guard.clear();
		pings.clear();
		loginPings.clear();
		chat.clear();
		gate.clear();
		captchas.clear();
		authenticated.clear();
		this.closeStore();
		attackMode.clear();
		blocklist.clear();
		nicks.invalidateAll();
		if (enabled) {
			PacketEvents.getAPI().getEventManager().unregisterListeners(this);
			enabled = false;
		}
	}

	public boolean isRunning() {
		return enabled;
	}

	public void setAttack(boolean value) {
		attackMode.setManual(value);
	}

	public long attackRemaining() {
		return attackMode.remaining();
	}

	public int blockedIps() {
		return blocklist.size();
	}

	// Summe seit Start, pro Check
	public Map<String, Long> stats() {
		Map<String, Long> result = new LinkedHashMap<>();
		for (Map.Entry<String, LongAdder> entry : totals.entrySet()) { result.put(entry.getKey(), entry.getValue().sum()); }
		return result;
	}

	public AttackMode attackMode() {
		return attackMode;
	}

	public IPBlocklist blocklist() {
		return blocklist;
	}

	private void cleanup() {
		try {
			guard.cleanup();
			pings.cleanup();
			loginPings.cleanup();
			chat.cleanup();
			gate.cleanup();
			blocklist.cleanup();
			nicks.cleanUp();
		} catch (Throwable ig) {}
	}

	private void summary() {
		try {
			Map<String, Long> counters = new LinkedHashMap<>();
			for (Map.Entry<Reason, Long> entry : guard.drainCounters().entrySet()) {
				counters.put(entry.getKey().name().toLowerCase(), entry.getValue());
			}
			long latency = latencyRejected.sumThenReset();
			if (latency > 0L) { counters.put("latency", latency); }
			long pingBlocked = pings.drainBlocked();
			if (pingBlocked > 0L) { counters.put("ping", pingBlocked); }
			long banned = bannedConnections.sumThenReset();
			if (banned > 0L) { counters.put("banned", banned); }
			long spam = chat.drainFlagged();
			if (spam > 0L) { counters.put("chat", spam); }
			for (Map.Entry<Gate.Counter, Long> entry : gate.drainCounters().entrySet()) {
				counters.put(entry.getKey().name().toLowerCase(), entry.getValue());
			}
			for (Map.Entry<String, Long> entry : counters.entrySet()) {
				totals.computeIfAbsent(entry.getKey(), k -> new LongAdder()).add(entry.getValue());
			}

			if (attackMode.consumeAnnouncement()) {
				hooks.log(Level.WARNING, "[AEGIS] We detected a bot attack, too many logins per second. Strict rules are active now.");
			}
			if (pings.consumeAnnouncement()) {
				hooks.log(Level.WARNING, "[AEGIS] We detected too many server list pings. The server icon is hidden and the IPs over the limit are blocked.");
			}
			if (counters.isEmpty()) { return; }

			long total = 0L;
			StringBuilder detail = new StringBuilder();
			for (Map.Entry<String, Long> entry : counters.entrySet()) {
				total += entry.getValue();
				if (detail.length() > 0) { detail.append(", "); }
				detail.append(entry.getKey()).append("=").append(entry.getValue());
			}
			hooks.log(Level.INFO, "[AEGIS] Blocked " + total + " connection(s) recently (" + detail + "). Blocked IPs: " + blocklist.size() + ".");
		} catch (Throwable ig) {}
	}

	private void tick() {
		try {
			gate.tick();
			this.flushKicks();
			this.sendCaptchas();
		} catch (Throwable ex) {
			hooks.error("Aegis.tick", ex);
		}
	}

	private void flushKicks() {
		for (Gate.Kick kick : gate.drainKicks()) {
			if (!(kick.session() instanceof User user)) { continue; }
			if (settings.verbose) {
				hooks.log(Level.INFO, "[AEGIS] Kicked " + kick.nick() + " (" + kick.ip() + "): " + kick.reason() + ".");
			}
			this.disconnect(user, this.content(kick.verify() ? VERIFY : ""));
		}
	}

	// Karte in Slot 1 der Hotbar, alle 3 s neu, falls der Server sie ueberschreibt
	private void sendCaptchas() {
		long now = System.currentTimeMillis();
		for (Map.Entry<User, Captcha> entry : captchas.entrySet()) {
			User user = entry.getKey();
			Captcha captcha = entry.getValue();
			if (gate.captcha(user) == null) {
				captchas.remove(user);
				continue;
			}
			if (now - captcha.created < 1000L || now - captcha.sent < 3000L) { continue; }
			try {
				user.sendPacketSilently(new WrapperPlayServerMapData(captcha.mapId, (byte) 0, false, true, java.util.Collections.emptyList(), CaptchaImage.SIZE, CaptchaImage.SIZE, 0, 0, captcha.pixels));
				user.sendPacketSilently(new WrapperPlayServerSetSlot(0, 0, 36, captcha.item));
				if (captcha.sent == 0L) {
					user.sendTitle("Captcha", hooks.captchaMessage(), 10, 100, 10);
					user.sendMessage(hooks.captchaMessage());
				}
				captcha.sent = now;
			} catch (Throwable ex) {
				hooks.error("Aegis.sendCaptchas", ex);
			}
		}
	}

	private synchronized void openStore(String url) {
		if (java.util.Objects.equals(url, storeUrl) && store != null) { return; }
		this.closeStore();
		if (url == null || url.isBlank()) { return; }
		storeUrl = url;
		try {
			store = new SolvedStore(url, hooks::error);
		} catch (java.sql.SQLException ex) {
			hooks.error("Aegis.openStore", ex);
		}
	}

	private synchronized void closeStore() {
		SolvedStore current = store;
		store = null;
		storeUrl = null;
		if (current != null) { current.close(); }
	}

	// mit Mojang-Login reicht der Name, sonst nur mit derselben IP
	private boolean solvedBefore(User user) {
		SolvedStore current = store;
		if (current == null || user.getProfile() == null) { return false; }
		return current.has(user.getProfile().getName(), hooks.resolveIp(user), authenticated.contains(user));
	}

	private boolean isKnown(String ip) {
		return settings.ignoreKnown && hooks.isKnown(ip);
	}

	@Override
	public void onUserConnect(UserConnectEvent event) {
		try {
			if (!enabled || event == null || event.isCancelled()) { return; }
			User user = event.getUser();
			String ip = hooks.resolveIp(user);
			if (ip == null) { return; }

			long remaining = blocklist.remaining(ip);
			if (remaining <= 0L) { return; }

			bannedConnections.increment();
			if (settings.verbose) {
				hooks.log(Level.INFO, "[AEGIS] Rejected " + ip + " (blocked, " + Durations.format(remaining) + " left).");
			}
			event.setCancelled(true);
			user.closeConnection();
		} catch (Throwable ex) {
			hooks.error("Aegis.onUserConnect", ex);
		}
	}

	@Override
	public void onUserDisconnect(UserDisconnectEvent event) {
		if (event == null) { return; }
		loginPings.forget(event.getUser());
		nicks.invalidate(event.getUser());
		brands.invalidate(event.getUser());
		captchas.remove(event.getUser());
		authenticated.remove(event.getUser());
		gate.left(event.getUser());
	}

	@Override
	public void onPacketReceive(PacketReceiveEvent event) {
		if (!enabled) { return; }
		try {
			PacketTypeCommon type = event.getPacketType();
			if (type == PacketType.Login.Client.LOGIN_START) {
				this.onLoginStart(event);
			} else if (type == PacketType.Login.Client.ENCRYPTION_RESPONSE) {
				this.onEncryptionResponse(event);
			} else if (type == PacketType.Status.Client.REQUEST) {
				this.onStatusRequest(event);
			} else if (type == PacketType.Play.Client.PLAYER_POSITION || type == PacketType.Play.Client.PLAYER_POSITION_AND_ROTATION || type == PacketType.Play.Client.PLAYER_ROTATION) {
				gate.moved(event.getUser());
			} else if (type == PacketType.Configuration.Client.PLUGIN_MESSAGE) {
				this.onBrand(event);
			} else if (type == PacketType.Configuration.Client.CLIENT_SETTINGS) {
				this.onClientSettings(event);
			} else if (type == PacketType.Play.Client.CHAT_MESSAGE) {
				WrapperPlayClientChatMessage chat = new WrapperPlayClientChatMessage(event);
				this.onChat(event, chat.getMessage(), false, cancellable(chat.getMessageSignData().orElse(null), chat.getLastSeenMessages(), null));
			} else if (type == PacketType.Play.Client.CHAT_COMMAND) {
				WrapperPlayClientChatCommand chat = new WrapperPlayClientChatCommand(event);
				this.onChat(event, chat.getCommand(), true, cancellable(null, chat.getLastSeenMessages(), chat.getSignedArguments()));
			} else if (type == PacketType.Play.Client.CHAT_COMMAND_UNSIGNED) {
				this.onChat(event, new WrapperPlayClientChatCommandUnsigned(event).getCommand(), true, true);
			}
		} catch (Throwable ex) {
			hooks.error("Aegis.onPacketReceive", ex);
		}
	}

	private void onLoginStart(PacketReceiveEvent event) {
		User user = event.getUser();
		String ip = hooks.resolveIp(user);
		if (ip == null) { return; }
		String nick = new WrapperLoginClientLoginStart(event).getUsername();
		if (nick != null) { nicks.put(user, nick); }

		Gate.Decision decision = gate.login(user, ip, nick, this.isKnown(ip));
		Object content;
		switch (decision.action()) {
			case ALLOW -> {
				this.flushKicks();
				return;
			}
			case BLOCKED -> {
				bannedConnections.increment();
				content = this.content(Durations.format(decision.duration()));
			}
			case VERIFY -> {
				content = this.content(VERIFY);
				if (settings.verbose) {
					hooks.log(Level.INFO, "[AEGIS] Asked " + nick + " (" + ip + ") to reconnect.");
				}
			}
			default -> {
				content = this.content("");
				if (settings.verbose) {
					hooks.log(Level.INFO, "[AEGIS] Rejected " + nick + " (" + ip + "): " + decision.detail() + (decision.duration() > 0L ? ", blocked " + Durations.format(decision.duration()) : "") + ".");
				}
			}
		}

		event.setCancelled(true);
		this.disconnect(user, content);
		this.flushKicks();
	}

	private void onBrand(PacketReceiveEvent event) {
		WrapperConfigClientPluginMessage message = new WrapperConfigClientPluginMessage(event);
		if (!"minecraft:brand".equals(message.getChannelName()) || message.getData() == null) { return; }
		byte[] data = message.getData();
		// erstes Byte(s) = VarInt-Laenge
		int start = 0;
		while (start < data.length && (data[start] & 0x80) != 0) { start++; }
		start++;
		if (start > data.length) { return; }
		String brand = new String(data, start, data.length - start, java.nio.charset.StandardCharsets.UTF_8);
		brands.put(event.getUser(), brand.length() > 64 ? brand.substring(0, 64) : brand);
	}

	private void onClientSettings(PacketReceiveEvent event) {
		User user = event.getUser();
		WrapperConfigClientSettings info = new WrapperConfigClientSettings(event);
		String fingerprint = user.getClientVersion() + "|" + brands.getIfPresent(user) + "|" + info.getLocale() + "|" + info.getViewDistance() + "|" + info.getChatVisibility() + "|" + info.isChatColors() + "|" + info.getSkinMask() + "|" + info.getMainHand() + "|" + info.isTextFilteringEnabled() + "|" + info.isServerListingAllowed() + "|" + info.getParticleStatus();
		if (settings.verbose) {
			hooks.log(Level.INFO, "[AEGIS] Client " + nicks.getIfPresent(user) + ": " + fingerprint);
		}
		gate.client(user, fingerprint);
		this.flushKicks();
	}

	private void onEncryptionResponse(PacketReceiveEvent event) {
		User user = event.getUser();
		long ping = loginPings.responseReceived(user);
		if (ping < 0L) { return; }
		String ip = hooks.resolveIp(user);
		String nick = nicks.getIfPresent(user);
		if (ip == null || nick == null) { return; }

		LoginPingGuard.Result result = loginPings.check(ping, nick, this.isKnown(ip));
		if (!result.flagged()) { return; }

		latencyRejected.increment();
		long duration = guard.punish(ip, nick, false);
		gate.collect();
		if (settings.verbose) {
			hooks.log(Level.INFO, "[AEGIS] Rejected " + nick + " (" + ip + "): latency [" + ping + "ms]" + (duration > 0L ? ", blocked " + Durations.format(duration) : "") + ".");
		}
		event.setCancelled(true);
		this.disconnect(user, this.content(""));
		this.flushKicks();
	}

	// signierte Nachrichten oder verschobene Bestaetigungen nie verwerfen, sonst bricht die Chat-Kette und der Spieler fliegt spaeter raus
	static boolean cancellable(MessageSignData sign, LastSeenMessages.Update seen, List<?> signedArguments) {
		byte[] signature = sign == null || sign.getSaltSignature() == null ? null : sign.getSaltSignature().getSignature();
		if (signature != null && signature.length > 0) { return false; }
		if (signedArguments != null && !signedArguments.isEmpty()) { return false; }
		return seen == null || seen.getOffset() == 0;
	}

	private void onChat(PacketReceiveEvent event, String text, boolean command, boolean cancellable) {
		User user = event.getUser();
		String ip = hooks.resolveIp(user);
		if (ip == null || user.getProfile() == null) { return; }
		String name = user.getProfile().getName();
		switch (gate.chat(user, text, command)) {
			case KICK -> {
				if (settings.verbose) {
					hooks.log(Level.INFO, "[AEGIS] Kicked " + name + " (" + ip + "): chat spam [" + ChatGuard.normalize(text, command) + "].");
				}
				event.setCancelled(true);
				this.disconnect(user, this.content(""));
			}
			case HIDE -> {
				if (cancellable) { event.setCancelled(true); }
				user.sendMessage(hooks.captchaMessage());
			}
			case SOLVED -> {
				if (cancellable) { event.setCancelled(true); }
				Captcha captcha = captchas.remove(user);
				user.sendPacketSilently(new WrapperPlayServerSetSlot(0, 0, 36, captcha == null ? ItemStack.EMPTY : captcha.original));
				user.sendMessage(hooks.captchaSolvedMessage());
				SolvedStore current = store;
				if (current != null) { current.add(name, ip); }
				if (settings.verbose) {
					hooks.log(Level.INFO, "[AEGIS] " + name + " (" + ip + ") solved the captcha.");
				}
			}
			default -> {}
		}
		this.flushKicks();
	}

	private void onStatusRequest(PacketReceiveEvent event) {
		User user = event.getUser();
		String ip = hooks.resolveIp(user);
		if (ip == null || !pings.record(ip, this.isKnown(ip))) { return; }

		if (settings.verbose) {
			hooks.log(Level.INFO, "[AEGIS] Blocked " + ip + " for too many server list pings.");
		}
		event.setCancelled(true);
		user.closeConnection();
	}

	// solange das Captcha offen ist, bleibt die Karte im Slot und das echte Item wird gemerkt
	private void onInventory(PacketSendEvent event, PacketTypeCommon type) {
		Captcha captcha = captchas.get(event.getUser());
		if (captcha == null) { return; }
		if (type == PacketType.Play.Server.SET_SLOT) {
			WrapperPlayServerSetSlot slot = new WrapperPlayServerSetSlot(event);
			if (slot.getWindowId() != 0 || slot.getSlot() != 36) { return; }
			captcha.original = slot.getItem();
			event.setCancelled(true);
		} else if (type == PacketType.Play.Server.SET_PLAYER_INVENTORY) {
			WrapperPlayServerSetPlayerInventory slot = new WrapperPlayServerSetPlayerInventory(event);
			if (slot.getSlot() != 0) { return; }
			captcha.original = slot.getStack();
			event.setCancelled(true);
		} else {
			WrapperPlayServerWindowItems window = new WrapperPlayServerWindowItems(event);
			if (window.getWindowId() != 0 || window.getItems().size() <= 36) { return; }
			List<ItemStack> items = new ArrayList<>(window.getItems());
			captcha.original = items.get(36);
			items.set(36, captcha.item);
			window.setItems(items);
			event.markForReEncode(true);
		}
	}

	@Override
	public void onPacketSend(PacketSendEvent event) {
		if (!enabled) { return; }
		PacketTypeCommon type = event.getPacketType();
		if ((type == PacketType.Play.Server.SET_SLOT || type == PacketType.Play.Server.WINDOW_ITEMS || type == PacketType.Play.Server.SET_PLAYER_INVENTORY) && !captchas.isEmpty()) {
			try {
				this.onInventory(event, type);
			} catch (Throwable ex) {
				hooks.error("Aegis.onInventory", ex);
			}
			return;
		}
		if (type == PacketType.Login.Server.ENCRYPTION_REQUEST) {
			loginPings.requestSent(event.getUser());
			authenticated.add(event.getUser());
			return;
		}
		if (type == PacketType.Play.Server.JOIN_GAME) {
			String code = gate.play(event.getUser(), this.solvedBefore(event.getUser()));
			if (code != null) {
				captchas.put(event.getUser(), new Captcha(code));
				if (settings.verbose) {
					hooks.log(Level.INFO, "[AEGIS] Captcha for " + nicks.getIfPresent(event.getUser()) + ": " + code + ".");
				}
			}
			return;
		}
		if (type != PacketType.Status.Server.RESPONSE) { return; }
		try {
			if (!pings.hideIcon()) { return; }
			WrapperStatusServerResponse response = new WrapperStatusServerResponse(event);
			Object component = response.getComponent();
			if (component == null) { return; }

			Method remove = this.removeFavicon;
			if (remove == null) {
				remove = component.getClass().getMethod("remove", String.class);
				this.removeFavicon = remove;
			}
			remove.invoke(component, "favicon");

			Method set = this.setComponent;
			if (set == null) {
				for (Method method : response.getClass().getMethods()) {
					if (method.getName().equals("setComponent") && method.getParameterCount() == 1 && method.getParameterTypes()[0].isInstance(component)) {
						set = method;
						this.setComponent = method;
						break;
					}
				}
			}
			if (set != null) { set.invoke(response, component); }
			event.markForReEncode(true);
		} catch (Throwable ex) {
			hooks.error("Aegis.onPacketSend", ex);
		}
	}

	private Object content(String time) {
		return contents.get(time, key -> {
			String legacy = key.isEmpty() ? hooks.rejectedMessage() : VERIFY.equals(key) ? hooks.verifyMessage() : hooks.blockedMessage(key);
			if (legacy == null) { legacy = ""; }
			try {
				if (TEXT != null) { return TEXT.invoke(null, legacy); }
			} catch (Throwable ig) {}
			return "{\"text\":\"" + legacy.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n") + "\"}";
		});
	}

	private void disconnect(User user, Object content) {
		try {
			ConnectionState state;
			try {
				state = user.getConnectionState();
			} catch (IllegalStateException ex) {
				state = user.getDecoderState();
			}
			Constructor<?> wrapper = state == ConnectionState.LOGIN ? DISCONNECT : state == ConnectionState.CONFIGURATION ? CONFIG_DISCONNECT : state == ConnectionState.PLAY ? PLAY_DISCONNECT : null;
			if (wrapper != null) {
				Object argument = content;
				// Play/Config wollen immer eine Component
				if (wrapper.getParameterTypes()[0] != String.class && content instanceof String legacy && TEXT != null) { argument = TEXT.invoke(null, legacy); }
				if (wrapper.getParameterTypes()[0].isInstance(argument)) {
					user.sendPacket((PacketWrapper<?>) wrapper.newInstance(argument));
				}
			}
		} catch (Throwable ig) {}
		user.closeConnection();
	}
}
