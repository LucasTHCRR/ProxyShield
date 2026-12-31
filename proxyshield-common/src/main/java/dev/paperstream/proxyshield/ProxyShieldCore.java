/*
 * ProxyShield - Proxy and VPN protection plugin
 * Copyright (C) 2026  LucasTHCR
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package dev.paperstream.proxyshield;

import dev.paperstream.proxyshield.api.ProxyShieldApi;
import dev.paperstream.proxyshield.check.AltTracker;
import dev.paperstream.proxyshield.check.AppealStore;
import dev.paperstream.proxyshield.check.CheckEngine;
import dev.paperstream.proxyshield.check.CheckVerdict;
import dev.paperstream.proxyshield.check.ConnectionLimiter;
import dev.paperstream.proxyshield.check.JoinHeuristics;
import dev.paperstream.proxyshield.check.TrustStore;
import dev.paperstream.proxyshield.config.ConfigNode;
import dev.paperstream.proxyshield.config.ConfigMigration;
import dev.paperstream.proxyshield.config.ShieldConfig;
import dev.paperstream.proxyshield.list.AsnFeed;
import dev.paperstream.proxyshield.list.ListManager;
import dev.paperstream.proxyshield.lookup.LookupResult;
import dev.paperstream.proxyshield.message.Messages;
import dev.paperstream.proxyshield.lookup.FailoverLookupService;
import dev.paperstream.proxyshield.net.EmergencySwitch;
import dev.paperstream.proxyshield.net.IntelDatabase;
import dev.paperstream.proxyshield.net.NetworkData;
import dev.paperstream.proxyshield.net.ManagedIpList;
import dev.paperstream.proxyshield.net.ReverseDns;
import dev.paperstream.proxyshield.notify.AlertDispatcher;
import dev.paperstream.proxyshield.report.SightingReporter;
import dev.paperstream.proxyshield.update.UpdateService;
import dev.paperstream.proxyshield.notify.CommandActions;
import dev.paperstream.proxyshield.notify.DiscordWebhook;
import dev.paperstream.proxyshield.platform.Platform;
import dev.paperstream.proxyshield.platform.ShieldPlayer;
import dev.paperstream.proxyshield.stats.Statistics;
import dev.paperstream.proxyshield.storage.ShieldStorage;
import dev.paperstream.proxyshield.storage.StorageFactory;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Owns every piece of plugin state and exposes the two things a platform adapter needs: a decision
 * for an incoming connection, and a command entry point.
 * <p>
 * All mutable state is swapped atomically on reload, so a check running on a login thread always
 * sees one consistent configuration.
 */
public final class ProxyShieldCore {

   /** How often the heartbeat runs. List refreshes and cache purges are driven from it. */
   private static final long HEARTBEAT_SECONDS = 300L;

   /** Grace period before the first feed download, to stay clear of the startup rush. */
   private static final long STARTUP_DELAY_MILLIS = 2000L;

   private final Platform platform;
   private final ListManager lists;
   private final ManagedIpList whitelist;
   private volatile AppealStore appeals = new AppealStore(180L * 60_000L);
   private final ManagedIpList blacklist;
   private final Statistics statistics = new Statistics();
   private dev.paperstream.proxyshield.notify.WeeklyReport weekly;
   private final JoinHeuristics heuristics = new JoinHeuristics();
   private final ConnectionLimiter limiter = new ConnectionLimiter();
   private final AltTracker alts;
   private final AsnFeed asnFeed;
   private final NetworkData networks;
   private final IntelDatabase intel;
   private final java.util.concurrent.atomic.AtomicBoolean intelBusy = new java.util.concurrent.atomic.AtomicBoolean();
   private final EmergencySwitch emergency;
   private volatile EmergencySwitch.Measures applied = EmergencySwitch.Measures.NONE;
   private final SightingReporter reporter;
   private final UpdateService updates;
   private final Set<UUID> restricted = ConcurrentHashMap.newKeySet();

   private volatile ShieldConfig config;
   private volatile Messages messages;
   private volatile FailoverLookupService lookups;
   private volatile CheckEngine engine;
   private volatile DiscordWebhook webhook;
   private volatile CommandActions commands;
   private volatile AlertDispatcher alerts;
   private volatile ReverseDns reverseDns;
   private volatile ShieldStorage storage;
   private volatile TrustStore trust;
   private volatile boolean running;

   public ProxyShieldCore(Platform platform) {
      this(platform, new EmergencySwitch(platform));
   }

   ProxyShieldCore(Platform platform, EmergencySwitch emergency) {
      this.platform = platform;
      this.lists = new ListManager(platform);
      this.whitelist = new ManagedIpList(platform.dataFolder().resolve("whitelist.txt"));
      this.blacklist = new ManagedIpList(platform.dataFolder().resolve("blacklist.txt"));
      this.alts = new AltTracker(platform.dataFolder().resolve("alts.tsv"));
      this.weekly = new dev.paperstream.proxyshield.notify.WeeklyReport(
            platform.dataFolder().resolve("weekly-report.properties"));
      this.asnFeed = new AsnFeed(platform);
      this.networks = new NetworkData(platform);
      this.intel = new IntelDatabase(platform);
      this.emergency = emergency;
      this.reporter = new SightingReporter(platform, () -> config);
      this.updates = new UpdateService(platform, () -> config);
   }

   /** Reads the config, restores caches and starts the background work. */
   public void start() {
      long startedNanos = System.nanoTime();
      platform.saveDefaultConfig();
      ConfigMigration.run(platform);
      config = ShieldConfig.from(platform.loadConfig());
      config.warnings().forEach(platform::warn);
      // Listen nebenher lesen, der Rest des Starts wartet am Ende nur noch auf das Ergebnis
      Thread listLoader = new Thread(() -> lists.loadFromDisk(config.activeListSources()), "ProxyShield-lists");
      listLoader.setDaemon(true);
      listLoader.start();
      appeals = new AppealStore(config.appealCodeMinutes() * 60_000L);
      messages = Messages.load(platform, config.language());

      storage = StorageFactory.create(platform, config);
      trust = new TrustStore(storage);
      emergency.loadFromDisk();
      applied = emergencyNow();
      lookups = new FailoverLookupService(platform, config, null, storage, applied);
      lookups.onLateFlag((ip, handled) -> platform.runAsync(() -> recheckOnlinePlayers(ip, handled)));
      reverseDns = newReverseDns(config);
      webhook = new DiscordWebhook(platform, config);
      commands = new CommandActions(platform, config);
      alerts = new AlertDispatcher(platform, config, messages, webhook, commands);

      if (config.apiPersistCache()) {
         lookups.preloadFrom(storage);
      }
      // Another server clearing or whitelisting an address has to reach this one immediately,
      // otherwise every proxy keeps serving its own stale copy until the entry expires.
      storage.onRemoteInvalidation(key -> lookups.invalidateLocally(key));
      trust.load();
      alts.load();
      asnFeed.loadFromDisk();
      // Netz-Feed im Hintergrund, bis dahin liefert die Intel-Kopie die Netzart
      platform.runAsync(() -> networks.loadFromDisk(false));

      if (storage.shared()) {
         platform.info("Verdicts and trust are shared through " + storage.name()
               + ", so one lookup now covers every server pointed at it.");
      }

      loadManagedLists();
      rebuildEngine();

      lookups.warnIfInsecure();
      if (config.dryRun()) {
         platform.warn("Dry-run mode is enabled: detections are reported but nobody is kicked.");
      }
      if (!config.flagCommands().isEmpty()) {
         platform.info("Flag actions: " + config.flagCommands().size() + " console command(s), "
               + "run-when=" + config.flagCommandTrigger().name().toLowerCase(Locale.ROOT)
               + ", delay=" + config.flagCommandDelaySeconds() + "s.");
      }

      try {
         listLoader.join();
      } catch (InterruptedException interrupted) {
         Thread.currentThread().interrupt();
      }
      running = true;
      platform.runAsync(this::initialRefresh);
      platform.runAsyncTimer(this::heartbeat, HEARTBEAT_SECONDS);
      announceEmergency(EmergencySwitch.Measures.NONE);
      platform.runAsync(this::emergencyTick);
      platform.runAsyncTimer(this::emergencyTick, 60);
      platform.runAsyncTimer(reporter::tick, 60);
      platform.runAsyncTimer(updates::tick, 60);
      announceReporting(config);

      ProxyShieldApi.bind(this);
      startAegis();
      platform.info("ProxyShield " + platform.version() + " enabled on " + platform.name() + " in "
            + (System.nanoTime() - startedNanos) / 1_000_000L + " ms (protection from cache: "
            + lists.ranges().rangeCount() + " list ranges, PaperStream Intel loading in the background).");
   }

   private Runnable aegisStop;

   private void startAegis() {
      ConfigNode node = platform.loadConfig();
      if (!node.getBoolean("aegis.enabled", false)) {
         return;
      }
      try {
         Class.forName("com.github.retrooper.packetevents.PacketEvents");
         aegisStop = dev.paperstream.proxyshield.aegis.AegisBridge.start(platform, node);
      } catch (ClassNotFoundException missing) {
         platform.warn("Aegis needs the PacketEvents plugin, bot protection is off.");
      } catch (Throwable failed) {
         platform.error("Aegis could not be started", failed);
      }
   }

   public void shutdown() {
      running = false;
      if (aegisStop != null) {
         aegisStop.run();
         aegisStop = null;
      }
      ProxyShieldApi.unbind();
      platform.cancelTasks();

      ShieldConfig current = config;
      trust.save();
      saveAlts(current);
      if (current != null && current.apiPersistCache()) {
         storage.flush();
      }
      lookups.close();
      storage.close();
      if (reverseDns != null) {
         reverseDns.close();
      }
   }

   private void saveAlts(ShieldConfig current) {
      if (current == null || !current.altsEnabled()) {
         return;
      }
      try {
         alts.save(current.altsRetentionDays());
      } catch (IOException failure) {
         platform.error("Could not write alts.tsv", failure);
      }
   }

   private ReverseDns newReverseDns(ShieldConfig current) {
      ReverseDns created = new ReverseDns(current.rdnsTimeoutMillis(), current.apiMaxCacheEntries(),
            current.apiCacheMinutes() * 60_000L);
      if (current.rdnsEnabled()) {
         created.probe();
      }
      return created;
   }

   /**
    * First download after start-up, held back for a moment.
    * <p>
    * Server start is when every plugin that polls GitHub does so at once, which is exactly when a
    * shared address runs into a rate limit. Waiting a few seconds costs nothing, because startup
    * protection comes from the on-disk cache anyway.
    */
   private void initialRefresh() {
      // With a cached copy the server is already protected, so the download can wait for the
      // startup rush. On a first start nothing is, so it begins at once.
      // Intel parallel, der Snapshot schuetzt schon, die Listen sollen nicht warten
      ShieldConfig current = config;
      // Intel-Kopie leise im Hintergrund laden, danach erst pruefen ob sie faellig ist
      Thread intelWorker = new Thread(() -> {
         intel.loadFromDisk(false);
         if (current.intelEnabled() && intel.due(current.intelRefreshHours() * 3_600_000L)) {
            refreshIntel();
         }
      }, "ProxyShield-intel");
      intelWorker.setDaemon(true);
      intelWorker.start();
      // Frischer Cache: nicht bei jedem Neustart alles neu laden, der Herzschlag holt es nach
      long lastLists = lists.lastRefreshMillis();
      if (lastLists > 0L && !lists.ranges().isEmpty()
            && System.currentTimeMillis() - lastLists < current.listUpdateIntervalHours() * 3_600_000L) {
         platform.info("VPN lists are fresh from cache, next download when they are due.");
         return;
      }
      // Kurz und zufaellig warten, damit nicht alle Server gleichzeitig laden
      long delayMillis = lists.ranges().isEmpty() ? 0L
            : java.util.concurrent.ThreadLocalRandom.current().nextLong(STARTUP_DELAY_MILLIS + 1);
      try {
         Thread.sleep(delayMillis);
      } catch (InterruptedException interrupted) {
         Thread.currentThread().interrupt();
         return;
      }
      if (running) {
         refreshLists();
      }
   }

   private void loadManagedLists() {
      try {
         whitelist.load();
      } catch (IOException failure) {
         platform.error("Could not read whitelist.txt", failure);
      }
      try {
         blacklist.load();
      } catch (IOException failure) {
         platform.error("Could not read blacklist.txt", failure);
      }
      whitelist.setConfigEntries(config.whitelistIps());
      blacklist.setConfigEntries(config.blacklistIps());
   }

   private void rebuildEngine() {
      engine = new CheckEngine(config, lists, lookups, whitelist, blacklist, reverseDns, trust,
            heuristics).withAsnFeed(asnFeed::contains).withNetworkData(networks)
            .withIntel(applied.intelDisabled() ? null : intel);
   }

   private void rebuildLookups(ShieldConfig current) {
      FailoverLookupService previous = lookups;
      FailoverLookupService fresh = new FailoverLookupService(platform, current, previous, storage, applied);
      fresh.onLateFlag((ip, handled) -> platform.runAsync(() -> recheckOnlinePlayers(ip, handled)));
      lookups = fresh;
      previous.close();
   }

   /** Aktiver Notfall-Eingriff, leer wenn der Admin ihn in der Config verbietet. */
   public EmergencySwitch.Measures emergencyNow() {
      return config.remoteEmergency() ? emergency.active() : EmergencySwitch.Measures.NONE;
   }

   private void emergencyTick() {
      if (!running) {
         return;
      }
      if (config.remoteEmergency() && emergency.due()) {
         emergency.refresh();
      }
      syncEmergency();
   }

   private synchronized void syncEmergency() {
      EmergencySwitch.Measures now = emergencyNow();
      EmergencySwitch.Measures before = applied;
      if (!running || now.equals(before)) {
         return;
      }
      applied = now;
      if (!now.sameProviders(before)) {
         rebuildLookups(config);
         rebuildEngine();
      }
      announceEmergency(before);
   }

   private void announceEmergency(EmergencySwitch.Measures before) {
      if (applied.any() && !applied.equals(before)) {
         platform.warn("PaperStream emergency switch active until " + java.time.Instant.ofEpochSecond(applied.expires())
               + ": " + applied.describe() + ". config.yml is not changed. Set remote-emergency: false to refuse this.");
      } else if (!applied.any() && before.any()) {
         platform.info("PaperStream emergency switch is over, your config.yml applies again.");
      }
   }

   // Eigene Blacklist und Limit pro Adresse gelten auch im Notfall weiter
   private boolean enforced(ShieldConfig current, CheckVerdict verdict) {
      if (!verdict.blocked() || dryRunNow(current)) {
         return false;
      }
      return !emergencyNow().monitorOnly() || verdict.reason() == CheckVerdict.Reason.BLACKLISTED
            || verdict.reason() == CheckVerdict.Reason.CONNECTION_LIMIT;
   }

   /** Re-reads config.yml and rebuilds everything derived from it. */
   public synchronized ReloadReport reload() {
      ShieldConfig previous = config;
      ShieldConfig updated;
      try {
         updated = ShieldConfig.from(platform.loadConfig());
      } catch (RuntimeException broken) {
         platform.error("Reload failed, keeping the previous configuration", broken);
         return new ReloadReport(false, broken.getMessage(), previous);
      }

      config = updated;
      updated.warnings().forEach(platform::warn);
      messages = Messages.load(platform, updated.language());

      // Rebuilt because providers, weights and cache sizing all come from config - but the
      // cached answers carry over, so a reload no longer costs a fresh round of provider quota.
      EmergencySwitch.Measures before = applied;
      applied = emergencyNow();
      rebuildLookups(updated);
      announceEmergency(before);

      ReverseDns previousDns = reverseDns;
      reverseDns = newReverseDns(updated);
      if (previousDns != null) {
         previousDns.close();
      }

      webhook.applyConfig(updated);
      alerts.applyConfig(updated, messages);
      announceReporting(updated);
      whitelist.setConfigEntries(updated.whitelistIps());
      blacklist.setConfigEntries(updated.blacklistIps());
      rebuildEngine();

      platform.runAsync(this::refreshLists);
      if (updated.recheckOnline()) {
         platform.runAsync(this::recheckOnlinePlayers);
      }
      return new ReloadReport(true, null, updated);
   }

   /**
    * Re-runs the pipeline for everyone currently online and disconnects those who no longer pass.
    * <p>
    * Useful after tightening the rules or adding a blacklist entry, since the normal check only
    * ever runs at login. Blocking; call from an async context.
    *
    * @return how many players were actually disconnected
    */
   public int recheckOnlinePlayers() {
      return recheckOnlinePlayers(null, null);
   }

   private int recheckOnlinePlayers(String onlyIp, java.util.Set<UUID> handled) {
      ShieldConfig current = config;
      int disconnected = 0;

      for (ShieldPlayer player : platform.onlinePlayers()) {
         String ip = player.ip();
         if (ip == null || onlyIp != null && !(onlyIp.equals(ip) && handled.add(player.uuid()))) {
            continue;
         }

         CheckVerdict verdict;
         try {
            verdict = engine.check(player.name(), player.uuid(), ip, player::hasPermission);
         } catch (RuntimeException unexpected) {
            platform.error("Recheck failed for " + player.name(), unexpected);
            continue;
         }

         boolean enforced = enforced(current, verdict);
         statistics.record(verdict, enforced);

         if (verdict.blocked()) {
            alerts.alert(player.name(), player.uuid(), ip, verdict, enforced);
            reporter.offer(ip, verdict);
            if (enforced) {
               player.kick(kickMessage(verdict, player.name(), ip));
               disconnected++;
            }
         }
      }

      return disconnected;
   }

   private void heartbeat() {
      if (!running) {
         return;
      }

      ShieldConfig current = config;
      weekly.add(statistics.checked(), statistics.blocked());
      if (current.discordUsable() && current.weeklyReport() && weekly.due()) {
         java.util.List<String> failing = new java.util.ArrayList<>();
         for (var provider : lookups.providers()) {
            if (provider.failureCount() > 0) {
               failing.add(provider.id() + " (" + provider.failureCount() + ")");
            }
         }
         weekly.send(current.webhookUrl(), platform.version(), failing);
      }
      long dueAfter = current.listUpdateIntervalHours() * 3_600_000L;
      long lastRefresh = lists.lastRefreshMillis();
      if (lastRefresh == 0L || System.currentTimeMillis() - lastRefresh >= dueAfter) {
         refreshLists();
      }
      // With the address lists switched off the check above fires every beat, and refreshLists
      // returns before reaching the network feed, so the feed keeps its own schedule.
      if (!current.useLists() && current.asnEnabled() && asnFeed.due(dueAfter)) {
         asnFeed.refresh(current.asnSources(), current.listTimeoutSeconds());
      }

      if (current.intelEnabled() && intel.due(current.intelRefreshHours() * 3_600_000L)) {
         refreshIntel();
      }

      long unchecked = statistics.drainUncheckedSinceLog();
      if (unchecked > 0) {
         platform.warn(unchecked + " player(s) were let in unchecked in the last minutes (no provider answered). "
               + "/proxyshield doctor shows why.");
      }

      lookups.purgeExpired();
      heuristics.purgeExpired();
      limiter.purgeExpired(current.limiterWindowMinutes());
      whitelist.expireNow();
      blacklist.expireNow();
      saveAlts(current);
      storage.purgeExpired();
      storage.flush();
      trust.saveIfDue();
      alerts.rotateLogIfLarge();
   }

   public boolean refreshIntel() {
      ShieldConfig current = config;
      if (!current.intelEnabled() || !intelBusy.compareAndSet(false, true)) {
         return intel.loaded();
      }
      try {
         return intel.refresh(current.intelSource(), current.listTimeoutSeconds(), current.intelVerify());
      } finally {
         intelBusy.set(false);
      }
   }

   public IntelDatabase intel() {
      return intel;
   }

   /** Downloads every configured list source. Blocking; always call from an async context. */
   public boolean refreshLists() {
      ShieldConfig current = config;
      if (!current.useLists()) {
         return false;
      }
      // The network feed and the address lists come from different hosts, so they download side by
      // side and the plugin is ready after the slower one instead of after both.
      Thread asnWorker = null;
      if (current.asnEnabled()) {
         asnWorker = new Thread(
               () -> asnFeed.refresh(current.asnSources(), current.listTimeoutSeconds()),
               "ProxyShield-asn-feed");
         asnWorker.setDaemon(true);
         asnWorker.start();
      }
      Thread networkWorker = null;
      if (!current.networkDataSource().isEmpty()) {
         networkWorker = new Thread(
               () -> networks.refresh(current.networkDataSource(), current.listTimeoutSeconds()),
               "ProxyShield-network-feed");
         networkWorker.setDaemon(true);
         networkWorker.start();
      }
      boolean refreshed = lists.refresh(current.activeListSources(), current.listTimeoutSeconds(),
            current.listDiskCache());
      if (networkWorker != null) {
         try {
            networkWorker.join();
         } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
         }
      }
      if (asnWorker != null) {
         try {
            asnWorker.join();
         } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
         }
      }
      return refreshed;
   }

   /**
    * Runs the full check and reports the outcome.
    * <p>
    * Blocking: this may perform an HTTP lookup, so platform adapters must call it from an async
    * login hook, never from the main thread.
    */
   public ConnectionDecision handleLogin(String playerName, UUID uuid, String ip,
         CheckEngine.PermissionProbe probe) {
      ShieldConfig current = config;
      if (current.passive()) {
         // Nothing runs at login; /proxyshield check and the API still look addresses up.
         return new ConnectionDecision(false, null,
               CheckVerdict.allow(CheckVerdict.Reason.PASSIVE));
      }
      CheckVerdict verdict;
      try {
         verdict = engine.check(playerName, uuid, ip, probe);
         verdict = applyLimiter(current, verdict, uuid, ip);
      } catch (RuntimeException unexpected) {
         platform.error("Check failed for " + playerName + " (" + ip + ")", unexpected);
         // An internal error must not lock players out unless the operator asked for that.
         if (!current.failClosed()) {
            return new ConnectionDecision(false, null, CheckVerdict.allow(
                  CheckVerdict.Reason.ALLOWED));
         }
         verdict = CheckVerdict.deny(CheckVerdict.Reason.LOOKUP_FAILED,
               "internal error", LookupResult.UNKNOWN);
      }

      boolean enforced = enforced(current, verdict);
      statistics.record(verdict, enforced);
      // On a proxy the player can instead be fenced into the allowed backends.
      boolean fenced = enforced && uuid != null && platform.proxy()
            && current.restrictedEnabled();
      if (fenced) {
         restricted.add(uuid);
      }
      if (current.altsEnabled() && ip != null) {
         alts.record(ip, uuid, playerName);
      }

      if (verdict.blocked()) {
         alerts.alert(playerName, uuid, ip, verdict, enforced);
         reporter.offer(ip, verdict);
         // An account caught behind a proxy starts earning its exemption again from scratch.
         trust.forget(uuid);
      } else if (current.trustEnabled()
            && verdict.reason() == CheckVerdict.Reason.ALLOWED) {
         trust.recordCleanLogin(uuid);
      }

      boolean deny = enforced && !fenced;
      return new ConnectionDecision(deny, deny ? kickMessage(verdict, playerName, ip) : null,
            verdict);
   }

   /**
    * Whether a player may be routed to the named backend. Only players flagged while
    * restricted-server mode was on are limited; everyone else may go anywhere.
    */
   public boolean mayJoinServer(UUID uuid, String server) {
      ShieldConfig current = config;
      return uuid == null || !restricted.contains(uuid) || !current.restrictedEnabled()
            || current.restrictedAllows(server);
   }

   /** Whether the player was flagged and is limited to the allowed backends. */
   public boolean isRestricted(UUID uuid) {
      return uuid != null && restricted.contains(uuid);
   }

   /** Called when a player leaves the proxy, so the next login is judged afresh. */
   public void playerLeft(UUID uuid) {
      if (uuid != null) {
         restricted.remove(uuid);
      }
   }

   /** The text shown when a restricted player is refused a backend. */
   public String restrictedMessage(String server) {
      return messages.get("restricted-server", Map.of("server", server == null ? "?" : server));
   }

   /**
    * Applies the per-address cap to a connection the engine let through. Whitelisted, local and
    * bypassing connections are left alone: a LAN party or a staff member must never hit the cap.
    */
   private CheckVerdict applyLimiter(ShieldConfig current, CheckVerdict verdict, UUID uuid,
         String ip) {
      if (!current.limiterEnabled() || verdict.blocked() || ip == null) {
         return verdict;
      }
      switch (verdict.reason()) {
         case BYPASS_PERMISSION, WHITELISTED_IP, WHITELISTED_PLAYER, LOCAL_ADDRESS -> {
            return verdict;
         }
         default -> {
         }
      }
      if (limiter.exceeds(ip, uuid, current.limiterMax(), current.limiterWindowMinutes(),
            platform.onlinePlayers())) {
         return CheckVerdict.deny(CheckVerdict.Reason.CONNECTION_LIMIT,
               current.limiterMax() + " per address", verdict.lookup());
      }
      return verdict;
   }

   private String kickMessage(CheckVerdict verdict, String player, String ip) {
      Map<String, String> values = new LinkedHashMap<>();
      values.put("player", player == null ? "unknown" : player);
      values.put("ip", ip == null ? "unknown" : ip);
      values.put("country", verdict.lookup().countryOrUnknown());
      values.put("isp", verdict.lookup().ispOrUnknown());
      values.put("asn", verdict.lookup().asnOrUnknown());
      // Klartext fuer den Spieler, die technische Fassung bleibt als {detail}
      values.put("detail", verdict.describe());
      String key = "reason-" + verdict.reason().name().toLowerCase(Locale.ROOT);
      values.put("reason", messages.has(key) ? messages.get(key, values).replace(" (unknown)", "") : verdict.describe());
      String kick = messages.get("kick-message", values);
      if (config.appealEnabled() && ip != null && verdict.reason() != CheckVerdict.Reason.BLACKLISTED
            && verdict.reason() != CheckVerdict.Reason.BOGON) {
         values.put("code", appeals.issue(ip, player == null ? "unknown" : player));
         kick = kick + messages.get("kick-appeal-line", values);
      }
      return kick;
   }

   // Dry-Run von Hand oder Lernphase nach der Installation
   public boolean dryRunNow(ShieldConfig current) {
      return current.dryRun() || learning(current);
   }

   private boolean learning(ShieldConfig current) {
      if (current.learnHours() <= 0) {
         return false;
      }
      java.nio.file.Path stamp = platform.dataFolder().resolve("learning-since");
      try {
         // Startzeit nur einmal lesen, nicht bei jedem Join
         if (learningSince == 0L) {
            if (!java.nio.file.Files.exists(stamp)) {
               java.nio.file.Files.writeString(stamp, String.valueOf(System.currentTimeMillis()));
            }
            learningSince = Long.parseLong(java.nio.file.Files.readString(stamp).trim());
         }
         long since = learningSince;
         boolean active = System.currentTimeMillis() - since < current.learnHours() * 3_600_000L;
         if (!active && !learningReported) {
            learningReported = true;
            platform.info("Learning phase over: " + statistics.wouldHaveBlocked()
                  + " join(s) since the last start would have been refused. Refusing from now on.");
         }
         return active;
      } catch (java.io.IOException | NumberFormatException broken) {
         return false;
      }
   }

   private volatile boolean learningReported;
   private volatile long learningSince;

   /** Codes of refused players, for /proxyshield allow. */
   public AppealStore appeals() {
      return appeals;
   }

   public Platform platform() {
      return platform;
   }

   public ShieldConfig config() {
      return config;
   }

   public Messages messages() {
      return messages;
   }

   public ListManager lists() {
      return lists;
   }

   public FailoverLookupService lookups() {
      return lookups;
   }

   public ManagedIpList whitelist() {
      return whitelist;
   }

   public ManagedIpList blacklist() {
      return blacklist;
   }

   public Statistics statistics() {
      return statistics;
   }

   public UpdateService updates() {
      return updates;
   }

   public SightingReporter reporter() {
      return reporter;
   }

   private void announceReporting(ShieldConfig current) {
      if (current.reportingEnabled()) {
         platform.info("Reporting is on: addresses refused as proxies are sent to " + current.reportingUrl()
               + " (no names, no UUIDs). Turn it off with reporting.enabled, delete what was sent with"
               + " /proxyshield reporting forget.");
      } else {
         platform.info("Tip: reporting.enabled lets this server help the others (addresses refused as proxies,"
               + " no names, no UUIDs). It is off by default. Details: https://paperstream.dev/datenschutz");
      }
   }

   public NetworkData networkData() {
      return networks;
   }

   public AsnFeed asnFeed() {
      return asnFeed;
   }

   public AltTracker alts() {
      return alts;
   }

   public TrustStore trust() {
      return trust;
   }

   public JoinHeuristics heuristics() {
      return heuristics;
   }

   public ReverseDns reverseDns() {
      return reverseDns;
   }

   public ShieldStorage storage() {
      return storage;
   }

   public DiscordWebhook webhook() {
      return webhook;
   }

   public AlertDispatcher alerts() {
      return alerts;
   }

   public CommandActions commands() {
      return commands;
   }

   /** Result of a connection check, already reduced to what the platform has to act on. */
   public record ConnectionDecision(boolean deny, String kickMessage, CheckVerdict verdict) {
   }

   public record ReloadReport(boolean success, String error, ShieldConfig config) {
   }
}
