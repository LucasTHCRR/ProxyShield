package dev.paperstream.proxyshield.aegis;

import com.github.retrooper.packetevents.PacketEvents;
import com.github.retrooper.packetevents.protocol.player.User;
import dev.paperstream.proxyshield.check.BedrockPlayers;
import dev.paperstream.proxyshield.config.ConfigNode;
import dev.paperstream.proxyshield.platform.Platform;
import io.github.aegisantibot.aegis.Aegis;
import io.github.aegisantibot.aegis.AegisHooks;
import java.net.InetSocketAddress;
import java.util.logging.Level;

// Nur diese Klasse kennt PacketEvents, geladen wird sie nur wenn es installiert ist
public final class AegisBridge implements AegisHooks {

   private final Platform platform;
   private final Aegis aegis = new Aegis(this);

   private AegisBridge(Platform platform) {
      this.platform = platform;
   }

   public static Runnable start(Platform platform, ConfigNode config) {
      if (PacketEvents.getAPI() == null) {
         platform.warn("Aegis is enabled but PacketEvents is not ready, bot protection is off.");
         return null;
      }
      AegisBridge bridge = new AegisBridge(platform);
      Aegis.Settings settings = new Aegis.Settings();
      settings.verbose = config.getBoolean("aegis.verbose", false);
      settings.gate.captchaEnable = config.getBoolean("aegis.captcha", true);
      try {
         Class.forName("org.sqlite.JDBC");
         settings.captchaStore = "jdbc:sqlite:" + platform.dataFolder().resolve("aegis.db").toAbsolutePath();
      } catch (ClassNotFoundException noDriver) {
         // ohne Treiber bleiben geloeste Captchas nur im Speicher
      }
      bridge.aegis.start(settings);
      platform.info("Aegis bot protection is active.");
      return bridge.aegis::stop;
   }

   @Override
   public String resolveIp(User user) {
      if (user.getUUID() != null && BedrockPlayers.isBedrock(user.getUUID())) {
         return null;
      }
      InetSocketAddress address = user.getAddress();
      return address == null || address.getAddress() == null ? null : address.getAddress().getHostAddress();
   }

   @Override
   public boolean isKnown(String ip) {
      return false;
   }

   @Override
   public String rejectedMessage() {
      return "Connection rejected by bot protection.";
   }

   @Override
   public String blockedMessage(String time) {
      return "You are blocked for " + time + ".";
   }

   @Override
   public void log(Level level, String message) {
      if (level.intValue() >= Level.WARNING.intValue()) {
         platform.warn(message);
      } else {
         platform.info(message);
      }
   }
}
