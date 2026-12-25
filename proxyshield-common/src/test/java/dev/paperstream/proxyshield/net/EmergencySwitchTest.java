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
package dev.paperstream.proxyshield.net;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import dev.paperstream.proxyshield.config.ShieldConfig;
import dev.paperstream.proxyshield.lookup.ProviderDefinition;
import dev.paperstream.proxyshield.testing.EmergencyFiles;
import dev.paperstream.proxyshield.testing.MapConfigNode;
import dev.paperstream.proxyshield.testing.RecordingPlatform;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EmergencySwitchTest {

   private static final long NOW = 1_800_000_000L;

   @TempDir
   Path folder;

   private final EmergencyFiles files = new EmergencyFiles();

   private EmergencySwitch create(String... sources) {
      return new EmergencySwitch(new RecordingPlatform(folder), files.publicKey(), List.of(sources));
   }

   @Test
   void readsAllFourMeasures() {
      EmergencySwitch emergency = create();
      assertTrue(emergency.accept(files.file(NOW, 3600, "disable=zowi", "weight=blackbox:0.5", "intel=us",
            "monitor-only=true", "kick-message=hacked"), NOW));
      EmergencySwitch.Measures active = emergency.at(NOW);
      assertEquals(Set.of("zowi"), active.disabled());
      assertEquals(Map.of("blackbox", 0.5), active.weights());
      assertEquals("us-intel.paperstream.dev", active.intelHost());
      assertTrue(active.monitorOnly());
   }

   @Test
   void refusesForgedOrChangedFiles() {
      EmergencySwitch emergency = create();
      assertFalse(emergency.accept(new EmergencyFiles().file(NOW, 3600, "monitor-only=true"), NOW));
      assertFalse(emergency.accept(files.file(NOW, 3600, "disable=zowi").replace("zowi", "blackbox"), NOW));
      assertFalse(emergency.accept("monitor-only=true\n", NOW));
      assertFalse(emergency.accept("", NOW));
      assertFalse(emergency.accept("sig=%%%\nx\n", NOW));
      assertFalse(emergency.at(NOW).any());
   }

   @Test
   void refusesReplayLongAndFutureFiles() {
      EmergencySwitch emergency = create();
      String old = files.file(NOW - 60, 3600, "monitor-only=true");
      assertTrue(emergency.accept(old, NOW));
      assertTrue(emergency.accept(files.file(NOW, 3600), NOW), "a newer empty file lifts the measures");
      assertFalse(emergency.accept(old, NOW));
      assertFalse(emergency.at(NOW).any());
      assertFalse(emergency.accept(files.file(NOW + 1, 24 * 3600 + 1, "monitor-only=true"), NOW));
      assertFalse(emergency.accept(files.file(NOW + 7200, 3600, "monitor-only=true"), NOW));
   }

   @Test
   void endsByItself() {
      EmergencySwitch emergency = create();
      emergency.accept(files.file(NOW, 3600, "monitor-only=true"), NOW);
      assertTrue(emergency.at(NOW + 3599).any());
      assertFalse(emergency.at(NOW + 3600).any());
   }

   @Test
   void refusesBrokenValues() {
      for (String line : List.of("weight=zowi", "weight=zowi:-1", "weight=zowi:NaN", "weight=zowi:x",
            "disable=a b", "disable=")) {
         assertFalse(create().accept(files.file(NOW, 60, line), NOW), line);
      }
      EmergencySwitch emergency = create();
      assertTrue(emergency.accept(files.file(NOW, 60, "intel=evil.example"), NOW));
      assertNull(emergency.at(NOW).intelHost(), "only built in hosts");
   }

   @Test
   void onlyLowersWeightsAndOnlyMovesOurOwnHost() {
      ProviderDefinition intel = ProviderDefinition.builder("paperstream", "https://intel.paperstream.dev/v1/ip/{ip}")
            .weight(1.5).build();
      ProviderDefinition own = ProviderDefinition.builder("paperstream", "https://mirror.example/v1/ip/{ip}")
            .weight(1.5).build();
      EmergencySwitch emergency = create();
      emergency.accept(files.file(NOW, 60, "weight=paperstream:9", "intel=us"), NOW);
      List<ProviderDefinition> changed = emergency.at(NOW).apply(List.of(intel, own));
      assertEquals(1.5, changed.get(0).weight());
      assertEquals("https://us-intel.paperstream.dev/v1/ip/1.1.1.1", changed.get(0).url("1.1.1.1"));
      assertEquals("https://mirror.example/v1/ip/1.1.1.1", changed.get(1).url("1.1.1.1"));
      emergency.accept(files.file(NOW + 1, 60, "weight=paperstream:0.5"), NOW);
      assertEquals(0.5, emergency.at(NOW + 1).apply(List.of(intel)).get(0).weight());
   }

   @Test
   void downloadsUsesTheSecondAddressAndSurvivesARestart() throws Exception {
      long now = System.currentTimeMillis() / 1000L;
      AtomicReference<String> body = new AtomicReference<>(files.file(now, 3600, "disable=zowi"));
      HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext("/ok", exchange -> {
         byte[] bytes = body.get().getBytes(StandardCharsets.UTF_8);
         exchange.sendResponseHeaders(200, bytes.length);
         exchange.getResponseBody().write(bytes);
         exchange.close();
      });
      server.start();
      try {
         String base = "http://127.0.0.1:" + server.getAddress().getPort();
         EmergencySwitch emergency = create(base + "/missing", base + "/ok");
         assertTrue(emergency.due());
         emergency.refresh();
         assertFalse(emergency.due());
         assertEquals(Set.of("zowi"), emergency.active().disabled());
         EmergencySwitch restarted = create();
         restarted.loadFromDisk();
         assertEquals(Set.of("zowi"), restarted.active().disabled());
         body.set("x".repeat(20_000));
         emergency.refresh();
         assertEquals(Set.of("zowi"), emergency.active().disabled());
      } finally {
         server.stop(0);
      }
   }

   @Test
   void unreachableOrEditedCacheFileChangesNothing() throws Exception {
      EmergencySwitch emergency = create("http://127.0.0.1:1/x");
      emergency.refresh();
      assertFalse(emergency.active().any());
      Files.writeString(folder.resolve("emergency.txt"), "sig=AAAA\nmonitor-only=true\n");
      emergency.loadFromDisk();
      assertFalse(emergency.active().any());
   }

   @Test
   void acceptsAFileFromTheRealSigningTool() {
      String real = """
            sig=v/mOjPf5hekfV/OuSF6I9JZHd1gTuuvyP9F4OnkUKwkGda7mT3/nWi3u2kknFZoA7WjNBOx4SG/6FhrAZcAFDA==
            proxyshield-emergency 1
            issued=1798217262
            expires=1798224462
            disable=blackbox
            weight=zowi:0.5
            monitor-only=true
            """;
      EmergencySwitch emergency = new EmergencySwitch(new RecordingPlatform(folder));
      long issued = Long.parseLong(real.replaceAll("(?s).*issued=(\\d+).*", "$1"));
      assertTrue(emergency.accept(real, issued));
      assertTrue(emergency.at(issued).monitorOnly());
   }

   @Test
   void adminCanRefuse() {
      assertTrue(ShieldConfig.from(new MapConfigNode(Map.of())).remoteEmergency());
      assertFalse(ShieldConfig.from(new MapConfigNode(Map.of("remote-emergency", false))).remoteEmergency());
   }
}
