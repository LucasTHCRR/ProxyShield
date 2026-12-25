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

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import dev.paperstream.proxyshield.net.EmergencySwitch;
import dev.paperstream.proxyshield.testing.EmergencyFiles;
import dev.paperstream.proxyshield.testing.RecordingPlatform;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EmergencyCoreTest {

   private static final String IP = "81.2.69.142";

   @TempDir
   Path folder;

   private final EmergencyFiles files = new EmergencyFiles();
   private HttpServer server;
   private RecordingPlatform platform;
   private ProxyShieldCore core;

   @BeforeEach
   void startServer() throws Exception {
      server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
      server.createContext("/", exchange -> {
         byte[] bytes = "{\"status\":\"success\",\"proxy\":true}".getBytes(StandardCharsets.UTF_8);
         exchange.sendResponseHeaders(200, bytes.length);
         exchange.getResponseBody().write(bytes);
         exchange.close();
      });
      server.start();
      platform = new RecordingPlatform(folder);
   }

   @AfterEach
   void stop() {
      core.shutdown();
      server.stop(0);
   }

   private void start(boolean allowed, String... lines) throws Exception {
      Files.writeString(folder.resolve("config.yml"), """
            version: 5
            remote-emergency: %s
            settings:
              fail-closed: true
            detection:
              use-lists: false
              intel:
                enabled: false
              network-data:
                source: ""
              asn:
                enabled: false
              reverse-dns:
                enabled: false
            blacklist:
              ips:
                - "203.0.113.9"
            storage:
              type: file
            updates:
              notify: false
            api:
              mode: failover
              timeout-seconds: 5
              providers:
                - "http://127.0.0.1:%d/{ip}"
            """.formatted(allowed, server.getAddress().getPort()));
      if (lines.length > 0) {
         Files.writeString(folder.resolve("emergency.txt"),
               files.file(System.currentTimeMillis() / 1000L, 3600, lines));
      }
      core = new ProxyShieldCore(platform, new EmergencySwitch(platform, files.publicKey(), List.of()));
      core.start();
   }

   private ProxyShieldCore.ConnectionDecision login(String ip) {
      return core.handleLogin("Steve", UUID.randomUUID(), ip, permission -> false);
   }

   @Test
   void withoutAFileNothingChanges() throws Exception {
      start(true);
      assertTrue(login(IP).deny());
   }

   @Test
   void switchedOffProviderLetsPlayersInEvenWithFailClosed() throws Exception {
      start(true, "disable=127.0.0.1");
      assertEquals(0, core.lookups().providerCount());
      assertFalse(login(IP).deny());
      assertTrue(platform.warnings().stream().anyMatch(line -> line.contains("emergency switch active")));
   }

   @Test
   void monitorOnlyReportsButKeepsTheOwnBlacklist() throws Exception {
      start(true, "monitor-only=true");
      var decision = login(IP);
      assertTrue(decision.verdict().blocked());
      assertFalse(decision.deny());
      core.blacklist().setConfigEntries(List.of("203.0.114.9"));
      assertTrue(login("203.0.114.9").deny());
   }

   @Test
   void refusedInConfigMeansNoEffect() throws Exception {
      start(false, "monitor-only=true", "disable=127.0.0.1");
      assertEquals(1, core.lookups().providerCount());
      assertTrue(login(IP).deny());
      assertFalse(platform.warnings().stream().anyMatch(line -> line.contains("emergency switch")));
   }

   @Test
   void reloadKeepsAndConfigEndsTheMeasures() throws Exception {
      start(true, "disable=127.0.0.1");
      core.reload();
      assertFalse(login(IP).deny());
      Path config = folder.resolve("config.yml");
      Files.writeString(config, Files.readString(config).replace("remote-emergency: true", "remote-emergency: false"));
      core.reload();
      assertTrue(login("81.2.69.143").deny());
   }
}
