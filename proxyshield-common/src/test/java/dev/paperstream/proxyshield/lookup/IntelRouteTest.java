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

package dev.paperstream.proxyshield.lookup;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import dev.paperstream.proxyshield.config.ShieldConfig;
import dev.paperstream.proxyshield.testing.MapConfigNode;
import dev.paperstream.proxyshield.testing.RecordingPlatform;
import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class IntelRouteTest {

   private static final String TEMPLATE = "https://intel.paperstream.dev/v1/ip/{ip}";
   private static final long MS = 1_000_000L;

   @TempDir
   Path folder;

   private final HttpServer[] servers = new HttpServer[2];
   private final AtomicInteger[] hits = {new AtomicInteger(), new AtomicInteger()};
   private final int[] status = {200, 200};
   private final int[] delay = {0, 0};
   private final List<String> log = new ArrayList<>();
   private IntelRoute route;
   private RecordingPlatform platform;

   @BeforeEach
   void start() throws Exception {
      List<String> urls = new ArrayList<>();
      for (int i = 0; i < 2; i++) {
         int n = i;
         servers[i] = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
         servers[i].setExecutor(Executors.newCachedThreadPool(task -> {
            Thread thread = new Thread(task);
            thread.setDaemon(true);
            return thread;
         }));
         servers[i].createContext("/", exchange -> {
            hits[n].incrementAndGet();
            try {
               Thread.sleep(delay[n]);
            } catch (InterruptedException stop) {
               Thread.currentThread().interrupt();
            }
            byte[] body = "{\"vpn\":true,\"country\":\"DE\"}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status[n], body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
         });
         servers[i].start();
         urls.add("http://127.0.0.1:" + servers[i].getAddress().getPort());
      }
      route = new IntelRoute(urls);
      platform = new RecordingPlatform(folder);
   }

   @AfterEach
   void stop() {
      servers[0].stop(0);
      servers[1].stop(0);
   }

   private IpLookupService service() {
      ProviderDefinition definition = ProviderDefinition.builder("paperstream", route.url(0,
                  "http://127.0.0.1:" + servers[0].getAddress().getPort() + "/v1/ip/{ip}"))
            .proxy("vpn").country("country").rateLimit(1000).build();
      return new IpLookupService(platform, ShieldConfig.from(new MapConfigNode(Map.of("api.timeout-seconds", 1))),
            definition, route);
   }

   private void measure() throws Exception {
      route.measureIfDue(HttpClient.newHttpClient(), "test", log::add).get(20, TimeUnit.SECONDS);
   }

   @Test
   void onlyTheOwnAddressIsRouted() {
      assertNotNull(IntelRoute.of(ProviderDefinition.builder("paperstream", TEMPLATE).build()));
      assertNull(IntelRoute.of(ProviderDefinition.builder("zowi", TEMPLATE).build()));
      assertNull(IntelRoute.of(ProviderDefinition.builder("paperstream", "https://intel.example.org/{ip}").build()));
      assertNull(IntelRoute.of(ProviderDefinition.builder("paperstream", TEMPLATE).build()
            .withHost("intel.paperstream.dev", "us-intel.paperstream.dev")));
      IntelRoute real = IntelRoute.of(ProviderDefinition.builder("paperstream", TEMPLATE).build());
      assertEquals("https://us-intel.paperstream.dev/v1/ip/1.2.3.4",
            real.url(1, "https://intel.paperstream.dev/v1/ip/1.2.3.4"));
   }

   @Test
   void theFirstRequestDoesNotCount() {
      assertEquals(20, IntelRoute.typical(new long[] {900, 30, 20, 10, 500}));
   }

   @Test
   void choosesTheFasterServer() {
      route.choose(20 * MS, 120 * MS, 0, log::add);
      assertEquals(0, route.active());
      assertTrue(log.isEmpty());
      route.choose(120 * MS, 20 * MS, 0, log::add);
      assertEquals(1, route.active());
      assertEquals(1, log.size());
      route.choose(20 * MS, 46 * MS, 0, log::add);
      assertEquals(0, route.active());
      route.choose(20 * MS, 45 * MS, 0, log::add);
      assertEquals(1, route.active());
      route.choose(IntelRoute.FAILED, IntelRoute.FAILED, 0, log::add);
      assertEquals(1, route.active());
      route.choose(300 * MS, IntelRoute.FAILED, 0, log::add);
      assertEquals(0, route.active());
      route.choose(IntelRoute.FAILED, 300 * MS, 0, log::add);
      assertEquals(1, route.active());
   }

   @Test
   void measuresOnceAndUsesTheResult() throws Exception {
      delay[0] = 150;
      measure();
      assertEquals(1, route.active());
      assertEquals(5, hits[0].get());
      assertEquals(5, hits[1].get());
      measure();
      assertEquals(5, hits[0].get());
      assertTrue(service().lookup("81.2.69.142").proxy());
      assertEquals(6, hits[1].get());
      assertEquals(5, hits[0].get());
   }

   @Test
   void aBrokenServerDoesNotCostTheLogin() {
      status[0] = 503;
      IpLookupService service = service();
      assertTrue(service.lookup("81.2.69.142", System.currentTimeMillis() + 4000).proxy());
      assertEquals(1, route.active());
      assertTrue(service.ready());
      assertEquals(0, service.failureCount());
      assertTrue(service.lookup("81.2.69.143").proxy());
      assertEquals(1, hits[0].get());
   }

   @Test
   void aSilentServerMovesTheNextLoginEvenWithoutTimeLeft() {
      delay[0] = 1500;
      IpLookupService service = service();
      assertFalse(service.lookup("81.2.69.142", System.currentTimeMillis() + 400).resolved());
      assertTrue(service.ready());
      assertTrue(service.lookup("81.2.69.143", System.currentTimeMillis() + 900).proxy());
      assertEquals(1, hits[1].get());
   }

   @Test
   void bothDownStillTripsTheBreaker() {
      status[0] = 503;
      status[1] = 503;
      IpLookupService service = service();
      for (int i = 0; i < 3; i++) {
         assertFalse(service.lookup("81.2.69.142").resolved());
      }
      assertTrue(service.tripped());
      assertEquals(1, hits[0].get());
   }

   @Test
   void rateLimitAndWrongKeyDoNotSwitch() {
      status[0] = 429;
      assertFalse(service().lookup("81.2.69.142").resolved());
      status[0] = 403;
      assertFalse(service().lookup("81.2.69.142").resolved());
      assertEquals(0, route.active());
      assertEquals(0, hits[1].get());
   }

   @Test
   void twoHangingServersCostNoMoreThanOne() {
      delay[0] = 3000;
      delay[1] = 3000;
      IpLookupService service = service();
      long started = System.currentTimeMillis();
      assertFalse(service.lookup("81.2.69.142", started + 5000).resolved());
      assertTrue(System.currentTimeMillis() - started < 1600);
   }

   @Test
   void measuringBlocksNeitherTheCallerNorALogin() {
      delay[1] = 1500;
      IpLookupService service = service();
      HttpClient client = HttpClient.newHttpClient();
      service.lookup("81.2.69.141");
      long started = System.currentTimeMillis();
      var running = route.measureIfDue(client, "test", log::add);
      assertTrue(service.lookup("81.2.69.142").proxy());
      assertTrue(System.currentTimeMillis() - started < 500);
      assertFalse(running.isDone());
   }
}
