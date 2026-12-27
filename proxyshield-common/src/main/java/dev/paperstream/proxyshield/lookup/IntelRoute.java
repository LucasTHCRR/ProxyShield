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

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

// Waehlt zwischen den beiden Intel-Servern den schnelleren und wechselt bei einem Ausfall
final class IntelRoute {

   private static final List<String> SERVERS =
         List.of("https://intel.paperstream.dev", "https://us-intel.paperstream.dev");
   private static final String PROBE = "/v1/ip/194.25.0.68";
   private static final int SAMPLES = 5;
   static final long FAILED = Long.MAX_VALUE;
   // So viel langsamer darf der zweite sein, er entlastet das Tageslimit des ersten
   private static final long SECOND_BONUS_NANOS = 25_000_000L;
   private static final long MEASURE_MILLIS = 6 * 3_600_000L;
   private static final long START_DELAY_MILLIS = 30_000L;
   private static final long RETRY_MILLIS = 10 * 60_000L;
   private static final long SWITCH_PAUSE_MILLIS = 60_000L;

   private final List<String> servers;
   private final AtomicBoolean measuring = new AtomicBoolean();
   private volatile int active;
   private volatile long measureAt;
   private long lastSwitch;

   IntelRoute(List<String> servers) {
      this.servers = servers;
   }

   // Eigene Adressen und die Notfall-Umleitung bleiben, wie sie sind
   static IntelRoute of(ProviderDefinition definition) {
      if (!"paperstream".equals(definition.id()) || !definition.urlTemplate().startsWith(SERVERS.get(0) + "/")) {
         return null;
      }
      IntelRoute route = new IntelRoute(SERVERS);
      // Nicht waehrend des Serverstarts messen
      route.measureAt = System.currentTimeMillis() + START_DELAY_MILLIS;
      return route;
   }

   int active() {
      return active;
   }

   String host() {
      return URI.create(servers.get(active)).getHost();
   }

   String url(int server, String url) {
      String first = servers.get(0);
      return url.startsWith(first + "/") ? servers.get(server) + url.substring(first.length()) : url;
   }

   // Server fuer den zweiten Versuch, oder -1 wenn gerade erst gewechselt wurde
   synchronized int failed(int server, long nowMillis) {
      if (server != active) {
         return active;
      }
      if (nowMillis - lastSwitch < SWITCH_PAUSE_MILLIS) {
         return -1;
      }
      active = 1 - active;
      lastSwitch = nowMillis;
      measureAt = nowMillis + RETRY_MILLIS;
      return active;
   }

   // Blockiert nicht, die Abfragen laufen nacheinander im Hintergrund
   CompletableFuture<Void> measureIfDue(HttpClient client, String agent, Consumer<String> log) {
      if (System.currentTimeMillis() < measureAt || !measuring.compareAndSet(false, true)) {
         return CompletableFuture.completedFuture(null);
      }
      return sample(client, agent, 0, new long[SAMPLES], 0)
            .thenCombine(sample(client, agent, 1, new long[SAMPLES], 0), (first, second) -> {
               choose(first, second, System.currentTimeMillis(), log);
               return (Void) null;
            })
            .whenComplete((done, broken) -> measuring.set(false));
   }

   synchronized void choose(long first, long second, long nowMillis, Consumer<String> log) {
      if (first == FAILED || second == FAILED) {
         measureAt = nowMillis + RETRY_MILLIS;
         if (first == second) {
            return;
         }
      } else {
         measureAt = nowMillis + MEASURE_MILLIS;
      }
      int best = second != FAILED && (first == FAILED || second - first <= SECOND_BONUS_NANOS) ? 1 : 0;
      if (best != active) {
         active = best;
         log.accept("PaperStream Intel lookups now go to " + host() + " (" + millis(best == 0 ? first : second)
               + ", the other server: " + millis(best == 0 ? second : first) + ").");
      }
   }

   private static String millis(long nanos) {
      return nanos == FAILED ? "no answer" : nanos / 1_000_000L + " ms";
   }

   private CompletableFuture<Long> sample(HttpClient client, String agent, int server, long[] times, int round) {
      HttpRequest request = HttpRequest.newBuilder(URI.create(servers.get(server) + PROBE))
            .timeout(Duration.ofSeconds(5))
            .header("User-Agent", agent)
            .header("Accept", "application/json")
            .GET()
            .build();
      long started = System.nanoTime();
      return client.sendAsync(request, HttpResponse.BodyHandlers.discarding())
            .handle((response, broken) -> broken == null && response.statusCode() == 200
                  ? System.nanoTime() - started : FAILED)
            .thenCompose(nanos -> {
               if (nanos == FAILED) {
                  return CompletableFuture.completedFuture(FAILED);
               }
               times[round] = nanos;
               return round + 1 < SAMPLES ? sample(client, agent, server, times, round + 1)
                     : CompletableFuture.completedFuture(typical(times));
            });
   }

   // Die erste Messung enthaelt den Verbindungsaufbau und zaehlt nicht
   static long typical(long[] times) {
      long[] rest = java.util.Arrays.copyOfRange(times, 1, times.length);
      java.util.Arrays.sort(rest);
      return rest[(rest.length - 1) / 2];
   }
}
