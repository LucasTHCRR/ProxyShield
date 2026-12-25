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

import dev.paperstream.proxyshield.lookup.ProviderDefinition;
import dev.paperstream.proxyshield.platform.Platform;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

// Signierte Notfall-Datei: Dienst aus, Gewicht runter, Intel-Ersatzadresse, nur melden. Mehr geht nicht
public final class EmergencySwitch {

   static final String PUBLIC_KEY = "TigQ2VuN2i2eC9rjOj1fUIvXg/z9fF9RNKYWYHH+/ec=";
   static final String HEADER = "proxyshield-emergency 1";
   static final long MAX_LIFETIME_SECONDS = 24 * 3600L;
   private static final long CLOCK_SKEW_SECONDS = 3600L;
   private static final long FETCH_MILLIS = 300_000L;
   private static final int TIMEOUT_MILLIS = 5000;
   private static final int MAX_BYTES = 8192;
   private static final String INTEL_ID = "paperstream";
   private static final String INTEL_HOST = "intel.paperstream.dev";
   private static final Map<String, String> INTEL_HOSTS = Map.of("us", "us-intel.paperstream.dev");
   private static final List<String> SOURCES = List.of(
         "https://intel.paperstream.dev/feed/proxyshield-emergency.txt",
         "https://us-intel.paperstream.dev/feed/proxyshield-emergency.txt");

   public record Measures(long issued, long expires, Set<String> disabled, Map<String, Double> weights,
         String intelHost, boolean monitorOnly) {

      public static final Measures NONE = new Measures(0L, 0L, Set.of(), Map.of(), null, false);

      public boolean any() {
         return monitorOnly || changesProviders();
      }

      public boolean changesProviders() {
         return !disabled.isEmpty() || !weights.isEmpty() || intelHost != null;
      }

      public boolean intelDisabled() {
         return disabled.contains(INTEL_ID);
      }

      // Antworten, die auf diesen Diensten beruhen, gelten waehrend des Eingriffs nicht mehr
      public Set<String> distrusted() {
         Set<String> ids = new HashSet<>(disabled);
         ids.addAll(weights.keySet());
         return ids;
      }

      public boolean sameProviders(Measures other) {
         return disabled.equals(other.disabled) && weights.equals(other.weights)
               && java.util.Objects.equals(intelHost, other.intelHost);
      }

      public List<ProviderDefinition> apply(List<ProviderDefinition> configured) {
         if (!changesProviders()) {
            return configured;
         }
         List<ProviderDefinition> result = new ArrayList<>();
         for (ProviderDefinition definition : configured) {
            String id = definition.id().toLowerCase(Locale.ROOT);
            if (disabled.contains(id)) {
               continue;
            }
            ProviderDefinition changed = definition;
            Double weight = weights.get(id);
            // Nur senken, nie erhoehen
            if (weight != null && weight < definition.weight()) {
               changed = changed.withWeight(weight);
            }
            if (intelHost != null && INTEL_ID.equals(id) && INTEL_HOST.equals(definition.host())) {
               changed = changed.withHost(INTEL_HOST, intelHost);
            }
            result.add(changed);
         }
         return List.copyOf(result);
      }

      public String describe() {
         List<String> parts = new ArrayList<>();
         if (!disabled.isEmpty()) {
            parts.add("providers off: " + String.join(", ", disabled));
         }
         weights.forEach((id, weight) -> parts.add(id + " weight at most " + weight));
         if (intelHost != null) {
            parts.add("PaperStream Intel through " + intelHost);
         }
         if (monitorOnly) {
            parts.add("report only, nobody is kicked");
         }
         return String.join("; ", parts);
      }
   }

   private final Platform platform;
   private final Path file;
   private final String publicKey;
   private final List<String> sources;
   private volatile Measures measures = Measures.NONE;
   private volatile long nextFetchMillis;

   public EmergencySwitch(Platform platform) {
      this(platform, PUBLIC_KEY, SOURCES);
   }

   public EmergencySwitch(Platform platform, String publicKey, List<String> sources) {
      this.platform = platform;
      this.file = platform.dataFolder().resolve("emergency.txt");
      this.publicKey = publicKey;
      this.sources = sources;
   }

   public Measures active() {
      return at(System.currentTimeMillis() / 1000L);
   }

   Measures at(long nowSeconds) {
      Measures current = measures;
      return current.expires() > nowSeconds ? current : Measures.NONE;
   }

   public void loadFromDisk() {
      try {
         if (Files.isRegularFile(file) && Files.size(file) <= MAX_BYTES) {
            accept(Files.readString(file), System.currentTimeMillis() / 1000L);
         }
      } catch (IOException | RuntimeException broken) {
         platform.warn("Could not read emergency.txt: " + broken.getMessage());
      }
   }

   public boolean due() {
      return System.currentTimeMillis() >= nextFetchMillis;
   }

   // Keine Datei auf dem Server ist der Normalfall und bleibt still
   public void refresh() {
      nextFetchMillis = System.currentTimeMillis() + FETCH_MILLIS;
      for (String source : sources) {
         try {
            String text = fetch(source);
            if (text == null) {
               continue;
            }
            long now = System.currentTimeMillis() / 1000L;
            Measures before = measures;
            if (!accept(text, now)) {
               continue;
            }
            if (measures.issued() != before.issued()) {
               save(text);
            }
            return;
         } catch (IOException | RuntimeException unreachable) {
            // naechste Adresse, sonst in fuenf Minuten wieder
         }
      }
   }

   private void save(String text) {
      try {
         Files.createDirectories(file.getParent());
         Path partial = file.resolveSibling("emergency.txt.part");
         Files.writeString(partial, text);
         Files.move(partial, file, StandardCopyOption.REPLACE_EXISTING);
      } catch (IOException failed) {
         platform.warn("Could not write emergency.txt: " + failed.getMessage());
      }
   }

   private static String fetch(String source) throws IOException {
      HttpURLConnection connection = (HttpURLConnection) URI.create(source).toURL().openConnection();
      connection.setConnectTimeout(TIMEOUT_MILLIS);
      connection.setReadTimeout(TIMEOUT_MILLIS);
      connection.setInstanceFollowRedirects(false);
      connection.setUseCaches(false);
      connection.setRequestProperty("User-Agent", "ProxyShield");
      try {
         if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
            return null;
         }
         try (InputStream in = connection.getInputStream()) {
            byte[] bytes = in.readNBytes(MAX_BYTES + 1);
            return bytes.length > MAX_BYTES ? null : new String(bytes, StandardCharsets.UTF_8);
         }
      } finally {
         connection.disconnect();
      }
   }

   synchronized boolean accept(String text, long nowSeconds) {
      int end = text.indexOf('\n');
      if (end < 0 || !text.startsWith("sig=")) {
         return false;
      }
      String body = text.substring(end + 1);
      if (!IntelDatabase.verify(body.getBytes(StandardCharsets.UTF_8), text.substring(4, end), publicKey)) {
         return false;
      }
      Measures parsed = parse(body);
      // Eine aeltere Datei darf eine neuere nie ersetzen
      if (parsed == null || parsed.issued() < measures.issued()
            || parsed.issued() > nowSeconds + CLOCK_SKEW_SECONDS
            || parsed.expires() - parsed.issued() > MAX_LIFETIME_SECONDS) {
         return false;
      }
      measures = parsed;
      return true;
   }

   static Measures parse(String body) {
      String[] lines = body.split("\n");
      if (!HEADER.equals(lines[0].trim())) {
         return null;
      }
      long issued = 0L;
      long expires = 0L;
      Set<String> disabled = new TreeSet<>();
      Map<String, Double> weights = new TreeMap<>();
      String host = null;
      boolean monitorOnly = false;
      try {
         for (int i = 1; i < lines.length; i++) {
            int split = lines[i].indexOf('=');
            if (split < 0) {
               continue;
            }
            String key = lines[i].substring(0, split).trim();
            String value = lines[i].substring(split + 1).trim().toLowerCase(Locale.ROOT);
            switch (key) {
               case "issued" -> issued = Long.parseLong(value);
               case "expires" -> expires = Long.parseLong(value);
               case "disable" -> disabled.add(id(value));
               case "weight" -> {
                  String[] pair = value.split(":", 2);
                  double weight = Double.parseDouble(pair[1]);
                  if (!(weight >= 0.0 && weight <= 100.0)) {
                     return null;
                  }
                  weights.put(id(pair[0]), weight);
               }
               case "intel" -> host = INTEL_HOSTS.get(value);
               case "monitor-only" -> monitorOnly = "true".equals(value);
               default -> {
               }
            }
         }
      } catch (IllegalArgumentException | ArrayIndexOutOfBoundsException broken) {
         return null;
      }
      return issued <= 0L || expires < issued ? null
            : new Measures(issued, expires, java.util.Collections.unmodifiableSet(disabled),
                  java.util.Collections.unmodifiableMap(weights), host, monitorOnly);
   }

   private static String id(String raw) {
      if (!raw.matches("[a-z0-9._-]{1,64}")) {
         throw new IllegalArgumentException("bad provider id");
      }
      return raw;
   }
}
