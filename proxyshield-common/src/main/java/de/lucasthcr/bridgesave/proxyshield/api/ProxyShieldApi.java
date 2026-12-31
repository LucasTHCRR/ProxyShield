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

package de.lucasthcr.bridgesave.proxyshield.api;

import java.util.UUID;

// Alter Name der API, damit Plugins von frueher weiter laufen
@Deprecated
public final class ProxyShieldApi {

   private ProxyShieldApi() {
   }

   public static boolean isAvailable() {
      return dev.paperstream.proxyshield.api.ProxyShieldApi.isAvailable();
   }

   public static boolean isProxy(String ip) {
      return dev.paperstream.proxyshield.api.ProxyShieldApi.isProxy(ip);
   }

   public static boolean isHosting(String ip) {
      return dev.paperstream.proxyshield.api.ProxyShieldApi.isHosting(ip);
   }

   public static boolean isTrusted(UUID uuid) {
      return dev.paperstream.proxyshield.api.ProxyShieldApi.isTrusted(uuid);
   }

   public static void invalidate(String ip) {
      dev.paperstream.proxyshield.api.ProxyShieldApi.invalidate(ip);
   }
}
