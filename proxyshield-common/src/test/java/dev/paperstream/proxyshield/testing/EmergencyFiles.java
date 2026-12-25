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
package dev.paperstream.proxyshield.testing;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.Arrays;
import java.util.Base64;

public final class EmergencyFiles {

   private final KeyPair keys;

   public EmergencyFiles() {
      try {
         keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      } catch (GeneralSecurityException impossible) {
         throw new IllegalStateException(impossible);
      }
   }

   public String publicKey() {
      byte[] encoded = keys.getPublic().getEncoded();
      return Base64.getEncoder().encodeToString(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length));
   }

   public String file(long issued, long seconds, String... lines) {
      String body = "proxyshield-emergency 1\nissued=" + issued + "\nexpires=" + (issued + seconds) + "\n"
            + String.join("\n", lines) + "\n";
      return sign(body);
   }

   public String sign(String body) {
      try {
         Signature signer = Signature.getInstance("Ed25519");
         signer.initSign(keys.getPrivate());
         signer.update(body.getBytes(StandardCharsets.UTF_8));
         return "sig=" + Base64.getEncoder().encodeToString(signer.sign()) + "\n" + body;
      } catch (GeneralSecurityException impossible) {
         throw new IllegalStateException(impossible);
      }
   }
}
