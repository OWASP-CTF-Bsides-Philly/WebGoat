/*
 * SPDX-FileCopyrightText: Copyright © 2021 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.spoofcookie.encoders;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/***
 *
 * @author Angel Olle Blazquez
 *
 */

public class EncDec {

  private static final byte[] KEY = new byte[32];

  static {
    new SecureRandom().nextBytes(KEY);
  }

  private EncDec() {}

  /** Returns the value together with a signature which only this server can make. */
  public static String encode(final String value) {
    if (value == null) {
      return null;
    }
    String user = value.toLowerCase();
    byte[] payload = user.getBytes(StandardCharsets.UTF_8);
    byte[] signature = sign(payload);
    byte[] cookie = new byte[signature.length + payload.length];
    System.arraycopy(signature, 0, cookie, 0, signature.length);
    System.arraycopy(payload, 0, cookie, signature.length, payload.length);
    return Base64.getEncoder().encodeToString(cookie);
  }

  public static String decode(final String encodedValue) throws IllegalArgumentException {
    if (encodedValue == null) {
      return null;
    }
    byte[] cookie = Base64.getDecoder().decode(encodedValue);
    if (cookie.length <= 32) {
      throw new IllegalArgumentException("Invalid cookie");
    }
    byte[] signature = java.util.Arrays.copyOfRange(cookie, 0, 32);
    byte[] payload = java.util.Arrays.copyOfRange(cookie, 32, cookie.length);
    if (!MessageDigest.isEqual(signature, sign(payload))) {
      throw new IllegalArgumentException("Invalid cookie");
    }
    return new String(payload, StandardCharsets.UTF_8);
  }

  private static byte[] sign(byte[] payload) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(KEY, "HmacSHA256"));
      return mac.doFinal(payload);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}
