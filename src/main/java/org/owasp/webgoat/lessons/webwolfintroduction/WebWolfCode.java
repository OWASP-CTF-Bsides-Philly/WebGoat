/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.webwolfintroduction;

import jakarta.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/** A random code tied to one authenticated lesson session. */
final class WebWolfCode {
  private static final String KEY = WebWolfCode.class.getName() + ".code";
  private static final SecureRandom RANDOM = new SecureRandom();

  private WebWolfCode() {}

  static String issue(HttpSession session) {
    synchronized (session) {
      String code = (String) session.getAttribute(KEY);
      if (code == null) {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        code = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        session.setAttribute(KEY, code);
      }
      return code;
    }
  }

  static boolean matches(HttpSession session, String supplied) {
    Object expected = session.getAttribute(KEY);
    return expected instanceof String
        && supplied != null
        && MessageDigest.isEqual(
            ((String) expected).getBytes(StandardCharsets.UTF_8),
            supplied.getBytes(StandardCharsets.UTF_8));
  }
}
