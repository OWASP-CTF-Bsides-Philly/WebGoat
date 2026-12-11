/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.webwolfintroduction;

import java.security.MessageDigest;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Hands out random codes, which unlike a reversed username can't be guessed. */
public class UniqueCodes {

  private final Map<String, String> codes = new ConcurrentHashMap<>();

  public String create(String username) {
    String code = UUID.randomUUID().toString();
    codes.put(username, code);
    return code;
  }

  public boolean isValid(String username, String code) {
    String expected = codes.get(username);
    return expected != null
        && code != null
        && MessageDigest.isEqual(expected.getBytes(), code.getBytes());
  }
}
