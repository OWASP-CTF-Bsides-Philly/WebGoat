/*
 * SPDX-FileCopyrightText: Copyright © 2017 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.csrf;

import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;

/** Tells whether a request was made by a page of this site. */
final class SameOrigin {

  private SameOrigin() {}

  static boolean isSameOrigin(HttpServletRequest request) {
    String source = request.getHeader("Origin");
    if (source == null) {
      source = request.getHeader("Referer");
    }
    String host = request.getHeader("Host");
    if (source == null || host == null) {
      return false;
    }
    try {
      return host.equalsIgnoreCase(new URI(source).getRawAuthority());
    } catch (java.net.URISyntaxException e) {
      return false;
    }
  }
}
