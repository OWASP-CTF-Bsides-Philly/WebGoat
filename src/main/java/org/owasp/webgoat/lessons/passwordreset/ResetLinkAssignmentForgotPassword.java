/*
 * SPDX-FileCopyrightText: Copyright © 2018 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.passwordreset;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import jakarta.servlet.http.HttpServletRequest;
import java.util.UUID;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.client.RestClientException;

/**
 * Part of the password reset assignment. Used to send the e-mail.
 *
 * @author nbaars
 * @since 8/20/17.
 */
@RestController
public class ResetLinkAssignmentForgotPassword implements AssignmentEndpoint {

  private final RestTemplate restTemplate;
  private final String webGoatHost;
  private final String webGoatPort;
  private final String webWolfURL;
  private final String webWolfMailURL;

  public ResetLinkAssignmentForgotPassword(
      RestTemplate restTemplate,
      @Value("${webgoat.host}") String webGoatHost,
      @Value("${webgoat.port}") String webGoatPort,
      @Value("${webwolf.url}") String webWolfURL,
      @Value("${webwolf.mail.url}") String webWolfMailURL) {
    this.restTemplate = restTemplate;
    this.webGoatHost = webGoatHost;
    this.webGoatPort = webGoatPort;
    this.webWolfURL = webWolfURL;
    this.webWolfMailURL = webWolfMailURL;
  }

  @PostMapping("/PasswordReset/ForgotPassword/create-password-reset-link")
  @ResponseBody
  public AttackResult sendPasswordResetLink(
      @RequestParam String email, HttpServletRequest request) {
    // Keep the WebWolf lesson's observable callback, but use an inert identifier unrelated
    // to any redeemable reset token. This is sent only to the configured training companion.
    sendInertLessonCallback();
    String host = request.getHeader(HttpHeaders.HOST);
    String trustedHost = webGoatHost + ":" + webGoatPort;
    boolean localAlias =
        "127.0.0.1".equals(webGoatHost) && ("localhost:" + webGoatPort).equalsIgnoreCase(host);
    if (host == null || (!trustedHost.equalsIgnoreCase(host) && !localAlias)) {
      return failed(this).output("Unrecognized reset-link host.").build();
    }

    String resetLink = UUID.randomUUID().toString();
    try {
      sendMailToUser(email, trustedHost, resetLink);
    } catch (Exception e) {
      return failed(this).output("E-mail can't be send. please try again.").build();
    }
    ResetLinkAssignment.resetLinkToEmail.put(resetLink, email);
    ResetLinkAssignment.resetLinks.add(resetLink);

    return success(this).feedback("email.send").feedbackArgs(email).build();
  }

  private void sendInertLessonCallback() {
    try {
      restTemplate.getForEntity(
          webWolfURL + "/PasswordReset/reset/reset-password/" + UUID.randomUUID(), Void.class);
    } catch (RestClientException ignored) {
      // The request logger records the callback even if no page is served there.
    }
  }

  private void sendMailToUser(String email, String host, String resetLink) {
    int index = email.indexOf("@");
    String username = email.substring(0, index == -1 ? email.length() : index);
    PasswordResetEmail mail =
        PasswordResetEmail.builder()
            .title("Your password reset link")
            .contents(String.format(ResetLinkAssignment.TEMPLATE, host, resetLink))
            .sender("password-reset@webgoat-cloud.net")
            .recipient(username)
            .build();
    this.restTemplate.postForEntity(webWolfMailURL, mail, Object.class);
  }

}
