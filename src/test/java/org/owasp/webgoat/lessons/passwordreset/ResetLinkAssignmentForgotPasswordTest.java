/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.passwordreset;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.validation.BeanPropertyBindingResult;
import org.springframework.web.client.RestTemplate;
import org.owasp.webgoat.lessons.passwordreset.resetlink.PasswordChangeForm;

class ResetLinkAssignmentForgotPasswordTest {

  @Test
  void untrustedHostCannotIssueRealResetLink() {
    RestTemplate mailer = mock(RestTemplate.class);
    ResetLinkAssignmentForgotPassword assignment =
        new ResetLinkAssignmentForgotPassword(
            mailer, "localhost", "8080", "http://webwolf:9090/WebWolf", "http://webwolf/mail");
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Host", "attacker.example");
    int before = ResetLinkAssignment.resetLinks.size();

    assertFalse(assignment.sendPasswordResetLink(ResetLinkAssignment.TOM_EMAIL, request).isLessonCompleted());
    assertTrue(ResetLinkAssignment.resetLinks.size() == before);
  }

  @Test
  void webWolfCallbackUsesAnInertIdentifier() {
    RestTemplate mailer = mock(RestTemplate.class);
    ResetLinkAssignmentForgotPassword assignment =
        new ResetLinkAssignmentForgotPassword(
            mailer, "localhost", "8080", "http://127.0.0.1:9090/WebWolf", "http://webwolf/mail");
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Host", "127.0.0.1:9090");
    int before = ResetLinkAssignment.resetLinks.size();

    assertFalse(assignment.sendPasswordResetLink(ResetLinkAssignment.TOM_EMAIL, request).isLessonCompleted());
    ArgumentCaptor<String> callback = ArgumentCaptor.forClass(String.class);
    verify(mailer).getForEntity(callback.capture(), eq(Void.class));
    String identifier = callback.getValue().substring(callback.getValue().lastIndexOf('/') + 1);
    assertTrue(identifier.matches("[0-9a-f-]{36}"));
    assertFalse(ResetLinkAssignment.resetLinkToEmail.containsKey(identifier));
    assertTrue(ResetLinkAssignment.resetLinks.size() == before);

    PasswordChangeForm form = new PasswordChangeForm();
    form.setResetLink(identifier);
    form.setPassword("attacker-choice");
    var binding = new BeanPropertyBindingResult(form, "form");
    assertTrue(
        new ResetLinkAssignment()
            .changePassword(form, binding, "tom")
            .getViewName()
            .endsWith("password_link_not_found.html"));
  }

  @Test
  void trustedHostSendsMailWithConfiguredOrigin() {
    RestTemplate mailer = mock(RestTemplate.class);
    ResetLinkAssignmentForgotPassword assignment =
        new ResetLinkAssignmentForgotPassword(
            mailer, "localhost", "8080", "http://webwolf:9090/WebWolf", "http://webwolf/mail");
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Host", "localhost:8080");

    assertTrue(assignment.sendPasswordResetLink("webgoat@webgoat.org", request).isLessonCompleted());
    ArgumentCaptor<PasswordResetEmail> mail = ArgumentCaptor.forClass(PasswordResetEmail.class);
    verify(mailer).postForEntity(eq("http://webwolf/mail"), mail.capture(), eq(Object.class));
    assertTrue(mail.getValue().getContents().contains("http://localhost:8080/WebGoat/"));
  }

  @Test
  void deliveredTomLinkCanChangePasswordOnce() {
    RestTemplate mailer = mock(RestTemplate.class);
    ResetLinkAssignmentForgotPassword assignment =
        new ResetLinkAssignmentForgotPassword(
            mailer, "localhost", "8080", "http://webwolf:9090/WebWolf", "http://webwolf/mail");
    MockHttpServletRequest request = new MockHttpServletRequest();
    request.addHeader("Host", "localhost:8080");
    assertTrue(assignment.sendPasswordResetLink(ResetLinkAssignment.TOM_EMAIL, request).isLessonCompleted());
    String link = ResetLinkAssignment.resetLinks.get(ResetLinkAssignment.resetLinks.size() - 1);

    PasswordChangeForm form = new PasswordChangeForm();
    form.setResetLink(link);
    form.setPassword("delivered-secret");
    var binding = new BeanPropertyBindingResult(form, "form");
    ResetLinkAssignment reset = new ResetLinkAssignment();
    assertTrue(reset.changePassword(form, binding, "testuser").getViewName().endsWith("password_link_not_found.html"));
    assertTrue(ResetLinkAssignment.resetLinkToEmail.containsKey(link));
    assertTrue(reset.changePassword(form, binding, "tom").getViewName().endsWith("success.html"));
    assertTrue(reset.login("delivered-secret", ResetLinkAssignment.TOM_EMAIL, "tom").isLessonCompleted());
    assertFalse(ResetLinkAssignment.resetLinkToEmail.containsKey(link));
    assertTrue(reset.changePassword(form, binding, "tom").getViewName().endsWith("password_link_not_found.html"));
  }
}
