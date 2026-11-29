/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Negative security tests for {@code POST /service/admin/users/{username}/reset-password}.
 *
 * <p>Unlike {@link AdminControllerTest} (standalone MockMvc, no security filters), these tests load
 * the full WebGoat context with the Spring Security filter chain and method security, so they fail
 * when the corresponding control is removed:
 *
 * <ul>
 *   <li>Authorization: {@code hasAuthority("WEBGOAT_ADMIN")} in {@code WebSecurityConfig} and
 *       {@code @PreAuthorize} in {@link AdminController}
 *   <li>Authentication: {@code authenticated()} rules and {@code AjaxAuthenticationEntryPoint}
 *   <li>Input validation: username pattern check in {@link AdminController#resetPassword}
 *   <li>Error handling: try/catch in {@link AdminController#resetPassword}
 * </ul>
 */
@SpringBootTest(classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  private static final String RESET_URL = "/service/admin/users/{username}/reset-password";
  private static final String TARGET_USER = "webgoat-user";

  @Autowired private WebApplicationContext wac;
  @MockitoBean private UserService userService;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  private static RequestPostProcessor admin() {
    return user("webgoat-admin").authorities(() -> WebGoatUser.ROLE_ADMIN);
  }

  private static RequestPostProcessor regularUser() {
    return user("tom-attacker").authorities(() -> WebGoatUser.ROLE_USER);
  }

  /** Positive control: proves the negative tests below fail for the right reason. */
  @Test
  void adminPuedeResetearContrasenaDeUsuarioValido() throws Exception {
    mockMvc
        .perform(post(RESET_URL, TARGET_USER).with(admin()))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.username").value(TARGET_USER));

    verify(userService).resetPassword(eq(TARGET_USER), anyString());
  }

  /** Authorization: an authenticated user without WEBGOAT_ADMIN cannot reset passwords. */
  @Test
  void usuarioSinRolAdminNoPuedeResetearContrasenas() throws Exception {
    mockMvc
        .perform(post(RESET_URL, TARGET_USER).with(regularUser()))
        .andExpect(status().isForbidden());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Authentication: a request without a session is rejected (401 for AJAX, login redirect). */
  @Test
  void peticionSinAutenticacionEsRechazada() throws Exception {
    mockMvc
        .perform(post(RESET_URL, TARGET_USER).header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());

    mockMvc
        .perform(post(RESET_URL, TARGET_USER))
        .andExpect(status().is3xxRedirection())
        .andExpect(redirectedUrl("/login"));

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Input validation: malicious or malformed usernames are rejected before any processing. */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<img src=x onerror=alert(1)>",
        "admin",
        "WebGoat-Admin",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      })
  void nombreDeUsuarioInvalidoEsRechazado(String username) throws Exception {
    mockMvc.perform(post(RESET_URL, username).with(admin())).andExpect(status().isBadRequest());

    verify(userService, never()).resetPassword(anyString(), anyString());
  }

  /** Error handling: an internal failure does not leak exception type or message to the client. */
  @Test
  void errorInternoNoExponeDetalles() throws Exception {
    doThrow(new IllegalStateException("fallo en BD: tabla CONTAINER.WEB_GOAT_USER"))
        .when(userService)
        .resetPassword(eq(TARGET_USER), anyString());

    mockMvc
        .perform(post(RESET_URL, TARGET_USER).with(admin()))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("IllegalStateException"))))
        .andExpect(content().string(not(containsString("fallo en BD"))))
        .andExpect(content().string(not(containsString("CONTAINER"))));
  }
}
