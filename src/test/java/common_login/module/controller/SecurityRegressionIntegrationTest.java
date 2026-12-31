package common_login.module.controller;

import common_login.module.config.DisposableTestDatabase;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import common_login.module.config.TestAccounts;
import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@Import({TestAccounts.class, DisposableTestDatabase.class})
class SecurityRegressionIntegrationTest {

	@Autowired MockMvc mvc;
	@Autowired JsonMapper mapper;
	@Autowired UserRepository repository;
	@Autowired JdbcTemplate jdbc;

	@Test
	void anonymousRegistrationCannotGrantPrivilegedRoles() throws Exception {
		for (String role : new String[] {"ADMIN", "MODERATOR"}) {
			String name = "attempt-" + role.toLowerCase();
			mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
					.content("""
							{"username":"%s","email":"%s@example.invalid","password":"SafePassword123!","roles":["USER","%s"]}
							""".formatted(name, name, role)))
					.andExpect(status().isBadRequest());
			assertThat(repository.existsByUsername(name)).isFalse();
		}
	}

	@Test
	void unknownRoleAndMalformedJsonReturnBadRequest() throws Exception {
		mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"invalidrole","email":"invalid@example.invalid","password":"SafePassword123!","roles":["SUPERUSER"]}
						""")).andExpect(status().isBadRequest()).andExpect(jsonPath("$.status").value(400));
		mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON).content("{"))
				.andExpect(status().isBadRequest()).andExpect(jsonPath("$.status").value(400));
	}

	@Test
	void wrongHttpMethodReturns405WithAllowHeader() throws Exception {
		String token = register("method-error").get("accessToken").asString();
		mvc.perform(post("/api/auth/me").header("Authorization", "Bearer " + token)
				.accept(MediaType.APPLICATION_JSON))
				.andExpect(status().isMethodNotAllowed())
				.andExpect(header().exists("Allow"))
				.andExpect(jsonPath("$.status").value(405));
	}

	@Test
	void unsupportedRequestMediaTypeReturns415() throws Exception {
		mvc.perform(post("/api/auth/login").contentType(MediaType.TEXT_PLAIN)
				.accept(MediaType.APPLICATION_JSON).content("invalid"))
				.andExpect(status().isUnsupportedMediaType())
				.andExpect(jsonPath("$.status").value(415));
	}

	@Test
	void unsupportedResponseMediaTypeReturns406() throws Exception {
		String token = register("accept-error").get("accessToken").asString();
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + token)
				.accept(MediaType.IMAGE_PNG))
				.andExpect(status().isNotAcceptable());
	}

	@Test
	void passwordByteLimitEnforcedBeforeHashing() throws Exception {
		String password = "é".repeat(37);
		mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"longpassword","email":"long@example.invalid","password":"%s"}
						""".formatted(password)))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.status").value(400));
		assertThat(repository.existsByUsername("longpassword")).isFalse();
		mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"admin","password":"%s"}
						""".formatted(password))).andExpect(status().isUnauthorized());
	}

	@Test
	void disabledUserCannotReuseIssuedTokenOrLogIn() throws Exception {
		JsonNode registered = register("disabled-user");
		String token = registered.get("accessToken").asString();
		User user = repository.findByUsername("disabled-user").orElseThrow();
		user.setEnabled(false);
		repository.saveAndFlush(user);

		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + token))
				.andExpect(status().isUnauthorized()).andExpect(jsonPath("$.status").value(401));
		mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"disabled-user","password":"SafePassword123!"}
						""")).andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.message").value("Invalid username or password"));
	}

	@Test
	void recreatedUsernameCannotAuthenticateWithPreviousAccountToken() throws Exception {
		String name = "recreated-user";
		var original = register(name);
		String oldToken = original.get("accessToken").asString();
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + oldToken))
				.andExpect(status().isOk());
		repository.deleteById(original.get("userId").asLong());
		repository.flush();
		String newToken = register(name).get("accessToken").asString();
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + oldToken))
				.andExpect(status().isUnauthorized());
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + newToken))
				.andExpect(status().isOk());
	}

	@Test
	void onlyAdministratorCanGrantOrRevokeModeratorAndExistingTokenUsesCurrentRoles() throws Exception {
		JsonNode registered = register("role-target");
		long id = registered.get("userId").asLong();
		String token = registered.get("accessToken").asString();
		String admin = login("admin", "Admin@12345");
		String moderator = login("moderator", "Mod@12345");
		String route = "/api/users/" + id + "/roles";
		String moderatorBody = "{\"roles\":[\"MODERATOR\"]}";

		mvc.perform(get("/api/moderator/reports").header("Authorization", "Bearer " + token))
				.andExpect(status().isForbidden());
		mvc.perform(put(route).contentType(MediaType.APPLICATION_JSON).content(moderatorBody))
				.andExpect(status().isUnauthorized());
		for (String deniedToken : new String[] { token, moderator }) {
			mvc.perform(put(route).header("Authorization", "Bearer " + deniedToken)
					.contentType(MediaType.APPLICATION_JSON).content(moderatorBody))
					.andExpect(status().isForbidden());
		}
		mvc.perform(put(route).header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"ADMIN\"]}"))
				.andExpect(status().isBadRequest());
		mvc.perform(put(route).header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON).content(moderatorBody))
				.andExpect(status().isOk());
		mvc.perform(get("/api/moderator/reports").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk());
		mvc.perform(get("/api/admin/dashboard").header("Authorization", "Bearer " + token))
				.andExpect(status().isForbidden());
		mvc.perform(put(route).header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"USER\"]}"))
				.andExpect(status().isOk());
		mvc.perform(get("/api/moderator/reports").header("Authorization", "Bearer " + token))
				.andExpect(status().isForbidden());

		long adminId = repository.findByUsername("admin").orElseThrow().getId();
		mvc.perform(put("/api/users/" + adminId + "/roles").header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON).content("{\"roles\":[\"USER\"]}"))
				.andExpect(status().isForbidden());
	}

	@Test
	void concurrentGrantAndRevokeLeaveCoherentRolesAndAllowSubsequentRevocation() throws Exception {
		JsonNode registered = register("concurrent-role-target");
		long id = registered.get("userId").asLong();
		String token = registered.get("accessToken").asString();
		String admin = login("admin", "Admin@12345");
		String route = "/api/users/" + id + "/roles";
		String grant = "{\"roles\":[\"MODERATOR\"]}";
		String revoke = "{\"roles\":[\"USER\"]}";
		var pool = Executors.newFixedThreadPool(2);
		try {
			for (int round = 0; round < 8; round++) {
				// Exercise both initial states. Concurrent whole-set PUTs may be
				// serialized in either order, but neither may corrupt the role set.
				mvc.perform(put(route).header("Authorization", "Bearer " + admin)
						.contentType(MediaType.APPLICATION_JSON).content(round % 2 == 0 ? grant : revoke))
						.andExpect(status().isOk());
				var ready = new CountDownLatch(2);
				var start = new CountDownLatch(1);
				var first = pool.submit(() -> {
					ready.countDown();
					assertThat(start.await(5, TimeUnit.SECONDS)).isTrue();
					return mvc.perform(put(route).header("Authorization", "Bearer " + admin)
							.contentType(MediaType.APPLICATION_JSON).content(grant))
							.andReturn().getResponse();
				});
				var second = pool.submit(() -> {
					ready.countDown();
					assertThat(start.await(5, TimeUnit.SECONDS)).isTrue();
					return mvc.perform(put(route).header("Authorization", "Bearer " + admin)
							.contentType(MediaType.APPLICATION_JSON).content(revoke))
							.andReturn().getResponse();
				});
				assertThat(ready.await(5, TimeUnit.SECONDS)).isTrue();
				start.countDown();
				var granted = first.get(20, TimeUnit.SECONDS);
				var revoked = second.get(20, TimeUnit.SECONDS);
				assertThat(granted.getStatus()).as("grant round %s", round).isEqualTo(200);
				assertThat(revoked.getStatus()).as("revoke round %s", round).isEqualTo(200);
				var current = repository.findById(id).orElseThrow().getRoles();
				assertThat(current).contains(Role.USER).doesNotContain(Role.ADMIN);
				assertThat(current.equals(EnumSet.of(Role.USER))
						|| current.equals(EnumSet.of(Role.USER, Role.MODERATOR))).isTrue();
				assertThat(jdbc.queryForObject("select count(*) from user_roles where user_id = ?", Long.class, id))
						.isEqualTo((long) current.size());
				assertThat(jdbc.queryForObject("select count(distinct role) from user_roles where user_id = ?", Long.class, id))
						.isEqualTo((long) current.size());
			}
			mvc.perform(put(route).header("Authorization", "Bearer " + admin)
					.contentType(MediaType.APPLICATION_JSON).content(revoke)).andExpect(status().isOk());
			mvc.perform(get("/api/moderator/reports").header("Authorization", "Bearer " + token))
					.andExpect(status().isForbidden());
			assertThat(repository.findById(id).orElseThrow().getRoles()).containsExactly(Role.USER);
		}
		finally {
			pool.shutdownNow();
		}
	}

	@Test
	void concurrentDuplicateRegistrationCreatesOnlyOneAccount() throws Exception {
		String body = """
				{"username":"duplicate-race","email":"race@example.invalid","password":"SafePassword123!"}
				""";
		var pool = Executors.newFixedThreadPool(2);
		var start = new CountDownLatch(1);
		try {
			java.util.concurrent.Callable<Integer> register = () -> {
				start.await();
				return mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
						.content(body)).andReturn().getResponse().getStatus();
			};
			var first = pool.submit(register);
			var second = pool.submit(register);
			start.countDown();
			var replies = List.of(first.get(20, TimeUnit.SECONDS), second.get(20, TimeUnit.SECONDS));
			assertThat(replies.stream().filter(code -> code == 201).count()).isEqualTo(1);
			assertThat(replies.stream().allMatch(code -> code == 201 || code == 400 || code == 409)).isTrue();
			assertThat(repository.findAll().stream().filter(user -> user.getUsername().equals("duplicate-race")).count())
					.isEqualTo(1);
		}
		finally {
			pool.shutdownNow();
		}
	}

	@Test
	void invalidTokenIsUnauthorizedAndUserResponseNeverIncludesPassword() throws Exception {
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer invalid.token.value"))
				.andExpect(status().isUnauthorized());
		String token = register("profile-safe").get("accessToken").asString();
		mvc.perform(get("/api/auth/me").header("Authorization", "Bearer " + token))
				.andExpect(status().isOk()).andExpect(jsonPath("$.password").doesNotExist());
		assertThat(repository.findByUsername("profile-safe").orElseThrow().getPassword())
				.isNotEqualTo("SafePassword123!");
	}

	private JsonNode register(String name) throws Exception {
		var response = mvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"%s","email":"%s@example.invalid","password":"SafePassword123!"}
						""".formatted(name, name)))
				.andExpect(status().isCreated()).andReturn().getResponse();
		return mapper.readTree(response.getContentAsString());
	}

	private String login(String username, String password) throws Exception {
		var response = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"username":"%s","password":"%s"}
						""".formatted(username, password)))
				.andExpect(status().isOk()).andReturn().getResponse();
		return mapper.readTree(response.getContentAsString()).get("accessToken").asString();
	}
}
