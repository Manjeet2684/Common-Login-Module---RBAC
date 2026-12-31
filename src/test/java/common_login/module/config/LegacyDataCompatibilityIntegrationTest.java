package common_login.module.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Base64;
import java.util.Date;
import java.util.EnumSet;
import java.util.UUID;
import javax.sql.DataSource;

import common_login.module.ModuleApplication;
import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.dto.LoginRequest;
import common_login.module.repository.UserRepository;
import common_login.module.security.JwtService;
import common_login.module.service.AuthService;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Simulates a pre-existing account on the unchanged users/user_roles mapping.
 * This is a disposable restart/compatibility check, not a production migration.
 */
class LegacyDataCompatibilityIntegrationTest {
	private static final String TEST_SECRET =
			"dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==";
	private static final String TEST_ISSUER = "rbac-legacy-fixture-test";
	private static final String DB_URL = "jdbc:h2:mem:rbac_legacy_fixture_" + UUID.randomUUID()
			+ ";DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE";

	@Test
	void preexistingPrivilegedAccountSurvivesRestartAndLegacyTokenCannotAuthenticate() {
		long id;
		String hash;
		try (var before = start()) {
			var repository = before.getBean(UserRepository.class);
			assertThat(repository.findAll()).isEmpty();
			User legacy = new User();
			legacy.setUsername("legacy-fixture-admin");
			legacy.setEmail("legacy-fixture@example.invalid");
			hash = before.getBean(PasswordEncoder.class).encode("LegacyFixturePassword123!");
			legacy.setPassword(hash);
			legacy.setRoles(EnumSet.of(Role.USER, Role.ADMIN));
			id = repository.saveAndFlush(legacy).getId();
		}

		// A signed pre-binding token from the old token format.
		String legacyToken = Jwts.builder().subject("legacy-fixture-admin").issuer(TEST_ISSUER)
				.expiration(new Date(System.currentTimeMillis() + 60_000))
				.signWith(Keys.hmacShaKeyFor(Base64.getDecoder().decode(TEST_SECRET))).compact();

		try (var after = start()) {
			var repository = after.getBean(UserRepository.class);
			User existing = repository.findByUsername("legacy-fixture-admin").orElseThrow();
			assertThat(existing.getId()).isEqualTo(id);
			assertThat(existing.getPassword()).isEqualTo(hash);
			assertThat(existing.getRoles()).containsExactlyInAnyOrder(Role.USER, Role.ADMIN);
			assertThat(repository.findAll()).hasSize(1);
			var jwt = after.getBean(JwtService.class);
			assertThat(jwt.isTokenValid(legacyToken, existing)).isFalse();
			var login = after.getBean(AuthService.class)
					.login(new LoginRequest("legacy-fixture-admin", "LegacyFixturePassword123!"));
			assertThat(login.userId()).isEqualTo(id);
			assertThat(jwt.isTokenValid(login.accessToken(), existing)).isTrue();
		}
	}

	private static ConfigurableApplicationContext start() {
		return new SpringApplicationBuilder(ModuleApplication.class, SharedDisposableDatabase.class)
				.web(WebApplicationType.SERVLET)
				.run("--server.address=127.0.0.1", "--server.port=0",
						"--spring.jpa.hibernate.ddl-auto=update",
						"--app.bootstrap.admin-enabled=false",
						"--spring.h2.console.enabled=false",
						"--app.jwt.secret=" + TEST_SECRET,
						"--app.jwt.issuer=" + TEST_ISSUER,
						"--app.jwt.expiration-ms=3600000");
	}

	@TestConfiguration(proxyBeanMethods = false)
	static class SharedDisposableDatabase {
		@Bean
		DataSource dataSource() {
			var source = new DriverManagerDataSource(DB_URL, "sa", "");
			source.setDriverClassName("org.h2.Driver");
			return source;
		}
	}
}
