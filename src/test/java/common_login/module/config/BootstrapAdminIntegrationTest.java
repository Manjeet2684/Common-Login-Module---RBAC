package common_login.module.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.EnumSet;
import jakarta.validation.Validator;

import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.crypto.password.PasswordEncoder;

@SpringBootTest(properties = {
		"app.bootstrap.admin-enabled=true",
		"app.bootstrap.admin-username=bootstrap-owner",
		"app.bootstrap.admin-email=owner@example.invalid",
		"app.bootstrap.admin-password=TestOnlyPassword123!"
})
@Import(DisposableTestDatabase.class)
class BootstrapAdminIntegrationTest {
	@Autowired UserRepository repository;
	@Autowired PasswordEncoder encoder;
	@Autowired DataInitializer initializer;
	@Autowired Validator validator;

	@Test
	void explicitlyConfiguredAdminIsCreatedOnceAndPasswordIsHashed() {
		var admin = repository.findByUsername("bootstrap-owner").orElseThrow();
		assertThat(admin.getRoles()).containsExactlyInAnyOrder(Role.USER, Role.ADMIN);
		assertThat(encoder.matches("TestOnlyPassword123!", admin.getPassword())).isTrue();
		assertThat(admin.getPassword()).isNotEqualTo("TestOnlyPassword123!");
		initializer.run(null);
		assertThat(repository.findByUsername("bootstrap-owner").orElseThrow().getId()).isEqualTo(admin.getId());
		assertThat(repository.findAll()).hasSize(1);
	}

	@Test
	void bootstrapRefusesToPromoteExistingPublicAccount() {
		User normal = new User();
		normal.setUsername("public-account");
		normal.setEmail("public-account@example.invalid");
		normal.setPassword(encoder.encode("OriginalPassword123!"));
		normal.setRoles(EnumSet.of(Role.USER));
		normal = repository.saveAndFlush(normal);
		try {
			var conflicting = new DataInitializer(repository, encoder, validator,
					normal.getUsername(), normal.getEmail(), "DifferentPassword123!");
			assertThatThrownBy(() -> conflicting.run(null)).isInstanceOf(IllegalStateException.class);
			var unchanged = repository.findByUsername("public-account").orElseThrow();
			assertThat(unchanged.getRoles()).containsExactly(Role.USER);
			assertThat(encoder.matches("OriginalPassword123!", unchanged.getPassword())).isTrue();
		}
		finally {
			repository.deleteById(normal.getId());
		}
	}
}
