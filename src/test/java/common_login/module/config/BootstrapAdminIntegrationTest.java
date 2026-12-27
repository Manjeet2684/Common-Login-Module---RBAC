package common_login.module.config;

import static org.assertj.core.api.Assertions.assertThat;

import common_login.module.domain.Role;
import common_login.module.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;

@SpringBootTest(properties = {
		"app.bootstrap.admin-enabled=true",
		"app.bootstrap.admin-username=bootstrap-owner",
		"app.bootstrap.admin-email=owner@example.invalid",
		"app.bootstrap.admin-password=TestOnlyPassword123!"
})
class BootstrapAdminIntegrationTest {
	@Autowired UserRepository repository;
	@Autowired PasswordEncoder encoder;
	@Autowired DataInitializer initializer;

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
}
