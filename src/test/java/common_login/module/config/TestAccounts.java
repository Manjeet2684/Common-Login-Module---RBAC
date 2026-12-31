package common_login.module.config;

import java.util.EnumSet;

import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.repository.UserRepository;

/** Known passwords are confined to a disposable test database. */
@TestConfiguration
public class TestAccounts {
	@Bean
	ApplicationRunner testUsers(UserRepository repository, PasswordEncoder encoder) {
		return args -> {
			create(repository, encoder, "admin", "Admin@12345", EnumSet.of(Role.ADMIN, Role.USER));
			create(repository, encoder, "moderator", "Mod@12345", EnumSet.of(Role.MODERATOR, Role.USER));
			create(repository, encoder, "user", "User@12345", EnumSet.of(Role.USER));
		};
	}

	private void create(UserRepository repository, PasswordEncoder encoder, String name, String password, EnumSet<Role> roles) {
		User user = new User();
		user.setUsername(name);
		user.setEmail(name + "@example.invalid");
		user.setPassword(encoder.encode(password));
		user.setRoles(roles);
		repository.save(user);
	}
}
