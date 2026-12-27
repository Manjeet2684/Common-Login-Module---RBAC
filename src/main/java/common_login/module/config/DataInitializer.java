package common_login.module.config;

import java.nio.charset.StandardCharsets;
import java.util.EnumSet;

import jakarta.validation.Validator;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.dto.RegisterRequest;
import common_login.module.repository.UserRepository;

/** Explicit, operator-controlled initial admin provisioning. Never enabled by default. */
@Component
@ConditionalOnProperty(prefix = "app.bootstrap", name = "admin-enabled", havingValue = "true")
public class DataInitializer implements ApplicationRunner {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final Validator validator;
	private final String username;
	private final String email;
	private final String password;

	public DataInitializer(UserRepository userRepository, PasswordEncoder passwordEncoder, Validator validator,
			@Value("${app.bootstrap.admin-username:}") String username,
			@Value("${app.bootstrap.admin-email:}") String email,
			@Value("${app.bootstrap.admin-password:}") String password) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
		this.validator = validator;
		this.username = username;
		this.email = email;
		this.password = password;
	}

	@Override
	@Transactional
	public void run(ApplicationArguments args) {
		if (!validator.validate(new RegisterRequest(username, email, password, null)).isEmpty()
				|| password.length() < 12 || password.getBytes(StandardCharsets.UTF_8).length > 72) {
			throw new IllegalStateException("Bootstrap admin requires a valid username, email and password (12–72 UTF-8 bytes)");
		}
		var existing = userRepository.findByUsername(username);
		if (existing.isPresent()) {
			User user = existing.get();
			if (!user.getRoles().contains(Role.ADMIN) || !user.getEmail().equals(email)) {
				throw new IllegalStateException("Bootstrap admin username belongs to a different account; refusing to change privileges");
			}
			// Do not overwrite credentials or elevate an existing public account.
			return;
		}
		if (userRepository.existsByEmail(email)) {
			throw new IllegalStateException("Bootstrap admin email already belongs to another account");
		}
		User user = new User();
		user.setUsername(username);
		user.setEmail(email);
		user.setPassword(passwordEncoder.encode(password));
		user.setRoles(EnumSet.of(Role.ADMIN, Role.USER));
		userRepository.saveAndFlush(user);
	}
}
