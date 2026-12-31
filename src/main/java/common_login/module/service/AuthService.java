package common_login.module.service;

import java.nio.charset.StandardCharsets;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import common_login.module.domain.Role;
import common_login.module.domain.User;
import common_login.module.dto.AuthResponse;
import common_login.module.dto.LoginRequest;
import common_login.module.dto.RegisterRequest;
import common_login.module.dto.UserResponse;
import common_login.module.exception.BadRequestException;
import common_login.module.exception.ResourceNotFoundException;
import common_login.module.repository.UserRepository;
import common_login.module.security.JwtService;

@Service
public class AuthService {

	private final UserRepository userRepository;
	private final PasswordEncoder passwordEncoder;
	private final JwtService jwtService;
	private final AuthenticationManager authenticationManager;

	public AuthService(
			UserRepository userRepository,
			PasswordEncoder passwordEncoder,
			JwtService jwtService,
			AuthenticationManager authenticationManager) {
		this.userRepository = userRepository;
		this.passwordEncoder = passwordEncoder;
		this.jwtService = jwtService;
		this.authenticationManager = authenticationManager;
	}

	@Transactional
	public AuthResponse register(RegisterRequest request) {
		// Public registration must never grant privileged roles.
		if (request.roles() != null && request.roles().stream().anyMatch(role -> role != Role.USER)) {
			throw new BadRequestException("Public registration supports only the USER role");
		}
		if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
			throw new BadRequestException("Password must not exceed 72 UTF-8 bytes");
		}
		if (userRepository.existsByUsername(request.username())) {
			throw new BadRequestException("Username is already taken");
		}
		if (userRepository.existsByEmail(request.email())) {
			throw new BadRequestException("Email is already registered");
		}

		User user = new User();
		user.setUsername(request.username());
		user.setEmail(request.email());
		user.setPassword(passwordEncoder.encode(request.password()));
		user.setRoles(EnumSet.of(Role.USER));

		User saved = userRepository.saveAndFlush(user);
		String token = jwtService.generateToken(saved);
		return AuthResponse.of(
				token,
				jwtService.getExpirationMs(),
				saved.getId(),
				saved.getUsername(),
				saved.getEmail(),
				saved.getRoles());
	}

	@Transactional(readOnly = true)
	public AuthResponse login(LoginRequest request) {
		if (request.password().getBytes(StandardCharsets.UTF_8).length > 72) {
			throw new BadCredentialsException("Invalid username or password");
		}
		Authentication authentication = authenticationManager.authenticate(
				new UsernamePasswordAuthenticationToken(request.username(), request.password()));

		User user = (User) authentication.getPrincipal();
		String token = jwtService.generateToken(user);
		return AuthResponse.of(
				token,
				jwtService.getExpirationMs(),
				user.getId(),
				user.getUsername(),
				user.getEmail(),
				user.getRoles());
	}

	@Transactional(readOnly = true)
	public UserResponse getCurrentUser(String username) {
		return userRepository.findByUsername(username)
				.map(UserResponse::from)
				.orElseThrow(() -> new ResourceNotFoundException("User not found"));
	}

	@Transactional(readOnly = true)
	public List<UserResponse> getAllUsers() {
		return userRepository.findAll().stream().map(UserResponse::from).toList();
	}

	@Transactional(readOnly = true)
	public UserResponse getUserById(Long id) {
		return userRepository.findById(id)
				.map(UserResponse::from)
				.orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + id));
	}

	/**
	 * Only an administrator can grant or revoke MODERATOR. ADMIN is provisioned
	 * out of band; this endpoint cannot create or modify an administrator.
	 */
	@Transactional
	@PreAuthorize("hasRole('ADMIN')")
	public UserResponse updateRoles(Long id, Set<Role> requestedRoles) {
		if (requestedRoles == null || requestedRoles.isEmpty()
				|| requestedRoles.stream().anyMatch(role -> role == null || role == Role.ADMIN)) {
			throw new BadRequestException("Roles must contain USER or MODERATOR, never ADMIN");
		}
		// The transaction holds the user row lock until the role collection write commits.
		User user = userRepository.findByIdForRoleUpdate(id)
				.orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + id));
		if (user.getRoles().contains(Role.ADMIN)) {
			throw new AccessDeniedException("Administrator roles cannot be changed through this API");
		}
		EnumSet<Role> roles = EnumSet.of(Role.USER);
		roles.addAll(requestedRoles);
		user.setRoles(roles);
		return UserResponse.from(userRepository.saveAndFlush(user));
	}
}
