package common_login.module.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.EnumSet;
import java.util.Date;
import java.util.Base64;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import common_login.module.config.JwtProperties;
import common_login.module.domain.Role;
import common_login.module.domain.User;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;

class JwtServiceTest {

	private JwtService jwtService;
	private User sampleUser;

	@BeforeEach
	void setUp() {
		JwtProperties properties = new JwtProperties();
		properties.setSecret("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		properties.setExpirationMs(3_600_000L);
		properties.setIssuer("common-login-module-test");
		jwtService = new JwtService(properties);

		sampleUser = new User();
		sampleUser.setId(1L);
		sampleUser.setUsername("alice");
		sampleUser.setEmail("alice@example.com");
		sampleUser.setPassword("encoded");
		sampleUser.setRoles(EnumSet.of(Role.USER, Role.ADMIN));
	}

	@Test
	void generateToken_containsSubjectAndRoles() {
		String token = jwtService.generateToken(sampleUser);

		assertThat(token).isNotBlank();
		assertThat(jwtService.extractUsername(token)).isEqualTo("alice");
		assertThat(jwtService.extractRoles(token)).containsExactlyInAnyOrder(Role.USER, Role.ADMIN);
		assertThat(jwtService.isTokenValid(token, sampleUser)).isTrue();
		assertThat(jwtService.isTokenExpired(token)).isFalse();
	}

	@Test
	void isTokenValid_returnsFalseForDifferentUser() {
		String token = jwtService.generateToken(sampleUser);

		User other = new User();
		other.setUsername("bob");
		other.setEmail("bob@example.com");
		other.setPassword("encoded");
		other.setRoles(EnumSet.of(Role.USER));

		assertThat(jwtService.isTokenValid(token, other)).isFalse();
	}

	@Test
	void sameUsernameAndNumericIdWithNewCredentialCannotReuseOldToken() {
		var encoder = new BCryptPasswordEncoder();
		sampleUser.setPassword(encoder.encode("SamePassword123!"));
		String oldToken = jwtService.generateToken(sampleUser);

		User recreated = new User();
		recreated.setId(sampleUser.getId());
		recreated.setUsername(sampleUser.getUsername());
		recreated.setEmail(sampleUser.getEmail());
		recreated.setPassword(encoder.encode("SamePassword123!"));
		recreated.setRoles(EnumSet.of(Role.USER));
		assertThat(jwtService.isTokenValid(oldToken, sampleUser)).isTrue();
		assertThat(jwtService.isTokenValid(oldToken, recreated)).isFalse();
		assertThat(jwtService.isTokenValid(jwtService.generateToken(recreated), recreated)).isTrue();
	}

	@Test
	void legacySignedTokenWithoutBindingCannotAuthenticate() {
		byte[] bytes = Base64.getDecoder().decode("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		String token = Jwts.builder().subject("alice").issuer("common-login-module-test")
				.expiration(new Date(System.currentTimeMillis() + 60000))
				.signWith(Keys.hmacShaKeyFor(bytes)).compact();
		assertThat(jwtService.isTokenValid(token, sampleUser)).isFalse();
	}

	@Test
	void parseClaims_rejectsTamperedToken() {
		String token = jwtService.generateToken(sampleUser);
		int signatureStart = token.lastIndexOf('.') + 1;
		char replacement = token.charAt(signatureStart) == 'A' ? 'B' : 'A';
		String tampered = token.substring(0, signatureStart) + replacement + token.substring(signatureStart + 1);

		assertThatThrownBy(() -> jwtService.extractUsername(tampered))
				.isInstanceOf(SignatureException.class);
	}

	@Test
	void expiredToken_isRejected() {
		byte[] bytes = Base64.getDecoder().decode("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		String token = Jwts.builder().subject("alice").issuer("common-login-module-test")
				.expiration(new Date(System.currentTimeMillis() - 60000))
				.signWith(Keys.hmacShaKeyFor(bytes)).compact();

		assertThatThrownBy(() -> jwtService.extractUsername(token)).isInstanceOf(ExpiredJwtException.class);
		assertThat(jwtService.isTokenExpired(token)).isTrue();
		assertThat(jwtService.isTokenValid(token, sampleUser)).isFalse();
	}

	@Test
	void signedTokenWithoutExpirationIsRejected() {
		byte[] bytes = Base64.getDecoder().decode("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		String token = Jwts.builder().subject("alice").issuer("common-login-module-test")
				.signWith(Keys.hmacShaKeyFor(bytes)).compact();
		assertThatThrownBy(() -> jwtService.extractUsername(token)).isInstanceOf(JwtException.class);
		assertThat(jwtService.isTokenValid(token, sampleUser)).isFalse();
	}

	@Test
	void differentIssuerIsRejected() {
		byte[] bytes = Base64.getDecoder().decode("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		String token = Jwts.builder().subject("alice").issuer("another-service")
				.expiration(new Date(System.currentTimeMillis() + 60000))
				.signWith(Keys.hmacShaKeyFor(bytes)).compact();
		assertThat(jwtService.isTokenValid(token, sampleUser)).isFalse();
	}

	@Test
	void strictKeyConfigurationRejectsMissingMalformedAndWeakSecret() {
		for (String secret : new String[] {null, "", "not-base64!", "c2hvcnQ="}) {
			JwtProperties properties = new JwtProperties();
			properties.setSecret(secret);
			assertThatThrownBy(() -> new JwtService(properties)).isInstanceOf(IllegalArgumentException.class);
		}
	}

	@Test
	void disabledUserCannotAuthenticateWithOtherwiseValidToken() {
		String token = jwtService.generateToken(sampleUser);
		sampleUser.setEnabled(false);
		assertThat(jwtService.isTokenValid(token, sampleUser)).isFalse();
	}

	@Test
	void extractRoles_returnsEmptyWhenClaimMissing() {
		byte[] bytes = Base64.getDecoder().decode("dGVzdC1qd3Qtc2VjcmV0LWtleS1mb3ItY29tbW9uLWxvZ2luLW1vZHVsZS10ZXN0cw==");
		String token = Jwts.builder().subject("alice").issuer("common-login-module-test")
				.expiration(new Date(System.currentTimeMillis() + 60000))
				.signWith(Keys.hmacShaKeyFor(bytes)).compact();
		assertThat(jwtService.extractRoles(token)).isEmpty();
	}
}
