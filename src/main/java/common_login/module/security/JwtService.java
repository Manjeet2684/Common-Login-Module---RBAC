package common_login.module.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import common_login.module.config.JwtProperties;
import common_login.module.domain.Role;
import common_login.module.domain.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

	private final JwtProperties jwtProperties;
	private final SecretKey secretKey;

	public JwtService(JwtProperties jwtProperties) {
		if (jwtProperties.getIssuer() == null || jwtProperties.getIssuer().isBlank()
				|| jwtProperties.getExpirationMs() <= 0) {
			throw new IllegalArgumentException("JWT issuer must be non-blank and expiration must be positive");
		}
		this.jwtProperties = jwtProperties;
		this.secretKey = Keys.hmacShaKeyFor(resolveSecretBytes(jwtProperties.getSecret()));
	}

	public String generateToken(UserDetails userDetails) {
		List<String> roles = userDetails.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.toList();

		Date now = new Date();
		Date expiry = new Date(now.getTime() + jwtProperties.getExpirationMs());

		return Jwts.builder()
				.subject(userDetails.getUsername())
				.issuer(jwtProperties.getIssuer())
				.issuedAt(now)
				.expiration(expiry)
				.claim("roles", roles)
				.claim("accountBinding", accountBinding(userDetails))
				.signWith(secretKey)
				.compact();
	}

	public String extractUsername(String token) {
		return parseClaims(token).getSubject();
	}

	public Set<Role> extractRoles(String token) {
		Claims claims = parseClaims(token);
		Object rolesClaim = claims.get("roles");
		if (!(rolesClaim instanceof List<?> roleList)) {
			return Set.of();
		}
		return roleList.stream()
				.map(Object::toString)
				.map(role -> role.startsWith("ROLE_") ? role.substring(5) : role)
				.map(Role::valueOf)
				.collect(Collectors.toSet());
	}

	public boolean isTokenValid(String token, UserDetails userDetails) {
		try {
			Claims claims = parseClaims(token);
			String binding = claims.get("accountBinding", String.class);
			return claims.getSubject().equals(userDetails.getUsername()) && isAccountUsable(userDetails)
					&& binding != null && MessageDigest.isEqual(binding.getBytes(StandardCharsets.UTF_8),
							accountBinding(userDetails).getBytes(StandardCharsets.UTF_8));
		}
		catch (JwtException | IllegalArgumentException ex) {
			return false;
		}
	}

	/**
	 * Bind the token to the account's current credential. A recreated account
	 * receives a fresh BCrypt salt even if the username, numeric ID and password
	 * are reused. Keep the stored password hash out of the JWT itself.
	 */
	private String accountBinding(UserDetails userDetails) {
		if (userDetails.getPassword() == null || userDetails.getPassword().isBlank()) {
			throw new IllegalArgumentException("Account credential is required");
		}
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(secretKey.getEncoded(), "HmacSHA256"));
			mac.update("common-login-module:account-binding:v1\0".getBytes(StandardCharsets.UTF_8));
			String id = userDetails instanceof User user ? String.valueOf(user.getId()) : "";
			mac.update(id.getBytes(StandardCharsets.UTF_8));
			mac.update((byte) 0);
			return Base64.getUrlEncoder().withoutPadding().encodeToString(
					mac.doFinal(userDetails.getPassword().getBytes(StandardCharsets.UTF_8)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalStateException("Account binding algorithm unavailable", ex);
		}
	}

	public static boolean isAccountUsable(UserDetails user) {
		return user.isEnabled() && user.isAccountNonExpired()
				&& user.isAccountNonLocked() && user.isCredentialsNonExpired();
	}

	public boolean isTokenExpired(String token) {
		try {
			return !parseClaims(token).getExpiration().after(new Date());
		}
		catch (ExpiredJwtException ex) {
			return true;
		}
	}

	public long getExpirationMs() {
		return jwtProperties.getExpirationMs();
	}

	private Claims parseClaims(String token) {
		Claims claims = Jwts.parser()
				.verifyWith(secretKey)
				.requireIssuer(jwtProperties.getIssuer())
				.build()
				.parseSignedClaims(token)
				.getPayload();
		if (claims.getSubject() == null || claims.getSubject().isBlank() || claims.getExpiration() == null) {
			throw new JwtException("JWT must contain a subject and expiration");
		}
		return claims;
	}

	private static byte[] resolveSecretBytes(String secret) {
		if (secret == null || secret.isBlank()) {
			throw new IllegalArgumentException("APP_JWT_SECRET is required (Base64, at least 32 decoded bytes)");
		}
		final byte[] decoded;
		try {
			decoded = Base64.getDecoder().decode(secret);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("APP_JWT_SECRET must be valid Base64", ex);
		}
		if (decoded.length < 32) {
			throw new IllegalArgumentException("APP_JWT_SECRET must contain at least 32 decoded bytes");
		}
		return decoded;
	}
}
