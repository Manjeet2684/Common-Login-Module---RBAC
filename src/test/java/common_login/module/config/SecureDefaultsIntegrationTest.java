package common_login.module.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import common_login.module.repository.UserRepository;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest(properties = {
		"spring.datasource.url=jdbc:invalid:must-not-connect",
		"spring.datasource.hikari.jdbc-url=jdbc:invalid:must-not-connect"
})
@AutoConfigureMockMvc
@Import(DisposableTestDatabase.class)
class SecureDefaultsIntegrationTest {
	@Autowired UserRepository repository;
	@Autowired ApplicationContext context;
	@Autowired MockMvc mvc;
	@Autowired DataSource dataSource;

	@Test
	void externalJdbcPropertiesCannotReplaceDisposableDatabase() throws Exception {
		try (var connection = dataSource.getConnection()) {
			assertThat(connection.getMetaData().getURL()).startsWith("jdbc:h2:mem:common_login_test_");
		}
	}

	@Test
	void noDefaultUsersOrPublicDatabaseConsole() throws Exception {
		assertThat(context.getBeansOfType(DataInitializer.class)).isEmpty();
		assertThat(repository.findAll()).isEmpty();
		assertThat(context.getEnvironment().getProperty("spring.h2.console.enabled")).isEqualTo("false");
		mvc.perform(get("/h2-console")).andExpect(status().isUnauthorized());
	}
}
