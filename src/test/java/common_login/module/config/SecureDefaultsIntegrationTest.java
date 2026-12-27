package common_login.module.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import common_login.module.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class SecureDefaultsIntegrationTest {
	@Autowired UserRepository repository;
	@Autowired ApplicationContext context;
	@Autowired MockMvc mvc;

	@Test
	void noDefaultUsersOrPublicDatabaseConsole() throws Exception {
		assertThat(context.getBeansOfType(DataInitializer.class)).isEmpty();
		assertThat(repository.findAll()).isEmpty();
		assertThat(context.getEnvironment().getProperty("spring.h2.console.enabled")).isEqualTo("false");
		mvc.perform(get("/h2-console")).andExpect(status().isUnauthorized());
	}
}
