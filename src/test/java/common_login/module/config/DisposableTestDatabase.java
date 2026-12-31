package common_login.module.config;

import java.util.UUID;
import javax.sql.DataSource;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

/** Test-only data source, deliberately not bound to external connection properties. */
@TestConfiguration(proxyBeanMethods = false)
public class DisposableTestDatabase {
	@Bean
	DataSource dataSource() {
		var source = new DriverManagerDataSource(
				"jdbc:h2:mem:common_login_test_" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE",
				"sa", "");
		source.setDriverClassName("org.h2.Driver");
		return source;
	}
}
