package common_login.module;

import common_login.module.config.DisposableTestDatabase;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

@SpringBootTest
@Import(DisposableTestDatabase.class)
class ModuleApplicationTests {

	@Test
	void contextLoads() {
	}
}
