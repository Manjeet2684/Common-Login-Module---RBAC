package common_login.module.dto;

import java.util.Set;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;

import common_login.module.domain.Role;

public record RoleUpdateRequest(@NotEmpty Set<@NotNull Role> roles) {
}
