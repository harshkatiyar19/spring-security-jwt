package com.example.spring_security.dto;

public record UserDto(
        Long id,
        String username,
        String email,
        String phno) {
}
