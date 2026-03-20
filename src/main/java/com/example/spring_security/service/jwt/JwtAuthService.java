package com.example.spring_security.service.jwt;

import com.example.spring_security.dto.UserDto;
import com.example.spring_security.enums.Role;
import com.example.spring_security.enums.TokenType;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class JwtAuthService
{

    private final JwtUtilClass jwtUtil;

    public JwtAuthService(JwtUtilClass jwtUtil) {
        this.jwtUtil = jwtUtil;
    }


    public String extractToken(HttpServletRequest request){
        String authHeader = request.getHeader("Authorization");

        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new RuntimeException("JWT Token is missing");
        }

        return authHeader.substring(7);
    }

    public String generateAccessTokenFromRefresh(String refreshToken, UserDto user
            , String sessionId
    ) {

        if (!TokenType.REFRESH.equals(jwtUtil.extractTokenType(refreshToken))) {
            throw new RuntimeException("Invalid refresh token");
        }
        Role role = jwtUtil.extractRole(refreshToken);

        return jwtUtil.generateAccessToken(user, role
                ,sessionId
        );
    }
}
