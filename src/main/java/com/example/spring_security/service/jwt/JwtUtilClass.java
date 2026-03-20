package com.example.spring_security.service.jwt;
import com.example.spring_security.dto.UserDto;
import com.example.spring_security.enums.Role;
import com.example.spring_security.enums.TokenType;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import javax.crypto.SecretKey;
import java.util.Date;

@Component
public class JwtUtilClass {


    private final String secret;
    private final long accessExpiration;
    private final long refreshExpiration;
//    private final PasswordEncoder encoder;

    public JwtUtilClass(
            @Value("${jwt.secret}") String secret,
            @Value("${jwt.expiration.access}") long accessExpiration,
            @Value("${jwt.expiration.refresh}") long refreshExpiration
//            , PasswordEncoder encoder
    ) {
        this.secret = secret;
        this.accessExpiration = accessExpiration;
        this.refreshExpiration = refreshExpiration;
//        this.encoder = encoder;
    }


    private  SecretKey getSignKey(){
        return Keys.hmacShaKeyFor(secret.getBytes());
    }
// generate token


    public String generateAccessToken(UserDto user, Role role
            , String sessionId
            ){
//        String sessionId = encoder.encode(refreshToken);
        return Jwts.builder()
                .subject(String.valueOf(user.id()))
                .claim("username",user.username())
                .claim("email",user.email())
                .claim("phone-number",user.phno())
                .claim("role",role.name())
                .claim("type", TokenType.ACCESS.name())
                .claim("session-id",sessionId)
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis()+accessExpiration))
                .signWith(getSignKey())
                .compact();
    }


    public String generateRefreshToken(Long id ,Role role){
        return Jwts.builder()
                .subject(String.valueOf(id))
                .claim("type",TokenType.REFRESH.name())
                .claim("role",role.name())
                .issuedAt(new Date())
                .expiration(new Date(System.currentTimeMillis()+refreshExpiration))
                .signWith(getSignKey())
                .compact();
    }




// extract all claims in token
    private  Claims extractAllClaims(String token){
        return Jwts.parser()
                .verifyWith((SecretKey) getSignKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

//extract user id
    public Long extractId(String token){
        return Long.valueOf(extractAllClaims(token).getSubject());
    }

    public Role extractRole(String token){
        String role = extractAllClaims(token).get("role", String.class);
        return Role.valueOf(role); // ✅ String → enum
    }

    public TokenType extractTokenType(String token){
        String tokenType = extractAllClaims(token).get("type", String.class);
        return TokenType.valueOf(tokenType);
    }

    public String extractEmail(String token){
        return extractAllClaims(token).get("email", String.class);
    }

    public String extractPhoneNumber(String token){
        return extractAllClaims(token).get("phone-number", String.class);
    }



    public String extractSessionId(String token){
        return extractAllClaims(token).get("session-id", String.class);
    }

    public Date extractIssuedAt(String token){
        return extractAllClaims(token).getIssuedAt();
    }

    public Date extractExpiration(String token){
        return extractAllClaims(token).getExpiration();
    }



    public boolean isAccessTokenValid(String token, Long id) {
        return id.equals(extractId(token))
                && TokenType.ACCESS.equals(extractTokenType(token))
                && isNotExpired(token);
    }

    public boolean isRefreshTokenValid(String token, Long id) {
        return id.equals(extractId(token))
                && TokenType.REFRESH.equals(extractTokenType(token))
                && isNotExpired(token);
    }

    private boolean isNotExpired(String token) {
        return !extractAllClaims(token).getExpiration().before(new Date());
    }



}
