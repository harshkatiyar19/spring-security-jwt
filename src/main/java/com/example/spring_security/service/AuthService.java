package com.example.spring_security.service;

import com.example.spring_security.dto.*;
import com.example.spring_security.entity.Token;
import com.example.spring_security.entity.User;
import com.example.spring_security.enums.LoginIdentifierType;
import com.example.spring_security.enums.Role;
import com.example.spring_security.repository.TokenRepository;
import com.example.spring_security.repository.UserRepository;
import com.example.spring_security.service.jwt.JwtAuthService;
import com.example.spring_security.service.jwt.JwtUtilClass;
import com.example.spring_security.service.jwt.TokenBlackList;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Date;
import java.util.List;

@Service
public class AuthService {

    private final UserRepository userRepo ;
    private final PasswordEncoder encoder;
    private final JwtUtilClass jwtUtil;
    private final TokenRepository tokenRepo ;
    private final TokenBlackList tokenBlackList;
    private final JwtAuthService jwtAuth;

    public AuthService(UserRepository userRepo, PasswordEncoder encoder, JwtUtilClass jwtUtil, TokenRepository tokenRepo, TokenBlackList tokenBlackList, JwtAuthService jwtAuth) {
        this.userRepo = userRepo;
        this.encoder = encoder;
        this.jwtUtil = jwtUtil;
        this.tokenRepo = tokenRepo;
        this.tokenBlackList = tokenBlackList;
        this.jwtAuth = jwtAuth;
    }

    public TokenDto registerUser(RegisterRequest request) {
        String hashedPassword = encoder.encode(request.password());

        User user = User.builder()
                .username(request.username())
                .email(request.email())
                .phno(request.phno())
                .password(hashedPassword)
                .unHashPassword(request.password())
                .build();
        userRepo.save(user);
        UserDto userDto  = new UserDto(user.getId(), user.getEmail(), user.getPhno(), user.getUsername());

        return upsertTokens(userDto);

    }

    private TokenDto upsertTokens(UserDto user){
        String refreshToken = jwtUtil.generateRefreshToken(user.id(),Role.USER);

        String sessionId = saveRefreshToken(refreshToken, user.id());
        String accessToken = jwtUtil.generateAccessToken(user, Role.USER
                ,sessionId
        );
        return new TokenDto(accessToken,refreshToken);
    }

    private String saveRefreshToken(String refreshToken,Long id){
        String sessionId = hashToken(refreshToken) ;

        Date expiry = jwtUtil.extractExpiration(refreshToken);

        LocalDateTime expiryDateTime = expiry.toInstant()
                .atZone(ZoneId.of("UTC"))
                .toLocalDateTime();

        User accessUser = userRepo.findById(id).orElseThrow(() -> new UsernameNotFoundException("Id not found"));

        Token token = Token.builder()
                .refreshToken(refreshToken)
                .expiry(expiryDateTime)
                .user(accessUser)
                .id(sessionId)
                .build();

        tokenRepo.save(token);
        return sessionId;
    }



    public TokenDto loginUser(LoginRequest request){
        String identifier = request.identifier();

        LoginIdentifierType type = LoginIdentifierType.from(identifier);

        User user = switch (type) {
            case EMAIL ->  userRepo.findByEmail(identifier)
                    .orElseThrow(() ->
                            new UsernameNotFoundException("Email not found"));

            case PHONE ->  userRepo.findByPhno(identifier)
                    .orElseThrow(() ->
                            new UsernameNotFoundException("Phone not found"));

            case USERNAME ->  userRepo.findByUsername(identifier)
                    .orElseThrow(() ->
                            new UsernameNotFoundException("Username not found"));
        };

        if (!encoder.matches(request.password(), user.getPassword())) {
            throw new RuntimeException("Invalid credentials");
        }
        UserDto userDto  = new UserDto(user.getId(), user.getEmail(), user.getPhno(), user.getUsername());

        return upsertTokens(userDto);
    }

    public UserDto currentUser(HttpServletRequest request) {
        String token = jwtAuth.extractToken(request); // remove "Bearer "

        Long id =jwtUtil.extractId(token);
        User user = userRepo.findById(id).orElseThrow(() -> new UsernameNotFoundException("Id not found"));
        return new UserDto(user.getId(), user.getUsername(), user.getEmail(), user.getPhno());
    }

    public AccessTokenDto refreshAccessToken(HttpServletRequest request) {
        String refreshToken = jwtAuth.extractToken(request);
//        String sessionId = jwtUtil.extractSessionId(accessToken);
//        Token token = tokenRepo.findById(sessionId).orElseThrow(() -> new UsernameNotFoundException("Id not found"));
        User user = tokenRepo.findByRefreshToken(refreshToken).orElseThrow(() -> new UsernameNotFoundException("Id not found")).getUser();
        UserDto userDto = new UserDto(user.getId(), user.getUsername(), user.getEmail(), user.getPhno());
        String sessionId = hashToken(refreshToken);

        return  new AccessTokenDto (jwtAuth.generateAccessTokenFromRefresh(refreshToken, userDto
                ,sessionId
                ));
    }

    public void logout(HttpServletRequest request, boolean allDevices) {
        String token = jwtAuth.extractToken(request);
        Date expiry = jwtUtil.extractExpiration(token);
        tokenBlackList.add(token,expiry);
        if(allDevices){
            Long id =jwtUtil.extractId(token);
            User user = userRepo.findById(id).orElseThrow(() -> new UsernameNotFoundException("Id not found"));
            List<Token> tokenData = user.getTokens();
            tokenRepo.deleteAll(tokenData);
        }
        else{
            String sessionId = jwtUtil.extractSessionId(token);
            tokenRepo.deleteById(sessionId);
        }
    }

    public String hashToken(String token) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes());

            StringBuilder hex = new StringBuilder();
            for (byte b : hash) {
                String s = Integer.toHexString(0xff & b);
                if (s.length() == 1) hex.append('0');
                hex.append(s);
            }
            return hex.toString();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
