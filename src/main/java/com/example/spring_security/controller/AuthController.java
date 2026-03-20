package com.example.spring_security.controller;

import com.example.spring_security.dto.*;
import com.example.spring_security.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    // ✅ Register new user
    @PostMapping("/register")
    public ResponseEntity<TokenDto> register(@RequestBody RegisterRequest request) {

        TokenDto tokens = authService.registerUser(request);

        return ResponseEntity.ok(tokens);
    }

    // ✅ Login manually (for REST-based login)
    @PostMapping("/login")
    public ResponseEntity<TokenDto> login(@RequestBody LoginRequest request) {

        TokenDto tokens = authService.loginUser(request);

        return ResponseEntity.ok(tokens);
    }

    // ✅ Get current logged-in user
    @GetMapping("/me")
    public ResponseEntity<UserDto> currentUser(HttpServletRequest request) {

        UserDto user = authService.currentUser(request);

        return ResponseEntity.ok().body(user);
    }

    // ✅ Logout (session-based)
    @PostMapping("/logout")
    public ResponseEntity<String> logout(HttpServletRequest request,@RequestParam boolean allDevices) throws Exception {

        //request.logout(); // clears authentication & session
        authService.logout(request,allDevices);
        return ResponseEntity.ok("Logged out successfully");
    }

    @PostMapping("/refresh")
    public ResponseEntity<AccessTokenDto> refreshAccessToken(HttpServletRequest request){

        AccessTokenDto token = authService.refreshAccessToken(request);

        return ResponseEntity.ok().body(token);
    }
}