package com.example.spring_security.service.jwt;

import com.example.spring_security.enums.Role;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import java.io.IOException;
import java.util.Collections;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {
    private final JwtUtilClass jwtUtil;
    private final TokenBlackList blacklist;
    private final JwtAuthService jwtAuth;

    public JwtAuthFilter(JwtUtilClass jwtUtil, TokenBlackList blacklist, JwtAuthService jwtAuth) {
        this.jwtUtil = jwtUtil;
        this.blacklist = blacklist;
        this.jwtAuth = jwtAuth;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String path = request.getServletPath();
        if (path.equals("/api/auth/login") || path.equals("/api/auth/register")|| path.equals("/api/auth/refresh")) {
            filterChain.doFilter(request, response);
            return;
        }
        try {
            String token = jwtAuth.extractToken(request);

            // ❗ No token → continue
            if (token == null) {
                filterChain.doFilter(request, response);
                return;
            }

            // 🔥 Blacklist check (BLOCK request)
            if (blacklist.contains(token)) {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.getWriter().write("Token is blacklisted");
                return;
            }


            Long id = jwtUtil.extractId(token);

            // ✅ Validate and set authentication
            if (id != null && SecurityContextHolder.getContext().getAuthentication() == null) {

                if (jwtUtil.isAccessTokenValid(token, id)) {

                    Role role = jwtUtil.extractRole(token);

                    UsernamePasswordAuthenticationToken authToken =
                            new UsernamePasswordAuthenticationToken(
                                    id,
                                    null,
                                    Collections.singletonList(new SimpleGrantedAuthority("ROLE_" + role.name()))
                            );

                    SecurityContextHolder.getContext().setAuthentication(authToken);
                }
            }
        }
        catch (Exception e) {
            // ❗ Token invalid → reject
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            response.getWriter().write("Invalid token");
            return;
        }
        filterChain.doFilter(request, response);
    }
}