package com.example.spring_security.repository;

import com.example.spring_security.entity.Token;
import com.example.spring_security.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.LocalDateTime;
import java.util.Optional;

public interface TokenRepository extends JpaRepository<Token,String> {
    Optional<Token> findByUser(User user);

    Optional<Token> findByRefreshToken(String refreshToken);

    void deleteByUser(User user);

    void deleteByRefreshToken(String refreshToken);

    void deleteByExpiryBefore(LocalDateTime now);

}
