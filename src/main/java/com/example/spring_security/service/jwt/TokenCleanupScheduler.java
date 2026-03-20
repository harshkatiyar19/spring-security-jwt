package com.example.spring_security.service.jwt;

import com.example.spring_security.repository.TokenRepository;
import jakarta.transaction.Transactional;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;

@Component
public class TokenCleanupScheduler {
    private final TokenBlackList blacklist;
    private final TokenRepository tokenRepository;

    public TokenCleanupScheduler(TokenBlackList blacklist, TokenRepository tokenRepository) {
        this.blacklist = blacklist;
        this.tokenRepository = tokenRepository;
    }

    // 🔥 Runs every 10 minutes
    @Scheduled(fixedRate = 10 * 60 * 1000)
    public void cleanBlacklist() {
        blacklist.removeExpiredTokens();
    }

    @Scheduled(fixedDelay = 24 * 60 * 60 * 1000)
    @Transactional
    public void cleanExpiredTokens() {
        tokenRepository.deleteByExpiryBefore(LocalDateTime.now());
    }
}
