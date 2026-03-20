package com.example.spring_security.service.jwt;

import org.springframework.stereotype.Component;

import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
@Component
// implement it by using redis
public class TokenBlackList {
    private final Map<String,Date> blacklist = new ConcurrentHashMap<>();

    public void add(String token, Date expiryTime){
        blacklist.put(token, expiryTime);
    }

    public boolean contains(String token){
        Date expiry = blacklist.get(token);
        return expiry!=null && expiry.after(new Date());
    }

    public void removeExpiredTokens(){
        Date now = new Date();
        blacklist.entrySet().removeIf(entry -> entry.getValue().before(now));
    }
}
