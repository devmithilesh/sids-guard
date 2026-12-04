package com.sids.backend.service;

import com.sids.backend.model.BlockedIp;
import com.sids.backend.repository.BlockedIpRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class PreventionService {

    private static final Logger log = LoggerFactory.getLogger(PreventionService.class);
    private final BlockedIpRepository blockedIpRepository;
    private final Set<String> activeBlacklist = ConcurrentHashMap.newKeySet();

    public PreventionService(BlockedIpRepository blockedIpRepository) {
        this.blockedIpRepository = blockedIpRepository;
    }

    public synchronized void blockIp(String ip, String reason) {
        if (ip == null || ip.isBlank()) return;
        activeBlacklist.add(ip);

        Optional<BlockedIp> existing = blockedIpRepository.findByIpAddress(ip);
        if (existing.isPresent()) {
            BlockedIp b = existing.get();
            b.setActive(true);
            blockedIpRepository.save(b);
        } else {
            blockedIpRepository.save(new BlockedIp(ip, reason));
        }
        log.warn("[IPS ACTIVE] Attacker IP '{}' blocked and blacklisted. Reason: {}", ip, reason);
    }

    public synchronized boolean unblockIp(String ip) {
        activeBlacklist.remove(ip);
        Optional<BlockedIp> existing = blockedIpRepository.findByIpAddress(ip);
        if (existing.isPresent()) {
            BlockedIp b = existing.get();
            b.setActive(false);
            blockedIpRepository.save(b);
            log.info("[IPS] IP '{}' unblocked by Administrator.", ip);
            return true;
        }
        return false;
    }

    public List<BlockedIp> getActiveBlockedIps() {
        return blockedIpRepository.findByActiveTrue();
    }
}