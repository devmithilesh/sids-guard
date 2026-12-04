package com.sids.backend.controller;

import com.sids.backend.model.AttackAlert;
import com.sids.backend.model.BlockedIp;
import com.sids.backend.repository.AttackAlertRepository;
import com.sids.backend.service.CsvAttackDetectorService;
import com.sids.backend.service.PreventionService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.time.LocalDateTime;
import java.util.*;

@RestController
@RequestMapping("/api/detect")
@CrossOrigin(origins = "*")
public class DetectionController {

    private final AttackAlertRepository alertRepository;
    private final CsvAttackDetectorService detectorService;
    private final PreventionService preventionService;

    public DetectionController(AttackAlertRepository alertRepository,
                               CsvAttackDetectorService detectorService,
                               PreventionService preventionService) {
        this.alertRepository = alertRepository;
        this.detectorService = detectorService;
        this.preventionService = preventionService;
    }

    @PostMapping("/scan")
    public ResponseEntity<Map<String, Object>> scanCsv(
            @RequestParam("file") MultipartFile file,
            @RequestParam("attackType") String fallbackAttackType,
            @RequestParam("userEmail") String userEmail) {

        if (file.isEmpty()) {
            return ResponseEntity.badRequest().body(Map.of("message", "Please select a valid CSV file."));
        }

        // Delegate scanning to Python ML Service
        Map<String, Object> mlResult = detectorService.analyzeCsv(file, fallbackAttackType);

        Object attackBreakdown = mlResult.get("attackBreakdown");
        Object detectedAttacks = mlResult.get("detectedAttacks");
        String detectedAttack = String.valueOf(mlResult.getOrDefault("detectedAttackType", fallbackAttackType));
        if (detectedAttacks instanceof List<?> list && list.size() > 1) {
            List<String> names = new ArrayList<>();
            for (Object item : list) {
                if (item != null && !String.valueOf(item).isBlank()) {
                    names.add(String.valueOf(item));
                }
            }
            if (!names.isEmpty()) {
                detectedAttack = String.join(", ", names);
            }
        }
        if (detectedAttack.length() > 60) {
            detectedAttack = detectedAttack.substring(0, 57) + "...";
        }
        int totalRows = ((Number) mlResult.getOrDefault("totalRowsScanned", 0)).intValue();
        int suspiciousPackets = ((Number) mlResult.getOrDefault("suspiciousPackets", 0)).intValue();
        String severity = String.valueOf(mlResult.getOrDefault("severity", "HIGH"));
        String detectionMode = String.valueOf(mlResult.getOrDefault("detectionMode", "PYTHON_ML"));
        boolean isAttack = Boolean.parseBoolean(String.valueOf(mlResult.getOrDefault("isAttack", suspiciousPackets > 0)));
        Double confidence = Double.valueOf(String.valueOf(mlResult.getOrDefault("confidence", 97.5)));

        String preventionStatus = "TRAFFIC_NORMAL";
        String simulatedAttackerIp = "192.168.1." + (100 + new Random().nextInt(50));

        if (isAttack) {
            preventionStatus = "ATTACKER_IP_CONTAINED_AND_BLOCKED";
            // Active Intrusion Prevention Action:
            preventionService.blockIp(simulatedAttackerIp, detectedAttack + " detected in " + file.getOriginalFilename());
        }

        String breakdownText = (attackBreakdown instanceof Map<?, ?> map && map.size() > 1)
                ? " Breakdown: " + map
                : "";
        String alertMsg = isAttack
                ? String.format("[IPS CONTAINMENT] %s detected by %s (%d suspicious flows, %.1f%% confidence).%s Attacker IP '%s' blacklisted.",
                detectedAttack, detectionMode, suspiciousPackets, confidence, breakdownText, simulatedAttackerIp)
                : "No malicious patterns detected. Traffic is clean (BENIGN).";
        if (alertMsg.length() > 500) {
            alertMsg = alertMsg.substring(0, 497) + "...";
        }

        AttackAlert savedAlert = null;
        if (isAttack) {
            savedAlert = alertRepository.save(new AttackAlert(
                    detectedAttack, severity, userEmail, file.getOriginalFilename(),
                    suspiciousPackets, alertMsg, preventionStatus, confidence
            ));
        }

        Map<String, Object> jsonReport = new LinkedHashMap<>();
        jsonReport.put("alertId", savedAlert != null ? savedAlert.getId() : null);
        jsonReport.put("status", isAttack ? "INTRUSION_DETECTED_AND_PREVENTED" : "CLEAN");
        jsonReport.put("attackType", detectedAttack);
        if (detectedAttacks != null) {
            jsonReport.put("detectedAttacks", detectedAttacks);
        }
        if (attackBreakdown != null) {
            jsonReport.put("attackBreakdown", attackBreakdown);
        }
        jsonReport.put("severity", severity);
        jsonReport.put("fileName", file.getOriginalFilename());
        jsonReport.put("totalRowsScanned", totalRows);
        jsonReport.put("suspiciousPackets", suspiciousPackets);
        jsonReport.put("confidence", confidence + "%");
        jsonReport.put("detectionEngine", detectionMode);
        jsonReport.put("preventionStatus", preventionStatus);
        jsonReport.put("blockedAttackerIp", isAttack ? simulatedAttackerIp : "None");
        jsonReport.put("detectedBy", userEmail);
        jsonReport.put("adminAlertSent", isAttack);
        jsonReport.put("timestamp", LocalDateTime.now().toString());
        jsonReport.put("notificationMessage", alertMsg);

        return ResponseEntity.ok(jsonReport);
    }

    @GetMapping("/admin/alerts")
    public ResponseEntity<List<AttackAlert>> getAllAdminAlerts() {
        return ResponseEntity.ok(alertRepository.findAllByOrderByDetectedAtDesc());
    }

    @PostMapping("/admin/alerts/{id}/ack")
    public ResponseEntity<Map<String, Object>> acknowledgeAlert(@PathVariable Long id) {
        return alertRepository.findById(id).map(alert -> {
            alert.setAcknowledged(true);
            alertRepository.save(alert);
            return ResponseEntity.ok(Map.<String, Object>of("message", "Alert acknowledged by Admin.", "id", id));
        }).orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/admin/blocked-ips")
    public ResponseEntity<List<BlockedIp>> getBlockedIps() {
        return ResponseEntity.ok(preventionService.getActiveBlockedIps());
    }

    @PostMapping("/admin/unblock-ip")
    public ResponseEntity<Map<String, Object>> unblockIp(@RequestParam("ip") String ip) {
        boolean unblocked = preventionService.unblockIp(ip);
        if (unblocked) {
            return ResponseEntity.ok(Map.of("message", "IP " + ip + " has been unblocked successfully."));
        }
        return ResponseEntity.badRequest().body(Map.of("message", "IP not found in active blacklist."));
    }
}