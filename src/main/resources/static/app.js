const API_BASE = "";
const PYTHON_ML_URL = "http://localhost:8000";

let currentUser = null;
let allAlertsCache = [];

document.addEventListener("DOMContentLoaded", () => {
  checkPythonMlHeartbeat();
  // Poll Python ML every 15 seconds
  setInterval(checkPythonMlHeartbeat, 15000);
});

// Toast notification helper
function showToast(title, message, type = "info") {
  const container = document.getElementById("toastContainer");
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `<strong>${title}</strong><div style="font-size:12px;margin-top:3px;color:#cbd5e1;">${message}</div>`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4000);
}

// Check Python ML Engine health
async function checkPythonMlHeartbeat() {
  const dot = document.getElementById("mlDot");
  const txt = document.getElementById("mlStatusText");
  try {
    const res = await fetch(`${PYTHON_ML_URL}/`);
    if (res.ok) {
      dot.className = "dot pulse-blue";
      txt.textContent = "ONLINE (8000)";
      txt.style.color = "#38bdf8";
    } else {
      throw new Error();
    }
  } catch (e) {
    dot.className = "dot pulse-red";
    txt.textContent = "OFFLINE";
    txt.style.color = "#f43f5e";
  }
}

// Switch between Login and Register tabs
function switchAuthTab(tab) {
  const isLogin = tab === "login";
  document.getElementById("loginForm").classList.toggle("hidden", !isLogin);
  document.getElementById("registerForm").classList.toggle("hidden", isLogin);
  document.getElementById("tabLoginBtn").className = isLogin ? "auth-tab-btn active" : "auth-tab-btn";
  document.getElementById("tabRegisterBtn").className = !isLogin ? "auth-tab-btn active" : "auth-tab-btn";
}

// Quick demo login convenience buttons
function quickLogin(role) {
  if (role === "admin") {
    document.getElementById("loginEmail").value = "admin@sids.local";
    document.getElementById("loginPassword").value = "admin123";
  } else {
    document.getElementById("loginEmail").value = "analyst@sids.local";
    document.getElementById("loginPassword").value = "analyst123";
  }
  loginUser();
}

// User Authentication
async function loginUser() {
  const email = document.getElementById("loginEmail").value.trim();
  const password = document.getElementById("loginPassword").value.trim();

  if (!email || !password) {
    showToast("Login Failed", "Please enter both email and password.", "danger");
    return;
  }

  try {
    const res = await fetch(`${API_BASE}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password })
    });
    const data = await res.json();

    if (!res.ok || !data.user) {
      showToast("Access Denied", data.message || "Invalid credentials.", "danger");
      return;
    }

    currentUser = data.user;
    showToast("Access Granted", `Welcome back, ${currentUser.fullName || currentUser.email}`, "success");
    applyRoleDashboard();
  } catch (err) {
    showToast("Server Offline", "Spring Boot backend is unreachable.", "danger");
  }
}

// Register User
async function registerUser() {
  const fullName = document.getElementById("regName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const password = document.getElementById("regPassword").value.trim();

  try {
    const res = await fetch(`${API_BASE}/api/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fullName, email, password })
    });
    const data = await res.json();

    if (!res.ok) {
      showToast("Registration Failed", data.message || "Could not register.", "danger");
      return;
    }

    showToast("Registration Complete", "Account created successfully. Logging in...", "success");
    switchAuthTab("login");
    document.getElementById("loginEmail").value = email;
    document.getElementById("loginPassword").value = password;
    loginUser();
  } catch (err) {
    showToast("Error", err.message, "danger");
  }
}

function logout() {
  currentUser = null;
  document.getElementById("authSection").classList.remove("hidden");
  document.getElementById("userPanel").classList.add("hidden");
  document.getElementById("adminPanel").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
  document.getElementById("userProfile").classList.add("hidden");
  showToast("Logged Out", "Session terminated securely.", "info");
}

function applyRoleDashboard() {
  document.getElementById("authSection").classList.add("hidden");
  document.getElementById("logoutBtn").classList.remove("hidden");
  document.getElementById("userProfile").classList.remove("hidden");

  const isAdmin = (currentUser.role || "").toUpperCase() === "ADMIN" ||
                  (currentUser.email || "").toLowerCase() === "admin@sids.local";

  document.getElementById("userEmailDisplay").textContent = currentUser.email;
  document.getElementById("userRoleBadge").textContent = isAdmin ? "ADMIN SOC" : "ANALYST";

  if (isAdmin) {
    document.getElementById("adminPanel").classList.remove("hidden");
    document.getElementById("userPanel").classList.add("hidden");
    loadAdminAlerts();
    loadBlockedIps();
  } else {
    document.getElementById("userPanel").classList.remove("hidden");
    document.getElementById("adminPanel").classList.add("hidden");
  }
}

// File dropzone UI updates
function onFileSelected(input) {
  if (input.files && input.files[0]) {
    document.getElementById("dropFileName").textContent = input.files[0].name;
  }
}

// Dispatch Attack Scan
async function scanCsvFile() {
  const fileInput = document.getElementById("csvFile");
  const file = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
  const userEmail = currentUser ? currentUser.email : "analyst@sids.local";

  if (!file) {
    showToast("File Required", "Please choose a CSV network flow file first.", "danger");
    return;
  }

  const btn = document.getElementById("scanBtn");
  btn.disabled = true;
  btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Processing via Python ML...`;

  await executeScan(file, "AUTO_DETECT", userEmail, "CSV_FILE_SCAN");
  btn.disabled = false;
  btn.innerHTML = `<i class="fa-solid fa-microchip"></i> Scan with Python ML`;
}

async function triggerDirectAttack() {
  const attackType = document.getElementById("attackType").value;
  const userEmail = currentUser ? currentUser.email : "analyst@sids.local";

  let csvContent;
  if (attackType === "UNKNOWN_ANOMALY") {
    csvContent = "flow_duration,total_packets,total_bytes\n" +
                 "45000,15,95000\n" +
                 "2500,12,1400\n";
  } else {
    csvContent = "flow_duration,total_packets,total_bytes,protocol,label\n" +
                 "120450,450,28000,TCP," + attackType + "\n" +
                 "2500,12,1400,TCP,BENIGN\n";
  }
  const blob = new Blob([csvContent], { type: "text/csv" });
  const file = new File([blob], "simulation_" + attackType.toLowerCase().replace(/\s+/g, "_") + ".csv", { type: "text/csv" });

  await executeScan(file, attackType, userEmail, "DIRECT_VECTOR_ALERT");
}

async function executeScan(file, attackType, userEmail, mode) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("attackType", attackType);
  formData.append("userEmail", userEmail);

  try {
    const res = await fetch(`${API_BASE}/api/detect/scan`, {
      method: "POST",
      body: formData
    });
    const data = await res.json();

    document.getElementById("jsonOutput").textContent = JSON.stringify(data, null, 2);

    if (res.ok) {
      const isAttack = Boolean(data.isAttack ?? (data.suspiciousPackets > 0));
      updateThreatVisualizer(data, isAttack);

      if (isAttack) {
        showToast("CRITICAL THREAT INTERCEPTED", `${data.attackType} contained! Attacker IP blacklisted.`, "danger");
      } else {
        showToast("Scan Clean", "Traffic is benign. No threats identified.", "success");
      }
    } else {
      showToast("Scan Error", data.message || "Failed to inspect file.", "danger");
    }
  } catch (err) {
    showToast("Network Error", err.message, "danger");
  }
}

// Update the visual cards on the Analyst Dashboard
function updateThreatVisualizer(data, isAttack) {
  const banner = document.getElementById("userThreatBanner");
  const assessBadge = document.getElementById("assessBadge");

  const breakdownEntries = data.attackBreakdown ? Object.entries(data.attackBreakdown) : [];
  const kpiThreatText = breakdownEntries.length > 1
    ? `${data.attackType} (+${breakdownEntries.length - 1} more)`
    : (data.attackType || "BENIGN");
  const assessThreatText = breakdownEntries.length > 1
    ? breakdownEntries.map(([k, v]) => `${k} (${v})`).join(", ")
    : (data.attackType || "BENIGN");

  document.getElementById("kpiThreat").textContent = kpiThreatText;
  document.getElementById("kpiEngine").textContent = `Engine: ${data.detectionEngine || 'Python ML'}`;
  document.getElementById("kpiFlows").textContent = String(data.suspiciousPackets || 0);
  document.getElementById("kpiAction").textContent = isAttack ? "BLOCKED" : "ALLOWED";
  document.getElementById("kpiTargetIp").textContent = isAttack ? `Contained: ${data.blockedAttackerIp}` : "Target: Normal";

  document.getElementById("assessThreat").textContent = assessThreatText;
  document.getElementById("assessConf").textContent = data.confidence || "98.5%";
  document.getElementById("assessIp").textContent = data.blockedAttackerIp || "None";
  document.getElementById("assessMitigation").textContent = isAttack ? "Firewall Rule Deployed" : "Passed Clean";

  if (isAttack) {
    banner.classList.remove("hidden");
    document.getElementById("bannerTitle").textContent = `${data.severity || 'CRITICAL'} INTRUSION DETECTED: ${data.attackType}`;
    document.getElementById("bannerDesc").textContent = data.notificationMessage || "IPS containment deployed.";

    assessBadge.className = "assessment-status danger";
    assessBadge.innerHTML = `<i class="fa-solid fa-ban"></i> <span>THREAT INTERCEPTED — ATTACKER CONTAINED</span>`;
  } else {
    banner.classList.add("hidden");
    assessBadge.className = "assessment-status safe";
    assessBadge.innerHTML = `<i class="fa-solid fa-shield-check"></i> <span>SYSTEM SECURE — NO ANOMALY</span>`;
  }
}

// Copy JSON output to clipboard
function copyJsonOutput() {
  const jsonText = document.getElementById("jsonOutput").textContent;
  navigator.clipboard.writeText(jsonText).then(() => {
    showToast("Copied", "JSON response copied to clipboard.", "success");
  });
}

// Load Admin Alerts Inbox
async function loadAdminAlerts() {
  const listEl = document.getElementById("adminAlertsList");
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/alerts`);
    const alerts = await res.json();
    allAlertsCache = alerts;

    renderAlerts(alerts);
  } catch (err) {
    listEl.innerHTML = `<div class="empty-state">Failed to load alerts.</div>`;
  }
}

function renderAlerts(alerts) {
  const listEl = document.getElementById("adminAlertsList");
  document.getElementById("adminTotalCount").textContent = String(alerts.length);
  document.getElementById("adminPendingCount").textContent = String(alerts.filter(a => !a.acknowledged).length);

  if (!alerts || alerts.length === 0) {
    listEl.innerHTML = `<div class="empty-state">No incidents logged in the system.</div>`;
    return;
  }

  listEl.innerHTML = alerts.map(a => `
    <div class="incident-card">
      <div>
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;">
          <span class="incident-badge ${a.severity === 'CRITICAL' ? 'badge-critical' : 'badge-high'}">${a.severity}</span>
          <strong>${a.attackType}</strong>
          <span style="font-size:11px;color:#94a3b8;">(${new Date(a.detectedAt).toLocaleTimeString()})</span>
        </div>
        <div style="font-size:13px;color:#e2e8f0;margin-bottom:4px;">${a.message}</div>
        <div style="font-size:11.5px;color:#64748b;">Source: ${a.fileName} &bull; Analyst: ${a.detectedByEmail}</div>
      </div>
      <div>
        ${a.acknowledged 
          ? `<span class="badge-role" style="background:#334155;color:#94a3b8;">ACKNOWLEDGED</span>` 
          : `<button class="btn btn-danger btn-sm" onclick="ackAlert(${a.id})"><i class="fa-solid fa-check"></i> Acknowledge</button>`
        }
      </div>
    </div>
  `).join("");
}

function filterAlerts() {
  const query = document.getElementById("alertSearchInput").value.toLowerCase();
  const filtered = allAlertsCache.filter(a => 
    (a.attackType && a.attackType.toLowerCase().includes(query)) ||
    (a.message && a.message.toLowerCase().includes(query)) ||
    (a.fileName && a.fileName.toLowerCase().includes(query))
  );
  renderAlerts(filtered);
}

async function ackAlert(id) {
  try {
    await fetch(`${API_BASE}/api/detect/admin/alerts/${id}/ack`, { method: "POST" });
    showToast("Incident Acknowledged", `Alert #${id} marked as handled.`, "success");
    loadAdminAlerts();
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}

// Load Blocked IPs (IPS Blacklist)
async function loadBlockedIps() {
  const listEl = document.getElementById("adminBlockedList");
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/blocked-ips`);
    const ips = await res.json();

    document.getElementById("adminBlockedCount").textContent = String(ips.length);

    if (!ips || ips.length === 0) {
      listEl.innerHTML = `<div class="empty-state">No active IP blocks currently enforced.</div>`;
      return;
    }

    listEl.innerHTML = ips.map(b => `
      <div class="blocked-card">
        <div>
          <strong style="color:#f43f5e;font-family:var(--font-mono);font-size:14px;"><i class="fa-solid fa-ban"></i> ${b.ipAddress}</strong>
          <div style="font-size:12px;color:#94a3b8;margin-top:4px;">${b.reason}</div>
          <div style="font-size:10.5px;color:#64748b;">Blocked At: ${new Date(b.blockedAt).toLocaleTimeString()}</div>
        </div>
        <button class="btn btn-outline-cyan btn-sm" onclick="unblockIp('${b.ipAddress}')">
          <i class="fa-solid fa-unlock"></i> Lift Ban
        </button>
      </div>
    `).join("");
  } catch (err) {
    listEl.innerHTML = `<div class="empty-state">Failed to load firewall blacklist.</div>`;
  }
}

async function unblockIp(ip) {
  try {
    const res = await fetch(`${API_BASE}/api/detect/admin/unblock-ip?ip=${encodeURIComponent(ip)}`, { method: "POST" });
    if (res.ok) {
      showToast("Firewall Updated", `IP ${ip} has been unblocked.`, "success");
      loadBlockedIps();
    }
  } catch (e) {
    showToast("Error", e.message, "danger");
  }
}