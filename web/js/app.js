// State management
let currentUser = null;
let currentPreAuthToken = null;
let currentMFASetupSecret = null;
let activeTab = 'login';

// Initialize App
document.addEventListener("DOMContentLoaded", () => {
    checkActiveSession();

    // Check url search params for email verification redirect query
    const params = new URLSearchParams(window.location.search);
    if (params.get("verified") === "true") {
        showToast("Account verified successfully! You can now log in.", "success");
        // Clear query parameters from URL without reload
        window.history.replaceState({}, document.title, window.location.pathname);
    }
});

// Toast Helper
function showToast(message, type = "info") {
    const toast = document.getElementById("toast");
    toast.className = `toast ${type}`;
    toast.innerHTML = `
        <i class="fa-solid ${
            type === 'success' ? 'fa-circle-check' :
            type === 'danger' ? 'fa-circle-exclamation' :
            type === 'warning' ? 'fa-triangle-exclamation' : 'fa-circle-info'
        }"></i>
        <span>${message}</span>
    `;
    
    // Animate in
    toast.classList.remove("hidden");
    
    // Clear timeout and animate out
    setTimeout(() => {
        toast.classList.add("hidden");
    }, 4000);
}

// Password Strength Checker
function checkPasswordStrength(password) {
    const bar = document.getElementById("strength-bar");
    const text = document.getElementById("strength-text");
    
    if (!password) {
        bar.className = "strength-bar";
        bar.style.width = "0%";
        text.innerText = "Password requires upper, lower, number, symbol";
        return;
    }

    let strength = 0;
    if (password.length >= 8) strength++;
    if (/[A-Z]/.test(password)) strength++;
    if (/[a-z]/.test(password)) strength++;
    if (/[0-9]/.test(password)) strength++;
    if (/[^A-Za-z0-9]/.test(password)) strength++;

    bar.className = "strength-bar";
    
    if (strength <= 2) {
        bar.classList.add("strength-weak");
        bar.style.width = "33%";
        text.innerText = "Password Strength: Weak (requires symbols, numbers, cases)";
        text.style.color = "var(--danger)";
    } else if (strength <= 4) {
        bar.classList.add("strength-medium");
        bar.style.width = "66%";
        text.innerText = "Password Strength: Medium";
        text.style.color = "var(--warning)";
    } else {
        bar.classList.add("strength-strong");
        bar.style.width = "100%";
        text.innerText = "Password Strength: Strong!";
        text.style.color = "var(--success)";
    }
}

// Toggle passwords visibility
function togglePasswordVisibility(inputId) {
    const input = document.getElementById(inputId);
    const btn = input.nextElementSibling.querySelector("i");
    
    if (input.type === "password") {
        input.type = "text";
        btn.className = "fa-regular fa-eye-slash";
    } else {
        input.type = "password";
        btn.className = "fa-regular fa-eye";
    }
}

// Tab Switching (Login, Signup, OTP)
function switchTab(tab) {
    if (tab === activeTab) return;
    activeTab = tab;

    // Update active tab buttons
    document.querySelectorAll(".tab-btn").forEach(btn => btn.classList.remove("active"));
    document.getElementById(`tab-${tab}`).classList.add("active");

    // Hide all forms
    document.querySelectorAll(".auth-form").forEach(form => form.classList.remove("active"));
    
    const cardTitle = document.getElementById("auth-title");
    const cardSubtitle = document.getElementById("auth-subtitle");

    if (tab === 'login') {
        document.getElementById("form-login").classList.add("active");
        cardTitle.innerText = "Welcome Back";
        cardSubtitle.innerText = "Please enter your credentials to login";
    } else if (tab === 'signup') {
        document.getElementById("form-signup").classList.add("active");
        cardTitle.innerText = "Create Account";
        cardSubtitle.innerText = "Get started with your free secure profile";
    } else if (tab === 'otp') {
        document.getElementById("form-otp-request").classList.add("active");
        cardTitle.innerText = "One-Time Password";
        cardSubtitle.innerText = "Authenticate via a fast OTP code";
    }
}

// Check active session on page load
async function checkActiveSession() {
    try {
        const response = await fetch("/api/auth/profile");
        if (response.ok) {
            const data = await response.json();
            currentUser = data;
            enterDashboard();
        } else {
            // Attempt silent token refresh
            await attemptTokenRefresh();
        }
    } catch (err) {
        console.log("No active session found:", err);
    }
}

// Attempt Token Refresh (called on load or token expiry)
async function attemptTokenRefresh() {
    try {
        const response = await fetch("/api/auth/refresh", { method: "POST" });
        if (response.ok) {
            // Success, fetch profile again
            const profileResponse = await fetch("/api/auth/profile");
            if (profileResponse.ok) {
                currentUser = await profileResponse.json();
                enterDashboard();
            }
        }
    } catch (err) {
        console.log("Token refresh failed:", err);
    }
}

// Handle SIGN UP
async function handleSignup(event) {
    event.preventDefault();
    const email = document.getElementById("signup-email").value;
    const password = document.getElementById("signup-password").value;

    try {
        const response = await fetch("/api/auth/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
        });
        const data = await response.json();

        if (response.ok) {
            showToast(data.message, "success");
            // Clear fields and swap to login tab
            document.getElementById("form-signup").reset();
            checkPasswordStrength("");
            switchTab('login');
        } else {
            showToast(data.error || "Failed to register account", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again later.", "danger");
    }
}

// Handle LOGIN
async function handleLogin(event) {
    event.preventDefault();
    const email = document.getElementById("login-email").value;
    const password = document.getElementById("login-password").value;

    try {
        const response = await fetch("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
        });
        const data = await response.json();

        if (response.ok) {
            if (data.mfa_required) {
                // Show MFA step
                currentPreAuthToken = data.pre_auth_token;
                showMFAVerifyForm();
            } else {
                showToast("Logged in successfully!", "success");
                currentUser = data.user;
                enterDashboard();
            }
        } else {
            showToast(data.error || "Invalid email or password", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again later.", "danger");
    }
}

// Transition to MFA Verification Form
function showMFAVerifyForm() {
    document.querySelectorAll(".auth-form").forEach(form => form.classList.remove("active"));
    document.getElementById("auth-tabs").classList.add("hidden");
    document.getElementById("form-mfa-verify").classList.add("active");
    
    document.getElementById("auth-title").innerText = "Enter MFA Code";
    document.getElementById("auth-subtitle").innerText = "Multi-Factor Authentication is active";
}

function cancelMFAFlow() {
    currentPreAuthToken = null;
    document.getElementById("auth-tabs").classList.remove("hidden");
    document.getElementById("form-mfa-verify").classList.remove("active");
    document.getElementById("mfa-code").value = "";
    switchTab('login');
}

// Handle MFA VERIFICATION
async function handleMFAVerify(event) {
    event.preventDefault();
    const code = document.getElementById("mfa-code").value;

    try {
        const response = await fetch("/api/auth/mfa/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                pre_auth_token: currentPreAuthToken,
                code: code
            })
        });
        const data = await response.json();

        if (response.ok) {
            showToast("Authenticated successfully!", "success");
            currentUser = data.user;
            currentPreAuthToken = null;
            document.getElementById("mfa-code").value = "";
            enterDashboard();
        } else {
            showToast(data.error || "Invalid MFA code", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

// Handle OTP REQUEST
async function handleOTPRequest(event) {
    event.preventDefault();
    const email = document.getElementById("otp-email").value;

    try {
        const response = await fetch("/api/auth/otp/request", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email })
        });
        const data = await response.json();

        if (response.ok) {
            showToast(data.message, "success");
            // Switch to code verification form
            showOTPVerifyForm();
        } else {
            showToast(data.error || "Failed to send OTP", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

function showOTPVerifyForm() {
    document.querySelectorAll(".auth-form").forEach(form => form.classList.remove("active"));
    document.getElementById("auth-tabs").classList.add("hidden");
    document.getElementById("form-otp-verify").classList.add("active");
    
    document.getElementById("auth-title").innerText = "Enter Verification Code";
    document.getElementById("auth-subtitle").innerText = "Verify OTP code from your message";
}

function cancelOTPFlow() {
    document.getElementById("auth-tabs").classList.remove("hidden");
    document.getElementById("form-otp-verify").classList.remove("active");
    document.getElementById("otp-code").value = "";
    switchTab('otp');
}

// Handle OTP VERIFICATION
async function handleOTPVerify(event) {
    event.preventDefault();
    const email = document.getElementById("otp-email").value;
    const code = document.getElementById("otp-code").value;

    try {
        const response = await fetch("/api/auth/otp/verify", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, code })
        });
        const data = await response.json();

        if (response.ok) {
            showToast("OTP verified successfully!", "success");
            currentUser = data.user;
            document.getElementById("otp-code").value = "";
            enterDashboard();
        } else {
            showToast(data.error || "Invalid or expired OTP code", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

// DASHBOARD LOADING AND MANAGEMENT
function enterDashboard() {
    document.getElementById("auth-card").classList.remove("active");
    document.getElementById("dashboard").classList.add("active");

    document.getElementById("user-display-email").innerText = currentUser.email;

    updateMFABadges();
    loadAuditLogs();
}

function updateMFABadges() {
    const badge = document.getElementById("mfa-status-badge");
    const setupBtn = document.getElementById("btn-setup-mfa");
    const disableBtn = document.getElementById("btn-disable-mfa");

    if (currentUser.mfa_enabled) {
        badge.innerText = "ACTIVE";
        badge.className = "value badge active";
        setupBtn.classList.add("hidden");
        disableBtn.classList.remove("hidden");
    } else {
        badge.innerText = "DISABLED";
        badge.className = "value badge disabled";
        setupBtn.classList.remove("hidden");
        disableBtn.classList.add("hidden");
    }
}

async function loadAuditLogs() {
    const body = document.getElementById("audit-log-body");
    body.innerHTML = `<tr><td colspan="4" class="no-logs">Loading login history...</td></tr>`;

    try {
        const response = await fetch("/api/auth/audit");
        if (response.ok) {
            const logs = await response.json();
            
            if (logs.length === 0) {
                body.innerHTML = `<tr><td colspan="4" class="no-logs">No login activity logged yet.</td></tr>`;
                return;
            }

            body.innerHTML = logs.map(log => {
                const date = new Date(log.CreatedAt).toLocaleString();
                const isSuccess = log.Status === "SUCCESS";
                return `
                    <tr>
                        <td><strong>${date}</strong></td>
                        <td><code>${log.IPAddress}</code></td>
                        <td><small>${escapeHTML(log.UserAgent)}</small></td>
                        <td>
                            <span class="log-status ${isSuccess ? 'log-success' : 'log-failed'}">
                                <i class="fa-solid ${isSuccess ? 'fa-circle-check' : 'fa-circle-xmark'}"></i> 
                                ${log.Status}
                            </span>
                            ${!isSuccess && log.FailureReason ? `<br><small class="text-muted">${escapeHTML(log.FailureReason)}</small>` : ''}
                        </td>
                    </tr>
                `;
            }).join("");
        } else {
            body.innerHTML = `<tr><td colspan="4" class="no-logs text-danger">Failed to load login history.</td></tr>`;
        }
    } catch (err) {
        body.innerHTML = `<tr><td colspan="4" class="no-logs text-danger">Network error loading logs.</td></tr>`;
    }
}

// Start MFA setup (Generates QR Code)
async function startMFASetup() {
    try {
        const response = await fetch("/api/auth/mfa/setup", { method: "POST" });
        const data = await response.json();

        if (response.ok) {
            currentMFASetupSecret = data.secret;
            
            // Set secret key text
            document.getElementById("mfa-secret-text").innerText = data.secret;
            
            // Generate QR Code URL using free API
            const qrUrl = `https://api.qrserver.com/v1/create-qr-code/?size=200x200&margin=10&data=${encodeURIComponent(data.otpauth_url)}`;
            document.getElementById("mfa-qr-image").src = qrUrl;

            // Open Modal
            document.getElementById("mfa-setup-modal").classList.remove("hidden");
        } else {
            showToast(data.error || "Failed to initialize MFA setup", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

function closeMFAModal() {
    document.getElementById("mfa-setup-modal").classList.add("hidden");
    document.getElementById("mfa-confirm-code").value = "";
    currentMFASetupSecret = null;
}

// Confirm MFA setup with code
async function confirmMFASetup(event) {
    event.preventDefault();
    const code = document.getElementById("mfa-confirm-code").value;

    try {
        const response = await fetch("/api/auth/mfa/enable", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code })
        });
        const data = await response.json();

        if (response.ok) {
            showToast(data.message, "success");
            currentUser.mfa_enabled = true;
            updateMFABadges();
            closeMFAModal();
            loadAuditLogs(); // reload logs to show active setup changes if needed
        } else {
            showToast(data.error || "Invalid verification code", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

// Disable MFA
async function disableMFA() {
    const code = prompt("Please enter a valid 6-digit Authenticator code to disable MFA:");
    if (code === null) return; // cancelled

    if (!code || code.length !== 6 || !/^\d+$/.test(code)) {
        showToast("Please enter a valid 6-digit numeric code", "warning");
        return;
    }

    try {
        const response = await fetch("/api/auth/mfa/disable", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ code })
        });
        const data = await response.json();

        if (response.ok) {
            showToast(data.message, "success");
            currentUser.mfa_enabled = false;
            updateMFABadges();
            loadAuditLogs();
        } else {
            showToast(data.error || "Failed to disable MFA. Code may be invalid.", "danger");
        }
    } catch (err) {
        showToast("Network error. Please try again.", "danger");
    }
}

// Handle LOGOUT
async function handleLogout() {
    try {
        await fetch("/api/auth/logout", { method: "POST" });
    } catch (err) {
        console.log("Error logging out from backend:", err);
    }

    // Reset application state
    currentUser = null;
    currentPreAuthToken = null;
    currentMFASetupSecret = null;
    document.getElementById("form-login").reset();
    document.getElementById("form-signup").reset();
    document.getElementById("form-otp-request").reset();
    
    // Clear forms and reset
    document.getElementById("dashboard").classList.remove("active");
    document.getElementById("auth-card").classList.add("active");
    document.getElementById("auth-tabs").classList.remove("hidden");
    switchTab('login');
    
    showToast("Logged out successfully.", "success");
}

// Utility to escape HTML and prevent injection
function escapeHTML(str) {
    return str.replace(/[&<>'"]/g, 
        tag => ({
            '&': '&amp;',
            '<': '&lt;',
            '>': '&gt;',
            "'": '&#39;',
            '"': '&quot;'
        }[tag] || tag)
    );
}
