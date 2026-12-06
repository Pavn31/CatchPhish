"use strict";

/* =========================================================
   CONFIGURATION
   ========================================================= */

const API_BASE_URL = ["localhost", "127.0.0.1"].includes(window.location.hostname)
    ? "http://127.0.0.1:8000"
    : "https://catchphish-bxab.onrender.com";
const API_URL = `${API_BASE_URL}/api/analyze`;
const IMAGE_API_URL = `${API_BASE_URL}/api/analyze/image`;
const AUTH_API_URL = `${API_BASE_URL}/api/auth`;

const MAX_LENGTH = 10000;
const REQUEST_TIMEOUT = 30000;

let isAnalyzing = false;
let authMode = "login";
let selectedImageFile = null;


/* =========================================================
   DOM ELEMENTS
   ========================================================= */

// Authentication
const authScreen = document.getElementById("auth-screen");
const appShell = document.getElementById("app-shell");
const authForm = document.getElementById("auth-form");

const authTitle = document.getElementById("auth-title");
const authSubtitle = document.getElementById("auth-subtitle");

const authName = document.getElementById("auth-name");
const authEmail = document.getElementById("auth-email");
const authPassword = document.getElementById("auth-password");
const authConfirm = document.getElementById("auth-confirm");

const nameField = document.getElementById("name-field");
const confirmField = document.getElementById("confirm-field");

const authMessage = document.getElementById("auth-message");
const authSubmitLabel = document.getElementById("auth-submit-label");

const loginTab = document.getElementById("login-tab");
const signupTab = document.getElementById("signup-tab");

const switchPrompt = document.getElementById("switch-prompt");
const switchMode = document.getElementById("switch-mode");

const forgotPassword = document.getElementById("forgot-password");
const togglePassword = document.getElementById("toggle-password");
const rememberMe = document.getElementById("remember-me");

// User
const userAvatar = document.getElementById("user-avatar");
const userDisplay = document.getElementById("user-display");
const logoutBtn = document.getElementById("logout-btn");
const themeToggle = document.getElementById("theme-toggle");
const themeToggleLabel = themeToggle?.querySelector(".theme-toggle-label");

function applyTheme(theme) {
    const nextTheme = theme === "cream" ? "cream" : "dark";
    document.documentElement.dataset.theme = nextTheme;
    if (themeToggleLabel) themeToggleLabel.textContent = nextTheme === "cream" ? "Dark mode" : "Cream mode";
    if (themeToggle) themeToggle.setAttribute("aria-label", `Switch to ${nextTheme === "cream" ? "dark" : "cream"} theme`);
    try { localStorage.setItem("catchphish-theme", nextTheme); } catch { /* storage may be disabled */ }
}

if (themeToggle) {
    themeToggle.addEventListener("click", () => {
        applyTheme(document.documentElement.dataset.theme === "cream" ? "dark" : "cream");
    });
}

try {
    applyTheme(localStorage.getItem("catchphish-theme") || "dark");
} catch {
    applyTheme("dark");
}

// Analyzer
const form = document.getElementById("analyze-form");
const input = document.getElementById("suspect-input");

const analyzeBtn = document.getElementById("analyze-btn");
const clearBtn = document.getElementById("clear-btn");

const charCount = document.getElementById("char-count");
const errorMessage = document.getElementById("error-message");
const scanType = document.getElementById("scan-type");
const imageInput = document.getElementById("image-input");
const imageName = document.getElementById("image-name");

// Results
const resultsPlaceholder = document.getElementById("results-placeholder");
const resultsContent = document.getElementById("results-content");

const riskScore = document.getElementById("risk-score");
const scoreBar = document.getElementById("score-bar");
const scoreTrack = document.getElementById("score-track");

const riskLabel = document.getElementById("risk-label");

const resultStatus = document.getElementById("result-status");
const resultTitle = document.getElementById("result-title");
const resultDescription = document.getElementById("result-description");

const indicatorCount = document.getElementById("indicator-count");
const indicatorSummary = document.getElementById("indicator-summary");
const indicatorsList = document.getElementById("indicators-list");

const impactDescription = document.getElementById("impact-description");
const impactSummary = document.getElementById("impact-summary");
const impactTags = document.getElementById("impact-tags");
const impactLevel = document.getElementById("impact-level");

// Plain-language explanation
const simpleExplanation = document.getElementById("simple-explanation");
const simpleImpact = document.getElementById("simple-impact");
const simpleAdvice = document.getElementById("simple-advice");

const reportTimestamp = document.getElementById("report-timestamp");
const resultCategory = document.getElementById("result-category");
const resultConfidence = document.getElementById("result-confidence");
const metricTotal = document.getElementById("metric-total");
const metricDangerous = document.getElementById("metric-dangerous");
const metricSuspicious = document.getElementById("metric-suspicious");
const historyList = document.getElementById("history-list");
const refreshHistory = document.getElementById("refresh-history");

// Mobile navigation
const mobileMenuToggle = document.getElementById("mobile-menu-toggle");
const appSidebar = document.getElementById("app-sidebar");


/* =========================================================
   STORAGE KEYS
   ========================================================= */

/* =========================================================
   AUTHENTICATION HELPERS
   ========================================================= */

function showAuthMessage(message, type = "error") {
    if (!authMessage) return;

    authMessage.textContent = message;
    authMessage.hidden = false;
    authMessage.className = `auth-message ${type}`;
}

function clearAuthMessage() {
    if (!authMessage) return;

    authMessage.textContent = "";
    authMessage.hidden = true;
}

function showDashboard(session) {
    if (!session) return;

    if (authScreen) authScreen.hidden = true;
    if (appShell) appShell.hidden = false;

    if (userDisplay) {
        userDisplay.textContent = session.name || session.email || "User";
    }

    if (userAvatar) {
        const name = session.name || session.email || "U";
        userAvatar.textContent = name.trim().charAt(0).toUpperCase();
    }

    clearAuthMessage();
    void loadWorkspaceData();
}

function showLoginScreen() {
    if (appShell) appShell.hidden = true;
    if (authScreen) authScreen.hidden = false;

    setAuthMode("login");
}

function setAuthMode(mode) {
    authMode = mode;
    clearAuthMessage();

    const isSignup = mode === "signup";

    if (authTitle) {
        authTitle.textContent = isSignup
            ? "Create your account"
            : "Welcome back";
    }

    if (authSubtitle) {
        authSubtitle.textContent = isSignup
            ? "Create an account to start checking suspicious messages."
            : "Sign in to continue to CatchPhish.";
    }

    if (nameField) nameField.hidden = !isSignup;
    if (confirmField) confirmField.hidden = !isSignup;

    if (authName) authName.required = isSignup;
    if (authConfirm) authConfirm.required = isSignup;

    if (loginTab) {
        loginTab.classList.toggle("active", !isSignup);
        loginTab.setAttribute("aria-selected", String(!isSignup));
    }

    if (signupTab) {
        signupTab.classList.toggle("active", isSignup);
        signupTab.setAttribute("aria-selected", String(isSignup));
    }

    if (authSubmitLabel) {
        authSubmitLabel.textContent = isSignup
            ? "Create account"
            : "Sign in";
    }

    if (switchPrompt) {
        switchPrompt.textContent = isSignup
            ? "Already have an account?"
            : "Don't have an account?";
    }

    if (switchMode) {
        switchMode.textContent = isSignup
            ? "Sign in"
            : "Create account";
    }

    if (forgotPassword) {
        forgotPassword.hidden = isSignup;
    }

    if (authPassword) {
        authPassword.autocomplete = isSignup
            ? "new-password"
            : "current-password";
    }
}


/* =========================================================
   LOGIN / SIGNUP EVENTS
   ========================================================= */

if (loginTab) {
    loginTab.addEventListener("click", () => {
        setAuthMode("login");
    });
}

if (signupTab) {
    signupTab.addEventListener("click", () => {
        setAuthMode("signup");
    });
}

if (switchMode) {
    switchMode.addEventListener("click", () => {
        setAuthMode(authMode === "login" ? "signup" : "login");
    });
}

if (togglePassword && authPassword) {
    togglePassword.addEventListener("click", () => {
        const showPassword = authPassword.type === "password";

        authPassword.type = showPassword ? "text" : "password";

        togglePassword.setAttribute(
            "aria-label",
            showPassword ? "Hide password" : "Show password"
        );

        togglePassword.textContent = showPassword ? "Hide" : "Show";
    });
}

async function requestAuth(path, payload = null) {
    const response = await fetch(`${AUTH_API_URL}/${path}`, {
        method: "POST",
        credentials: "include",
        headers: {
            "Content-Type": "application/json",
            Accept: "application/json"
        },
        body: payload ? JSON.stringify(payload) : undefined
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
        throw new Error(typeof data.detail === "string" ? data.detail : "Authentication request failed.");
    }
    return data;
}

if (authForm) {
    authForm.addEventListener("submit", async (event) => {
        event.preventDefault();

        clearAuthMessage();

        const submitButton = document.getElementById("auth-submit");

        const email = authEmail.value.trim().toLowerCase();
        const password = authPassword.value;

        if (!email || !password) {
            showAuthMessage("Enter your email and password.");
            return;
        }

        if (authMode === "signup") {
            const name = authName.value.trim();
            const confirmPassword = authConfirm.value;

            if (!name) {
                showAuthMessage("Enter your name.");
                authName.focus();
                return;
            }

            if (password.length < 8) {
                showAuthMessage(
                    "Your password must contain at least 8 characters."
                );

                authPassword.focus();
                return;
            }

            if (password !== confirmPassword) {
                showAuthMessage("Passwords do not match.");
                authConfirm.focus();
                return;
            }

            if (submitButton) submitButton.disabled = true;
            try {
                const data = await requestAuth("signup", { name, email, password });
                showDashboard(data.user);
            } catch (error) {
                showAuthMessage(error.message || "Could not create your account.");
            } finally {
                if (submitButton) submitButton.disabled = false;
            }

            return;
        }

        if (submitButton) submitButton.disabled = true;
        try {
            const data = await requestAuth("login", { email, password });
            showDashboard(data.user);
        } catch (error) {
            showAuthMessage(error.message || "Could not sign in.");
        } finally {
            if (submitButton) submitButton.disabled = false;
        }
    });
}

if (forgotPassword) {
    forgotPassword.addEventListener("click", async (event) => {
        event.preventDefault();
        const email = authEmail?.value.trim().toLowerCase();
        if (!email) {
            showAuthMessage("Enter your email first, then choose Forgot password.", "info");
            authEmail?.focus();
            return;
        }
        forgotPassword.disabled = true;
        try {
            const data = await requestAuth("request-password-reset", { email });
            showAuthMessage(data.message || "If the account exists, reset instructions have been sent.", "info");
            if (data.reset_url && !data.reset_url.startsWith("http")) {
                console.info("Development reset token:", data.reset_url);
            }
        } catch (error) {
            showAuthMessage(error.message || "Could not request a password reset.");
        } finally {
            forgotPassword.disabled = false;
        }
    });
}

async function completePasswordResetFromLink() {
    const token = new URLSearchParams(window.location.search).get("reset_token");
    if (!token) return false;
    showLoginScreen();
    const newPassword = window.prompt("Enter your new CatchPhish password (minimum 8 characters):");
    if (!newPassword) return true;
    try {
        const data = await requestAuth("reset-password", { token, new_password: newPassword });
        showAuthMessage(data.message || "Password reset successfully.", "success");
        window.history.replaceState({}, document.title, window.location.pathname);
    } catch (error) {
        showAuthMessage(error.message || "This password reset link is invalid or expired.");
    }
    return true;
}


/* =========================================================
   LOGOUT
   ========================================================= */

if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
        try {
            await fetch(`${AUTH_API_URL}/logout`, {
                method: "POST",
                credentials: "include",
                headers: { Accept: "application/json" }
            });
        } catch {
            // Clear the UI locally even if the network is unavailable.
        }
        if (input) {
            input.value = "";
        }

        updateCharacterCount();
        clearError();
        resetResults();
        setMobileNavOpen(false);
        showLoginScreen();
    });
}


/* =========================================================
   GENERAL HELPERS
   ========================================================= */

function firstDefined(object, keys, fallback = undefined) {
    if (!object || typeof object !== "object") {
        return fallback;
    }

    for (const key of keys) {
        if (
            Object.prototype.hasOwnProperty.call(object, key) &&
            object[key] !== null &&
            object[key] !== undefined
        ) {
            return object[key];
        }
    }

    return fallback;
}

function toText(value, fallback = "") {
    if (typeof value === "string") {
        return value;
    }

    if (typeof value === "number" || typeof value === "boolean") {
        return String(value);
    }

    return fallback;
}

function normalizeScore(value) {
    if (typeof value === "string") {
        value = Number(value.replace("%", "").trim());
    }

    if (typeof value !== "number" || !Number.isFinite(value)) {
        return 0;
    }

    return Math.max(0, Math.min(100, Math.round(value)));
}

function normalizeSeverity(value) {
    const severity = toText(value, "info").toLowerCase();

    if (severity.includes("critical")) return "high";
    if (severity.includes("high") || severity.includes("danger")) return "high";
    if (severity.includes("medium") || severity.includes("moderate")) return "medium";
    if (severity.includes("low")) return "low";

    return "info";
}


/* =========================================================
   RISK CLASSIFICATION
   ========================================================= */

function normalizeRisk(score, suppliedLevel) {
    const level = toText(suppliedLevel, "").toLowerCase();

    if (level.includes("critical") || level.includes("malicious")) {
        return {
            key: "critical",
            label: "CRITICAL",
            title: "High-confidence threat",
            status: "DANGEROUS",
            statusClass: "danger",
            description:
                "The analysis indicates a potentially serious threat. Avoid interacting with the content until it has been independently verified."
        };
    }

    if (
        level.includes("phishing") ||
        level.includes("danger") ||
        level.includes("high") ||
        level.includes("unsafe")
    ) {
        return {
            key: "high",
            label: "HIGH RISK",
            title: "Potential threat detected",
            status: "DANGEROUS",
            statusClass: "danger",
            description:
                "Suspicious signals were reported. Do not open links or provide credentials until the content has been verified."
        };
    }

    if (
        level.includes("medium") ||
        level.includes("moderate") ||
        level.includes("suspicious")
    ) {
        return {
            key: "medium",
            label: "MODERATE",
            title: "Suspicious signals detected",
            status: "SUSPICIOUS",
            statusClass: "warning",
            description:
                "The analysis identified signals that warrant further inspection. Treat the content cautiously."
        };
    }

    if (
        level.includes("low") ||
        level.includes("safe") ||
        level.includes("benign") ||
        level.includes("clean")
    ) {
        return {
            key: "low",
            label: "LOW RISK",
            title: "No major threat reported",
            status: "LOW RISK",
            statusClass: "safe",
            description:
                "The analysis reported a low risk level. This does not guarantee that the content is safe."
        };
    }

    if (score >= 75) {
        return {
            key: "critical",
            label: "CRITICAL",
            title: "High-risk content",
            status: "DANGEROUS",
            statusClass: "danger",
            description:
                "The reported score is critically high. Avoid interacting with this content."
        };
    }

    if (score >= 45) {
        return {
            key: "high",
            label: "HIGH RISK",
            title: "Potential threat detected",
            status: "DANGEROUS",
            statusClass: "danger",
            description:
                "The reported score is high. Verify the source before interacting with this content."
        };
    }

    if (score >= 20) {
        return {
            key: "medium",
            label: "MODERATE",
            title: "Review recommended",
            status: "SUSPICIOUS",
            statusClass: "warning",
            description:
                "The reported score suggests caution. Inspect the findings before trusting this content."
        };
    }

    return {
        key: "low",
        label: "LOW RISK",
        title: "Low-risk assessment",
        status: "LOW RISK",
        statusClass: "safe",
        description:
            "The reported score is low. Automated analysis cannot guarantee that content is safe."
    };
}


/* =========================================================
   INPUT AND ERROR HANDLING
   ========================================================= */

function updateCharacterCount() {
    if (!input || !charCount) return;

    const length = input.value.length;

    charCount.textContent =
        `${length.toLocaleString()} / ${MAX_LENGTH.toLocaleString()}`;

    charCount.classList.toggle(
        "near-limit",
        length >= MAX_LENGTH * 0.8
    );

    charCount.classList.toggle(
        "at-limit",
        length >= MAX_LENGTH
    );
}

function showError(message) {
    if (!errorMessage) return;

    errorMessage.textContent = message;
    errorMessage.hidden = false;
}

function clearError() {
    if (!errorMessage) return;

    errorMessage.textContent = "";
    errorMessage.hidden = true;
}

function setLoading(loading) {
    isAnalyzing = loading;

    if (analyzeBtn) {
        analyzeBtn.disabled = loading;
        analyzeBtn.setAttribute("aria-busy", String(loading));
    }

    if (clearBtn) {
        clearBtn.disabled = loading;
    }

    const label = analyzeBtn?.querySelector(".button-label");
    const arrow = analyzeBtn?.querySelector(".button-arrow");

    if (label) {
        label.textContent = loading ? "Analyzing..." : "Analyze threat";
    }

    if (arrow) {
        arrow.hidden = loading;
    }

    if (input) {
        input.setAttribute("aria-busy", String(loading));
    }
}

function resetResults() {
    if (resultsPlaceholder) {
        resultsPlaceholder.hidden = false;
    }

    if (resultsContent) {
        resultsContent.hidden = true;
    }
}


/* =========================================================
   NORMALIZE API RESPONSE
   ========================================================= */

function normalizeResponse(data) {
    if (!data || typeof data !== "object" || Array.isArray(data)) {
        throw new Error("The API returned an invalid response.");
    }

    const nested =
        data.result && typeof data.result === "object"
            ? data.result
            : data;

    const score = normalizeScore(
        firstDefined(
            nested,
            [
                "risk_score",
                "threat_score",
                "score",
                "probability",
                "confidence"
            ],
            0
        )
    );

    const suppliedLevel = firstDefined(
        nested,
        [
            "risk_level",
            "threat_level",
            "risk",
            "severity",
            "verdict",
            "classification",
            "label"
        ],
        ""
    );

    const risk = normalizeRisk(score, suppliedLevel);

    let rawIndicators = firstDefined(
        nested,
        [
            "indicators",
            "findings",
            "detections",
            "threats",
            "reasons"
        ],
        []
    );

    if (!Array.isArray(rawIndicators)) {
        rawIndicators = rawIndicators ? [rawIndicators] : [];
    }

    const indicators = rawIndicators
        .map((item) => {
            if (typeof item === "string") {
                return {
                    title: item,
                    description: "Reported by the analysis API.",
                    severity: "info"
                };
            }

            if (!item || typeof item !== "object") {
                return null;
            }

            return {
                title: toText(
                    firstDefined(item, [
                        "title",
                        "name",
                        "indicator",
                        "type",
                        "rule",
                        "message"
                    ]),
                    "Unnamed indicator"
                ),

                description: toText(
                    firstDefined(item, [
                        "description",
                        "details",
                        "explanation",
                        "message",
                        "evidence"
                    ]),
                    "No additional details provided."
                ),

                severity: normalizeSeverity(
                    firstDefined(
                        item,
                        ["severity", "risk_level", "level"],
                        "info"
                    )
                )
            };
        })
        .filter(Boolean);

    const suppliedTitle = firstDefined(
        nested,
        ["title", "summary_title"]
    );

    const suppliedDescription = firstDefined(
        nested,
        ["description", "summary", "explanation", "message"]
    );

    const suppliedImpact = firstDefined(
        nested,
        ["impact", "impact_description", "potential_impact"]
    );

    const rawTags = firstDefined(
        nested,
        [
            "impact_tags",
            "categories",
            "attack_types",
            "affected_assets"
        ],
        []
    );

    let tags = [];

    if (Array.isArray(rawTags)) {
        tags = rawTags
            .map((tag) => {
                if (typeof tag === "string") {
                    return tag;
                }

                if (tag && typeof tag === "object") {
                    return toText(
                        firstDefined(tag, ["name", "label", "type"]),
                        ""
                    );
                }

                return "";
            })
            .filter(Boolean);
    }

    return {
        score,
        risk,
        indicators,
        urlscanScans: Array.isArray(nested.urlscan_scans)
            ? nested.urlscan_scans
            : [],

        title: toText(suppliedTitle, risk.title),

        description: toText(
            suppliedDescription,
            risk.description
        ),

        impact: toText(
            suppliedImpact,
            indicators.length
                ? "Review the detected indicators to understand the possible consequences."
                : "No specific impact details were supplied by the analysis API."
        ),

        tags,

        category: toText(firstDefined(nested, ["threat_category", "category"]), "General review"),
        confidence: normalizeScore(firstDefined(nested, ["confidence"], 0)),

        rawLevel: toText(suppliedLevel, risk.label),

        // Optional explanation fields supplied by the backend
        simpleExplanation: toText(
            firstDefined(nested, [
                "simple_explanation",
                "plain_language_explanation"
            ]),
            ""
        ),

        simpleImpact: toText(
            firstDefined(nested, [
                "simple_impact",
                "plain_language_impact"
            ]),
            ""
        ),

        simpleAdvice: toText(
            firstDefined(nested, [
                "simple_advice",
                "recommended_action"
            ]),
            ""
        )
    };
}

async function loadWorkspaceData() {
    const requestOptions = {
        cache: "no-store",
        credentials: "include",
        headers: { Accept: "application/json" }
    };
    const [statsResult, historyResult] = await Promise.allSettled([
        fetch(`${API_BASE_URL}/api/history/stats`, requestOptions),
        fetch(`${API_BASE_URL}/api/history?limit=8`, requestOptions)
    ]);

    let statsOk = false;
    let historyOk = false;

    if (statsResult.status === "fulfilled" && statsResult.value.ok) {
        const stats = await statsResult.value.json().catch(() => null);
        if (stats) {
            if (metricTotal) metricTotal.innerHTML = `${stats.total || 0}<span class="metric-unit"> analyses</span>`;
            if (metricDangerous) metricDangerous.innerHTML = `${stats.dangerous || 0}<span class="metric-unit"> high risk</span>`;
            if (metricSuspicious) metricSuspicious.innerHTML = `${stats.suspicious || 0}<span class="metric-unit"> suspicious</span>`;
            statsOk = true;
        }
    }

    if (historyResult.status === "fulfilled" && historyResult.value.ok) {
        const history = await historyResult.value.json().catch(() => null);
        if (history) {
            renderHistory(history.items || []);
            historyOk = true;
        }
    }

    if (!statsOk || !historyOk) {
        console.warn("Workspace data could not be fully refreshed", {
            statsStatus: statsResult.status === "fulfilled" ? statsResult.value.status : "network-error",
            historyStatus: historyResult.status === "fulfilled" ? historyResult.value.status : "network-error"
        });
    }

    return { statsOk, historyOk };
}

function incrementMetric(metric, unit) {
    if (!metric) return;
    const current = Number.parseInt(metric.textContent, 10);
    if (Number.isNaN(current)) return;
    metric.innerHTML = `${current + 1}<span class="metric-unit"> ${unit}</span>`;
}

function prependLocalHistoryItem(result, content) {
    if (!historyList) return;

    const row = document.createElement("div");
    row.className = "history-row history-row-current";
    const summary = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = result.category || "Analysis";
    const preview = document.createElement("p");
    preview.textContent = content.slice(0, 240) || "Image analysis";
    summary.append(title, preview);
    const status = document.createElement("span");
    status.className = `history-risk risk-${String(result.risk.key || "low").toLowerCase()}`;
    status.textContent = `${result.score}/100 · ${result.risk.label}`;
    row.append(summary, status);
    historyList.querySelector(".empty-indicators")?.remove();
    historyList.prepend(row);
}

function renderHistory(items) {
    if (!historyList) return;
    historyList.replaceChildren();
    if (!items.length) {
        const empty = document.createElement("div");
        empty.className = "empty-indicators";
        empty.textContent = "No saved analyses yet.";
        historyList.appendChild(empty);
        return;
    }
    items.forEach((item) => {
        const row = document.createElement("div");
        row.className = "history-row";
        const summary = document.createElement("div");
        const title = document.createElement("strong");
        title.textContent = item.threat_category || item.input_type || "Analysis";
        const preview = document.createElement("p");
        preview.textContent = item.content_preview || "Stored analysis report";
        summary.append(title, preview);
        const status = document.createElement("span");
        status.className = `history-risk risk-${String(item.risk_level || "low").toLowerCase()}`;
        status.textContent = `${item.risk_score}/100 · ${item.risk_level}`;
        const deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.className = "history-delete";
        deleteButton.dataset.historyId = String(item.id);
        deleteButton.setAttribute("aria-label", "Delete this analysis");
        deleteButton.textContent = "Delete";
        row.append(summary, status, deleteButton);
        historyList.appendChild(row);
    });
}

if (refreshHistory) refreshHistory.addEventListener("click", loadWorkspaceData);

if (historyList) {
    historyList.addEventListener("click", async (event) => {
        const deleteButton = event.target.closest(".history-delete");
        if (!deleteButton || deleteButton.disabled) return;

        const historyId = deleteButton.dataset.historyId;
        if (!historyId || !window.confirm("Delete this analysis from your history?")) return;

        deleteButton.disabled = true;
        deleteButton.textContent = "Deleting…";
        try {
            const response = await fetch(`${API_BASE_URL}/api/history/${encodeURIComponent(historyId)}`, {
                method: "DELETE",
                credentials: "include",
                headers: { Accept: "application/json" }
            });
            if (!response.ok) throw new Error("The analysis could not be deleted.");
            await loadWorkspaceData();
        } catch (error) {
            deleteButton.disabled = false;
            deleteButton.textContent = "Delete";
            showError(error.message || "The analysis could not be deleted.");
        }
    });
}


/* =========================================================
   RENDER INDICATORS
   ========================================================= */

function renderIndicators(indicators) {
    if (!indicatorsList) return;

    indicatorsList.replaceChildren();

    if (!indicators.length) {
        const empty = document.createElement("div");

        empty.className = "empty-indicators";
        empty.textContent = "No indicators were reported by the API.";

        indicatorsList.appendChild(empty);
        return;
    }

    indicators.forEach((indicator, index) => {
        const item = document.createElement("div");
        item.className = "indicator-item";

        const marker = document.createElement("span");

        // Matches the stylesheet's indicator icon.
        marker.className = "indicator-icon";

        if (indicator.severity === "high") {
            marker.classList.add("danger");
        } else if (indicator.severity === "low") {
            marker.classList.add("safe");
        }

        marker.textContent = String(index + 1).padStart(2, "0");

        const content = document.createElement("div");
        content.className = "indicator-item-content";

        const title = document.createElement("strong");
        title.className = "indicator-item-title";
        title.textContent = indicator.title;

        const description = document.createElement("p");
        description.className = "indicator-item-description";
        description.textContent = indicator.description;

        const severity = document.createElement("span");

        severity.className =
            `indicator-severity ${indicator.severity}`;

        severity.textContent = indicator.severity.toUpperCase();

        content.append(title, description);
        item.append(marker, content, severity);

        indicatorsList.appendChild(item);
    });
}


/* =========================================================
   RENDER IMPACT TAGS
   ========================================================= */

function renderImpactTags(tags) {
    if (!impactTags) return;

    impactTags.replaceChildren();

    if (!tags.length) {
        const tag = document.createElement("span");

        tag.className = "impact-tag";
        tag.textContent = "No categories provided";

        impactTags.appendChild(tag);
        return;
    }

    tags.forEach((value) => {
        const tag = document.createElement("span");

        tag.className = "impact-tag";
        tag.textContent = value;

        impactTags.appendChild(tag);
    });
}


/* =========================================================
   PLAIN-LANGUAGE EXPLANATION
   ========================================================= */

function generateSimpleExplanation(result) {
    const text = [
        result.title,
        result.description,
        result.impact,
        ...result.indicators.map(item =>
            `${item.title} ${item.description}`
        ),
        ...result.tags
    ].join(" ").toLowerCase();

    const has = (...keywords) =>
        keywords.some(keyword => text.includes(keyword));

    if (has("otp", "one-time password", "verification code")) {
        return {
            explanation:
                "This content involves a verification code or OTP. Someone may be trying to trick you into sharing it.",

            impact:
                "Sharing an OTP can allow another person to approve a login, transaction, or account change.",

            advice:
                "Never share your OTP with anyone. Only enter it yourself when you initiated the action through an official app or website."
        };
    }

    if (has("credential", "password", "login", "account", "sign in")) {
        return {
            explanation:
                "This content may be trying to get you to enter account details, such as your username or password.",

            impact:
                "If your details reach a scammer, they could access your account or misuse your personal information.",

            advice:
                "Do not enter your password through the provided link. Open the official website or app yourself and check your account there."
        };
    }

    if (has("payment", "bank", "upi", "transaction", "refund", "prize", "lottery")) {
        return {
            explanation:
                "This content may be trying to influence you to send money, make a payment, or share financial information.",

            impact:
                "You could lose money or expose your banking or payment details.",

            advice:
                "Do not transfer money or scan an unexpected payment QR code. Verify the request through the bank or organisation's official contact details."
        };
    }

    if (has("malicious url", "suspicious url", "shortened url", "deceptive url", "url")) {
        return {
            explanation:
                "The analysis identified a potentially suspicious web link. It may lead to a fake or unsafe website.",

            impact:
                "The website could attempt to collect your login details or personal information.",

            advice:
                "Avoid opening the link. Visit the organisation's official website by typing its address yourself."
        };
    }

    if (has("urgency", "urgent", "threat", "suspended", "account blocked", "limited time")) {
        return {
            explanation:
                "This content may be using pressure or urgency to make you act without checking whether the request is genuine.",

            impact:
                "You may make a rushed decision, share private information, or follow a harmful link.",

            advice:
                "Take your time. Verify the message with the organisation through its official website or contact number."
        };
    }

    if (result.risk.key === "low") {
        return {
            explanation:
                "The analysis did not report major suspicious signals in this content.",

            impact:
                "No specific threat was identified, but automated checks cannot guarantee that a message is genuine.",

            advice:
                "Check the sender and website address. Do not share sensitive information unless you have verified the source."
        };
    }

    return {
        explanation:
            "The analysis found suspicious signals in this content. These may indicate an attempt to mislead you or obtain sensitive information.",

        impact:
            "Interacting with the content could expose personal information, account details, or money, depending on the actual intent.",

        advice:
            "Do not click links, download attachments, make payments, or share personal information until you independently verify the source."
    };
}

function renderSimpleExplanation(result) {
    if (!simpleExplanation || !simpleImpact || !simpleAdvice) {
        return;
    }

    const generated = generateSimpleExplanation(result);

    simpleExplanation.textContent =
        result.simpleExplanation || generated.explanation;

    simpleImpact.textContent =
        result.simpleImpact || generated.impact;

    simpleAdvice.textContent =
        result.simpleAdvice || generated.advice;
}


/* =========================================================
   RENDER RESULTS
   ========================================================= */

function renderResults(result) {
    if (resultsPlaceholder) {
        resultsPlaceholder.hidden = true;
    }

    if (resultsContent) {
        resultsContent.hidden = false;
    }

    // Risk score
    if (riskScore) {
        riskScore.textContent = String(result.score);
    }

    // Risk badge
    if (riskLabel) {
        riskLabel.textContent = result.risk.label;
        riskLabel.className = `risk-badge risk-${result.risk.key}`;
    }

    // Score bar
    if (scoreBar) {
        scoreBar.style.width = `${result.score}%`;

        scoreBar.className = `score-bar risk-${result.risk.key}`;
    }

    // Accessible score
    if (scoreTrack) {
        scoreTrack.setAttribute(
            "aria-valuenow",
            String(result.score)
        );

        scoreTrack.setAttribute(
            "aria-valuetext",
            `${result.score} out of 100`
        );
    }

    // Verdict
    if (resultStatus) {
        resultStatus.textContent = result.risk.status;

        resultStatus.className =
            `verdict-status ${result.risk.statusClass}`;
    }

    if (resultTitle) {
        resultTitle.textContent = result.title;
    }

    if (resultDescription) {
        resultDescription.textContent = result.description;
    }

    if (resultCategory) resultCategory.textContent = result.category;
    if (resultConfidence) resultConfidence.textContent = result.confidence ? `${result.confidence}%` : "Not available";

    // Impact
    if (impactDescription) {
        impactDescription.textContent = result.impact;
    }

    if (impactSummary) {
        impactSummary.textContent = result.impact;
    }

    if (impactLevel) {
        impactLevel.textContent = result.risk.label;
    }

    // Indicator count
    if (indicatorCount) {
        indicatorCount.textContent = String(
            result.indicators.length
        );
    }

    if (indicatorSummary) {
        indicatorSummary.textContent =
            `${result.indicators.length} finding${result.indicators.length === 1 ? "" : "s"}`;
    }

    renderIndicators(result.indicators);
    const urlscanTags = result.urlscanScans.length
        ? result.urlscanScans.map((scan) =>
            scan.status === "submitted"
                ? "URLScan submitted (private)"
                : `URLScan: ${scan.status}`
        )
        : [];
    renderImpactTags([...result.tags, ...urlscanTags]);

    // Plain-language explanation
    renderSimpleExplanation(result);

    // Timestamp
    if (reportTimestamp) {
        reportTimestamp.textContent = new Date().toLocaleString();
    }

    // Scroll to results
    const resultsSection = document.getElementById("results");

    if (resultsSection) {
        const reducedMotion = window.matchMedia(
            "(prefers-reduced-motion: reduce)"
        ).matches;

        resultsSection.scrollIntoView({
            behavior: reducedMotion ? "auto" : "smooth",
            block: "start"
        });
    }
}


/* =========================================================
   BACKEND API REQUEST
   ========================================================= */

async function analyzeContent(content, imageFile = null) {
    const controller = new AbortController();

    const timeoutId = setTimeout(
        () => controller.abort(),
        REQUEST_TIMEOUT
    );

    try {
        const options = imageFile
            ? {
                method: "POST",
                body: (() => { const data = new FormData(); data.append("file", imageFile); return data; })(),
                credentials: "include",
                signal: controller.signal
            }
            : {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    Accept: "application/json"
                },
                body: JSON.stringify({ content, scan_type: scanType?.value || "auto" }),
                credentials: "include",
                signal: controller.signal
            };

        const response = await fetch(imageFile ? IMAGE_API_URL : API_URL, {
            ...options
        });

        const responseText = await response.text();

        let data = {};

        if (responseText) {
            try {
                data = JSON.parse(responseText);
            } catch {
                throw new Error(
                    `The API returned a non-JSON response (HTTP ${response.status}).`
                );
            }
        }

        if (!response.ok) {
            const detail = firstDefined(
                data,
                ["detail", "message", "error"]
            );

            const message =
                typeof detail === "string"
                    ? detail
                    : `Request failed with HTTP ${response.status}.`;

            throw new Error(message);
        }

        return normalizeResponse(data);

    } catch (error) {
        if (error.name === "AbortError") {
            throw new Error(
                "The request timed out. Check whether the backend is running."
            );
        }

        if (error instanceof TypeError) {
            throw new Error(
                "Cannot connect to the CatchPhish API. Check your connection and backend CORS configuration."
            );
        }

        throw error;

    } finally {
        clearTimeout(timeoutId);
    }
}

async function pollUrlScan(result) {
    const pending = result.urlscanScans.filter(
        (scan) => scan.status === "submitted" && scan.uuid
    );
    if (!pending.length) return;

    // urlscan.io asks clients to wait at least 30 seconds before the first
    // result request. This runs after the initial report is already visible.
    await new Promise((resolve) => setTimeout(resolve, 35000));

    for (const scan of pending) {
        try {
            const response = await fetch(
                `${API_BASE_URL}/api/urlscan/${encodeURIComponent(scan.uuid)}`,
                { credentials: "include", headers: { Accept: "application/json" } }
            );
            const data = await response.json().catch(() => ({}));
            scan.status = data.status || "error";
            scan.malicious = data.malicious;

            if (data.status === "ready" && data.malicious) {
                result.indicators.unshift({
                    title: "URLScan malicious verdict",
                    description: "urlscan.io reported malicious behavior or a malicious verdict for this destination.",
                    severity: "critical"
                });
                result.score = Math.max(result.score, 75);
                result.risk = normalizeRisk(result.score, "CRITICAL");
                result.title = "External threat intelligence flagged this URL";
                result.description = "The destination received a malicious verdict from urlscan.io. Do not open it or submit information.";
            }
        } catch {
            scan.status = "error";
        }
    }

    renderResults(result);
}


/* =========================================================
   ANALYZER FORM EVENTS
   ========================================================= */

if (input) {
    input.addEventListener("input", () => {
        updateCharacterCount();
        clearError();
    });
}

if (imageInput) {
    imageInput.addEventListener("change", () => {
        const file = imageInput.files?.[0];
        selectedImageFile = file || null;
        if (imageName) imageName.textContent = file ? `${file.name} selected` : "No image selected";
        clearError();
    });
}

if (form) {
    form.addEventListener("submit", async (event) => {
        event.preventDefault();

        if (isAnalyzing) return;

        const content = input.value.trim();
        const imageFile = selectedImageFile || imageInput?.files?.[0] || null;

        clearError();

        if (!content && !imageFile) {
            showError(
                "Enter a URL, email, SMS, or message before starting the analysis."
            );

            input.focus();
            return;
        }

        if (content.length > MAX_LENGTH) {
            showError(
                `Input exceeds the ${MAX_LENGTH.toLocaleString()} character limit.`
            );

            return;
        }

        setLoading(true);

        try {
            const result = await analyzeContent(content, imageFile);
            renderResults(result);
            // Keep workspace totals and recent history in sync immediately after
            // a successful analysis, not only after a page reload or manual refresh.
            const workspaceState = await loadWorkspaceData();
            if (!workspaceState.statsOk) {
                incrementMetric(metricTotal, "analyses");
                if (["high", "critical"].includes(result.risk.key)) incrementMetric(metricDangerous, "high risk");
                if (result.risk.key === "medium") incrementMetric(metricSuspicious, "suspicious");
            }
            if (!workspaceState.historyOk) prependLocalHistoryItem(result, content);
            void pollUrlScan(result);

        } catch (error) {
            showError(
                error.message || "Analysis failed. Please try again."
            );

        } finally {
            setLoading(false);
        }
    });
}

if (clearBtn) {
    clearBtn.addEventListener("click", () => {
        if (isAnalyzing) return;

        if (input) {
            input.value = "";
        }

        if (imageInput) imageInput.value = "";
        selectedImageFile = null;
        if (imageName) imageName.textContent = "No image selected";

        updateCharacterCount();
        clearError();

        if (input) {
            input.focus();
        }
    });
}


/* =========================================================
   MOBILE NAVIGATION
   ========================================================= */

function setMobileNavOpen(isOpen) {
    document.body.classList.toggle(
        "mobile-nav-open",
        isOpen
    );

    if (mobileMenuToggle) {
        mobileMenuToggle.setAttribute(
            "aria-expanded",
            String(isOpen)
        );

        mobileMenuToggle.setAttribute(
            "aria-label",
            isOpen ? "Close navigation menu" : "Open navigation menu"
        );

        const label = mobileMenuToggle.querySelector(".menu-label");

        if (label) {
            label.textContent = isOpen ? "Close menu" : "Menu";
        }
    }
}

if (mobileMenuToggle) {
    mobileMenuToggle.addEventListener("click", () => {
        const isOpen = document.body.classList.contains(
            "mobile-nav-open"
        );

        setMobileNavOpen(!isOpen);
    });
}

if (appSidebar) {
    appSidebar.addEventListener("click", (event) => {
        const navItem = event.target.closest(
            ".nav-item, a, button:not(#mobile-menu-toggle)"
        );

        if (
            navItem &&
            window.matchMedia("(max-width: 700px)").matches
        ) {
            setMobileNavOpen(false);
        }
    });
}

// Close the mobile menu when clicking outside it.
document.addEventListener("click", (event) => {
    if (!document.body.classList.contains("mobile-nav-open")) {
        return;
    }

    if (appSidebar?.contains(event.target)) return;
    if (mobileMenuToggle?.contains(event.target)) return;

    setMobileNavOpen(false);
});

// Close the mobile menu with Escape.
document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
        setMobileNavOpen(false);
    }
});

// Reset mobile navigation on desktop width.
window.addEventListener("resize", () => {
    if (window.matchMedia("(min-width: 701px)").matches) {
        setMobileNavOpen(false);
    }
});


/* =========================================================
   INITIALIZATION
   ========================================================= */

async function initializeApp() {
    updateCharacterCount();
    clearError();

    setAuthMode("login");

    if (await completePasswordResetFromLink()) {
        return;
    }

    try {
        const response = await fetch(`${AUTH_API_URL}/me`, {
            credentials: "include",
            headers: { Accept: "application/json" }
        });
        const data = await response.json().catch(() => ({}));
        if (response.ok && data.user?.email) showDashboard(data.user);
        else showLoginScreen();
    } catch {
        showLoginScreen();
    }

    setMobileNavOpen(false);
}

initializeApp();
