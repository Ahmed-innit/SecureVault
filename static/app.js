/* SecureVault client-side enhancements (CSP-compliant, zero inline JS). */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Password visibility toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.type === "password";
      input.type = isPassword ? "text" : "password";
      btn.textContent = isPassword ? "Hide" : "Show";
      btn.setAttribute("aria-pressed", String(isPassword));
    });
  });

  // 2. Controlled PII Reveal with audit logging & automatic re-masking
  const activeTimers = new Map();

  function maskBack(row) {
    const valEl = row.querySelector("[data-pii-value]");
    const btn = row.querySelector("[data-reveal-url]");
    const timerEl = row.querySelector("[data-pii-timer]");
    const key = row.getAttribute("data-pii-field");

    if (activeTimers.has(key)) {
      clearInterval(activeTimers.get(key));
      activeTimers.delete(key);
    }
    if (valEl) {
      valEl.textContent = valEl.getAttribute("data-masked-value") || "••••••";
      valEl.classList.remove("revealed");
      valEl.setAttribute("data-state", "masked");
    }
    if (btn) {
      btn.textContent = "Reveal";
      btn.disabled = false;
    }
    if (timerEl) {
      timerEl.textContent = "";
    }
  }

  document.querySelectorAll(".pii-row").forEach((row) => {
    const btn = row.querySelector("[data-reveal-url]");
    const valEl = row.querySelector("[data-pii-value]");
    const timerEl = row.querySelector("[data-pii-timer]");
    if (!btn || !valEl) return;

    btn.addEventListener("click", async () => {
      // Clicking again while revealed hides immediately
      if (valEl.getAttribute("data-state") === "revealed") {
        maskBack(row);
        return;
      }

      const url = btn.getAttribute("data-reveal-url");
      const field = btn.getAttribute("data-field");
      const csrf = btn.getAttribute("data-csrf");
      const key = row.getAttribute("data-pii-field");

      btn.disabled = true;
      btn.textContent = "Checking...";

      try {
        const body = new URLSearchParams({ field, csrf_token: csrf });
        const resp = await fetch(url, {
          method: "POST",
          headers: {
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "X-CSRF-Token": csrf,
          },
          body,
          credentials: "same-origin",
        });

        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          valEl.textContent = data.error || "Access denied.";
          btn.textContent = "Reveal";
          btn.disabled = false;
          return;
        }

        valEl.textContent = data.value;
        valEl.setAttribute("data-masked-value", data.masked || valEl.getAttribute("data-masked-value"));
        valEl.classList.add("revealed");
        valEl.setAttribute("data-state", "revealed");
        btn.textContent = "Hide";
        btn.disabled = false;

        let remaining = Number(data.auto_hide_seconds || 30);
        if (timerEl) {
          timerEl.textContent = `Auto-hide ${remaining}s`;
        }
        const handle = setInterval(() => {
          remaining -= 1;
          if (remaining <= 0) {
            maskBack(row);
          } else if (timerEl) {
            timerEl.textContent = `Auto-hide ${remaining}s`;
          }
        }, 1000);
        activeTimers.set(key, handle);
      } catch (err) {
        valEl.textContent = "Request failed. Refresh page.";
        btn.textContent = "Reveal";
        btn.disabled = false;
      }
    });
  });

  // 3. Print-friendly / quick confirm for destructive unlock/decision forms
  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      const msg = form.getAttribute("data-confirm");
      if (msg && !window.confirm(msg)) {
        e.preventDefault();
      }
    });
  });
});
