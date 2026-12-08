const form = document.querySelector("#url-form");
const urlInput = document.querySelector("#site-url");
const checkButton = document.querySelector("#check-button");
const progress = document.querySelector("#progress");
const errorBox = document.querySelector("#error");
const results = document.querySelector("#results");
const headerInput = document.querySelector("#header-input");
const manualButton = document.querySelector("#manual-button");

const checks = [
  {
    name: "Strict-Transport-Security",
    label: "HSTS",
    explanation: "Tells browsers to prefer HTTPS for future visits."
  },
  {
    name: "Content-Security-Policy",
    label: "Content Security Policy",
    explanation: "Can reduce the impact of injected content when configured carefully."
  },
  {
    name: "X-Content-Type-Options",
    label: "MIME-sniffing protection",
    explanation: "The recommended value is nosniff."
  },
  {
    name: "Referrer-Policy",
    label: "Referrer policy",
    explanation: "Controls how much referrer information browsers share."
  },
  {
    name: "Permissions-Policy",
    label: "Permissions policy",
    explanation: "Can restrict access to selected browser features."
  }
];

function normalizedUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Enter a complete website address, including https://.");
  }
  if (url.protocol !== "https:") {
    throw new Error("Use an HTTPS address. This checker does not request non-HTTPS sites.");
  }
  if (!url.hostname || url.username || url.password) {
    throw new Error("Enter a public HTTPS website URL without embedded credentials.");
  }
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    throw new Error("Local and .local addresses are not checked.");
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
    throw new Error("Enter a public website hostname, not an IP address.");
  }
  url.hash = "";
  return url;
}

function safeText(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

function getHeaderExposure(headers, name) {
  const exposed = headers.get("access-control-expose-headers");
  if (exposed === null) return false;
  const names = exposed.split(",").map((item) => item.trim().toLowerCase());
  return names.includes("*") || names.includes(name.toLowerCase());
}

function assessHeaders(url, getHeader, isKnown, source) {
  const findings = [];
  const isHttps = url.protocol === "https:";
  const transportState = source === "manual"
    ? "unknown"
    : isHttps && source !== "connection-failed" ? "good" : "warn";
  findings.push({
    title: "HTTPS transport",
    detail: !isHttps
      ? "The address does not use HTTPS."
      : source === "manual"
        ? "The address uses HTTPS, but no connection or certificate check was performed."
        : source === "connection-failed"
          ? "The URL uses HTTPS, but the browser could not confirm a connection or certificate."
          : "The address uses HTTPS and the browser accepted the TLS certificate.",
    state: transportState
  });

  for (const check of checks) {
    if (!isKnown(check.name)) {
      findings.push({
        title: check.label,
        detail: "Not observable from this browser response. This does not mean the header is missing.",
        state: "unknown"
      });
      continue;
    }

    const value = getHeader(check.name);
    if (!value) {
      findings.push({
        title: check.label,
        detail: "Not present in the supplied or exposed response headers.",
        state: "warn"
      });
      continue;
    }

    const valid = check.name === "X-Content-Type-Options"
      ? value.trim().toLowerCase() === "nosniff"
      : check.name === "Strict-Transport-Security"
        ? Number(/(?:^|;)\s*max-age=(\d+)/i.exec(value)?.[1]) > 0
        : true;
    findings.push({
      title: check.label,
      detail: `${valid ? check.explanation : check.name === "X-Content-Type-Options" ? "The value is not the recommended nosniff setting." : "HSTS max-age is missing or set to zero."} Value: ${value}`,
      state: valid ? "good" : "warn"
    });
  }

  const xFrameKnown = isKnown("X-Frame-Options");
  const cspKnown = isKnown("Content-Security-Policy");
  if (!xFrameKnown || !cspKnown) {
    const xFrame = xFrameKnown ? getHeader("X-Frame-Options") || "" : "";
    const csp = cspKnown ? getHeader("Content-Security-Policy") || "" : "";
    const frameDirective = csp.split(";")
      .map((directive) => directive.trim())
      .find((directive) => /^frame-ancestors(?:\s|$)/i.test(directive));
    const hasFrameAncestors = Boolean(frameDirective && frameDirective.split(/\s+/).length > 1);
    const validXFrame = ["deny", "sameorigin"].includes(xFrame.trim().toLowerCase());
    const protectedFromFraming = validXFrame || hasFrameAncestors;
    findings.push({
      title: "Clickjacking protection",
      detail: protectedFromFraming
        ? "A framing restriction was detected in an observable header."
        : "One or more framing headers are not observable, so protection cannot be confirmed.",
      state: protectedFromFraming ? "good" : "unknown"
    });
  } else {
    const xFrame = (getHeader("X-Frame-Options") || "").trim().toLowerCase();
    const csp = getHeader("Content-Security-Policy") || "";
    const frameDirective = csp.split(";")
      .map((directive) => directive.trim())
      .find((directive) => /^frame-ancestors(?:\s|$)/i.test(directive));
    const hasFrameAncestors = Boolean(frameDirective && frameDirective.split(/\s+/).length > 1);
    const validXFrame = xFrame === "deny" || xFrame === "sameorigin";
    const protectedFromFraming = validXFrame || hasFrameAncestors;
    findings.push({
      title: "Clickjacking protection",
      detail: protectedFromFraming
        ? "A framing restriction was detected."
        : "No X-Frame-Options or CSP frame-ancestors restriction was found in the observable headers.",
      state: protectedFromFraming ? "good" : "warn"
    });
  }

  renderResults(url.href, findings, source);
}

function renderResults(url, findings, source) {
  const warningCount = findings.filter((item) => item.state === "warn").length;
  const unknownCount = findings.filter((item) => item.state === "unknown").length;
  const tag = unknownCount ? "Limited visibility" : warningCount ? "Review suggested" : "Signals observed";
  const tagClass = unknownCount ? "limited" : warningCount ? "attention" : "";

  results.innerHTML = `
    <div class="result-summary">
      <div>
        <h3>Basic configuration snapshot</h3>
        <p>${safeText(url)}<br>${source === "manual" ? "Based on headers you supplied." : "Based only on headers exposed to this browser."}</p>
      </div>
      <span class="result-tag ${tagClass}">${tag}</span>
    </div>
    <div class="findings">
      ${findings.map((item) => `
        <div class="finding">
          <span class="finding-icon ${item.state}" aria-hidden="true">${item.state === "good" ? "✓" : item.state === "warn" ? "!" : "?"}</span>
          <div class="finding-copy">
            <strong>${safeText(item.title)}</strong>
            <span>${safeText(item.detail)}</span>
          </div>
        </div>
      `).join("")}
    </div>
    <p class="form-hint">This result is not an overall security rating and does not test for software vulnerabilities.</p>
  `;
  results.hidden = false;
}

function showError(message) {
  errorBox.textContent = message;
  errorBox.hidden = false;
}

function clearMessages() {
  errorBox.hidden = true;
  errorBox.textContent = "";
  results.hidden = true;
  results.replaceChildren();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearMessages();

  let url;
  try {
    url = normalizedUrl(urlInput.value.trim());
  } catch (error) {
    showError(error.message);
    return;
  }

  checkButton.disabled = true;
  progress.hidden = false;
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(url.href, {
      method: "HEAD",
      mode: "cors",
      credentials: "omit",
      redirect: "manual",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      signal: controller.signal
    });
    const headers = response.headers;
    const getHeader = (name) => getHeaderExposure(headers, name) ? headers.get(name) : null;
    const isKnown = (name) => getHeaderExposure(headers, name);
    const exposed = checks.some((item) => isKnown(item.name))
      || isKnown("X-Frame-Options");
    const source = exposed ? "browser" : "browser-limited";
    assessHeaders(url, getHeader, isKnown, source);
    if (!exposed) {
      showError("The site did not expose its security headers to this page, or the browser blocked access. Use the manual review option below to assess headers you are authorized to inspect.");
    }
  } catch (error) {
    const message = error.name === "AbortError"
      ? "The request timed out. No vulnerability conclusion can be drawn."
      : "The browser could not read this site's response. Cross-origin restrictions commonly cause this; use manual review with headers you are authorized to inspect.";
    showError(message);
    assessHeaders(url, () => null, () => false, "connection-failed");
  } finally {
    window.clearTimeout(timeout);
    progress.hidden = true;
    checkButton.disabled = false;
  }
});

manualButton.addEventListener("click", () => {
  clearMessages();
  let url;
  try {
    url = normalizedUrl(urlInput.value.trim());
  } catch (error) {
    showError(error.message);
    return;
  }

  const parsedHeaders = new Map();
  for (const line of headerInput.value.split(/\r?\n/)) {
    const separator = line.indexOf(":");
    if (separator <= 0) continue;
    const name = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    if (name && value) parsedHeaders.set(name, value);
  }
  const getHeader = (name) => parsedHeaders.get(name.toLowerCase()) ?? null;
  const isKnown = (name) => parsedHeaders.has(name.toLowerCase());
  assessHeaders(url, getHeader, isKnown, "manual");
});
