# Site Signal

A static, browser-based educational checker for HTTPS and a small set of common web security headers.

## What it checks

- Whether the entered address uses HTTPS and whether the browser accepts the TLS connection.
- Observable or manually supplied values for HSTS, CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and framing protections.
- Whether a finding is unknown because the browser cannot observe that header.

The app makes at most one read-only HTTPS `HEAD` request for the supplied page, does not follow redirects, sends no credentials, and does not crawl, fuzz, exploit, or modify the target. Browser cross-origin rules mean most sites do not expose security headers to this page. In that case, the user can paste response headers they are authorized to inspect.

This is not a vulnerability scanner or an overall security rating. It cannot assess application logic, dependencies, authentication, server configuration beyond observed headers, or exploitable weaknesses. Use a qualified, authorized assessment for those.

## Run locally

Open `index.html` in a browser, or serve this folder using any local static HTTP server. No build step or dependencies are required.

## Deploy

The GitHub Actions workflow in `.github/workflows/pages.yml` publishes this static site to GitHub Pages when changes are pushed to `main`. Enable Pages with **GitHub Actions** as the build and deployment source in repository settings if not already enabled.
