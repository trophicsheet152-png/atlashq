# ATLAS HQ — Security Review Notes

Review date: 2026-12-01

## Scope

Reviewed the current repository storefront files, available repository commit list, and the application architecture represented by those files. The original repository was a static HTML/CSS/JavaScript site. It did not contain an API, database, payment integration, authentication system, package manifest, or Worker source.

## Implemented in this revision

- Added a Cloudflare Worker entry point and static-asset binding.
- Protected `/admin`, `/admin/index.html`, and all other admin asset paths except the public login page/script.
- Added owner-only password verification using PBKDF2-HMAC-SHA-256 (310,000 iterations) and constant-time byte comparison.
- Stored the password hash and HMAC session secret as required Cloudflare Worker secrets; no actual secret values are in this repository.
- Added signed 12-hour sessions with a `__Host-` Secure, HttpOnly, SameSite=Strict cookie.
- Added rate-limit bindings for sign-in and admin API requests.
- Added same-origin enforcement for POST endpoints, with no permissive CORS headers or OPTIONS support.
- Added a bounded login request body, strict JSON content-type handling, generic errors, and safe DOM text rendering.
- Added CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, and no-store/noindex on private routes.
- Restricted the static-asset upload directory to `public/`, excluding Worker source, scripts, repo metadata, environment files, and project configuration by design.
- The storefront has no public forms, customer APIs, checkout, payment integration, or database. There is therefore no customer password table or database to hash. Do not add a database until a feature needs one.
- Removed the placeholder bag/cart UI and its inert counter. No third-party runtime JavaScript or CSS dependencies are used.

## Items that still require owner action

- Deploy the Worker code first. Then set `ADMIN_PASSWORD_HASH` and `SESSION_SECRET` as runtime Secrets in Settings > Variables and Secrets, or use `wrangler secret put`. The Worker intentionally fails closed while those secrets are missing.
- Confirm the rate-limit namespace IDs are unused in the Cloudflare account.
- Deploy the Worker configuration; updating GitHub files alone does not update the live Worker.
- Review Cloudflare dashboard variables/secrets, routes, and access settings directly. This repository review cannot read Cloudflare account settings or existing secret values.
- Enable GitHub's secret scanning/push protection where available and perform a full history scan with an approved secret-scanning tool. The connector's source search is not a complete Git history scan.
- Test redirects, failed logins, throttling, logout, and direct requests to `/admin/index.html` after deployment.
- Decide actual shipping destinations, rates, processing times, return conditions/window, refund process, support contact, privacy practices, and any data retention before checkout is enabled.
- Have a parent or guardian review business and legal setup before accepting payments.

## Important limitations

This is a code-level hardening pass, not a certification or guarantee that the entire Cloudflare account is secure. No access to existing Cloudflare environment variables, secrets, D1/KV resources, dashboard configuration, or deployed runtime was available for this review. The rate-limit API is approximate and location-scoped. The current admin panel is a secure readiness dashboard, not a product/order management system.
