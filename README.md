# ATLAS HQ

Static pre-launch storefront with a Cloudflare Worker protecting the owner area.

## Local setup

1. Install Node.js 20 or newer.
2. Clone this repository.
3. Run `npm install`.
4. Run `npm run dev` to preview the site locally.

## Configure owner access after the first Worker deploy

Do not put passwords, tokens, or API keys in source files, GitHub, `wrangler.toml`, or normal `vars`.

1. Run `node scripts/hash-password.mjs` in a terminal. Type a new owner password with at least 16 characters. The script hides the password and prints a PBKDF2 hash.
2. Deploy the Worker once with `npm run deploy`. The owner login stays unavailable until secrets are set.
3. In Cloudflare, open Workers & Pages > atlashq > Settings > Variables and Secrets. Add `ADMIN_PASSWORD_HASH` and `SESSION_SECRET` as runtime Secrets.
4. For a local CLI deployment instead, use `npx wrangler secret put ADMIN_PASSWORD_HASH` and `npx wrangler secret put SESSION_SECRET`.

Never send either secret to anyone or put it in a chat message. If the session secret is replaced, all existing admin sessions stop working. To change the owner password, create a new hash and replace the `ADMIN_PASSWORD_HASH` secret.

The admin area is at `/admin`. The login page is at `/admin/login`. Only a person who knows the owner password can create the signed owner session. Sessions expire after 12 hours.

## Rate-limit namespace IDs

Static files live in `public/`; Wrangler deploys only that folder, not the repository root. The Worker uses Cloudflare Rate Limiting bindings. The IDs `91001` and `91002` in `wrangler.toml` must be unique in your Cloudflare account. If Wrangler reports that either namespace ID is already in use, change it to another unused integer before deploying. Rate limits are approximate and apply separately in each Cloudflare location.

## Current site limits

- The public store is pre-launch. There is no cart, checkout, payment provider, customer database, inventory API, or public form.
- The admin panel currently reports deployment/store readiness. It does not edit products or orders because there is no database connected.
- Shipping and refund pages are intentionally marked pre-launch. Final business terms, service area, rates, return window, and support details must be decided and reviewed before accepting orders.
- No production dependencies are used by the storefront. Wrangler is a development/deployment dependency only.
- Campaign photos are served from Pexels and credited on the storefront. They are editorial references, not confirmation of final product details.

## Security model

The Worker verifies the owner password against a PBKDF2-HMAC-SHA-256 hash stored as the Cloudflare secret `ADMIN_PASSWORD_HASH`. A separate `SESSION_SECRET` signs 12-hour session tokens. Session cookies use the `__Host-` prefix, Secure, HttpOnly, SameSite=Strict, and Path=/.

The Worker applies security headers, does not enable cross-origin API access, requires same-origin POST requests, limits request body size, rate-limits login and admin API requests, and returns generic errors. The private admin HTML and script are served only after a valid signed session is checked. Runtime source, environment files, and project configuration are excluded from public static assets by `.assetsignore`.

## Before real sales

Have a parent or guardian review the business, payment provider, shipping, returns, privacy, and tax arrangements. Add a real payment provider and order database only when needed, and keep their API credentials in Cloudflare secrets—not in browser JavaScript or Git.
