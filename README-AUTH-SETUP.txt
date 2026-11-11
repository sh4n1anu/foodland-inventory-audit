FOODLAND AUTHENTICATION STAGE (DEVELOPMENT ONLY)

Files in this package:
- src/index.js              Replaces the existing Worker API router.
- src/auth.js               Authentication, sessions and initial user-management APIs.
- public/admin-setup.html   One-time first-admin setup page.

Upload these files to the GitHub development branch only, preserving their folders.
Do not replace public/index.html.

Required Cloudflare Preview secret (add after code is deployed):
- Name: BOOTSTRAP_SECRET
- Type: Secret
- Value: generate a unique random value of at least 32 characters.

After deployment:
1. Open /api/setup/status on the DEVELOPMENT preview URL.
2. Open /admin-setup.html on the DEVELOPMENT preview URL.
3. Create the first MDM_ADMIN using the BOOTSTRAP_SECRET and a strong password.
4. Remove BOOTSTRAP_SECRET from the Preview environment after successful setup.
5. The normal site's login form is not connected yet; frontend login integration is a later stage.

Security notes:
- Passwords are stored as PBKDF2-HMAC-SHA256 hashes with random salts (600,000 iterations).
- Session tokens are random, HttpOnly, Secure, SameSite=Strict cookies; only token hashes are stored.
- Login has per-account temporary lockout after repeated failures.
- User creation/deactivation APIs are restricted to MDM_ADMIN.
- This is a development-stage authentication foundation. Complete security review, frontend integration, deployment testing and backup setup are still required before production use.
