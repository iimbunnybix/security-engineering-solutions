# Security Engineering Solutions

Real application-security problems (password storage, secret leaks, auth, input validation), each with root cause, a working Python fix and tests.

Every problem folder has the same structure:

| File | Contents |
|---|---|
| `README.md` | The incident or requirement, root cause, solution and trade-offs |
| `solution.py` | Working implementation (Python standard library only) |
| `test_solution.py` | Tests that reproduce the problem and prove the fix |

## Problems

<!-- INDEX:START -->
| # | Problem |
|---|---|
| 001 | [Leaked user table with unsalted SHA-1 passwords: migrate without forcing 2M resets](problems/001-legacy-password-hash-migration) |
| 002 | [A cloud access key was pushed to a public repo and abused within 11 minutes](problems/002-pre-commit-secret-scanner) |
| 003 | [Webhook test button returned the server's cloud credentials to a customer](problems/003-ssrf-webhook-url-guard) |
| 004 | [Any logged-in user could become admin by editing their own session token](problems/004-jwt-alg-none-verification) |
| 005 | [Users' account emails were changed to attacker addresses after they visited an unrelated website](problems/005-csrf-email-change-takeover) |
| 006 | [A customer changed one digit in an invoice URL and downloaded another company's invoices](problems/006-idor-invoice-download) |
| 007 | [A user reset her password after losing her laptop, and the laptop stayed logged in](problems/007-session-revocation-password-reset) |
| 008 | [During an internal investigation, nobody could prove whether the admin audit log had been edited](problems/008-tamper-evident-audit-log) |
| 009 | [A pentester pulled the admin's API token hash out of the product catalog just by changing the "sort by" option](problems/009-order-by-sql-injection) |
| 010 | [A customer downloaded the server's database password through the "download your export" link](problems/010-path-traversal-file-download) |
| 011 | [Customers logged in through a link in a phishing email and were sent to a fake "session expired" page that stole their passwords](problems/011-open-redirect-after-login) |
| 012 | [Attackers reset other users' passwords without ever seeing the reset email](problems/012-predictable-password-reset-tokens) |
| 013 | [A free-tier user made himself an organisation admin by adding one field to the "edit profile" request](problems/013-mass-assignment-role-escalation) |
| 014 | [Support agents' accounts started closing tickets and issuing refunds on their own after opening one customer's ticket](problems/014-stored-xss-admin-panel) |
| 015 | [Pentesters rebuilt a customer's live API key from response times alone](problems/015-timing-attack-api-key-compare) |
| 016 | [The same ₹50,000 partner payout went out twice, a week after it was approved](problems/016-webhook-signature-replay) |
| 017 | [Signup API stopped responding when a bot submitted a few odd-looking email addresses](problems/017-redos-email-validation) |
| 018 | [Customers reported "new device login" emails they never made, and dozens of accounts were drained of reward points](problems/018-credential-stuffing-login-throttle) |
| 019 | [Bulk-import workers crashed with out-of-memory errors after a customer uploaded a 64 KB ZIP](problems/019-zip-bomb-upload-limits) |
| 020 | [Customers found strangers placing orders from their accounts after logging in from a link in a "support" email](problems/020-session-fixation-login-rotation) |
| 021 | [Opening the admin "customers" CSV export sent customer data to an unknown website](problems/021-csv-formula-injection-export) |
| 022 | [Any website a customer visited could read their account details and API keys](problems/022-cors-origin-reflection-credentials) |
| 023 | [Customer import returned the server's config file contents in the "name" column of the preview](problems/023-xxe-doctype-xml-upload) |
| 024 | [Users received genuine password-reset emails whose link pointed to a stranger's website](problems/024-host-header-password-reset-poisoning) |
| 025 | [The security team's login log showed an "admin login succeeded" that never happened](problems/025-log-injection-forged-entries) |
| 026 | [Invoice download links that "expire after one hour" still worked months later after changing one number in the URL](problems/026-signed-url-unsigned-expiry) |
| 027 | [A read-only reporting token was accepted by the payments admin API and used to issue refunds](problems/027-jwt-audience-confusion-cross-service) |
| 028 | [Accounts with SMS two-factor login were taken over by scripts that guessed the 6-digit code](problems/028-mfa-code-brute-force-attempt-limit) |
| 029 | [The login rate limiter and admin IP allowlist were bypassed by sending a fake X-Forwarded-For header](problems/029-x-forwarded-for-spoofed-client-ip) |
| 030 | [Attackers ran commands on the web servers by sending a crafted "remember me" cookie](problems/030-pickle-remember-me-cookie-rce) |
| 031 | [Attackers signed in to customers' accounts with their own Google login after sending them a "verify your account" link](problems/031-oauth-missing-state-account-linking) |
| 032 | [Ordinary customers opened the refunds admin page by typing /ADMIN/refunds instead of /admin/refunds](problems/032-admin-path-normalization-auth-bypass) |
| 033 | [A spam crew knew exactly which leaked email addresses were real customers before sending them fake "your order is on hold" emails](problems/033-account-enumeration-reset-signup) |
| 034 | [Moderators who clicked a seller's profile picture to enlarge it had their account email changed to the attacker's](problems/034-svg-avatar-upload-stored-xss) |
| 035 | [Customers' login passwords and bearer tokens were readable by anyone with access to the log search tool](problems/035-secrets-leaked-into-request-logs) |
| 036 | [An attacker gave himself admin on the support platform with a token whose key id pointed at the site's stylesheet](problems/036-jwt-kid-header-key-injection) |
| 037 | [A tenant's "order shipped" email printed the platform's webhook signing key instead of a tracking number](problems/037-format-string-template-secret-leak) |
| 038 | [A stranger joined a customer's workspace as admin using a "viewer" invite link the app signed for him](problems/038-ambiguous-signed-params-role-forgery) |
| 039 | [Shoppers became store admins by editing four bytes of an "encrypted" session cookie](problems/039-unauthenticated-encrypted-cookie-bit-flip) |
| 040 | [An outsider showed up in a company's private workspace after changing his profile email to a company address](problems/040-email-change-keeps-verified-flag) |
| 041 | [Every customer's API key worked for an attacker who got hold of an old analytics replica backup](problems/041-plaintext-api-keys-leaked-replica) |
| 042 | [A customer who forgot to log out at a cyber café found her password, email and 2FA changed the next morning](problems/042-stolen-session-password-change-step-up) |
| 043 | [A CSV upload named "orders.csv; curl … | sh" ran the attacker's script on the import worker](problems/043-shell-command-injection-upload-filename) |
| 044 | [A refresh token copied from a lost phone kept reading a customer's account for weeks after she got a new one](problems/044-stolen-refresh-token-reuse-detection) |
| 045 | [A customer's uploaded theme ZIP overwrote the site builder's own config file](problems/045-zip-slip-theme-upload-overwrites-files) |
| 046 | [Attackers logged in with 2FA codes their victims had just typed](problems/046-totp-code-replay-within-time-window) |
| 047 | [Login throttle never fired for an attacker on IPv6: 1,000 password guesses from one home line went straight through](problems/047-ipv6-address-rotation-bypasses-login-throttle) |
| 048 | [A self-service signup request came back with role "admin" even though the gateway only allows role "user"](problems/048-duplicate-json-keys-authorization-bypass) |
| 049 | [A pentester logged in to a procurement account with the password "x"](problems/049-bcrypt-72-byte-truncation-any-password-matches) |
| 050 | [The billing service's config file was replaced by a CSV of invoices overnight](problems/050-predictable-temp-file-symlink-overwrite) |
| 051 | [A contractor demoted to "viewer" deleted customer data three hours later with admin rights](problems/051-role-claim-in-token-outlives-demotion) |
| 052 | [Users who clicked "Sign in with our SSO" on a lookalike site had their accounts taken over](problems/052-regex-redirect-uri-allowlist-leaks-auth-codes) |
| 053 | [Shoppers checked out with negative totals and the difference was credited to their wallets](problems/053-client-trusted-cart-negative-quantity-credit) |
| 054 | [Password reset links for real users were delivered to an attacker's lookalike email address](problems/054-unicode-case-mapped-reset-email-sent-to-attacker) |
| 055 | [The shop's mail provider suspended sending after the "Contact us" form mailed spam to thousands of strangers](problems/055-crlf-in-contact-form-subject-injects-bcc-header) |
| 056 | [Customers who signed up with "Sign in with Google" found a stranger still logged in to their new account](problems/056-pre-registered-unverified-account-hijacked-after-oauth-login) |
| 057 | [Payouts were marked "paid" by webhook calls whose signature header was just "sha256="](problems/057-truncated-webhook-signature-prefix-accepted) |
| 058 | [Restoring a workspace backup overwrote the app's own settings file and turned on debug mode](problems/058-tar-restore-symlink-member-writes-outside-target) |
| 059 | [A customer called "acme" could download payroll files belonging to the customer "acme-labs"](problems/059-prefix-check-lets-tenant-acme-read-acme-labs-files) |
| 060 | [An ad partner matched our "anonymised" customer list back to real phone numbers](problems/060-unsalted-phone-hash-reversed-by-enumeration) |
| 061 | [A 100 KB request of nothing but "[" characters turned the drafts API into a wall of 500 errors](problems/061-deeply-nested-json-body-crashes-api-with-500s) |
| 062 | [The SMS bill for login codes jumped twenty-fold in a weekend, but logins were flat](problems/062-otp-sms-pumping-runs-up-sms-bill) |
| 063 | [Buyers paid "verification fees" to an account called "suppоrt" that looked exactly like the real support team](problems/063-homoglyph-username-impersonates-support-account) |
| 064 | [Credential-stuffing bots logged in to thousands of brand-new accounts on the first try with "Password1"](problems/064-breached-passwords-accepted-at-signup) |
| 065 | [Accounts were taken over through password-reset links the owners had requested but not yet used](problems/065-reset-token-in-url-leaks-via-referer-to-analytics) |
| 066 | [Android users who installed a "coupon" app found strangers logged in to their shopping accounts](problems/066-mobile-oauth-without-pkce-code-intercepted) |
| 067 | [Strangers showed up as members of customer workspaces after an invite link was forwarded](problems/067-forwarded-team-invite-link-lets-anyone-join-workspace) |
| 068 | [Customer-hosted pages on pages.example.com received every visitor's login session](problems/068-parent-domain-session-cookie-sent-to-user-content-subdomain) |
| 069 | [Users clicked "Claim your prize" on another site and found their account deleted](problems/069-account-deletion-page-framed-clickjacking) |
| 070 | [A scanner downloaded the marketing site's .git folder and .env file, including a deploy token and a payment API key](problems/070-web-root-serves-git-directory-and-env-file) |
| 071 | [Accounts were taken over through "forgot password" by sending {"$ne": null} as the reset token](problems/071-nosql-operator-in-reset-token-takes-over-accounts) |
| 072 | [A revoked contractor downloaded confidential files while the policy service was timing out](problems/072-authorization-fails-open-when-policy-service-times-out) |
| 073 | [Anyone on the internet could download the full customer list from a new "export" link](problems/073-route-without-permission-check-defaults-to-public) |
| 074 | [A workspace manager made his accomplice an owner, who then exported and deleted the workspace](problems/074-manager-grants-owner-role-to-accomplice) |
| 075 | [The orders API's 500 error page showed anyone the production database password](problems/075-500-error-page-shows-traceback-with-database-password) |
| 076 | [An attacker ran code on the support portal by uploading "shell.PHP" past the upload filter](problems/076-upload-extension-denylist-bypassed-by-case-and-trailing-dot) |
| 077 | [Two accounts registered the same afternoon were deleting threads with admin powers nobody gave them](problems/077-ecb-encrypted-profile-cookie-block-swap-grants-admin) |
| 078 | [A customer's password was changed again 10 minutes after she reset it herself, from the same reset link](problems/078-password-reset-link-works-again-after-use) |
| 079 | [A support agent with a read-only role deleted a customer's account from the admin console](problems/079-substring-role-check-grants-admin-to-readonly-admin) |
| 080 | [A seller's payouts went to a stranger's bank account, and the audit log said the seller changed it themselves](problems/080-impersonation-actions-logged-as-the-customer) |
| 081 | [Customers locked out of their accounts every hour: anyone could trigger the lockout with five wrong passwords](problems/081-failed-login-lockout-lets-attackers-lock-out-any-user) |
| 082 | [Team lead's account taken over: the directory API's ?filter= let an attacker guess her reset token character by character](problems/082-filter-on-any-field-leaks-reset-tokens-by-prefix-search) |
| 083 | [A 390 KB profile picture took down every image-resizing worker, one after another](problems/083-small-png-with-huge-dimensions-exhausts-image-worker-memory) |
| 084 | [Bots moved money through the wallet for free by sending thousands of 0.50 transfers](problems/084-split-micro-transfers-pay-zero-fee-through-rounding) |
| 085 | [A service token leaked in an incident still worked six months later, after "all tokens had expired"](problems/085-leaked-service-token-without-exp-accepted-for-months) |
| 086 | [A second "support" account appeared in the user list and its audit-log rows broke onto two lines](problems/086-username-with-trailing-newline-clones-support-account) |
| 087 | [One $50 gift card paid for $500 of headphones when ten checkout requests hit at once](problems/087-parallel-gift-card-redemptions-spend-balance-many-times) |
| 088 | [Shared "invoice_exe.pdf" turned out to be a program, and staff who opened it got ransomware](problems/088-right-to-left-override-filename-disguises-exe-as-pdf) |
| 089 | [A "View invoice" link in a customer message logged support agents' sessions into an attacker's server](problems/089-javascript-url-in-markdown-link-runs-script-in-agent-console) |
| 090 | [An attachment named with full-width dots and slashes overwrote the server's config file](problems/090-unicode-normalized-after-filename-check-full-width-dots-escape-upload-folder) |
| 091 | [A profile bio closed the page's inline script tag and loaded the attacker's JavaScript](problems/091-profile-bio-closes-inline-script-tag-runs-attacker-javascript) |
| 092 | [Our own invite emails told recipients their account would be closed and linked to a fake login page](problems/092-inviter-display-name-turns-invite-emails-into-phishing) |
| 093 | [The team page's JSON included every teammate's password hash and MFA secret](problems/093-user-profile-api-returns-password-hashes-and-mfa-secrets) |
| 094 | [A stolen session cookie kept working for weeks because the inbox tab kept polling](problems/094-background-polling-keeps-stolen-sessions-alive-forever) |
| 095 | [An attacker forged admin login tokens for the orders API using the public key we publish for everyone](problems/095-jwt-algorithm-confusion-public-key-as-hmac-secret) |
| 096 | [A read-only API key used by a reporting dashboard deleted customer projects](problems/096-method-override-header-turns-read-only-get-into-delete) |
| 097 | [Every visitor's product page started loading app.js from an unknown domain, served from the CDN cache](problems/097-forged-forwarded-host-cached-page-loads-scripts-from-attacker) |
| 098 | [Employees were logged in to the HR portal by someone whose username was "*"](problems/098-ldap-login-username-star-matches-every-employee) |
| 099 | [One user's leaked note let researchers decrypt every other user's notes without the key](problems/099-fixed-nonce-note-encryption-one-known-note-decrypts-all) |
| 100 | [Customers opened a shared "invoice.pdf" and it saved and ran as invoice.html](problems/100-quote-in-upload-filename-rewrites-download-headers-pdf-saved-as-html) |
| 101 | [A customer edited one signed download link and pulled another tenant's payroll file](problems/101-sha256-secret-prefix-download-links-forged-by-length-extension) |
| 102 | [A merchant shipped orders that were never paid after "order.paid" webhooks forged by another merchant](problems/102-shared-webhook-secret-lets-one-merchant-forge-paid-orders-for-another) |
| 103 | [A company name saved safely at signup later dumped every customer's users and API keys](problems/103-company-name-saved-safely-at-signup-later-dumped-every-customers-users-and-api-keys) |
| 104 | [The proxy blocked every /admin URL, but a smuggled request deleted customer accounts anyway](problems/104-proxy-blocked-admin-urls-but-a-smuggled-request-deleted-accounts-anyway) |
| 105 | [Login limit of 5 tries let an attacker make thousands of guesses by changing letter case](problems/105-login-limit-of-5-tries-let-an-attacker-make-thousands-of-guesses-by-changing-letter-case) |
| 106 | [Review filter removed script tags, but nested tags rebuilt them and stole sessions](problems/106-review-filter-removed-script-tags-but-nested-tags-rebuilt-them-and-stole-sessions) |
| 107 | [Marketing subdomain served a phishing page because its DNS still pointed at a deleted storage bucket](problems/107-marketing-subdomain-served-a-phishing-page-because-its-dns-still-pointed-at-a-deleted-storage-bucket) |
| 108 | [Login response time revealed which emails had accounts: unknown users were rejected instantly](problems/108-login-response-time-revealed-which-emails-had-accounts-unknown-users-were-rejected-instantly) |
| 109 | [Contractor removed from a confidential project kept receiving its live updates over an open WebSocket](problems/109-contractor-removed-from-a-confidential-project-kept-receiving-its-live-updates-over-an-open-websocket) |
| 110 | [Attackers with stolen passwords skipped MFA by opening the account page directly after the password step](problems/110-attackers-with-stolen-passwords-skipped-mfa-by-opening-the-account-page-directly-after-the-password-step) |
| 111 | [Read-only API key deleted customer records by wrapping the call in the batch endpoint](problems/111-read-only-api-key-deleted-customer-records-by-wrapping-the-call-in-the-batch-endpoint) |
| 112 | [New hire given a former employee's email address logged in with her payroll admin access](problems/112-new-hire-given-a-former-employees-email-address-logged-in-with-her-payroll-admin-access) |
| 113 | [Sellers' home addresses leaked through GPS coordinates hidden in their listing photos](problems/113-sellers-home-addresses-leaked-through-gps-coordinates-hidden-in-their-listing-photos) |
| 114 | [CDN served customers' private account pages to strangers because the link ended in .css](problems/114-cdn-served-customers-private-account-pages-to-strangers-because-the-link-ended-in-css) |
| 115 | [Customers turned a ₹50 voucher into ₹550 by moving one digit in the link, and the signature was still valid](problems/115-signed-voucher-fields-joined-without-separator-turn-50-into-550) |
| 116 | [A web developer's account had a copy of every salary, although the payroll file was set to owner-only](problems/116-payroll-export-readable-by-every-user-on-the-server) |
| 117 | [An approved supplier payment went to an employee's private bank account](problems/117-bank-account-changed-after-the-payment-was-approved) |
| 118 | [Attackers took over accounts with a password reset code from their own mailbox](problems/118-reset-code-sent-to-the-attacker-accepted-for-another-account) |
| 119 | [Attacker took over new customer workspaces with the shared starter password](problems/119-attacker-took-over-new-customer-workspaces-with-the-shared-starter-password) |
| 120 | [Single-use coupon entered three times in one order took three discounts](problems/120-single-use-coupon-entered-three-times-in-one-order-took-three-discounts) |
| 121 | [Users with accented passwords were locked out after switching phones, because passwords were hashed without Unicode normalization](problems/121-users-with-accented-passwords-were-locked-out-after-switching-phones-because-passwords-were-hashed-without-unicode-normalization) |
| 122 | [Former employee's personal API key kept exporting customer data for months after her account was deactivated](problems/122-former-employees-personal-api-key-kept-exporting-customer-data-for-months-after-her-account-was-deactivated) |
| 123 | [Read-only calendar app gained write access by asking for more scopes when refreshing its token](problems/123-read-only-calendar-app-gained-write-access-by-asking-for-more-scopes-when-refreshing-its-token) |
| 124 | [Session cookies stolen on hotel wifi because the site still answered plain http and the cookie had no Secure flag](problems/124-session-cookies-stolen-on-hotel-wifi-because-the-site-still-answered-plain-http-and-the-cookie-had-no-secure-flag) |
| 125 | [A prize website read customers' private support chats while they were logged in to the shop](problems/125-prize-website-read-private-support-chats-because-the-websocket-handshake-ignored-the-origin) |
| 126 | [Security testers submitted forms in a customer's name although the secret form token had only ever been sent over HTTPS](problems/126-compressed-page-sizes-revealed-the-csrf-token-because-the-page-repeated-the-search-text) |
| 127 | [Any customer could download another company's contracts because the API checked the project in the URL but not the file's project](problems/127-any-customer-could-download-another-companys-contracts-because-the-api-checked-the-project-in-the-url-but-not-the-files-project) |
| 128 | [Stolen 15-minute access tokens worked for months because the new login service wrote exp in milliseconds](problems/128-stolen-15-minute-access-tokens-worked-for-months-because-the-new-login-service-wrote-exp-in-milliseconds) |
| 129 | [Guest Wi-Fi users reached the admin API because the office IP allowlist compared address strings](problems/129-guest-wifi-users-reached-the-admin-api-because-the-office-ip-allowlist-compared-address-strings) |
| 130 | [Any logged-in user could delete accounts in production because the admin check was an assert and Python ran with -O](problems/130-any-logged-in-user-could-delete-accounts-in-production-because-the-admin-check-was-an-assert-and-python-ran-with-O) |
| 131 | [Attacker's weekly report listed other companies' orders because a saved display name was pasted into SQL](problems/131-attackers-weekly-report-listed-other-companies-orders-because-a-saved-display-name-was-pasted-into-sql) |
| 132 | [Offboarded employee kept using the admin app for weeks because deprovisioning never revoked existing tokens](problems/132-offboarded-employee-kept-using-the-admin-app-for-weeks-because-deprovisioning-never-revoked-existing-tokens) |
| 133 | [Attacker reset the password after the victim moved the account to a new email because old reset links stayed valid](problems/133-attacker-reset-the-password-after-the-victim-moved-the-account-to-a-new-email-because-old-reset-links-stayed-valid) |
| 134 | [Wallet sent money it did not have after a transfer of NaN passed every limit check](problems/134-wallet-sent-money-it-did-not-have-after-a-transfer-of-nan-passed-every-limit-check) |
| 135 | [Merchant shipping formula ran arbitrary Python on the checkout server, because eval was "sandboxed" only by removing builtins](problems/135-merchant-shipping-formula-ran-arbitrary-python-on-the-checkout-server-because-eval-was-sandboxed-only-by-removing-builtins) |
| 136 | [Customers changed other customers' delivery addresses, because the permission check read the account id from the URL and the update read it from the body](problems/136-customers-changed-other-customers-delivery-addresses-because-the-permission-check-read-the-account-id-from-the-url-and-the-update-read-it-from-the-body) |
| 137 | [Injected review script ran despite the Content-Security-Policy, because the CSP nonce was the same on every page](problems/137-injected-review-script-ran-despite-the-content-security-policy-because-the-csp-nonce-was-the-same-on-every-page) |
| 138 | [Forged payment webhooks shipped unpaid orders, because the sender check trusted the attacker's own reverse DNS record](problems/138-forged-payment-webhooks-shipped-unpaid-orders-because-the-sender-check-trusted-the-attackers-own-reverse-dns-record) |
| 139 | [Business users got "link expired" and a mail scanner got their sessions, because the magic login link signed in on GET](problems/139-business-users-got-link-expired-and-a-mail-scanner-got-their-sessions-because-the-magic-login-link-signed-in-on-get) |
| 140 | [Stolen session token kept working for a day after the user logged out, because logout only deleted the browser cookie](problems/140-stolen-session-token-kept-working-for-a-day-after-the-user-logged-out-because-logout-only-deleted-the-browser-cookie) |
| 141 | [Botnet password spraying took over accounts without tripping the per-account or per-IP login limits](problems/141-botnet-password-spraying-took-over-accounts-without-tripping-per-account-or-per-ip-login-limits) |
| 142 | [Clerk opened malware listed as invoice_annexe.pdf because a hidden right-to-left override reversed the .exe extension](problems/142-clerk-opened-malware-listed-as-invoice-annexe-pdf-because-a-hidden-right-to-left-override-reversed-the-exe-extension) |
| 143 | [An attacker forged admin session tokens after cracking the short JWT signing secret offline from one valid token](problems/143-attacker-forged-admin-session-tokens-after-cracking-the-short-jwt-signing-secret-offline-from-one-valid-token) |
| 144 | [An attacker with a stolen password skipped MFA by sending the "remember this device" cookie from his own account](problems/144-attacker-with-a-stolen-password-skipped-mfa-by-sending-the-remember-this-device-cookie-from-his-own-account) |
| 145 | [A logged-in user deleted other customers' accounts, because the device id was pasted into an internal service URL and "../" segments changed the path](problems/145-a-user-deleted-other-customers-accounts-because-the-device-id-was-pasted-into-an-internal-service-url-and-dot-dot-segments-changed-the-path) |
| 146 | [An attacker received a victim's password reset link by sending the email field as a list with his own address second](problems/146-attacker-received-victims-password-reset-link-by-sending-the-email-field-as-a-list-with-his-own-address-second) |
| 147 | [Malware reached the shared drive inside a zip that the upload scanner passed because the archive held two entries with the same name](problems/147-malware-reached-the-shared-drive-inside-a-zip-that-the-upload-scanner-passed-because-the-archive-held-two-entries-with-the-same-name) |
| 148 | [Anyone could create an admin account on freshly deployed instances because the first-run setup endpoint never closed](problems/148-anyone-could-create-an-admin-account-on-freshly-deployed-instances-because-the-first-run-setup-endpoint-never-closed) |
| 149 | [Checkout page sent shoppers' card numbers to a stranger's server after a CDN script was modified, because the script tag had no integrity hash](problems/149-checkout-page-skimmed-card-numbers-after-a-cdn-script-was-modified-because-the-script-tag-had-no-subresource-integrity-hash) |
| 150 | [Shoppers saved their cards into a stranger's account after clicking a language-switch link, because a newline in the link added a Set-Cookie header](problems/150-shoppers-saved-their-cards-into-the-attackers-account-after-a-language-switch-link-because-a-newline-in-the-parameter-added-a-set-cookie-header) |
<!-- INDEX:END -->

## Run the tests

```bash
python run_tests.py                       # all problems
cd problems/<folder> && python -m unittest -v
```

Requires Python 3.10+. No third-party packages.

## Author

Hrishikesh Jadhav
