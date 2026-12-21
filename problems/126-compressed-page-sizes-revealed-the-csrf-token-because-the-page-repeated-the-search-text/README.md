# 126 · Security testers submitted forms in a customer's name although the secret form token had only ever been sent over HTTPS

## Problem
Every form of a webshop contains a secret CSRF token, so that other websites cannot submit
forms in a customer's name. During a security test on a shared Wi-Fi network, the testers
submitted a valid address change for a test customer. They had not broken the encryption and
had no access to the customer's browser beyond getting it to open a prepared web page.

## Root cause
Three harmless things came together on the search page:

1. The page **repeats the search text**, which another website can choose by opening a link.
2. The same page contains the **secret token**, unchanged for the whole session.
3. The page is **compressed**. Compression replaces repeated text with a short reference.

If the search text contains the start of the token, the page has one more repetition and gets
smaller. HTTPS hides the content but not the size. So an observer can try the 16 possible
characters, keep the one that gives the smallest page, and continue with the next one. This
is known as the BREACH attack (2013).

The test rebuilds a whole 32-digit token from response sizes only. This simple version does
not always succeed: it found the complete token for 13 of 100 seeded tokens. Published
attacks use more requests and better statistics, so do not take the 13 as a safety margin.

## Solution
`mask_token` writes the token differently in every response. It creates a random mask,
combines the token with it, and sends the mask and the result. The server can undo this
(`is_valid_token`), but the page contains no fixed text that could be guessed step by step.
In the test the recovered text no longer matches the token.

Django has protected its CSRF tokens in this way since version 1.10.

## Trade-offs
- Only the token is protected. Other secrets on a page that repeats user input, such as an
  email address or an account number, can still be guessed. Do not put both on one page, or
  switch off compression for it.
- The token text is twice as long and hardly compresses.
- Pages with a token must not be stored in a shared cache. That was already true before.
- Cookies with `SameSite=Lax` do not prevent this when the attack uses normal page navigation.
  `Strict` helps, but logs people out when they follow a link to the shop.
- Adding random padding to the page only makes the attack slower, because repeated
  measurements average it out.

## Run
```bash
python -m unittest -v test_solution.py
```
