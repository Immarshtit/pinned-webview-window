# Security Policy

## Reporting a vulnerability

Please report security issues **privately** through GitHub's "Report a vulnerability" (Security Advisories) on this
repository. Do not open a public issue for security problems, and never include real host names, certificates,
passwords or personal data in a report — use placeholders such as `app.example.test`. We aim to acknowledge reports
within 7 days.

## Supported versions

Only the latest commit on the default branch is supported.

## Security model

- **Single origin.** The top-level window only navigates to the configured `url` origin (scheme + host + port).
  Other links open in the default browser only when the user clicks an http(s) link; everything else is blocked.
- **Exclusive root pinning.** Server chains are verified with a Windows chain engine whose only trust anchor is the
  configured root certificate (`hExclusiveRoot`), regardless of the Windows trust store. The root's DER SHA-256 must
  match `root_sha256`. Nothing is installed into any certificate store.
- **Three verification points.** WinHTTP pre-check before the first navigation, a second WinHTTP check right before
  credentials are sent, and live DevTools `Security` monitoring of the actual WebView2 connection. Any failure blocks
  the window and cancels pending authentication (fail closed).
- **Credentials.** Basic-auth credentials live only in Windows Credential Manager (generic credential named by
  `credential_target`). Buffers are zeroed after use; passwords and user names are never written to files or logs.
- **Embedded frames.** With `allow_web_frames`, cross-origin iframes may navigate to public `https://` sites only;
  loopback, private, link-local, CGNAT, ambiguous numeric IP forms, `localhost` and plain `http://` are blocked.

## Known limits

- WinHTTP checks and WebView2 use separate TLS connections, so a theoretical TOCTOU window remains (mitigated by the
  live DevTools monitor).
- The frame policy judges **navigation URLs** only. It does not stop DNS rebinding of a public name or sub-resource
  `fetch` calls made from inside a permitted frame.
- `ALWAYS_ALLOW` on `ServerCertificateErrorDetected` applies to the WebView2 session for the same host/error once the
  pinned verification has passed.

## Out of scope

- Secrets or certificates you commit to your own fork or configuration.
- Vulnerabilities in the Microsoft Edge WebView2 runtime itself (report those to Microsoft).
