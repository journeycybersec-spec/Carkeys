# Carkeys
carkeys is a single-file Python CLI that scans web pages for misplaced API keys, OAuth client secrets, tokens, and private keys. It pulls down raw HTML — and any inline JSON or inline JavaScript embedded within it — and runs a battery of prefix-anchored regex detectors against the response body, producing a self-contained HTML report.
