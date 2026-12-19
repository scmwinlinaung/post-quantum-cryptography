# demo-web

Browser playground for [`@winlinaung/post-quantum`](../../packages/post-quantum)
— keygen → encapsulate → decapsulate with an implicit-rejection tamper demo,
ML-DSA and SLH-DSA signing (hedged/deterministic modes, tamper-verify demo;
the minutes-slow SLH-DSA s-variants are omitted from the buttons),
live SHA-3/SHAKE hashing, and a key/artifact size comparison table.

Everything runs **client-side**: no network calls, no analytics, no state
leaving the page.

## Development

```sh
npm install            # from the repo root (workspaces)
npm run dev -w @winlinaung/demo-web
```

## Deploy

Pushes to `main` touching `apps/demo-web/**` (or the library) build and
deploy to GitHub Pages via `.github/workflows/deploy-demo-web.yml`.
Requires Pages to be enabled once: repo Settings → Pages → Source:
**GitHub Actions**.

The site builds with `base: './'`, so it also works from any other static
host or subdirectory. For a custom domain, add a `CNAME` file to
`apps/demo-web/public/` and configure the domain in Pages settings.
