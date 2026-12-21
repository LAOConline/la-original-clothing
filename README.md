# LA Original Clothing

Shop website for LA Original Clothing, York, UK.

A single static page (`index.html`) with no build step. Hosted with GitHub Pages.

## Deploying

Cloudflare Workers deploys every push to `main` (see `wrangler.jsonc`). No build step: the build command is left blank and the deploy command is `npx wrangler deploy`. `.assetsignore` keeps config files off the live site.
