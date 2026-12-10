# Deploying G.R.L Saloon to Cloudflare Workers + D1 (Free Tier)

1. Push this entire project to your **GitHub** repository.
2. In **Cloudflare Dashboard**, go to **Storage & Databases → D1 SQL Database → Create** and create a database named `grl-saloon-db`.
3. Copy the generated **Database ID** and replace `"REPLACE_WITH_YOUR_D1_DATABASE_ID"` in `wrangler.jsonc` (commit and push).
4. Go to **Workers & Pages → Create → Workers → Connect to Git**, select your GitHub repository, and set:
   - **Build command:** `npm run build`
   - **Deploy command:** `npx wrangler deploy`
5. After deployment, open your live `*.workers.dev` URL—the D1 tables, default 7 services, and salon settings are initialized automatically, and `/install.php` will let you create your Admin login on first visit.
