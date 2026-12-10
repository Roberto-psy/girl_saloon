import fs from 'fs';
import path from 'path';

const root = process.cwd();
const outDir = path.resolve(root, 'dist-cf');

function copyDirFiltered(srcDir, destDir, excludeNames = new Set()) {
  if (!fs.existsSync(srcDir)) return;
  fs.mkdirSync(destDir, { recursive: true });
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (excludeNames.has(entry.name)) continue;
    const srcPath = path.join(srcDir, entry.name);
    const destPath = path.join(destDir, entry.name);
    if (entry.isDirectory()) {
      copyDirFiltered(srcPath, destPath, excludeNames);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

export function prepareCloudflareAssets() {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  // Copy salon CSS/JS (saloon_static first, then website_upload overrides if present)
  const assetsOut = path.join(outDir, 'assets');
  copyDirFiltered(path.resolve(root, 'saloon_static', 'assets'), assetsOut);
  copyDirFiltered(path.resolve(root, 'website_upload', 'assets'), assetsOut);

  // Copy Leaflet static files so the Location map loads reliably without external CDN failures
  const leafletDist = path.resolve(root, 'node_modules', 'leaflet', 'dist');
  const leafletOut = path.join(assetsOut, 'leaflet');
  if (fs.existsSync(leafletDist)) {
    fs.mkdirSync(leafletOut, { recursive: true });
    for (const file of ['leaflet.css', 'leaflet.js']) {
      const src = path.join(leafletDist, file);
      if (fs.existsSync(src)) {
        fs.copyFileSync(src, path.join(leafletOut, file));
      }
    }
    copyDirFiltered(path.join(leafletDist, 'images'), path.join(leafletOut, 'images'));
  }

  // Copy built-in sample .png/.webp uploads (excluding .htaccess / .gitkeep)
  const uploadsOut = path.join(outDir, 'uploads');
  const excluded = new Set(['.htaccess', '.gitkeep', '.DS_Store']);
  copyDirFiltered(path.resolve(root, 'saloon_static', 'uploads'), uploadsOut, excluded);
  copyDirFiltered(path.resolve(root, 'website_upload', 'uploads'), uploadsOut, excluded);
}

// Run when executed directly via `node scripts/prepare-cf-assets.mjs`
if (import.meta.url === `file://${process.argv[1]}`) {
  prepareCloudflareAssets();
  console.log('Cloudflare static assets prepared in dist-cf/');
}
