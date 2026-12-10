import express from 'express';
import fs from 'fs';
import JSZip from 'jszip';
import path from 'path';
import { createSaloonRouter } from './server/saloonRouter';

const PORT = 3000;
const UPLOAD_DIR = path.resolve(process.cwd(), 'website_upload');
const MAX_ZIP_BYTES = 50 * 1024 * 1024; // 50 MB compressed upload cap
const MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024; // 150 MB total extracted cap
const MAX_FILES = 2000;

function ensureUploadDir(): void {
  if (!fs.existsSync(UPLOAD_DIR)) {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
  }
  const gitkeep = path.join(UPLOAD_DIR, '.gitkeep');
  if (!fs.existsSync(gitkeep)) {
    fs.writeFileSync(gitkeep, '');
  }
}

function clearUploadDir(): void {
  ensureUploadDir();
  for (const entry of fs.readdirSync(UPLOAD_DIR)) {
    if (entry === '.gitkeep') continue;
    fs.rmSync(path.join(UPLOAD_DIR, entry), { recursive: true, force: true });
  }
}

function listUploadedFiles(dir: string = UPLOAD_DIR, prefix = ''): string[] {
  if (!fs.existsSync(dir)) return [];
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.gitkeep') continue;
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listUploadedFiles(full, rel));
    } else if (entry.isFile()) {
      results.push(rel);
    }
  }
  return results;
}

function findEntryHtml(): string | null {
  if (!fs.existsSync(UPLOAD_DIR)) return null;
  const rootIndex = path.join(UPLOAD_DIR, 'index.html');
  if (fs.existsSync(rootIndex) && fs.statSync(rootIndex).isFile()) {
    return 'index.html';
  }
  const rootIndexUpper = path.join(UPLOAD_DIR, 'Index.html');
  if (fs.existsSync(rootIndexUpper) && fs.statSync(rootIndexUpper).isFile()) {
    return 'Index.html';
  }
  const files = listUploadedFiles();
  const rootHtml = files.find((f) => !f.includes('/') && /\.html?$/i.test(f));
  if (rootHtml) return rootHtml;
  const nestedIndex = files.find((f) => /(^|\/)index\.html?$/i.test(f));
  if (nestedIndex) return nestedIndex;
  const anyHtml = files.find((f) => /\.html?$/i.test(f));
  return anyHtml ?? null;
}

function hasPhpSite(): boolean {
  const idx = path.join(UPLOAD_DIR, 'index.php');
  return fs.existsSync(idx) && fs.statSync(idx).isFile();
}

function shouldIgnoreZipEntry(rawName: string): boolean {
  const normalized = rawName.replace(/\\/g, '/');
  if (!normalized || normalized.endsWith('/')) return true;
  const parts = normalized.split('/').filter(Boolean);
  if (parts.length === 0) return true;
  if (parts[0] === '__MACOSX') return true;
  const base = parts[parts.length - 1];
  if (base === '.DS_Store' || base === 'Thumbs.db') return true;
  return false;
}

function stripCommonTopFolders(paths: string[]): string[] {
  let current = paths.map((p) => p.replace(/\\/g, '/').replace(/^\/+/, ''));
  while (current.length > 0) {
    const hasRootFile = current.some((p) => !p.includes('/'));
    if (hasRootFile) break;
    const firstSegment = current[0].split('/')[0];
    if (!firstSegment) break;
    const allSharePrefix = current.every((p) => p.startsWith(`${firstSegment}/`));
    if (!allSharePrefix) break;
    current = current.map((p) => p.slice(firstSegment.length + 1));
  }
  return current;
}

function assertSafeRelativePath(relPath: string): string {
  if (!relPath || relPath.includes('\0') || relPath.includes('\\')) {
    throw new Error(`Invalid file path: ${relPath}`);
  }
  const segments = relPath.split('/');
  if (
    segments.some((s) => s === '' || s === '.' || s === '..') ||
    path.isAbsolute(relPath)
  ) {
    throw new Error(`Unsafe file path blocked: ${relPath}`);
  }
  const resolved = path.resolve(UPLOAD_DIR, relPath);
  if (!resolved.startsWith(UPLOAD_DIR + path.sep)) {
    throw new Error(`Path escapes upload directory: ${relPath}`);
  }
  return resolved;
}

async function createServer() {
  ensureUploadDir();
  const app = express();
  app.set('trust proxy', 1);

  const saloonRouter = createSaloonRouter();
  const leafletStatic = express.static(path.resolve(process.cwd(), 'node_modules', 'leaflet', 'dist'));
  const assetsStatic = express.static(path.join(UPLOAD_DIR, 'assets'));
  const fallbackAssetsStatic = express.static(
    path.resolve(process.cwd(), 'saloon_static', 'assets')
  );
  const uploadsStatic = express.static(path.join(UPLOAD_DIR, 'uploads'), {
    dotfiles: 'deny',
    setHeaders: (res) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
    },
  });
  const fallbackUploadsStatic = express.static(
    path.resolve(process.cwd(), 'saloon_static', 'uploads'),
    {
      dotfiles: 'deny',
      setHeaders: (res) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
      },
    }
  );

  app.get('/api/site-status', (_req, res) => {
    const files = listUploadedFiles();
    const entryFile = findEntryHtml() ?? (hasPhpSite() ? 'index.php' : null);
    res.json({
      ready: entryFile !== null,
      entryFile,
      fileCount: files.length,
      files: files.slice(0, 100),
      folderName: 'website_upload',
    });
  });

  app.post(
    '/api/upload-zip',
    express.raw({
      type: ['application/zip', 'application/x-zip-compressed', 'application/octet-stream'],
      limit: MAX_ZIP_BYTES,
    }),
    async (req, res) => {
      try {
        const buffer = req.body as Buffer;
        if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
          res.status(400).json({ error: 'No ZIP data received.' });
          return;
        }

        const zip = await JSZip.loadAsync(buffer);
        const entries = Object.values(zip.files).filter(
          (entry) => !entry.dir && !shouldIgnoreZipEntry(entry.name)
        );

        if (entries.length === 0) {
          res.status(400).json({ error: 'The ZIP file does not contain any files.' });
          return;
        }
        if (entries.length > MAX_FILES) {
          res.status(400).json({
            error: `Too many files (${entries.length}). Maximum allowed is ${MAX_FILES}.`,
          });
          return;
        }

        const rawNames = entries.map((e) => e.name);
        const strippedNames = stripCommonTopFolders(rawNames);

        const resolvedTargets = strippedNames.map((relPath) =>
          assertSafeRelativePath(relPath)
        );

        const extractedBuffers: Array<{ target: string; data: Buffer }> = [];
        let totalUncompressedBytes = 0;

        for (let i = 0; i < entries.length; i++) {
          const data = await entries[i].async('nodebuffer');
          totalUncompressedBytes += data.length;
          if (totalUncompressedBytes > MAX_UNCOMPRESSED_BYTES) {
            res.status(413).json({
              error: 'Extracted website exceeds the 150 MB size limit.',
            });
            return;
          }
          extractedBuffers.push({ target: resolvedTargets[i], data });
        }

        clearUploadDir();

        for (const item of extractedBuffers) {
          fs.mkdirSync(path.dirname(item.target), { recursive: true });
          fs.writeFileSync(item.target, item.data);
        }

        const entryFile = findEntryHtml() ?? (hasPhpSite() ? 'index.php' : null);
        res.json({
          ok: true,
          ready: entryFile !== null,
          entryFile,
          fileCount: extractedBuffers.length,
        });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Failed to extract ZIP file.';
        res.status(400).json({ error: message });
      }
    }
  );

  app.post('/api/clear-site', (_req, res) => {
    clearUploadDir();
    res.json({ ok: true });
  });

  // Serve uploaded website directly at root when present, leaving layout/design untouched
  app.use((req, res, next) => {
    if (req.path.startsWith('/api/')) {
      next();
      return;
    }

    const referer = req.headers.referer ?? '';
    const isUploaderPage = req.path === '/__upload';
    const isFromUploader = referer.includes('/__upload');

    if (isUploaderPage || isFromUploader) {
      next();
      return;
    }

    if (hasPhpSite()) {
      if (req.path.startsWith('/assets/leaflet/')) {
        const origUrl = req.url;
        req.url = req.url.replace(/^\/assets\/leaflet/, '');
        leafletStatic(req, res, () => {
          req.url = origUrl;
          next();
        });
        return;
      }
      if (req.path.startsWith('/assets/')) {
        const origUrl = req.url;
        req.url = req.url.replace(/^\/assets/, '');
        assetsStatic(req, res, () => {
          fallbackAssetsStatic(req, res, () => {
            req.url = origUrl;
            next();
          });
        });
        return;
      }
      if (req.path.startsWith('/uploads/')) {
        const origUrl = req.url;
        req.url = req.url.replace(/^\/uploads/, '');
        uploadsStatic(req, res, () => {
          fallbackUploadsStatic(req, res, () => {
            req.url = origUrl;
            next();
          });
        });
        return;
      }
      if (
        req.path === '/config.php' ||
        req.path === '/database.sql' ||
        req.path.startsWith('/includes/') ||
        req.path === '/.htaccess' ||
        req.path === '/uploads/.htaccess'
      ) {
        res.status(403).send('Forbidden');
        return;
      }
      saloonRouter(req, res, next);
      return;
    }

    const entryFile = findEntryHtml();
    if (!entryFile) {
      next();
      return;
    }

    if (req.path === '/' || req.path === '') {
      const target = path.resolve(UPLOAD_DIR, entryFile);
      if (target.startsWith(UPLOAD_DIR + path.sep) && fs.existsSync(target)) {
        res.sendFile(target);
        return;
      }
    }

    const staticHandler = express.static(UPLOAD_DIR, {
      index: entryFile,
      extensions: ['html'],
    });
    staticHandler(req, res, () => {
      if (req.method === 'GET' && req.accepts('html') && !path.extname(req.path)) {
        const target = path.resolve(UPLOAD_DIR, entryFile);
        if (target.startsWith(UPLOAD_DIR + path.sep) && fs.existsSync(target)) {
          res.sendFile(target);
          return;
        }
      }
      next();
    });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}

createServer();
