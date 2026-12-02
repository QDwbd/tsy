const MAX_FILE_SIZE = 20 * 1024 * 1024;
const MEDIA_CACHE_TTL = 60 * 60 * 24 * 365;
const BING_CACHE_TTL = 60 * 60 * 6;
const FILE_PATH_TTL_MS = 60 * 60 * 1000;
const MAX_LOCAL_CACHE_ITEMS = 100;
const UPLOAD_RATE_LIMIT_WINDOW_MS = 60 * 1000;
const UPLOAD_RATE_LIMIT_MAX = 5;
const FAVICON_DATA_URI = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%E4%B8%87%3C/text%3E%3C/svg%3E";
const HTML_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), geolocation=()',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; img-src 'self' data: https: blob:; media-src 'self' https: blob:; font-src 'self' data: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; connect-src 'self' https://cn.bing.com https://api.telegram.org; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
};
const EXT_TO_MIME = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp',
  mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime',
  mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', oga: 'audio/ogg',
  m4a: 'audio/mp4', aac: 'audio/mp4', flac: 'audio/flac', opus: 'audio/ogg', weba: 'audio/webm'
};
const MIME_TO_EXT = {};
for (const [ext, mime] of Object.entries(EXT_TO_MIME)) {
  if (!MIME_TO_EXT[mime]) MIME_TO_EXT[mime] = ext;
}
MIME_TO_EXT['audio/x-wav'] = 'wav'; MIME_TO_EXT['audio/wave'] = 'wav';
MIME_TO_EXT['audio/x-m4a'] = 'm4a'; MIME_TO_EXT['application/ogg'] = 'ogg';
const VIDEO_EXTENSIONS = new Set(Object.keys(EXT_TO_MIME).filter(e => EXT_TO_MIME[e].startsWith('video/')));
const AUDIO_EXTENSIONS = new Set(Object.keys(EXT_TO_MIME).filter(e => EXT_TO_MIME[e].startsWith('audio/')));
const IMAGE_EXTENSIONS = new Set(Object.keys(EXT_TO_MIME).filter(e => EXT_TO_MIME[e].startsWith('image/')));
function clientError(status, message) { const e = new Error(message); e.status = status; return e; }
function isClientError(e) { return !!(e && e.status && e.status >= 400 && e.status < 500); }
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
function putCache(ctx, cache, key, response) {
  try {
    if (ctx && typeof ctx.waitUntil === 'function') { ctx.waitUntil(cache.put(key, response).catch(() => {})); return Promise.resolve(); }
  } catch (_) {   }
  return cache.put(key, response).catch(() => {});
}
const uploadRateLimitStore = new Map();
function getClientIp(request) {
  const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '';
  return ip.split(',')[0].trim() || 'unknown';
}
function checkUploadRateLimit(request, route) {
  const now = Date.now();
  const key = getClientIp(request) + ':' + route;
  let hits = uploadRateLimitStore.get(key) || [];
  hits = hits.filter(t => now - t < UPLOAD_RATE_LIMIT_WINDOW_MS);
  if (hits.length >= UPLOAD_RATE_LIMIT_MAX) { uploadRateLimitStore.set(key, hits); return false; }
  hits.push(now); uploadRateLimitStore.set(key, hits);
  if (uploadRateLimitStore.size > 5000) {
    for (const [k, v] of uploadRateLimitStore) if (!v.length || now - v[v.length - 1] >= UPLOAD_RATE_LIMIT_WINDOW_MS) uploadRateLimitStore.delete(k);
  }
  return true;
}
async function sha256Hex(arrayBuffer) {
  const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
  return Array.from(new Uint8Array(hashBuffer)).map(b => b.toString(16).padStart(2, '0')).join('');
}
function bytesToAscii(bytes, off, len) { let s = ''; for (let i = 0; i < len; i++) s += String.fromCharCode(bytes[off + i] || 0); return s; }
function startsWith(bytes, sig) { if (bytes.length < sig.length) return false; for (let i = 0; i < sig.length; i++) if (bytes[i] !== sig[i]) return false; return true; }
function detectMagicType(bytes) {
  if (startsWith(bytes, [0xff, 0xd8, 0xff])) return 'jpg';
  if (startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return 'png';
  if (startsWith(bytes, [0x47, 0x49, 0x46, 0x38])) return 'gif';
  if (startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) && bytesToAscii(bytes, 8, 4) === 'WEBP') return 'webp';
  if (startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) && bytesToAscii(bytes, 8, 4) === 'WAVE') return 'wav';
  if (startsWith(bytes, [0x1a, 0x45, 0xdf, 0xa3])) return 'webm';
  if (bytes.length >= 12 && bytesToAscii(bytes, 4, 4) === 'ftyp') {
    const brand = bytesToAscii(bytes, 8, 4);
    if (brand.startsWith('qt')) return 'mov';
    if (brand === 'M4A ') return 'm4a';
    return 'mp4';
  }
  if (startsWith(bytes, [0x49, 0x44, 0x33]) || startsWith(bytes, [0xff, 0xfb]) || startsWith(bytes, [0xff, 0xf3])) return 'mp3';
  if (startsWith(bytes, [0x4f, 0x67, 0x67, 0x53])) return 'ogg';
  if (startsWith(bytes, [0x66, 0x4c, 0x61, 0x43])) return 'flac';
  if (startsWith(bytes, [0xff, 0xf1]) || startsWith(bytes, [0xff, 0xf9])) return 'aac';
  return null;
}
function validateMagicBytes(arrayBuffer, ext) {
  if (!arrayBuffer) return true;
  const detected = detectMagicType(new Uint8Array(arrayBuffer.slice(0, 16)));
  if (!detected) return true;
  if (detected === ext) return true;
  const sameGroup = [['jpg', 'jpeg'], ['webm', 'weba'], ['ogg', 'oga', 'opus'], ['mp4', 'mov', 'm4a']];
  return sameGroup.some(g => g.includes(detected) && g.includes(ext));
}
let schemaPromise = null;
async function ensureSchema(DATABASE) {
  if (schemaPromise) return schemaPromise;
  schemaPromise = (async () => {
    try {
      await DATABASE.prepare(`CREATE TABLE IF NOT EXISTS media (
        url TEXT PRIMARY KEY, fileId TEXT NOT NULL, sha256 TEXT,
        size INTEGER, mime TEXT, created_at INTEGER,
        file_path TEXT, file_path_at INTEGER)`).run();
      await DATABASE.prepare(`CREATE TABLE IF NOT EXISTS qr_slots (
        id TEXT PRIMARY KEY, url TEXT,
        created_at INTEGER NOT NULL, updated_at INTEGER)`).run();
      for (const col of [
        'ADD COLUMN sha256 TEXT', 'ADD COLUMN size INTEGER',
        'ADD COLUMN mime TEXT', 'ADD COLUMN created_at INTEGER',
        'ADD COLUMN file_path TEXT', 'ADD COLUMN file_path_at INTEGER',
      ]) {
        try { await DATABASE.prepare(`ALTER TABLE media ${col}`).run(); }
        catch (_) {   }
      }
      for (const idx of [
        'CREATE UNIQUE INDEX IF NOT EXISTS idx_media_sha256 ON media(sha256)',
        'CREATE INDEX IF NOT EXISTS idx_media_created_at ON media(created_at DESC)',
        'CREATE INDEX IF NOT EXISTS idx_qr_slots_created_at ON qr_slots(created_at DESC)',
      ]) {
        try { await DATABASE.prepare(idx).run(); } catch (_) {   }
      }
    } catch (e) {
      console.error('建表失败, 将用旧表回退逻辑继续:', e);
      schemaPromise = null;
      throw e;
    }
  })();
  return schemaPromise;
}
export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    const domain = normalizeDomain(env.DOMAIN);
    const DATABASE = env.DATABASE;
    const USERNAME = env.USERNAME;
    const PASSWORD = env.PASSWORD;
    const adminPath = normalizeAdminPath(env.ADMIN_PATH);
    const enableAuth = env.ENABLE_AUTH === 'true';
    const TG_BOT_TOKEN = env.TG_BOT_TOKEN;
    const TG_CHAT_ID = env.TG_CHAT_ID;
    if (!DATABASE || !domain || !TG_BOT_TOKEN || !TG_CHAT_ID) {
      return jsonResponse({ error: '服务未完成配置，请检查 DATABASE、DOMAIN、TG_BOT_TOKEN、TG_CHAT_ID。' }, 500);
    }
    try { await ensureSchema(DATABASE); } catch (_) {   }
    const slotPageMatch = pathname.match(/^\/q\/([^/]+)$/);
    if (slotPageMatch) {
      const slotId = slotPageMatch[1];
      if (request.method === 'POST') return await handleQrSlotUpload(request, DATABASE, slotId, domain, TG_BOT_TOKEN, TG_CHAT_ID);
      if (request.method === 'GET' || request.method === 'HEAD') return await handleQrSlotPage(DATABASE, slotId, domain);
      return methodNotAllowed('GET, HEAD, POST');
    }
    if (pathname === '/qr' || pathname === '/qr/') {
      const authErr = requireAuth(request, USERNAME, PASSWORD);
      if (authErr) return authErr;
      if (request.method === 'GET' || request.method === 'HEAD') return await handleQrManagePage(DATABASE, domain);
      return methodNotAllowed('GET, HEAD');
    }
    if (pathname === '/qr/slots') {
      const authErr = requireAuth(request, USERNAME, PASSWORD);
      if (authErr) return authErr;
      if (request.method === 'POST') return await handleCreateQrSlot(DATABASE, domain, request);
      if (request.method === 'GET' || request.method === 'HEAD') return await handleListQrSlots(DATABASE, domain, request);
      return methodNotAllowed('GET, POST');
    }
    const slotApiMatch = pathname.match(/^\/qr\/slots\/([^/]+)$/);
    if (slotApiMatch) {
      if (request.method === 'DELETE') {
        const authErr = requireAuth(request, USERNAME, PASSWORD);
        if (authErr) return authErr;
        return await handleDeleteQrSlot(DATABASE, slotApiMatch[1]);
      }
      return methodNotAllowed('DELETE');
    }
    switch (pathname) {
      case '/':
        return await handleRootRequest(request, USERNAME, PASSWORD, enableAuth, ctx);
      case `/${adminPath}`:
        return await handleAdminRequest(DATABASE, request, USERNAME, PASSWORD);
      case '/upload':
        return request.method === 'POST' ? await handleUploadRequest(request, DATABASE, enableAuth, USERNAME, PASSWORD, domain, TG_BOT_TOKEN, TG_CHAT_ID) : methodNotAllowed('POST');
      case '/bing-images':
        return request.method === 'GET' ? handleBingImagesRequest(request, ctx) : methodNotAllowed('GET');
      case '/delete-images':
        return handleDeleteImagesRequest(request, DATABASE, USERNAME, PASSWORD);
      default:
        return request.method === 'GET' || request.method === 'HEAD' ? await handleImageRequest(request, DATABASE, TG_BOT_TOKEN, ctx) : methodNotAllowed('GET, HEAD');
    }
  }
};
function unauthorized() {
  return new Response('Unauthorized', { status: 401, headers: { 'WWW-Authenticate': 'Basic realm="Admin"', ...HTML_SECURITY_HEADERS } });
}
function requireAuth(request, USERNAME, PASSWORD) {
  return authenticate(request, USERNAME, PASSWORD) ? null : unauthorized();
}
function authenticate(request, USERNAME, PASSWORD) {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader) return false;
  return isValidCredentials(authHeader, USERNAME, PASSWORD);
}
async function handleRootRequest(request, USERNAME, PASSWORD, enableAuth, ctx) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return methodNotAllowed('GET, HEAD');
  }
  const cache = caches.default;
  const cacheKey = new Request(request.url);
  if (enableAuth) {
      const authErr = requireAuth(request, USERNAME, PASSWORD);
      if (authErr) return authErr;
  }
  const cachedResponse = await cache.match(cacheKey);
  if (cachedResponse) {
      return cachedResponse;
  }
  const response = new Response(`
  <!DOCTYPE html>
  <html lang="zh-CN">
  <head>
  <script>try{var _t=localStorage.getItem('tsy-theme');document.documentElement.setAttribute('data-theme',_t==='light'?'light':'dark');}catch(e){document.documentElement.setAttribute('data-theme','dark');}</script>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="description" content="万物-基于Workers的万物服务">
  <meta name="keywords" content="万物,Workers万物, Cloudflare, Workers,telegra.ph, 万物">
  <title>万物-基于Workers的万物服务</title>
  <link rel="icon" href="${FAVICON_DATA_URI}" type="image/x-icon">
  <link rel="preconnect" href="https://cdnjs.cloudflare.com">
  <link rel="preconnect" href="https://cdn.jsdelivr.net">
  <link rel="preconnect" href="https://cn.bing.com">
  <link href="https://cdnjs.cloudflare.com/ajax/libs/twitter-bootstrap/4.6.1/css/bootstrap.min.css" rel="stylesheet" integrity="sha384-zCbKRCUGaJDkqS1kPbPd7TveP5iyJE0EjAuZQTgFLD2ylzuqKfdKlfG/eSrtxUkn" crossorigin="anonymous" />
  <link href="https://cdn.jsdelivr.net/npm/bootstrap-fileinput@5.5.4/css/fileinput.min.css" rel="stylesheet" integrity="sha384-050tnT6Rut24geHR4sQumlpn2H7W45Kz2EkFiUV+yEY9Q0A0hyXX30bzjNo0DCUh" crossorigin="anonymous" />
  <link href="https://cdnjs.cloudflare.com/ajax/libs/toastr.js/2.1.4/toastr.min.css" rel="stylesheet" integrity="sha384-YzEqZ2pBV0i9OmlTyoz75PqwTR8If8GsXBv7HLQclEVqIC3VxIt98/U94ES6CJTR" crossorigin="anonymous" />
  <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/all.min.css" type="text/css" rel="stylesheet" integrity="sha384-DyZ88mC6Up2uqS4h/KRgHuoeGwBcD4Ng9SiP4dIRy0EXTlnuz47vAwmeGwVChigm" crossorigin="anonymous" />
  <style>
:root,html[data-theme="dark"]{--bg:linear-gradient(160deg,#0a0e1c,#131a2e 45%,#2b1a3a);--text:#f8fafc;--muted:rgba(255,255,255,0.72);--card-bg:rgba(255,255,255,0.14);--card-border:rgba(255,255,255,0.35);--card-shadow:0 8px 32px rgba(0,0,0,0.18),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-shadow:0 12px 40px rgba(0,0,0,0.25),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-bg:rgba(255,255,255,0.18);--input-bg:rgba(255,255,255,0.12);--input-bg-focus:rgba(255,255,255,0.16);--glow-opacity:0.35;--veil:linear-gradient(180deg,rgba(10,14,28,0.55),rgba(10,14,28,0.75));--chip-bg:rgba(10,14,28,0.65);--dropdown-bg:rgba(15,23,42,0.85);--link:#a5f3fc;--amber:#fbbf24;--amber-text:#fde68a;--ok-text:#86efac;--err-text:#fda4af;--sel-bg:rgba(251,191,36,0.12);--media-bg:rgba(0,0,0,0.35)}
html[data-theme="light"]{--bg:linear-gradient(160deg,#f1f5f9,#e0e7ff 45%,#fef3c7);--text:#0f172a;--muted:rgba(15,23,42,0.65);--card-bg:rgba(255,255,255,0.65);--card-border:rgba(15,23,42,0.12);--card-shadow:0 8px 32px rgba(15,23,42,0.12),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-shadow:0 12px 40px rgba(15,23,42,0.18),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-bg:rgba(255,255,255,0.9);--input-bg:rgba(255,255,255,0.7);--input-bg-focus:rgba(255,255,255,0.85);--glow-opacity:0.22;--veil:linear-gradient(180deg,rgba(241,245,249,0.35),rgba(241,245,249,0.55));--chip-bg:rgba(255,255,255,0.7);--dropdown-bg:rgba(255,255,255,0.92);--link:#0284c7;--amber:#d97706;--amber-text:#92400e;--ok-text:#15803d;--err-text:#be123c;--sel-bg:rgba(251,191,36,0.18);--media-bg:rgba(15,23,42,0.08)}
.theme-toggle{position:absolute;top:10px;right:10px;width:36px;height:36px;border-radius:999px;border:1px solid var(--card-border);background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);font-size:18px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:var(--card-shadow);z-index:2;transition:transform 0.2s ease,filter 0.2s ease}
.theme-toggle:hover{transform:translateY(-1px);filter:brightness(1.08)}
.card .theme-toggle{right:52px}
      body {
          margin: 0;
          display: flex;
          justify-content: center;
          align-items: center;
          min-height: 100vh;
          position: relative;
          padding: 16px;
          box-sizing: border-box;
          font-family: -apple-system, "PingFang SC", "Microsoft YaHei", "SF Pro Display", sans-serif;
          color: var(--text);
          background: var(--bg);
          overflow-x: hidden;
      }
      .background {
          position: absolute;
          top: 0;
          left: 0;
          width: 100%;
          height: 100%;
          background-size: cover;
          z-index: -1;
          transition: opacity 1s ease-in-out;
          opacity: 1;
      }
      .veil {
          position: fixed;
          inset: 0;
          z-index: 0;
          pointer-events: none;
          background: var(--veil);
      }
      .glow {
          position: fixed;
          border-radius: 50%;
          filter: blur(80px);
          opacity: var(--glow-opacity);
          pointer-events: none;
          z-index: 0;
      }
      .glow-amber { width: 420px; height: 420px; top: -80px; left: -60px; background: #f59e0b; }
      .glow-rose { width: 380px; height: 380px; right: -80px; top: 30%; background: #fb7185; }
      .glow-violet { width: 460px; height: 460px; left: 30%; bottom: -140px; background: #8b5cf6; }
      .card {
          background: var(--card-bg);
          backdrop-filter: blur(20px) saturate(160%);
          -webkit-backdrop-filter: blur(20px) saturate(160%);
          border: 1px solid var(--card-border);
          border-radius: 24px;
          box-shadow: var(--card-shadow);
          padding: 24px;
          width: 90%;
          max-width: 420px;
          text-align: center;
          margin: 0 auto;
          position: relative;
          z-index: 1;
          color: var(--text);
          transition: transform 0.25s ease, box-shadow 0.25s ease;
      }
      .card:hover {
          transform: translateY(-2px);
          box-shadow: var(--card-hover-shadow);
      }
      .title {
          font-size: 28px;
          font-weight: 800;
          letter-spacing: 0.04em;
          background: linear-gradient(90deg, #22d3ee, #818cf8, #c084fc);
          -webkit-background-clip: text;
          background-clip: text;
          color: transparent;
          margin-bottom: 8px;
      }
      .card-body { color: var(--text); }
      .card .btn {
          border-radius: 999px;
          font-weight: 700;
          letter-spacing: 0.02em;
          padding: 9px 18px;
          border: 1px solid var(--card-border);
          transition: transform 0.2s ease, filter 0.2s ease, box-shadow 0.2s ease;
      }
      .card .btn:hover { transform: translateY(-1px); filter: brightness(1.08); }
      .card .btn.btn-light, .card .btn.btn-primary {
          background: linear-gradient(135deg, #22d3ee, #818cf8, #c084fc);
          color: #fff;
          box-shadow: 0 8px 24px rgba(129, 140, 248, 0.45);
      }
      .card .btn.btn-danger {
          background: linear-gradient(135deg, #fb7185, #f43f5e);
          color: #fff;
          box-shadow: 0 8px 24px rgba(244, 63, 94, 0.35);
      }
      .card .form-control, .card textarea.form-control {
          background: var(--input-bg);
          backdrop-filter: blur(20px) saturate(160%);
          -webkit-backdrop-filter: blur(20px) saturate(160%);
          border: 1px solid var(--card-border);
          border-radius: 14px;
          color: var(--text);
      }
      .card .form-control:focus, .card textarea.form-control:focus {
          border-color: rgba(255, 255, 255, 0.75);
          box-shadow: 0 0 0 3px rgba(129, 140, 248, 0.35);
          outline: none;
          color: var(--text);
          background: var(--input-bg-focus);
      }
      .card .file-input, .card .file-drop-zone, .card .file-caption {
          background: var(--input-bg);
          backdrop-filter: blur(20px) saturate(160%);
          -webkit-backdrop-filter: blur(20px) saturate(160%);
          border: 1px solid var(--card-border);
          border-radius: 14px;
          color: var(--text);
      }
      .card .file-caption-name { color: var(--muted); }
      .uniform-height {
          margin-top: 20px;
      }
      #viewCacheBtn {
          position: absolute;
          top: 10px;
          right: 10px;
          background: none;
          border: none;
          color: var(--muted);
          cursor: pointer;
          font-size: 24px;
          transition: color 0.3s ease;
      }
      #viewCacheBtn:hover {
          color: var(--amber);
      }
      #cacheContent {
          margin-top: 20px;
          max-height: 200px;
          border-radius: 14px;
          overflow-y: auto;
      }
      .cache-title {
          text-align: left;
          margin-bottom: 10px;
          color: var(--text);
          font-weight: 700;
      }
      .cache-item {
          display: block;
          cursor: pointer;
          border-radius: 12px;
          border: 1px solid rgba(255, 255, 255, 0.25);
          background: var(--input-bg);
          backdrop-filter: blur(20px) saturate(160%);
          -webkit-backdrop-filter: blur(20px) saturate(160%);
          box-shadow: var(--card-shadow);
          transition: transform 0.25s ease, box-shadow 0.25s ease, background-color 0.3s ease;
          text-align: left;
          padding: 10px;
          color: var(--text);
      }
      .cache-item:hover {
          background: var(--card-hover-bg);
          transform: translateY(-2px);
          box-shadow: var(--card-hover-shadow);
      }
      .project-link {
          font-size: 14px;
          text-align: center;
          margin-top: 5px;
          margin-bottom: 0;
          color: var(--muted);
      }
      .project-link a { color: var(--link); text-decoration: none; }
      .project-link a:hover { color: var(--amber); }
      textarea.form-control {
          max-height: 200px;
          overflow-y: hidden;
          resize: none;
      }
      .rec-wrap {
          margin-top: 14px;
          padding-top: 12px;
          border-top: 1px dashed var(--card-border);
      }
      .rec-tip {
          font-size: 12px;
          color: var(--muted);
          margin-bottom: 10px;
      }
      .rec-btn {
          width: 100%;
          border: 1px solid rgba(251, 191, 36, 0.45);
          border-radius: 999px;
          padding: 14px 10px;
          font-size: 16px;
          font-weight: 700;
          letter-spacing: 0.02em;
          background: linear-gradient(135deg, rgba(251, 191, 36, 0.28), rgba(251, 113, 133, 0.28));
          color: #fff;
          box-shadow: 0 8px 24px rgba(251, 191, 36, 0.25);
          cursor: pointer;
          outline: none;
          touch-action: none;
          user-select: none;
          -webkit-user-select: none;
          transition: transform 0.2s ease, filter 0.2s ease, box-shadow 0.2s ease;
      }
      .rec-btn:hover { transform: translateY(-1px); filter: brightness(1.08); }
      .rec-btn i {
          margin-right: 8px;
      }
      .rec-btn.recording {
          background: linear-gradient(135deg, #f43f5e, #f59e0b);
          color: #fff;
          border-color: rgba(255, 255, 255, 0.35);
          animation: recPulse 1s ease-in-out infinite;
      }
      @keyframes recPulse {
          0%, 100% { transform: scale(1); box-shadow: 0 0 0 0 rgba(244, 63, 94, 0.5); }
          50% { transform: scale(1.02); box-shadow: 0 0 0 10px rgba(245, 158, 11, 0); }
      }
      .rec-time {
          font-size: 13px;
          color: var(--amber);
          min-height: 18px;
          margin-top: 8px;
          font-variant-numeric: tabular-nums;
      }
      .rec-error {
          font-size: 12px;
          color: var(--err-text);
          min-height: 14px;
          margin-top: 4px;
      }
      .rec-ok {
          font-size: 12px;
          color: var(--ok-text);
          min-height: 14px;
          margin-top: 4px;
      }
  </style>
</head>
<body>
  <div class="background" id="background"></div>
  <div class="veil"></div>
  <div class="glow glow-amber"></div>
  <div class="glow glow-rose"></div>
  <div class="glow glow-violet"></div>
  <div class="card">
      <div class="title">万物皆可</div>
      <button type="button" class="theme-toggle" title="切换亮色">☀</button>
      <button type="button" class="btn" id="viewCacheBtn" title="查看历史记录"><i class="fas fa-clock"></i></button>
      <div class="card-body">
          <form id="uploadForm" action="/upload" method="post" enctype="multipart/form-data">
              <div class="file-input-container">
                  <input id="fileInput" name="file" type="file" class="form-control-file" data-browse-on-zone-click="true" multiple>
              </div>
              <div class="rec-wrap">
                  <div class="rec-tip"><i class="fas fa-microphone-alt"></i> 点击开始录音，再次点击结束并自动上传语音</div>
                  <button type="button" class="rec-btn" id="recBtn">
                      <i class="fas fa-microphone"></i><span id="recLabel">点击开始录音</span>
                  </button>
                  <div class="rec-time" id="recTime"></div>
                  <div class="rec-error" id="recError"></div>
                  <div class="rec-ok" id="recOk"></div>
              </div>
              <div class="form-group mb-3 uniform-height" style="display: none;">
                  <button type="button" class="btn btn-light mr-2" id="urlBtn">URL</button>
                  <button type="button" class="btn btn-light mr-2" id="bbcodeBtn">BBCode</button>
                  <button type="button" class="btn btn-light" id="markdownBtn">Markdown</button>
              </div>
              <div class="form-group mb-3 uniform-height" style="display: none;">
                  <textarea class="form-control" id="fileLink" readonly></textarea>
              </div>
              <div id="cacheContent" style="display: none;"></div>
          </form>
      </div>
      <p class="project-link"> GitHub - <a href="https://github.com/QDwbd" target="_blank" rel="noopener noreferrer">qing</a> &nbsp;|&nbsp; <a href="/qr" rel="noopener noreferrer">二维码</a></p>
      <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js" type="application/javascript" integrity="sha384-vtXRMe3mGCbOeY7l30aIg8H9p3GdeSe4IFlP6G8JMa7o7lXvnz3GFKzPxzJdPfGK" crossorigin="anonymous"></script>
      <script src="https://cdn.jsdelivr.net/npm/bootstrap-fileinput@5.5.4/js/fileinput.min.js" type="application/javascript" integrity="sha384-a5qk6ZtznOuv6rw6puJRJvm+UYoBkduX9/aa1v+hI0GiPTqTX6D3Et5t1s2YEVuk" crossorigin="anonymous"></script>
      <script src="https://cdn.jsdelivr.net/npm/bootstrap-fileinput@5.5.4/js/locales/zh.min.js" type="application/javascript" integrity="sha384-PriT6voqWGiQJIxCCqJKA3KgB4KNVDjtywGHWn6hSM/nKw1nzFEIG7jE3cqn7GEB" crossorigin="anonymous"></script>
      <script src="https://cdnjs.cloudflare.com/ajax/libs/toastr.js/2.1.4/toastr.min.js" type="application/javascript" integrity="sha384-VDls8ImYGI8SwVxpmjX2Bn27U2TcNodzTNROTusVEWO55+lmL+H9NczoQJk6mwZR" crossorigin="anonymous"></script>
      <script>
      async function fetchBingImages() {
        try {
          const response = await fetch('/bing-images');
          if (!response.ok) return [];
          const data = await response.json();
          return Array.isArray(data.data) ? data.data.map(image => image.url).filter(Boolean) : [];
        } catch (error) {
          console.warn('背景图获取失败:', error);
          return [];
        }
      }
      async function setBackgroundImages() {
        const images = await fetchBingImages();
        const backgroundDiv = document.getElementById('background');
        if (images.length === 0) {
          backgroundDiv.style.background = document.documentElement.getAttribute('data-theme') === 'light' ? 'linear-gradient(135deg, #e0e7ff 0%, #fef3c7 100%)' : 'linear-gradient(135deg, #0f172a 0%, #312e81 55%, #431407 100%)';
          return;
        }
        backgroundDiv.style.backgroundImage = 'url(' + images[0] + ')';
        let index = 0;
        let currentBackgroundDiv = backgroundDiv;
        setInterval(() => {
          const nextIndex = (index + 1) % images.length;
          const nextBackgroundDiv = document.createElement('div');
          nextBackgroundDiv.className = 'background next';
          nextBackgroundDiv.style.backgroundImage = 'url(' + images[nextIndex] + ')';
          document.body.appendChild(nextBackgroundDiv);
          nextBackgroundDiv.style.opacity = 0;
          setTimeout(() => {
            nextBackgroundDiv.style.opacity = 1;
          }, 50);
          setTimeout(() => {
            document.body.removeChild(currentBackgroundDiv);
            currentBackgroundDiv = nextBackgroundDiv;
            index = nextIndex;
          }, 1000);
        }, 5000);
      }
      $(document).ready(function() {
        let originalImageURLs = [];
        let isCacheVisible = false;
        initFileInput();
        setBackgroundImages();
        function initFileInput() {
          $("#fileInput").fileinput({
            theme: 'fa',
            language: 'zh',
            browseClass: "btn btn-primary",
            removeClass: "btn btn-danger",
            showUpload: false,
            showPreview: false,
          }).on('filebatchselected', handleFileSelection)
            .on('fileclear', handleFileClear);
        }
        async function handleFileSelection() {
          const files = $('#fileInput')[0].files;
          for (let i = 0; i < files.length; i++) {
            const file = files[i];
            const fileHash = await calculateFileHash(file);
            const cachedData = getCachedData(fileHash);
            if (cachedData) {
                handleCachedFile(cachedData);
            } else {
                await uploadFile(file, fileHash);
            }
          }
        }
        function readUploadCache() {
            try { const d = JSON.parse(localStorage.getItem('uploadCache')); return Array.isArray(d) ? d : []; }
            catch (e) { return []; }
        }
        function writeUploadCache(cacheData) {
            try { localStorage.setItem('uploadCache', JSON.stringify(cacheData)); }
            catch (e) { }
        }
        function getCachedData(fileHash) {
            return readUploadCache().find(item => item.hash === fileHash);
        }
        function handleCachedFile(cachedData) {
            if (!originalImageURLs.includes(cachedData.url)) {
                originalImageURLs.push(cachedData.url);
                updateFileLinkDisplay();
                toastr.info('已从缓存中读取数据');
            }
        }
        function updateFileLinkDisplay() {
            $('#fileLink').val(originalImageURLs.join('\\n\\n'));
            $('.form-group').show();
            adjustTextareaHeight($('#fileLink')[0]);
        }
        async function calculateFileHash(file) {
          const arrayBuffer = await file.arrayBuffer();
          const hashBuffer = await crypto.subtle.digest('SHA-256', arrayBuffer);
          const hashArray = Array.from(new Uint8Array(hashBuffer));
          return hashArray.map(byte => byte.toString(16).padStart(2, '0')).join('');
        }
        function isFileInCache(fileHash) {
          return readUploadCache().some(item => item.hash === fileHash);
        }
        async function uploadFile(file, fileHash) {
          try {
            toastr.info('上传中...', '', { timeOut: 0 });
            const interfaceInfo = {
              acceptTypes: ${JSON.stringify(Object.values(EXT_TO_MIME))},
              maxFileSize: ${MAX_FILE_SIZE},
            };
            const acceptedTypes = ${JSON.stringify(Object.values(EXT_TO_MIME))};
            const isAcceptedType = acceptedTypes.includes(file.type) ||
              file.type.startsWith('image/') || file.type.startsWith('video/') || file.type.startsWith('audio/');
            if (!isAcceptedType) {
              toastr.error('仅支持图片、视频或音频格式的文件。');
              return;
            }
            if (file.size > interfaceInfo.maxFileSize) {
              toastr.error('文件必须≤20MB');
              return;
            }
            const formData = new FormData($('#uploadForm')[0]);
            formData.set('file', file, file.name);
            const uploadResponse = await fetch('/upload', { method: 'POST', body: formData });
            const responseData = await handleUploadResponse(uploadResponse);
            if (responseData.error) {
              toastr.error(responseData.error);
            } else {
              originalImageURLs.push(responseData.data);
              $('#fileLink').val(originalImageURLs.join('\\n\\n'));
              $('.form-group').show();
              adjustTextareaHeight($('#fileLink')[0]);
              toastr.success('文件上传成功！');
              saveToLocalCache(responseData.data, file.name, fileHash);
            }
          } catch (error) {
            console.error('处理文件时出现错误:', error);
            const msg = (error && error.message) ? '文件处理失败：' + error.message : '文件处理失败！';
            $('#fileLink').val(msg);
            toastr.error(msg);
          } finally {
            toastr.clear();
          }
        }
        async function handleUploadResponse(response) {
          const text = await response.text();
          let data = null;
          try { data = JSON.parse(text); } catch (e) { data = null; }
          if (response.ok) {
            return data || { error: '服务返回异常，未收到有效数据' };
          }
          const reason = (data && data.error) || ('服务返回错误(HTTP ' + response.status + ')：' + (text || '(空)').slice(0, 300));
          return { error: reason };
        }
        $(document).on('paste', async function(event) {
          const clipboardData = event.originalEvent.clipboardData;
          if (clipboardData && clipboardData.items) {
            for (let i = 0; i < clipboardData.items.length; i++) {
              const item = clipboardData.items[i];
              if (item.kind === 'file') {
                const pasteFile = item.getAsFile();
                const dataTransfer = new DataTransfer();
                const existingFiles = $('#fileInput')[0].files;
                for (let j = 0; j < existingFiles.length; j++) {
                  dataTransfer.items.add(existingFiles[j]);
                }
                dataTransfer.items.add(pasteFile);
                $('#fileInput')[0].files = dataTransfer.files;
                $('#fileInput').trigger('change');
                break;
              }
            }
          }
        });
        $('#urlBtn, #bbcodeBtn, #markdownBtn').on('click', function() {
          const fileLinks = originalImageURLs.map(url => url.trim()).filter(url => url !== '');
          if (fileLinks.length > 0) {
            let formattedLinks = '';
            switch ($(this).attr('id')) {
              case 'urlBtn':
                formattedLinks = fileLinks.join('\\n\\n');
                break;
              case 'bbcodeBtn':
                formattedLinks = fileLinks.map(url => '[img]' + url + '[/img]').join('\\n\\n');
                break;
              case 'markdownBtn':
                formattedLinks = fileLinks.map(url => '![image](' + url + ')').join('\\n\\n');
                break;
              default:
                formattedLinks = fileLinks.join('\\n');
            }
            $('#fileLink').val(formattedLinks);
            adjustTextareaHeight($('#fileLink')[0]);
            copyToClipboardWithToastr(formattedLinks);
          }
        });
        function handleFileClear(event) {
          $('#fileLink').val('');
          adjustTextareaHeight($('#fileLink')[0]);
          hideButtonsAndTextarea();
          originalImageURLs = [];
        }
        function adjustTextareaHeight(textarea) {
          textarea.style.height = '1px';
          textarea.style.height = (textarea.scrollHeight > 200 ? 200 : textarea.scrollHeight) + 'px';
          if (textarea.scrollHeight > 200) {
            textarea.style.overflowY = 'auto';
          } else {
            textarea.style.overflowY = 'hidden';
          }
        }
        function copyToClipboardWithToastr(text) {
          const input = document.createElement('textarea');
          input.value = text;
          document.body.appendChild(input);
          input.select();
          document.execCommand('copy');
          document.body.removeChild(input);
          toastr.success('已复制到剪贴板', '', { timeOut: 300 });
        }
        function hideButtonsAndTextarea() {
          $('#urlBtn, #bbcodeBtn, #markdownBtn, #fileLink').parent('.form-group').hide();
        }
        function saveToLocalCache(url, fileName, fileHash) {
          const timestamp = new Date().toLocaleString('zh-CN', { hour12: false });
          const cacheData = readUploadCache().filter(item => item.hash !== fileHash);
          cacheData.push({ url, fileName, hash: fileHash, timestamp });
          while (cacheData.length > ${MAX_LOCAL_CACHE_ITEMS}) cacheData.shift();
          writeUploadCache(cacheData);
        }
        $('#viewCacheBtn').on('click', function() {
          const cacheData = readUploadCache();
          const cacheContent = $('#cacheContent');
          cacheContent.empty();
          if (isCacheVisible) {
            cacheContent.hide();
            $('#fileLink').val('');
            $('#fileLink').parent('.form-group').hide();
            isCacheVisible = false;
          } else {
            if (cacheData.length > 0) {
              cacheData.slice().reverse().forEach((item) => {
                const listItem = $('<div class="cache-item"></div>')
                  .text(item.timestamp + ' - ' + item.fileName)
                  .data('url', item.url);
                cacheContent.append(listItem);
                cacheContent.append('<br>');
              });
              cacheContent.show();
            } else {
              cacheContent.append('<div>还没有记录哦！</div>').show();
            }
            isCacheVisible = true;
          }
        });
        $(document).on('click', '.cache-item', function() {
          const url = $(this).data('url');
          originalImageURLs = [];
          $('#fileLink').val('');
          originalImageURLs.push(url);
          $('#fileLink').val(originalImageURLs.map(url => url.trim()).join('\\n\\n'));
          $('.form-group').show();
          adjustTextareaHeight($('#fileLink')[0]);
        });
      });
    </script>
<script>
(function () {
  var btn = document.getElementById('recBtn');
  if (!btn) { return; }
  var label = document.getElementById('recLabel');
  var timeEl = document.getElementById('recTime');
  var errEl = document.getElementById('recError');
  var okEl = document.getElementById('recOk');
  var state = { stream: null, mr: null, chunks: [], start: 0, timer: null, rec: false, starting: false, mime: '', ignore: false };
  function setErr(t) { if (errEl) { errEl.textContent = t || ''; } }
  function setOk(t) { if (okEl) { okEl.textContent = t || ''; } }
  function resetUI() {
    btn.classList.remove('recording');
    if (label) { label.textContent = '点击开始录音'; }
    if (timeEl) { timeEl.textContent = ''; }
  }
  function secsText(ms) {
    var s = Math.floor(ms / 1000), m = Math.floor(s / 60);
    function p(n) { return (n < 10 ? '0' : '') + n; }
    return p(m) + ':' + p(s % 60);
  }
  function pickMime() {
    var list = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg'];
    if (!window.MediaRecorder) return '';
    for (var i = 0; i < list.length; i++) {
      if (window.MediaRecorder.isTypeSupported && window.MediaRecorder.isTypeSupported(list[i])) return list[i];
    }
    return '';
  }
  function beginRec() {
    if (state.rec || state.starting) { return; }
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      setErr('当前浏览器不支持录音，请更换最新版浏览器'); return;
    }
    if (!window.MediaRecorder) {
      setErr('当前浏览器不支持录音(MediaRecorder)，请更换浏览器'); return;
    }
    setErr(''); setOk('');
    state.starting = true;
    navigator.mediaDevices.getUserMedia({ audio: true }).then(function (stream) {
      state.starting = false;
      var mime = pickMime();
      var mr;
      try { mr = mime ? new MediaRecorder(stream, { mimeType: mime }) : new MediaRecorder(stream); }
      catch (e) {
        try { mr = new MediaRecorder(stream); }
        catch (e2) { stream.getTracks().forEach(function (t) { t.stop(); }); setErr('无法启动录音，请更换浏览器'); resetUI(); return; }
      }
      state.stream = stream; state.mr = mr;
      state.mime = mr.mimeType || mime || 'audio/webm';
      state.chunks = []; state.ignore = false;
      mr.ondataavailable = function (e) { if (e.data && e.data.size > 0) { state.chunks.push(e.data); } };
      mr.onstop = function () { finalizeRec(); };
      try { mr.start(); } catch (e) { setErr('无法启动录音'); resetUI(); return; }
      state.rec = true;
      state.start = Date.now();
      btn.classList.add('recording');
      label.textContent = '正在录音，点击结束';
      timeEl.textContent = '00:00';
      clearInterval(state.timer);
      state.timer = setInterval(function () {
        if (!state.rec) { return; }
        timeEl.textContent = secsText(Date.now() - state.start);
        if (Date.now() - state.start >= 60000) {
          timeEl.textContent = '01:00';
          stopRec();
        }
      }, 200);
    }).catch(function () {
      state.starting = false;
      setErr('无法访问麦克风，请允许麦克风权限后重试');
      resetUI();
    });
  }
  function cleanupStream() {
    clearInterval(state.timer);
    try { if (state.stream) { state.stream.getTracks().forEach(function (t) { t.stop(); }); } } catch (e) {}
    state.mr = null; state.stream = null;
  }
  function extForMime(mime) {
    var t = String(mime || '').toLowerCase();
    if (t.indexOf('mp4') >= 0) return 'm4a';
    if (t.indexOf('ogg') >= 0) return 'ogg';
    if (t.indexOf('webm') >= 0) return 'weba';
    return 'wav';
  }
  function finalizeRec() {
    clearInterval(state.timer);
    try { if (state.stream) { state.stream.getTracks().forEach(function (t) { t.stop(); }); } } catch (e) {}
    state.mr = null; state.stream = null;
    resetUI();
    if (state.ignore) { state.ignore = false; state.chunks = []; setErr('已取消录音'); return; }
    var dur = Date.now() - state.start;
    var parts = state.chunks;
    state.chunks = [];
    if (dur < 800 || parts.length === 0) {
      setErr('录音太短，请多录几秒再点击结束');
      return;
    }
    try {
      var type = state.mime || 'audio/webm';
      var blob = new Blob(parts, { type: type });
      var ext = extForMime(type);
      var file = new File([blob], 'voice_' + Date.now() + '.' + ext, { type: type });
      if (file.size > ${MAX_FILE_SIZE}) { setErr('录音文件超过 20MB 上限，请缩短录音时长'); return; }
      uploadVoiceFile(file);
    } catch (ex) {
      setErr('录音处理失败：' + (ex && ex.message ? ex.message : ex));
    }
  }
  function uploadVoiceFile(file) {
    setErr(''); setOk('正在上传语音…');
    var link = document.getElementById('fileLink');
    var before = link ? (link.value || '').length : 0;
    try {
      var dt = new DataTransfer();
      dt.items.add(file);
      var input = document.getElementById('fileInput');
      input.files = dt.files;
      if (window.jQuery) { window.jQuery(input).trigger('change'); } else { input.dispatchEvent(new Event('change', { bubbles: true })); }
    } catch (e) {
      setErr('无法自动上传，请改用上传按钮选择音频文件'); setOk(''); return;
    }
    var started = Date.now();
    var iv = setInterval(function () {
      var val = link ? (link.value || '') : '';
      if (val.length > before) {
        clearInterval(iv);
        if (val.indexOf('失败') >= 0) { setOk(''); } else { setOk('上传完成 ✓'); }
      } else if (Date.now() - started > 20000) {
        clearInterval(iv); setOk('');
      }
    }, 250);
  }
  function stopRec() {
    if (!state.rec) { resetUI(); return; }
    state.rec = false;
    clearInterval(state.timer);
    if (state.mr && state.mr.state !== 'inactive') { try { state.mr.stop(); } catch (e) {} }
    else { finalizeRec(); }
  }
  function toggleRec() {
    if (state.rec) { stopRec(); }
    else if (!state.starting) { beginRec(); }
  }
  btn.addEventListener('click', function (ev) {
    ev.preventDefault();
    toggleRec();
  });
})();
<script>(function(){var K='tsy-theme';function apply(t){document.documentElement.setAttribute('data-theme',t);try{localStorage.setItem(K,t);}catch(e){}var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].textContent=(t==='light'?'🌙':'☀');bs[i].setAttribute('title',t==='light'?'\u5207\u6362\u6697\u8272':'\u5207\u6362\u4eae\u8272');}}window.__tsyThemeToggle=function(){apply(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');};function init(){var s='dark';try{s=localStorage.getItem(K)||'dark';}catch(e){}apply(s==='light'?'light':'dark');var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].addEventListener('click',window.__tsyThemeToggle);}}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',init);}else{init();}})();</script>
</body>
</html>
`, { headers: { 'Content-Type': 'text/html;charset=UTF-8', 'Cache-Control': 'public, max-age=300', ...HTML_SECURITY_HEADERS } });
  await putCache(ctx, cache, cacheKey, response.clone());
  return response;
}
async function handleAdminRequest(DATABASE, request, USERNAME, PASSWORD) {
  const authErr = requireAuth(request, USERNAME, PASSWORD);
  if (authErr) return authErr;
  return await generateAdminPage(DATABASE, request);
}
function isValidCredentials(authHeader, USERNAME, PASSWORD) {
  if (!USERNAME || !PASSWORD || !authHeader.startsWith('Basic ')) return false;
  try {
    const credentials = atob(authHeader.slice(6));
    const separatorIndex = credentials.indexOf(':');
    if (separatorIndex === -1) return false;
    const username = credentials.slice(0, separatorIndex);
    const password = credentials.slice(separatorIndex + 1);
    return safeEqual(username, USERNAME) && safeEqual(password, PASSWORD);
  } catch (error) {
    return false;
  }
}
function safeEqual(value, expected) {
  const len = Math.max(value.length, expected.length);
  let mismatch = value.length === expected.length ? 0 : 1;
  for (let i = 0; i < len; i++) {
    mismatch |= (value.charCodeAt(i) || 0) ^ (expected.charCodeAt(i) || 0);
  }
  return mismatch === 0;
}
function normalizeDomain(domain) {
  return String(domain || '').replace(/^https?:\/\//, '').replace(/\/.*$/, '').trim();
}
function normalizeAdminPath(adminPath) {
  return String(adminPath || 'admin').replace(/^\/+|\/+$/g, '') || 'admin';
}
function jsonResponse(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...HTML_SECURITY_HEADERS, ...headers }
  });
}
function methodNotAllowed(allowedMethods) {
  return new Response('Method Not Allowed', { status: 405, headers: { Allow: allowedMethods, ...HTML_SECURITY_HEADERS } });
}
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  }[char]));
}
function getSafeFileExtension(file, arrayBuffer) {
  const extension = file.name.includes('.') ? file.name.split('.').pop().toLowerCase() : '';
  if (EXT_TO_MIME[extension]) {
    if (file.type && file.type.split('/')[0] !== EXT_TO_MIME[extension].split('/')[0]) {
      throw clientError(400, '文件类型与扩展名不匹配');
    }
    if (arrayBuffer && !validateMagicBytes(arrayBuffer, extension)) {
      throw clientError(400, '文件内容与扩展名不匹配');
    }
    return extension;
  }
  const fromMime = MIME_TO_EXT[file.type];
  if (fromMime) {
    if (arrayBuffer && !validateMagicBytes(arrayBuffer, fromMime)) {
      throw clientError(400, '文件内容与扩展名不匹配');
    }
    return fromMime;
  }
  throw clientError(400, '不支持的文件扩展名');
}
async function generateAdminPage(DATABASE, request) {
  let page = 1, per = 50;
  try {
    const u = new URL(request.url);
    const pp = parseInt(u.searchParams.get('page'), 10);
    const nn = parseInt(u.searchParams.get('per'), 10);
    if (!isNaN(pp) && pp >= 1) page = Math.floor(pp);
    if (!isNaN(nn) && nn >= 1 && nn <= 200) per = Math.floor(nn);
  } catch (e) {   }
  const { items: mediaData, total, totalPages, page: curPage, per: curPer } = await fetchMediaData(DATABASE, page, per);
  const mediaHtml = mediaData.map(({ url, created_at }) => {
    const safeUrl = escapeHtml(url);
    const fileExtension = url.split('.').pop().toLowerCase();
    const timestamp = url.split('/').pop().split('.')[0];
    const mediaType = VIDEO_EXTENSIONS.has(fileExtension) ? '视频' : (AUDIO_EXTENSIONS.has(fileExtension) ? '语音' : '图片');
    return `
    <div class="media-container" data-key="${safeUrl}" onclick="toggleImageSelection(this)">
      <div class="media-type">${mediaType}</div>
      ${mediaType === '视频' ? `
        <video class="gallery-video" style="width: 100%; height: 100%; object-fit: contain;" data-src="${safeUrl}" controls>
          <source src="" type="${fileExtension === 'webm' ? 'video/webm' : fileExtension === 'mov' ? 'video/quicktime' : 'video/mp4'}">
          您的浏览器不支持视频标签。
        </video>
      ` : mediaType === '语音' ? `
        <audio class="gallery-video" controls preload="none" src="${safeUrl}" style="width: 100%; height: 100%; object-fit: contain;">
          您的浏览器不支持音频标签。
        </audio>
      ` : `
        <img class="gallery-image lazy" data-src="${safeUrl}" alt="Image">
      `}
      <div class="upload-time">上传时间: ${new Date(created_at || parseInt(timestamp)).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' })}</div>
    </div>
    `;
  }).join('');
  const html = `
  <!DOCTYPE html>
  <html>
  <head>
    <script>try{var _t=localStorage.getItem('tsy-theme');document.documentElement.setAttribute('data-theme',_t==='light'?'light':'dark');}catch(e){document.documentElement.setAttribute('data-theme','dark');}</script>
    <title>图库</title>
    <link rel="icon" href="${FAVICON_DATA_URI}" type="image/x-icon">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <style>
:root,html[data-theme="dark"]{--bg:linear-gradient(160deg,#0a0e1c,#131a2e 45%,#2b1a3a);--text:#f8fafc;--muted:rgba(255,255,255,0.72);--card-bg:rgba(255,255,255,0.14);--card-border:rgba(255,255,255,0.35);--card-shadow:0 8px 32px rgba(0,0,0,0.18),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-shadow:0 12px 40px rgba(0,0,0,0.25),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-bg:rgba(255,255,255,0.18);--input-bg:rgba(255,255,255,0.12);--input-bg-focus:rgba(255,255,255,0.16);--glow-opacity:0.35;--veil:linear-gradient(180deg,rgba(10,14,28,0.55),rgba(10,14,28,0.75));--chip-bg:rgba(10,14,28,0.65);--dropdown-bg:rgba(15,23,42,0.85);--link:#a5f3fc;--amber:#fbbf24;--amber-text:#fde68a;--ok-text:#86efac;--err-text:#fda4af;--sel-bg:rgba(251,191,36,0.12);--media-bg:rgba(0,0,0,0.35)}
html[data-theme="light"]{--bg:linear-gradient(160deg,#f1f5f9,#e0e7ff 45%,#fef3c7);--text:#0f172a;--muted:rgba(15,23,42,0.65);--card-bg:rgba(255,255,255,0.65);--card-border:rgba(15,23,42,0.12);--card-shadow:0 8px 32px rgba(15,23,42,0.12),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-shadow:0 12px 40px rgba(15,23,42,0.18),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-bg:rgba(255,255,255,0.9);--input-bg:rgba(255,255,255,0.7);--input-bg-focus:rgba(255,255,255,0.85);--glow-opacity:0.22;--veil:linear-gradient(180deg,rgba(241,245,249,0.35),rgba(241,245,249,0.55));--chip-bg:rgba(255,255,255,0.7);--dropdown-bg:rgba(255,255,255,0.92);--link:#0284c7;--amber:#d97706;--amber-text:#92400e;--ok-text:#15803d;--err-text:#be123c;--sel-bg:rgba(251,191,36,0.18);--media-bg:rgba(15,23,42,0.08)}
.theme-toggle{position:absolute;top:10px;right:10px;width:36px;height:36px;border-radius:999px;border:1px solid var(--card-border);background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);font-size:18px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:var(--card-shadow);z-index:2;transition:transform 0.2s ease,filter 0.2s ease}
.theme-toggle:hover{transform:translateY(-1px);filter:brightness(1.08)}
.header .theme-toggle{position:static;width:auto;height:auto;padding:10px 14px;font-size:15px;flex:none}
      body {
        font-family: -apple-system, "PingFang SC", "Microsoft YaHei", "SF Pro Display", sans-serif;
        background: var(--bg);
        color: var(--text);
        margin: 0;
        padding: 20px;
        min-height: 100vh;
        position: relative;
        overflow-x: hidden;
      }
      body::before {
        content: "";
        position: fixed;
        inset: 0;
        background: radial-gradient(600px 400px at 15% 10%, rgba(245, 158, 11, 0.22), transparent 60%), radial-gradient(500px 400px at 85% 20%, rgba(139, 92, 246, 0.22), transparent 60%), radial-gradient(500px 400px at 70% 90%, rgba(251, 113, 133, 0.18), transparent 60%);
        filter: blur(80px);
        opacity: var(--glow-opacity);
        pointer-events: none;
        z-index: 0;
      }
      body > * { position: relative; z-index: 1; }
      .header {
        position: sticky;
        top: 0;
        background: var(--card-bg);
        backdrop-filter: blur(20px) saturate(160%);
        -webkit-backdrop-filter: blur(20px) saturate(160%);
        border: 1px solid var(--card-border);
        z-index: 1000;
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 20px;
        padding: 16px 20px;
        box-shadow: var(--card-shadow);
        border-radius: 20px;
        flex-wrap: wrap;
        color: var(--text);
      }
      .header-left {
        flex: 1;
        display: flex;
        gap: 12px;
        flex-wrap: wrap;
        font-weight: 700;
        letter-spacing: 0.02em;
        font-variant-numeric: tabular-nums;
      }
      .header-right {
        display: flex;
        gap: 10px;
        justify-content: flex-end;
        flex: 1;
        justify-content: flex-end;
        flex-wrap: wrap;
      }
      .gallery {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
        gap: 16px;
      }
      .media-container {
        position: relative;
        overflow: hidden;
        border-radius: 20px;
        background: var(--input-bg);
        backdrop-filter: blur(20px) saturate(160%);
        -webkit-backdrop-filter: blur(20px) saturate(160%);
        border: 1px solid var(--card-border);
        box-shadow: var(--card-shadow);
        aspect-ratio: 1 / 1;
        transition: transform 0.25s ease, box-shadow 0.25s ease;
      }
      .media-type {
        position: absolute;
        top: 10px;
        left: 10px;
        background: var(--chip-bg);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        border: 1px solid var(--card-border);
        color: var(--amber-text);
        padding: 5px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
        z-index: 10;
        cursor: pointer;
      }
      .upload-time {
        position: absolute;
        bottom: 10px;
        left: 10px;
        background: var(--chip-bg);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        padding: 5px 10px;
        border-radius: 999px;
        color: var(--text);
        font-size: 12px;
        font-variant-numeric: tabular-nums;
        z-index: 10;
        display: none;
      }
      .media-container:hover {
        transform: translateY(-2px);
        box-shadow: var(--card-hover-shadow);
      }
      .gallery-image {
        width: 100%;
        height: 100%;
        object-fit: contain;
        transition: opacity 0.3s;
        opacity: 0;
      }
      .gallery-image.loaded {
        opacity: 1;
      }
      .media-container.selected {
        border: 2px solid #fbbf24;
        background: var(--sel-bg);
        box-shadow: 0 0 0 2px rgba(251, 191, 36, 0.35), 0 8px 32px rgba(251, 191, 36, 0.25), inset 0 1px 0 rgba(255, 255, 255, 0.4);
      }
      .media-container.selected::after {
        content: "✓ 已选";
        position: absolute;
        top: 10px;
        right: 10px;
        background: linear-gradient(135deg, #f59e0b, #fb7185);
        color: #fff;
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 700;
        z-index: 11;
      }
      .footer {
        margin-top: 20px;
        text-align: center;
        font-size: 16px;
        color: var(--muted);
      }
      .footer a { color: var(--link); text-decoration: none; font-weight: 700; }
      .footer a:hover { color: #fbbf24; }
      .delete-button, .copy-button {
        color: white;
        border: 1px solid var(--card-border);
        border-radius: 999px;
        padding: 10px 18px;
        cursor: pointer;
        font-weight: 700;
        letter-spacing: 0.02em;
        transition: transform 0.2s ease, filter 0.2s ease, box-shadow 0.2s ease;
        width: auto;
      }
      .delete-button {
        background: linear-gradient(135deg, #fb7185, #f43f5e);
        box-shadow: 0 8px 24px rgba(244, 63, 94, 0.35);
      }
      .copy-button {
        background: linear-gradient(135deg, #22d3ee, #818cf8, #c084fc);
        box-shadow: 0 8px 24px rgba(129, 140, 248, 0.45);
      }
      .delete-button:hover, .copy-button:hover {
        transform: translateY(-1px);
        filter: brightness(1.08);
      }
      .hidden {
        display: none;
      }
      .dropdown {
        position: relative;
        display: inline-block;
      }
      .dropdown-content {
        display: none;
        position: absolute;
        background: var(--dropdown-bg);
        backdrop-filter: blur(20px) saturate(160%);
        -webkit-backdrop-filter: blur(20px) saturate(160%);
        border: 1px solid var(--card-border);
        min-width: 160px;
        box-shadow: var(--card-shadow);
        z-index: 1;
        border-radius: 16px;
      }
      .dropdown-content button {
        color: var(--text);
        padding: 12px 16px;
        text-decoration: none;
        display: block;
        background: none;
        border: none;
        width: 100%;
        text-align: left;
        border-radius: 12px;
      }
      .dropdown-content button:hover {
        background: var(--input-bg);
      }
      .dropdown:hover .dropdown-content {
        display: block;
      }
      @media (max-width: 768px) {
        body { padding: 16px; }
        .header-left, .header-right {
          flex: 1 1 100%;
          justify-content: flex-start;
        }
        .header-right {
          margin-top: 10px;
        }
        .gallery {
          grid-template-columns: repeat(2, 1fr);
        }
      }
    </style>
    <script>
    let selectedCount = 0;
    const selectedKeys = new Set();
    let isAllSelected = false;
    function toggleImageSelection(container) {
      const key = container.getAttribute('data-key');
      container.classList.toggle('selected');
      const uploadTime = container.querySelector('.upload-time');
      if (container.classList.contains('selected')) {
        selectedKeys.add(key);
        selectedCount++;
        uploadTime.style.display = 'block';
      } else {
        selectedKeys.delete(key);
        selectedCount--;
        uploadTime.style.display = 'none';
      }
      updateDeleteButton();
    }
    function updateDeleteButton() {
      const deleteButton = document.getElementById('delete-button');
      const countDisplay = document.getElementById('selected-count');
      countDisplay.textContent = selectedCount;
      const headerRight = document.querySelector('.header-right');
      if (selectedCount > 0) {
        headerRight.classList.remove('hidden');
      } else {
        headerRight.classList.add('hidden');
      }
    }
    async function deleteSelectedImages() {
      if (selectedKeys.size === 0) return;
      const confirmation = confirm('你确定要删除选中的媒体文件吗？此操作无法撤回。');
      if (!confirmation) return;
      const response = await fetch('/delete-images', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(Array.from(selectedKeys))
      });
      if (response.ok) {
        alert('选中的媒体已删除');
        location.reload();
      } else {
        alert('删除失败');
      }
    }
    function copyFormattedLinks(format) {
      const urls = Array.from(selectedKeys).map(url => url.trim()).filter(url => url !== '');
      let formattedLinks = '';
      switch (format) {
        case 'url':
          formattedLinks = urls.join('\\n\\n');
          break;
        case 'bbcode':
          formattedLinks = urls.map(url => '[img]' + url + '[/img]').join('\\n\\n');
          break;
        case 'markdown':
          formattedLinks = urls.map(url => '![image](' + url + ')').join('\\n\\n');
          break;
      }
      navigator.clipboard.writeText(formattedLinks).then(() => {
        alert('复制成功');
      }).catch((err) => {
        alert('复制失败');
      });
    }
    function selectAllImages() {
      const mediaContainers = document.querySelectorAll('.media-container');
      if (isAllSelected) {
        mediaContainers.forEach(container => {
          container.classList.remove('selected');
          const key = container.getAttribute('data-key');
          selectedKeys.delete(key);
          container.querySelector('.upload-time').style.display = 'none';
        });
        selectedCount = 0;
      } else {
        mediaContainers.forEach(container => {
          if (!container.classList.contains('selected')) {
            container.classList.add('selected');
            const key = container.getAttribute('data-key');
            selectedKeys.add(key);
            selectedCount++;
            container.querySelector('.upload-time').style.display = 'block';
          }
        });
      }
      isAllSelected = !isAllSelected;
      updateDeleteButton();
    }
    document.addEventListener('DOMContentLoaded', () => {
      const mediaContainers = document.querySelectorAll('.media-container[data-key]');
      const options = {
        root: null,
        rootMargin: '0px',
        threshold: 0.1
      };
      const mediaObserver = new IntersectionObserver((entries, observer) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            const container = entry.target;
            const mediaType = container.querySelector('.media-type').textContent;
            if (mediaType === '视频') {
              const video = container.querySelector('video');
              if (video && !video.src) {
                video.src = video.dataset.src;
                video.load();
              }
            } else {
              const img = container.querySelector('img');
              if (img && !img.src) {
                img.src = img.dataset.src;
                img.onload = () => img.classList.add('loaded');
              }
            }
            observer.unobserve(container);
          }
        });
      }, options);
      mediaContainers.forEach(container => {
        mediaObserver.observe(container);
      });
    });
  </script>
  </head>
  <body>
    <div class="header">
      <div class="header-left">
        <span>媒体文件 ${total} 个</span>
        <span>第 ${curPage} / ${totalPages} 页</span>
        <span>已选中: <span id="selected-count">0</span>个</span>
      </div>
      <div class="header-right hidden">
        <div class="dropdown">
          <button class="copy-button">复制</button>
          <div class="dropdown-content">
            <button onclick="copyFormattedLinks('url')">URL</button>
            <button onclick="copyFormattedLinks('bbcode')">BBCode</button>
            <button onclick="copyFormattedLinks('markdown')">Markdown</button>
          </div>
        </div>
        <button id="select-all-button" class="delete-button" onclick="selectAllImages()">全选</button>
        <button id="delete-button" class="delete-button" onclick="deleteSelectedImages()">删除</button>
      </div>
      <button type="button" class="theme-toggle" title="切换亮色">☀</button>
    </div>
    <div class="gallery">
      ${mediaHtml}
    </div>
    <div class="footer">
      ${curPage > 1 ? `<a href="?page=${curPage - 1}&per=${curPer}">上一页</a>` : ''}
      ${curPage < totalPages ? `<a href="?page=${curPage + 1}&per=${curPer}">下一页</a>` : ''}
      到底啦
    </div>
<script>(function(){var K='tsy-theme';function apply(t){document.documentElement.setAttribute('data-theme',t);try{localStorage.setItem(K,t);}catch(e){}var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].textContent=(t==='light'?'🌙':'☀');bs[i].setAttribute('title',t==='light'?'\u5207\u6362\u6697\u8272':'\u5207\u6362\u4eae\u8272');}}window.__tsyThemeToggle=function(){apply(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');};function init(){var s='dark';try{s=localStorage.getItem(K)||'dark';}catch(e){}apply(s==='light'?'light':'dark');var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].addEventListener('click',window.__tsyThemeToggle);}}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',init);}else{init();}})();</script>
  </body>
  </html>
  `;
  return new Response(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'private, no-store', ...HTML_SECURITY_HEADERS } });
}
async function fetchMediaData(DATABASE, page = 1, per = 50) {
  page = Math.max(1, Math.floor(page) || 1);
  per = Math.min(200, Math.max(1, Math.floor(per) || 50));
  try {
    const totalRow = await DATABASE.prepare('SELECT COUNT(*) AS c FROM media').first();
    const total = (totalRow && totalRow.c) || 0;
    const totalPages = Math.max(1, Math.ceil(total / per));
    if (page > totalPages) page = totalPages;
    const offset = (page - 1) * per;
    const result = await DATABASE.prepare('SELECT url, fileId, created_at FROM media ORDER BY created_at DESC LIMIT ? OFFSET ?').bind(per, offset).all();
    const items = (result.results || []).map(row => ({ fileId: row.fileId, url: row.url, created_at: row.created_at || null }));
    return { items, total, page, per, totalPages };
  } catch (e) {
    console.warn('fetchMediaData 分页查询失败, 回退旧版全量排序:', e);
    const result = await DATABASE.prepare('SELECT url, fileId FROM media').all();
    const all = (result.results || []).map(row => {
      const ts = parseInt(String(row.url).split('/').pop().split('.')[0], 10);
      return { fileId: row.fileId, url: row.url, created_at: Number.isFinite(ts) ? ts : null, _ts: ts };
    });
    all.sort((a, b) => (b._ts || 0) - (a._ts || 0));
    const total = all.length;
    const totalPages = Math.max(1, Math.ceil(total / per));
    if (page > totalPages) page = totalPages;
    const items = all.slice((page - 1) * per, page * per).map(({ fileId, url, created_at }) => ({ fileId, url, created_at }));
    return { items, total, page, per, totalPages };
  }
}
async function findMediaBySha256(DATABASE, sha256) {
  try {
    const row = await DATABASE.prepare('SELECT url FROM media WHERE sha256 = ?').bind(sha256).first();
    return row ? row.url : null;
  } catch (e) { return null; }
}
async function insertMediaRow(DATABASE, row) {
  try {
    await DATABASE.prepare('INSERT INTO media (url, fileId, sha256, size, mime, created_at, file_path, file_path_at) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL) ON CONFLICT(url) DO NOTHING').bind(row.url, row.fileId, row.sha256, row.size, row.mime, row.created_at).run();
    return;
  } catch (e) {
    await DATABASE.prepare('INSERT INTO media (url, fileId) VALUES (?, ?) ON CONFLICT(url) DO NOTHING').bind(row.url, row.fileId).run();
  }
}
async function getMediaRow(DATABASE, url) {
  try {
    return await DATABASE.prepare('SELECT url, fileId, sha256, size, mime, created_at, file_path, file_path_at FROM media WHERE url = ?').bind(url).first();
  } catch (e) {
    return await DATABASE.prepare('SELECT url, fileId FROM media WHERE url = ?').bind(url).first();
  }
}
async function handleUploadRequest(request, DATABASE, enableAuth, USERNAME, PASSWORD, domain, TG_BOT_TOKEN, TG_CHAT_ID) {
  try {
    if (enableAuth) {
      const authErr = requireAuth(request, USERNAME, PASSWORD);
      if (authErr) return authErr;
    }
    if (!checkUploadRateLimit(request, 'upload')) {
      return jsonResponse({ error: '上传过于频繁，请稍后再试' }, 429);
    }
    const formData = await request.formData();
    const file = formData.get('file');
    const url = await uploadMediaFile(file, DATABASE, domain, TG_BOT_TOKEN, TG_CHAT_ID);
    return jsonResponse({ data: url });
  } catch (error) {
    console.error('上传失败:', error);
    if (isClientError(error)) return jsonResponse({ error: error.message }, error.status);
    return jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
  }
}
async function uploadMediaFile(file, DATABASE, domain, TG_BOT_TOKEN, TG_CHAT_ID) {
  if (!file || typeof file === 'string') throw clientError(400, '缺少文件');
  if (!file.type.startsWith('image/') && !file.type.startsWith('video/') && !file.type.startsWith('audio/')) throw clientError(400, '仅支持图片、视频或音频格式的文件。');
  if (file.size > MAX_FILE_SIZE) throw clientError(400, '文件必须≤20MB');
  const arrayBuffer = await file.arrayBuffer();
  const sha256 = await sha256Hex(arrayBuffer);
  const fileExtension = getSafeFileExtension(file, arrayBuffer);
  const mime = EXT_TO_MIME[fileExtension];
  const existingUrl = await findMediaBySha256(DATABASE, sha256);
  if (existingUrl) return existingUrl;
  const uploadFormData = new FormData();
  uploadFormData.append("chat_id", TG_CHAT_ID);
  uploadFormData.append("document", new File([arrayBuffer], file.name, { type: file.type || mime }));
  const telegramResponse = await fetch(`https://api.telegram.org/bot${TG_BOT_TOKEN}/sendDocument`, { method: 'POST', body: uploadFormData });
  if (!telegramResponse.ok) {
    let desc = '';
    try { const d = await telegramResponse.json(); desc = d.description || ''; } catch (_) {}
    console.error('Telegram sendDocument 失败:', telegramResponse.status, desc);
    throw clientError(502, '上传到 Telegram 失败，请稍后重试');
  }
  const responseData = await telegramResponse.json();
  let fileId;
  if (responseData.result.video) fileId = responseData.result.video.file_id;
  else if (responseData.result.audio) fileId = responseData.result.audio.file_id;
  else if (responseData.result.voice) fileId = responseData.result.voice.file_id;
  else if (responseData.result.document) fileId = responseData.result.document.file_id;
  else if (responseData.result.sticker) fileId = responseData.result.sticker.file_id;
  else { console.error('Telegram 返回无 fileId:', responseData); throw clientError(502, '上传到 Telegram 失败，请稍后重试'); }
  const imageURL = `https://${domain}/${Date.now()}-${sha256.slice(0, 12)}-${crypto.randomUUID().slice(0, 8)}.${fileExtension}`;
  try {
    await insertMediaRow(DATABASE, { url: imageURL, fileId, sha256, size: file.size, mime, created_at: Date.now() });
  } catch (e) {
    const dupUrl = await findMediaBySha256(DATABASE, sha256);
    if (dupUrl) return dupUrl;
    throw e;
  }
  return imageURL;
}
async function fetchTelegramFilePath(fileId, TG_BOT_TOKEN) {
  const delays = [200, 400, 800];
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetch(`https://api.telegram.org/bot${TG_BOT_TOKEN}/getFile?file_id=${encodeURIComponent(fileId)}`);
      if (res.ok) {
        const fileData = await res.json();
        if (fileData.ok && fileData.result && fileData.result.file_path) return fileData.result.file_path;
        lastError = new Error('Telegram 未返回 file_path');
      } else {
        lastError = clientError(502, '获取文件失败');
        if (!(res.status === 429 || res.status >= 500)) break;
      }
    } catch (e) { lastError = e; }
    if (attempt < 2) await sleep(delays[attempt]);
  }
  console.error('getFile 失败 (3 次重试后):', lastError);
  throw clientError(502, '获取文件失败，请稍后重试');
}
async function handleImageRequest(request, DATABASE, TG_BOT_TOKEN, ctx) {
  const requestedUrl = request.url;
  const cache = caches.default;
  const cacheKey = new Request(requestedUrl);
  const shouldUseCache = request.method === 'GET' && !request.headers.has('Range');
  const cachedResponse = shouldUseCache ? await cache.match(cacheKey) : null;
  if (cachedResponse) return cachedResponse;
  const result = await getMediaRow(DATABASE, requestedUrl);
  if (!result) {
    return new Response('资源不存在', { status: 404, headers: { ...HTML_SECURITY_HEADERS } });
  }
  const fileId = result.fileId;
  let filePath = (result.file_path && result.file_path_at && Date.now() - result.file_path_at < FILE_PATH_TTL_MS) ? result.file_path : null;
  if (!filePath) {
    filePath = await fetchTelegramFilePath(fileId, TG_BOT_TOKEN);
    try {
      await DATABASE.prepare('UPDATE media SET file_path = ?, file_path_at = ? WHERE url = ?').bind(filePath, Date.now(), requestedUrl).run();
    } catch (e) {   }
  }
  const getFileResponse = `https://api.telegram.org/file/bot${TG_BOT_TOKEN}/${filePath}`;
  const telegramRequestHeaders = new Headers();
  const rangeHeader = request.headers.get('Range');
  if (rangeHeader) telegramRequestHeaders.set('Range', rangeHeader);
  const response = await fetch(getFileResponse, { headers: telegramRequestHeaders });
  if (!response.ok) {
    console.error('获取文件内容失败:', response.status, requestedUrl);
    return new Response('获取文件内容失败', { status: 500, headers: { ...HTML_SECURITY_HEADERS } });
  }
  const fileExtension = requestedUrl.split('.').pop().toLowerCase();
  const contentType = EXT_TO_MIME[fileExtension] || 'text/plain';
  const headers = new Headers(response.headers);
  headers.set('Content-Type', contentType);
  headers.set('Content-Disposition', 'inline');
  headers.set('Cache-Control', `public, max-age=${MEDIA_CACHE_TTL}, immutable`);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Content-Security-Policy', HTML_SECURITY_HEADERS['Content-Security-Policy']);
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  const responseToCache = new Response(request.method === 'HEAD' ? null : response.body, { status: response.status, headers });
  if (shouldUseCache && response.status === 200) {
    await putCache(ctx, cache, cacheKey, responseToCache.clone());
  }
  return responseToCache;
}
async function handleBingImagesRequest(request, ctx) {
  const cache = caches.default;
  const cacheKey = new Request('https://cn.bing.com/HPImageArchive.aspx?format=js&idx=0&n=5');
  const cachedResponse = await cache.match(cacheKey);
  if (cachedResponse) return cachedResponse;
  const res = await fetch(cacheKey);
  if (!res.ok) {
    return new Response('请求 Bing API 失败', { status: res.status, headers: { ...HTML_SECURITY_HEADERS } });
  }
  const bingData = await res.json();
  const images = bingData.images.map(image => ({ url: `https://cn.bing.com${image.url}` }));
  const returnData = { status: true, message: "操作成功", data: images };
  const response = new Response(JSON.stringify(returnData), { status: 200, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': `public, max-age=${BING_CACHE_TTL}`, ...HTML_SECURITY_HEADERS } });
  await putCache(ctx, cache, cacheKey, response.clone());
  return response;
}
async function handleDeleteImagesRequest(request, DATABASE, USERNAME, PASSWORD) {
  if (request.method !== 'POST') {
    return methodNotAllowed('POST');
  }
  const authErr = requireAuth(request, USERNAME, PASSWORD);
  if (authErr) return authErr;
  try {
    const keysToDelete = await request.json();
    if (!Array.isArray(keysToDelete) || keysToDelete.length === 0) {
      return jsonResponse({ message: '没有要删除的项' }, 400);
    }
    if (keysToDelete.length > 100) {
      return jsonResponse({ message: '单次最多删除 100 项' }, 400);
    }
    const placeholders = keysToDelete.map(() => '?').join(',');
    const result = await DATABASE.prepare(`DELETE FROM media WHERE url IN (${placeholders})`).bind(...keysToDelete).run();
    const deletedCount = (result.meta && result.meta.changes != null) ? result.meta.changes : (result.changes || 0);
    if (deletedCount === 0) {
      return jsonResponse({ message: '未找到要删除的项' }, 404);
    }
    const cache = caches.default;
    await Promise.allSettled(keysToDelete.map(async (url) => {
      const cacheKey = new Request(url);
      if (await cache.match(cacheKey)) await cache.delete(cacheKey);
    }));
    return jsonResponse({ message: '删除成功' });
  } catch (error) {
    console.error('删除失败:', error);
    return jsonResponse({ error: '删除失败' }, 500);
  }
}
function newSlotId() {
  return crypto.randomUUID();
}
async function handleCreateQrSlot(DATABASE, domain, request) {
  let count = 1;
  if (request) {
    try {
      const text = await request.text();
      if (text) {
        const body = JSON.parse(text);
        const n = parseInt(body.count, 10);
        if (!isNaN(n)) count = n;
      }
    } catch (e) {   }
  }
  if (!Number.isFinite(count)) count = 1;
  count = Math.max(1, Math.min(50, Math.floor(count)));
  const now = Date.now();
  const created = [];
  const statements = [];
  for (let i = 0; i < count; i++) {
    const id = newSlotId();
    statements.push(DATABASE.prepare('INSERT INTO qr_slots (id, url, created_at, updated_at) VALUES (?, NULL, ?, NULL)').bind(id, now + i));
    created.push({ id: id, slotUrl: 'https://' + domain + '/q/' + id });
  }
  await DATABASE.batch(statements);
  return jsonResponse({ ok: true, count: created.length, slots: created });
}
async function handleListQrSlots(DATABASE, domain, request) {
  let page = 1, per = 50;
  try {
    if (request) {
      const u = new URL(request.url);
      const p = parseInt(u.searchParams.get('page'), 10);
      const n = parseInt(u.searchParams.get('per'), 10);
      if (!isNaN(p) && p >= 1) page = Math.floor(p);
      if (!isNaN(n) && n >= 1 && n <= 200) per = Math.floor(n);
    }
  } catch (e) {   }
  const totalRow = await DATABASE.prepare('SELECT COUNT(*) AS c FROM qr_slots').first();
  const total = (totalRow && totalRow.c) || 0;
  const totalPages = Math.max(1, Math.ceil(total / per));
  if (page > totalPages) page = totalPages;
  const offset = (page - 1) * per;
  const result = await DATABASE.prepare('SELECT id, url, created_at FROM qr_slots ORDER BY created_at DESC LIMIT ? OFFSET ?').bind(per, offset).all();
  const slots = result.results.map(function (row) {
    return { id: row.id, filled: !!row.url, url: row.url || null, slotUrl: 'https://' + domain + '/q/' + row.id };
  });
  return jsonResponse({ ok: true, total: total, page: page, per: per, totalPages: totalPages, slots: slots });
}
async function handleDeleteQrSlot(DATABASE, id) {
  const row = await DATABASE.prepare('SELECT url FROM qr_slots WHERE id = ?').bind(id).first();
  if (!row) return jsonResponse({ ok: false, error: '槽位不存在' }, 404);
  await DATABASE.prepare('DELETE FROM qr_slots WHERE id = ?').bind(id).run();
  let removedMedia = false;
  if (row.url) {
    await DATABASE.prepare('DELETE FROM media WHERE url = ?').bind(row.url).run();
    removedMedia = true;
    const cache = caches.default;
    const cacheKey = new Request(row.url);
    const cachedResponse = await cache.match(cacheKey);
    if (cachedResponse) await cache.delete(cacheKey);
  }
  return jsonResponse({ ok: true, removedMedia: removedMedia });
}
async function handleQrSlotUpload(request, DATABASE, id, domain, TG_BOT_TOKEN, TG_CHAT_ID) {
  try {
    if (!checkUploadRateLimit(request, 'qr-upload')) {
      return jsonResponse({ error: '上传过于频繁，请稍后再试' }, 429);
    }
    const row = await DATABASE.prepare('SELECT url FROM qr_slots WHERE id = ?').bind(id).first();
    if (!row) return jsonResponse({ error: '二维码不存在或已失效' }, 404);
    if (row.url) return jsonResponse({ error: '该二维码已经对应了一个内容了，不能再次上传。' }, 400);
    const formData = await request.formData();
    const file = formData.get('file');
    const url = await uploadMediaFile(file, DATABASE, domain, TG_BOT_TOKEN, TG_CHAT_ID);
    const updateResult = await DATABASE.prepare('UPDATE qr_slots SET url = ?, updated_at = ? WHERE id = ? AND url IS NULL').bind(url, Date.now(), id).run();
    const changed = (updateResult && updateResult.meta && updateResult.meta.changes != null) ? updateResult.meta.changes : updateResult.changes;
    if (changed !== 1) {
      return jsonResponse({ error: '该二维码已经对应了一个内容了，不能再次上传。' }, 400);
    }
    return jsonResponse({ ok: true, url: url, slotUrl: 'https://' + domain + '/q/' + id });
  } catch (error) {
    console.error('二维码上传失败:', error);
    if (isClientError(error)) return jsonResponse({ error: error.message }, error.status);
    return jsonResponse({ error: '服务器内部错误，请稍后重试' }, 500);
  }
}
async function handleQrSlotPage(DATABASE, slotId, domain) {
  const row = await DATABASE.prepare('SELECT url FROM qr_slots WHERE id = ?').bind(slotId).first();
  const headStyle = '<meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>扫码照片</title><script>try{var _t=localStorage.getItem("tsy-theme");document.documentElement.setAttribute("data-theme",_t==="light"?"light":"dark");}catch(e){document.documentElement.setAttribute("data-theme","dark");}</script><style>:root,html[data-theme="dark"]{--bg:linear-gradient(160deg,#0a0e1c,#131a2e 45%,#2b1a3a);--text:#f8fafc;--muted:rgba(255,255,255,0.72);--card-bg:rgba(255,255,255,0.14);--card-border:rgba(255,255,255,0.35);--card-shadow:0 8px 32px rgba(0,0,0,0.18),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-shadow:0 12px 40px rgba(0,0,0,0.25),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-bg:rgba(255,255,255,0.18);--input-bg:rgba(255,255,255,0.12);--input-bg-focus:rgba(255,255,255,0.16);--glow-opacity:0.35;--veil:linear-gradient(180deg,rgba(10,14,28,0.55),rgba(10,14,28,0.75));--chip-bg:rgba(10,14,28,0.65);--dropdown-bg:rgba(15,23,42,0.85);--link:#a5f3fc;--amber:#fbbf24;--amber-text:#fde68a;--ok-text:#86efac;--err-text:#fda4af;--sel-bg:rgba(251,191,36,0.12);--media-bg:rgba(0,0,0,0.35)}html[data-theme="light"]{--bg:linear-gradient(160deg,#f1f5f9,#e0e7ff 45%,#fef3c7);--text:#0f172a;--muted:rgba(15,23,42,0.65);--card-bg:rgba(255,255,255,0.65);--card-border:rgba(15,23,42,0.12);--card-shadow:0 8px 32px rgba(15,23,42,0.12),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-shadow:0 12px 40px rgba(15,23,42,0.18),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-bg:rgba(255,255,255,0.9);--input-bg:rgba(255,255,255,0.7);--input-bg-focus:rgba(255,255,255,0.85);--glow-opacity:0.22;--veil:linear-gradient(180deg,rgba(241,245,249,0.35),rgba(241,245,249,0.55));--chip-bg:rgba(255,255,255,0.7);--dropdown-bg:rgba(255,255,255,0.92);--link:#0284c7;--amber:#d97706;--amber-text:#92400e;--ok-text:#15803d;--err-text:#be123c;--sel-bg:rgba(251,191,36,0.18);--media-bg:rgba(15,23,42,0.08)}.theme-toggle{position:absolute;top:10px;right:10px;width:36px;height:36px;border-radius:999px;border:1px solid var(--card-border);background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);font-size:18px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:var(--card-shadow);z-index:2;transition:transform 0.2s ease,filter 0.2s ease}.theme-toggle:hover{transform:translateY(-1px);filter:brightness(1.08)}body{font-family:-apple-system,"PingFang SC","Microsoft YaHei","SF Pro Display",sans-serif;margin:0;background:var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;box-sizing:border-box;position:relative;overflow-x:hidden}body::before{content:"";position:fixed;inset:0;background:radial-gradient(600px 400px at 15% 10%,rgba(245,158,11,0.22),transparent 60%),radial-gradient(500px 400px at 85% 20%,rgba(139,92,246,0.22),transparent 60%),radial-gradient(500px 400px at 70% 90%,rgba(251,113,133,0.18),transparent 60%);filter:blur(80px);opacity:var(--glow-opacity);pointer-events:none;z-index:0}body>*{position:relative;z-index:1}.box{position:relative;background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:24px;box-shadow:var(--card-shadow);max-width:520px;width:100%;padding:24px;text-align:center;box-sizing:border-box;color:var(--text);transition:transform 0.25s ease,box-shadow 0.25s ease}.box:hover{transform:translateY(-2px);box-shadow:var(--card-hover-shadow)}h2{margin:.2em 0 .4em;font-size:22px;font-weight:800;letter-spacing:0.03em;background:linear-gradient(90deg,#22d3ee,#818cf8,#c084fc);-webkit-background-clip:text;background-clip:text;color:transparent}.sub{color:var(--muted);font-size:13px;margin-bottom:16px}.media-wrap{overflow:hidden;border-radius:20px;background:var(--media-bg);border:1px solid var(--card-border);margin:0 0 16px}.media-wrap img,.media-wrap video{display:block;width:100%;max-height:70vh;object-fit:contain}.btn{display:inline-block;margin:6px 4px;padding:11px 22px;border-radius:999px;text-decoration:none;font-size:15px;font-weight:700;letter-spacing:0.02em;background:linear-gradient(135deg,#22d3ee,#818cf8,#c084fc);color:#fff;border:1px solid var(--card-border);cursor:pointer;box-shadow:0 8px 24px rgba(129,140,248,0.45);transition:transform 0.2s ease,filter 0.2s ease}.btn:hover{transform:translateY(-1px);filter:brightness(1.08)}.btn.gray{background:var(--input-bg);color:var(--text);border:1px solid var(--card-border);box-shadow:none}.link{color:var(--muted);font-size:12px;word-break:break-all;margin-top:12px}input[type=file]{display:block;width:100%;padding:14px;box-sizing:border-box;border:2px dashed var(--card-border);border-radius:16px;background:var(--input-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);cursor:pointer;font-size:15px;color:var(--text)}input[type=file]:focus{border-color:rgba(255,255,255,0.75);box-shadow:0 0 0 3px rgba(129,140,248,0.35);outline:none}#status{margin-top:14px;font-size:14px;color:var(--text);min-height:20px}.badge{display:inline-block;padding:4px 12px;border-radius:999px;font-size:12px;font-weight:700;background:linear-gradient(135deg,rgba(251,191,36,0.25),rgba(251,113,133,0.25));color:var(--amber-text);border:1px solid rgba(251,191,36,0.45);margin-bottom:10px}</style>';
  const head = '<!DOCTYPE html><html lang="zh-CN"><head>' + headStyle + '</head><body>';
  const foot = '<script>(function(){var K="tsy-theme";function apply(t){document.documentElement.setAttribute("data-theme",t);try{localStorage.setItem(K,t);}catch(e){}var bs=document.querySelectorAll(".theme-toggle");for(var i=0;i<bs.length;i++){bs[i].textContent=(t==="light"?"🌙":"☀");bs[i].setAttribute("title",t==="light"?"\u5207\u6362\u6697\u8272":"\u5207\u6362\u4eae\u8272");}}window.__tsyThemeToggle=function(){apply(document.documentElement.getAttribute("data-theme")==="light"?"dark":"light");};function init(){var s="dark";try{s=localStorage.getItem(K)||"dark";}catch(e){}apply(s==="light"?"light":"dark");var bs=document.querySelectorAll(".theme-toggle");for(var i=0;i<bs.length;i++){bs[i].addEventListener("click",window.__tsyThemeToggle);}}if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",init);}else{init();}})();</script></body></html>';
  if (!row) {
    const html = head + '<div class="box"><button type="button" class="theme-toggle" title="切换亮色">☀</button><h2>二维码不存在或已失效</h2><p class="sub">请让照片提供方重新生成一个新的二维码。</p></div>' + foot;
    return new Response(html, { status: 404, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...HTML_SECURITY_HEADERS } });
  }
  if (row.url) {
    const safeUrl = escapeHtml(row.url);
    const ext = row.url.split('.').pop().toLowerCase();
    let media;
    if (VIDEO_EXTENSIONS.has(ext)) {
      media = '<video src="' + safeUrl + '" controls autoplay muted playsinline></video>';
    } else if (AUDIO_EXTENSIONS.has(ext)) {
      media = '<audio src="' + safeUrl + '" controls autoplay playsinline style="width:100%"></audio>';
    } else {
      media = '<img src="' + safeUrl + '" alt="照片">';
    }
    const html = head +
      '<div class="box"><button type="button" class="theme-toggle" title="切换亮色">☀</button><h2>这里的内容</h2>' +
      '<span class="badge">扫码成功 · 查看照片 / 语音 / 视频</span>' +
      '<div class="media-wrap">' + media + '</div>' +
      '<p class="sub">再次扫描同一个二维码即可查看 / 分享这份内容</p>' +
      '<a class="btn" href="' + safeUrl + '" target="_blank" rel="noopener">打开原文件</a>' +
      '<div class="link">' + safeUrl + '</div>' +
      '</div>' + foot;
    return new Response(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...HTML_SECURITY_HEADERS } });
  }
  const html = head +
    '<div class="box"><button type="button" class="theme-toggle" title="切换亮色">☀</button><h2>向这个二维码传一张照片 / 一段语音 / 一段视频</h2>' +
    '<p class="sub">每个二维码只能对应一份内容。上传后，再扫同一个二维码即可查看。</p>' +
    '<input type="file" id="file" accept="image/*,video/*,audio/*">' +
    '<div id="status"></div>' +
    qrRecorderBlock() +
    '<a class="btn gray" href="/">万物皆可</a>' +
    '</div>' +
    '<script>' +
    'var input=document.getElementById("file");' +
    'var statusEl=document.getElementById("status");' +
    'input.addEventListener("change",function(){' +
    'var file=input.files[0];if(!file){return;}' +
    'var fd=new FormData();fd.append("file",file);' +
    'statusEl.style.color="var(--muted)";statusEl.textContent="正在上传，请稍候…";input.disabled=true;' +
    'fetch(location.pathname,{method:"POST",body:fd}).then(function(r){return r.json();}).then(function(j){' +
    'if(j&&j.error){statusEl.style.color="var(--err-text)";statusEl.textContent="上传失败："+j.error;input.disabled=false;}' +
    'else{statusEl.textContent="上传成功！正在刷新展示…";setTimeout(function(){location.href=location.pathname;},600);}' +
    '}).catch(function(e){statusEl.style.color="var(--err-text)";statusEl.textContent="上传出错："+e;input.disabled=false;});' +
    '});' +
    '</script>' +
    '<script>' + qrRecorderScript() + '</script>' + foot;
  return new Response(html, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...HTML_SECURITY_HEADERS } });
}
function qrRecorderBlock() {
  return `
    <div class="recsep"></div>
    <div class="rectip">也可以：点击下方按钮开始录音，再次点击结束并自动上传语音</div>
    <button type="button" class="recbtn" id="recBtn"><span id="recLabel">点击开始录音</span></button>
    <div class="rectime" id="recTime"></div>
    <div class="recmsg" id="recMsg"></div>
    <style>
      .recsep{border-top:1px dashed var(--card-border);margin:14px 0 10px}
      .rectip{color:var(--muted);font-size:12px;margin-bottom:8px}
      .recbtn{display:block;width:100%;border:1px solid rgba(251,191,36,0.45);border-radius:999px;padding:13px 10px;font-size:15px;font-weight:700;background:linear-gradient(135deg,rgba(251,191,36,0.28),rgba(251,113,133,0.28));backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:#fff;box-shadow:0 8px 24px rgba(251,191,36,0.25);cursor:pointer;outline:none;touch-action:none;user-select:none;-webkit-user-select:none;font-family:inherit;transition:transform 0.2s ease,filter 0.2s ease}
      .recbtn:hover{transform:translateY(-1px);filter:brightness(1.08)}
      .recbtn.recording{background:linear-gradient(135deg,#f43f5e,#f59e0b);color:#fff;border-color:rgba(255,255,255,0.35);animation:recPulse 1s ease-in-out infinite}
      @keyframes recPulse{0%,100%{transform:scale(1);box-shadow:0 0 0 0 rgba(244,63,94,0.5)}50%{transform:scale(1.02);box-shadow:0 0 0 10px rgba(245,158,11,0)}}
      .rectime{color:var(--amber);font-size:13px;min-height:16px;margin-top:6px;font-variant-numeric:tabular-nums}
      .recmsg{font-size:12px;min-height:14px;margin-top:4px;color:var(--muted)}
    </style>`;
}
function qrRecorderScript() {
  return `(function(){
    var btn=document.getElementById("recBtn");
    if(!btn){return;}
    var label=document.getElementById("recLabel");
    var timeEl=document.getElementById("recTime");
    var msgEl=document.getElementById("recMsg");
    var rec={stream:null,mr:null,chunks:[],start:0,timer:null,on:false,starting:false,mime:"",ignore:false};
    function setMsg(t,c){if(msgEl){msgEl.textContent=t||"";msgEl.style.color=c||"var(--err-text)";}}
    function secs(ms){var s=Math.floor(ms/1000),m=Math.floor(s/60);function p(n){return (n<10?"0":"")+n;}return p(m)+":"+p(s%60);}
    function resetUI(){btn.classList.remove("recording");label.textContent="点击开始录音";timeEl.textContent="";}
    function stopTracks(){try{if(rec.stream){rec.stream.getTracks().forEach(function(t){t.stop();});}}catch(e){}rec.stream=null;rec.mr=null;}
    function pickMime(){var l=["audio/webm;codecs=opus","audio/webm","audio/mp4","audio/ogg"];if(!window.MediaRecorder){return "";}for(var i=0;i<l.length;i++){if(window.MediaRecorder.isTypeSupported&&window.MediaRecorder.isTypeSupported(l[i])){return l[i];}}return "";}
    function extFor(mime){var t=String(mime||"").toLowerCase();if(t.indexOf("mp4")>=0){return "m4a";}if(t.indexOf("ogg")>=0){return "ogg";}if(t.indexOf("webm")>=0){return "weba";}return "wav";}
    function begin(){
      if(rec.on||rec.starting){return;}
      if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia){setMsg("当前浏览器不支持录音");return;}
      if(!window.MediaRecorder){setMsg("当前浏览器不支持录音(MediaRecorder)");return;}
      setMsg("","");
      rec.starting=true;
      navigator.mediaDevices.getUserMedia({audio:true}).then(function(stream){
        rec.starting=false;
        var mime=pickMime(),mr;
        try{mr=mime?new MediaRecorder(stream,{mimeType:mime}):new MediaRecorder(stream);}
        catch(e){try{mr=new MediaRecorder(stream);}catch(e2){stopTracks();setMsg("无法启动录音，请更换浏览器");resetUI();return;}}
        rec.stream=stream;rec.mr=mr;rec.mime=mr.mimeType||mime||"audio/webm";rec.chunks=[];rec.ignore=false;
        mr.ondataavailable=function(e){if(e.data&&e.data.size>0){rec.chunks.push(e.data);}};
        mr.onstop=function(){finalize();};
        try{mr.start();}catch(e){setMsg("无法启动录音");resetUI();return;}
        rec.on=true;rec.start=Date.now();
        btn.classList.add("recording");label.textContent="正在录音，点击结束";timeEl.textContent="00:00";
        clearInterval(rec.timer);
        rec.timer=setInterval(function(){if(rec.on){timeEl.textContent=secs(Date.now()-rec.start);if(Date.now()-rec.start>=60000){timeEl.textContent="01:00";finish(false);}}},200);
      }).catch(function(){rec.starting=false;setMsg("无法访问麦克风，请允许权限后重试");resetUI();});
    }
    function finish(cancel){
      if(!rec.on){resetUI();return;}
      rec.on=false;
      if(cancel){rec.ignore=true;}
      clearInterval(rec.timer);
      if(rec.mr&&rec.mr.state!=="inactive"){try{rec.mr.stop();}catch(e){finalize();}}
      else{finalize();}
    }
    function finalize(){
      clearInterval(rec.timer);
      stopTracks();
      resetUI();
      if(rec.ignore){rec.ignore=false;rec.chunks=[];setMsg("已取消录音");return;}
      var dur=Date.now()-rec.start,parts=rec.chunks;rec.chunks=[];
      if(dur<800||parts.length===0){setMsg("录音太短，请多录几秒再点击结束");return;}
      try{
        var type=rec.mime||"audio/webm";
        var blob=new Blob(parts,{type:type});
        var file=new File([blob],"voice_"+Date.now()+"."+extFor(type),{type:type});
        if(file.size>20971520){setMsg("录音文件超过 20MB 上限，请缩短录音时长");return;}
        setMsg("正在上传语音…","var(--muted)");btn.disabled=true;
        var fd=new FormData();fd.append("file",file);
        fetch(location.pathname,{method:"POST",body:fd}).then(function(r){return r.json();}).then(function(j){
          if(j&&j.error){setMsg("上传失败："+j.error,"var(--err-text)");btn.disabled=false;}
          else{setMsg("上传成功！正在刷新展示…","var(--ok-text)");setTimeout(function(){location.href=location.pathname;},600);}
        }).catch(function(e){setMsg("上传出错："+e,"var(--err-text)");btn.disabled=false;});
      }catch(ex){setMsg("录音处理失败","var(--err-text)");}
    }
    btn.addEventListener("click",function(ev){ev.preventDefault();if(rec.on){finish(false);}else if(!rec.starting){begin();}});
  })();`;
}
async function handleQrManagePage(DATABASE, domain) {
  const page = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<script>try{var _t=localStorage.getItem('tsy-theme');document.documentElement.setAttribute('data-theme',_t==='light'?'light':'dark');}catch(e){document.documentElement.setAttribute('data-theme','dark');}</script>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>万物皆可</title>
  <style>
:root,html[data-theme="dark"]{--bg:linear-gradient(160deg,#0a0e1c,#131a2e 45%,#2b1a3a);--text:#f8fafc;--muted:rgba(255,255,255,0.72);--card-bg:rgba(255,255,255,0.14);--card-border:rgba(255,255,255,0.35);--card-shadow:0 8px 32px rgba(0,0,0,0.18),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-shadow:0 12px 40px rgba(0,0,0,0.25),inset 0 1px 0 rgba(255,255,255,0.4);--card-hover-bg:rgba(255,255,255,0.18);--input-bg:rgba(255,255,255,0.12);--input-bg-focus:rgba(255,255,255,0.16);--glow-opacity:0.35;--veil:linear-gradient(180deg,rgba(10,14,28,0.55),rgba(10,14,28,0.75));--chip-bg:rgba(10,14,28,0.65);--dropdown-bg:rgba(15,23,42,0.85);--link:#a5f3fc;--amber:#fbbf24;--amber-text:#fde68a;--ok-text:#86efac;--err-text:#fda4af;--sel-bg:rgba(251,191,36,0.12);--media-bg:rgba(0,0,0,0.35)}
html[data-theme="light"]{--bg:linear-gradient(160deg,#f1f5f9,#e0e7ff 45%,#fef3c7);--text:#0f172a;--muted:rgba(15,23,42,0.65);--card-bg:rgba(255,255,255,0.65);--card-border:rgba(15,23,42,0.12);--card-shadow:0 8px 32px rgba(15,23,42,0.12),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-shadow:0 12px 40px rgba(15,23,42,0.18),inset 0 1px 0 rgba(255,255,255,0.8);--card-hover-bg:rgba(255,255,255,0.9);--input-bg:rgba(255,255,255,0.7);--input-bg-focus:rgba(255,255,255,0.85);--glow-opacity:0.22;--veil:linear-gradient(180deg,rgba(241,245,249,0.35),rgba(241,245,249,0.55));--chip-bg:rgba(255,255,255,0.7);--dropdown-bg:rgba(255,255,255,0.92);--link:#0284c7;--amber:#d97706;--amber-text:#92400e;--ok-text:#15803d;--err-text:#be123c;--sel-bg:rgba(251,191,36,0.18);--media-bg:rgba(15,23,42,0.08)}
.theme-toggle{position:absolute;top:10px;right:10px;width:36px;height:36px;border-radius:999px;border:1px solid var(--card-border);background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);font-size:18px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;box-shadow:var(--card-shadow);z-index:2;transition:transform 0.2s ease,filter 0.2s ease}
.theme-toggle:hover{transform:translateY(-1px);filter:brightness(1.08)}
.wrap .theme-toggle{top:0}
  *{box-sizing:border-box}
  body{font-family:-apple-system,"PingFang SC","Microsoft YaHei","SF Pro Display",sans-serif;background:var(--bg);margin:0;padding:20px;color:var(--text);min-height:100vh;position:relative;overflow-x:hidden}
  body::before{content:"";position:fixed;inset:0;background:radial-gradient(600px 400px at 15% 10%,rgba(245,158,11,0.22),transparent 60%),radial-gradient(500px 400px at 85% 20%,rgba(139,92,246,0.22),transparent 60%),radial-gradient(500px 400px at 70% 90%,rgba(251,113,133,0.18),transparent 60%);filter:blur(80px);opacity:var(--glow-opacity);pointer-events:none;z-index:0}
  body>*{position:relative;z-index:1}
  .wrap{max-width:980px;margin:0 auto;position:relative;z-index:1}
  h1{font-size:22px;font-weight:800;letter-spacing:0.03em;margin:.2em 0;background:linear-gradient(90deg,#22d3ee,#818cf8,#c084fc);-webkit-background-clip:text;background-clip:text;color:transparent} h1 span{font-size:13px;color:var(--muted);font-weight:normal;-webkit-text-fill-color:var(--muted)}
  h3{font-size:15px;font-weight:700;margin:22px 0 8px;color:var(--text)} h3 span{color:var(--muted);font-weight:normal}
  .hint{color:var(--muted);font-size:12px;line-height:1.7;margin:8px 0 0}
  button{cursor:pointer;border:1px solid var(--card-border);border-radius:999px;font-size:14px;font-weight:700;letter-spacing:0.02em;padding:9px 18px;font-family:inherit;transition:transform 0.2s ease,filter 0.2s ease,box-shadow 0.2s ease}
  button:hover{transform:translateY(-1px);filter:brightness(1.08)}
  button.primary{background:linear-gradient(135deg,#22d3ee,#818cf8,#c084fc);color:#fff;box-shadow:0 8px 24px rgba(129,140,248,0.45)}
  button.primary.ghost{background:var(--input-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);border:1px solid var(--card-border);box-shadow:none}
  button.mini{background:var(--input-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);color:var(--text);padding:5px 14px;margin:3px;font-size:13px}
  button.danger{background:linear-gradient(135deg,#fb7185,#f43f5e);color:#fff;box-shadow:0 8px 24px rgba(244,63,94,0.35)}
  button:disabled{opacity:.55;cursor:not-allowed}
  .panel{background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:20px;padding:16px 18px;box-shadow:var(--card-shadow);margin-bottom:14px;color:var(--text)}
  .row{display:flex;align-items:center;gap:10px;margin:10px 0;flex-wrap:wrap}
  .row>label{width:80px;font-size:13px;color:var(--muted);flex:none}
  .row input[type=number]{width:96px;padding:7px 9px;border:1px solid var(--card-border);border-radius:12px;font-size:15px;background:var(--input-bg);color:var(--text);font-variant-numeric:tabular-nums}
  .row input[type=number]:focus,.row select:focus,.pager input:focus{border-color:rgba(255,255,255,0.75);box-shadow:0 0 0 3px rgba(129,140,248,0.35);outline:none}
  .row input[type=color]{width:46px;height:34px;padding:0;border:1px solid var(--card-border);border-radius:8px;background:var(--input-bg);cursor:pointer}
  .row select{padding:7px 8px;border:1px solid var(--card-border);border-radius:12px;background:var(--input-bg);font-size:13px;color:var(--text)}
  .row select option{color:#0f172a;background:#fff}
  .tip{color:var(--muted);font-size:12px}
  .chk{display:inline-flex;align-items:center;gap:6px;font-size:13px;color:var(--muted);cursor:pointer;user-select:none}
  .actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}
  .batbar{background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:20px;padding:8px 12px;margin:6px 0 10px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;box-shadow:var(--card-shadow)}
  .batbar .chk{font-size:14px}
  .card .sel{width:18px;height:18px;flex:none;accent-color:#fbbf24;cursor:pointer}
  .card.selc{box-shadow:0 0 0 2px #fbbf24 inset,0 8px 32px rgba(251,191,36,0.25),inset 0 1px 0 rgba(255,255,255,0.4);border-color:rgba(251,191,36,0.6)}
  .pager{background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:20px;padding:10px 14px;margin:8px 0 10px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;box-shadow:var(--card-shadow)}
  .pager .pgnow{font-size:13px;color:var(--muted);font-variant-numeric:tabular-nums}
  .pager input{width:70px;padding:5px 7px;border:1px solid var(--card-border);border-radius:10px;font-size:13px;background:var(--input-bg);color:var(--text)}
  .sheetwrap{background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:20px;padding:16px;margin:0 0 6px;box-shadow:var(--card-shadow)}
  .sheetwrap canvas{width:100%;height:auto;border:1px solid var(--card-border);border-radius:12px;background:#fff;display:block}
  .hidden{display:none}
  .card{background:var(--card-bg);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);border:1px solid var(--card-border);border-radius:20px;padding:12px 14px;margin-bottom:10px;display:flex;gap:14px;align-items:center;box-shadow:var(--card-shadow);transition:transform 0.25s ease,box-shadow 0.25s ease}
  .card:hover{transform:translateY(-2px);box-shadow:var(--card-hover-shadow)}
  .card .qr{border:1px solid var(--card-border);padding:6px;flex:none;background:#fff;line-height:0;border-radius:12px}
  .card .qr canvas{display:block}
  .card .info{flex:1;min-width:0}
  .card .status{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-bottom:6px}
  .st-empty{background:rgba(251,191,36,0.2);color:var(--amber-text);border:1px solid rgba(251,191,36,0.45)}
  .st-full{background:rgba(134,239,172,0.18);color:var(--ok-text);border:1px solid rgba(134,239,172,0.4)}
  .card .u{color:var(--muted);font-size:12px;word-break:break-all;margin:4px 0}
  .card .thumb{max-width:56px;max-height:56px;border-radius:12px;object-fit:cover;margin-left:8px;vertical-align:top}
  .card .btns{flex:none;text-align:right;max-width:190px}
  @media (max-width:768px){body{padding:16px}.card{flex-wrap:wrap}.card .btns{max-width:100%;text-align:left}}
</style>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcode-generator/1.4.4/qrcode.min.js" integrity="sha384-mZT2gIty7ZDdOGkxfP6joZcYdMW1Jvj9dRlfpTmaJAKKXTqzygtB22k7FLe+KZC1" crossorigin="anonymous"></script>
</head>
<body>
<div class="wrap">
  <h1>二维码照片 · 批量生成 <span>渐变色 / 多码合成一图（最多 50 个）</span></h1>
  <button type="button" class="theme-toggle" title="切换亮色">☀</button>
  <div class="panel">
    <div class="row"><label>一次生成</label>
      <input type="number" id="genCount" min="1" max="50" value="6">
      <span class="tip">个（1–50）</span>
    </div>
    <div class="row"><label>渐变色</label>
      <input type="color" id="c1" value="#667eea">
      <span class="to">→</span>
      <input type="color" id="c2" value="#f45b7a">
      <select id="gdir">
        <option value="diag">对角渐变</option>
        <option value="horiz">左右渐变</option>
        <option value="vert">上下渐变</option>
        <option value="radial">放射渐变</option>
      </select>
    </div>
    <div class="row"><label>空白底色</label>
      <input type="color" id="light" value="#ffffff">
      <span class="tip">建议白色，扫码更稳</span>
      <label class="chk"><input type="checkbox" id="labelOn" checked> 合成图上每个二维码下方标注序号</label>
    </div>
    <div class="actions">
      <button class="primary" id="genBtn">＋ 批量生成并合成一张大图</button>
      <button class="primary ghost" id="redoBtn" disabled>刷新样式（不新建）</button>
      <button class="mini" id="dlSheetBtn" disabled>⬇ 下载合成大图 PNG</button>
    </div>
    <p class="hint">先选好数量与样式，再点“批量生成”。生成后会新建对应数量的空白二维码，并把它们<strong>拼到同一张大图</strong>里预览；可整版打印，也能截图裁剪出单个二维码分发。</p>
  </div>
  <div id="sheetWrap" class="sheetwrap hidden">
    <h3>合成大图（本批二维码放在同一张图上） <span id="sheetInfo"></span></h3>
    <canvas id="sheet"></canvas>
  </div>
  <h3 id="qrTitle">所有二维码（<span id="count">0</span> 个）</h3>
  <div class="batbar">
    <label class="chk"><input type="checkbox" id="selAll"> 全选本页</label>
    <button class="mini danger" id="delSel" disabled>删除选中(0)</button>
    <span class="tip">每页显示 50 个；勾选后可在不同页继续勾选，最后一次性删除</span>
  </div>
  <div id="list"></div>
  <div class="pager" id="pager"></div>
</div>
<script>
  var base=location.origin;
  var listEl=document.getElementById('list'), countEl=document.getElementById('count');
  var state={ urls: [] };
  var matCache={};
  var listIds=[];
  var selected={};
  var globalPage=1, totalCount=0, totalPages=1;
  function readOpts(){
    return {
      c1: document.getElementById('c1').value,
      c2: document.getElementById('c2').value,
      light: document.getElementById('light').value,
      dir: document.getElementById('gdir').value,
      label: document.getElementById('labelOn').checked
    };
  }
  function getCount(){
    var v=parseInt(document.getElementById('genCount').value,10);
    if(isNaN(v))v=1;
    return Math.max(1,Math.min(50,v));
  }
  function makeMatrix(text){
    if(matCache[text])return matCache[text];
    var qr=qrcode(0,'H'); qr.addData(text); qr.make();
    var n=qr.getModuleCount(), m=[];
    for(var r=0;r<n;r++){ m[r]=[]; for(var c=0;c<n;c++){ m[r][c]=qr.isDark(r,c); } }
    matCache[text]=m;
    return m;
  }
  function drawCodeAt(ctx,x,y,size,matrix,o){
    var n=matrix.length;
    var margin=3;
    var S=n+margin*2;
    var cell=size/S;
    ctx.fillStyle=o.light; ctx.fillRect(x,y,size,size);
    var grad;
    if(o.dir==='radial'){ grad=ctx.createRadialGradient(x+size/2,y+size/2,size*0.05,x+size/2,y+size/2,size*0.75); }
    else if(o.dir==='horiz'){ grad=ctx.createLinearGradient(x,y,x+size,y); }
    else if(o.dir==='vert'){ grad=ctx.createLinearGradient(x,y,x,y+size); }
    else { grad=ctx.createLinearGradient(x,y,x+size,y+size); }
    grad.addColorStop(0,o.c1); grad.addColorStop(1,o.c2);
    ctx.fillStyle=grad;
    var rad=cell*0.46;
    for(var r=0;r<n;r++){
      for(var c=0;c<n;c++){
        if(!matrix[r][c])continue;
        ctx.beginPath();
        ctx.arc(x+(c+margin)*cell+cell/2, y+(r+margin)*cell+cell/2, rad, 0, Math.PI*2);
        ctx.fill();
      }
    }
  }
  function autoCell(n){
    if(n<=1)return 760; if(n<=4)return 640; if(n<=9)return 540;
    if(n<=16)return 470; if(n<=25)return 410; return 350;
  }
  function renderSheet(o){
    var cv=document.getElementById('sheet');
    var urls=state.urls;
    var count=urls.length;
    var info=document.getElementById('sheetInfo');
    var dlBtn=document.getElementById('dlSheetBtn');
    if(count===0){ document.getElementById('sheetWrap').classList.add('hidden'); dlBtn.disabled=true; return; }
    document.getElementById('sheetWrap').classList.remove('hidden');
    info.textContent='（本批 '+count+' 个二维码，含白色留白）';
    var per=autoCell(count);
    var cols=Math.ceil(Math.sqrt(count));
    var rows=Math.ceil(count/cols);
    var pad=50,gap=22,labelH=o.label?54:0,top=40,bottom=40;
    var W=pad*2+cols*per+(cols-1)*gap;
    var H=top+rows*(per+labelH)+(rows-1)*gap+bottom;
    cv.width=W; cv.height=H;
    var ctx=cv.getContext('2d');
    ctx.fillStyle='#ffffff'; ctx.fillRect(0,0,W,H);
    for(var i=0;i<count;i++){
      var r=Math.floor(i/cols), c=i%cols;
      var x=pad+c*(per+gap);
      var y=top+r*(per+labelH+gap);
      drawCodeAt(ctx,x,y,per,makeMatrix(urls[i]),o);
      if(o.label){
        ctx.fillStyle='#555'; ctx.font='bold 34px sans-serif'; ctx.textAlign='center'; ctx.textBaseline='middle';
        ctx.fillText(String(i+1),x+per/2,y+per+labelH/2);
      }
    }
    dlBtn.disabled=false;
  }
  function downloadPng(cv,name){
    var a=document.createElement('a');
    a.href=cv.toDataURL('image/png'); a.download=name;
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
  }
  function copyText(txt){
    if(navigator.clipboard&&navigator.clipboard.writeText){ navigator.clipboard.writeText(txt); }
    else{ var t=document.createElement('textarea'); t.value=txt; document.body.appendChild(t); t.select(); document.execCommand('copy'); document.body.removeChild(t); }
    alert('已复制链接');
  }
  function updateBatchUI(){
    var keys=Object.keys(selected);
    var delBtn=document.getElementById('delSel');
    var all=document.getElementById('selAll');
    delBtn.disabled=(keys.length===0);
    delBtn.textContent='删除选中('+keys.length+')';
    all.disabled=(totalCount===0);
    if(listIds.length>0){
      var every=true, i;
      for(i=0;i<listIds.length;i++){ if(!selected[listIds[i]]){ every=false; break; } }
      all.checked=every;
    } else { all.checked=false; }
  }
  function batchDelete(){
    var ids=Object.keys(selected);
    if(ids.length===0)return;
    if(!confirm('确定删除选中的 '+ids.length+' 个二维码？已上传照片的会连同内容一起删除。'))return;
    var delBtn=document.getElementById('delSel');
    delBtn.disabled=true; delBtn.textContent='删除中…';
    var done=0, ok=true;
    function after(){
      if(done<ids.length)return;
      alert(ok ? '已删除 '+ids.length+' 个二维码' : '部分删除失败，请刷新查看');
      loadList(readOpts());
    }
    ids.forEach(function(id){
      fetch(base+'/qr/slots/'+id,{method:'DELETE'}).then(function(r){return r.json();}).then(function(res){
        done++;
        if(!res||!res.ok){ ok=false; } else { delete selected[id]; }
        after();
      }).catch(function(){ done++; ok=false; after(); });
    });
  }
  function buildCard(s,o){
    var c=document.createElement('div'); c.className='card'+(selected[s.id]?' selc':'');
    var ck=document.createElement('input'); ck.type='checkbox'; ck.className='sel';
    ck.checked=!!selected[s.id];
    ck.addEventListener('change',function(){
      if(ck.checked){ selected[s.id]=1; } else { delete selected[s.id]; }
      c.classList.toggle('selc',ck.checked);
      updateBatchUI();
    });
    c.appendChild(ck);
    var q=document.createElement('div'); q.className='qr'; c.appendChild(q);
    var cv=document.createElement('canvas'); cv.width=150; cv.height=150; q.appendChild(cv);
    drawCodeAt(cv.getContext('2d'),0,0,150,makeMatrix(s.slotUrl),o);
    var i=document.createElement('div'); i.className='info'; c.appendChild(i);
    var st=document.createElement('span');
    st.className='status '+(s.filled?'st-full':'st-empty');
    st.textContent=s.filled?'已上传':'空白(待上传)'; i.appendChild(st);
    var u=document.createElement('div'); u.className='u'; u.textContent=s.slotUrl; i.appendChild(u);
    if(s.filled){ var th=document.createElement('img'); th.className='thumb'; th.src=s.url; th.alt=''; i.appendChild(th); }
    var btns=document.createElement('div'); btns.className='btns'; c.appendChild(btns);
    var b=document.createElement('button'); b.className='mini'; b.textContent='复制链接';
    b.onclick=function(){ copyText(s.slotUrl); }; btns.appendChild(b);
    var dl=document.createElement('button'); dl.className='mini'; dl.textContent='⬇ PNG';
    dl.onclick=function(){
      var tmp=document.createElement('canvas'); tmp.width=900; tmp.height=900;
      drawCodeAt(tmp.getContext('2d'),0,0,900,makeMatrix(s.slotUrl),o);
      downloadPng(tmp,'qr-'+s.id+'.png');
    }; btns.appendChild(dl);
    var d=document.createElement('button'); d.className='mini danger'; d.textContent='删除';
    d.onclick=function(){
      if(!confirm('删除该二维码'+(s.filled?'及其对应内容':'')+'？'))return;
      fetch(base+'/qr/slots/'+s.id,{method:'DELETE'}).then(function(r){return r.json();}).then(function(){
        delete selected[s.id];
        loadList(readOpts());
      });
    }; btns.appendChild(d);
    listEl.appendChild(c);
  }
  function renderPager(){
    var p=document.getElementById('pager'); if(!p)return;
    p.innerHTML='';
    if(totalCount===0)return;
    var info=document.createElement('span'); info.className='tip';
    info.textContent='共 '+totalCount+' 个 · 每页 50';
    p.appendChild(info);
    var mk=function(txt,fn,dis){ var b=document.createElement('button'); b.className='mini'; b.textContent=txt; b.disabled=!!dis; b.onclick=fn; p.appendChild(b); return b; };
    mk('« 首页',function(){gotoPage(1);},globalPage<=1);
    mk('‹ 上一页',function(){gotoPage(globalPage-1);},globalPage<=1);
    var lab=document.createElement('span'); lab.className='pgnow';
    lab.textContent='第 '+globalPage+' / '+totalPages+' 页'; p.appendChild(lab);
    mk('下一页 ›',function(){gotoPage(globalPage+1);},globalPage>=totalPages);
    mk('末页 »',function(){gotoPage(totalPages);},globalPage>=totalPages);
    var jump=document.createElement('input'); jump.type='number'; jump.min=1; jump.max=totalPages; jump.placeholder='页码';
    var go=document.createElement('button'); go.className='mini'; go.textContent='跳页';
    var doJump=function(){ var v=parseInt(jump.value,10); if(!isNaN(v))gotoPage(v); };
    go.onclick=doJump;
    jump.addEventListener('keydown',function(e){ if(e.key==='Enter')doJump(); });
    p.appendChild(jump); p.appendChild(go);
  }
  function gotoPage(p){
    if(isNaN(p))return;
    p=Math.max(1,Math.min(totalPages,Math.floor(p)));
    if(p===globalPage)return;
    globalPage=p;
    loadList(readOpts());
    var t=document.getElementById('qrTitle'); if(t){ t.scrollIntoView({behavior:'smooth',block:'start'}); }
  }
  function loadList(o){
    fetch(base+'/qr/slots?page='+globalPage+'&per=50').then(function(r){return r.json();}).then(function(j){
      listEl.innerHTML='';
      if(!j.ok){ updateBatchUI(); return; }
      countEl.textContent=j.total;
      totalCount=j.total; totalPages=j.totalPages; globalPage=j.page;
      listIds=j.slots.map(function(s){return s.id;});
      if(j.slots.length===0){ listEl.innerHTML='<p class="hint">还没有二维码，先在上方批量生成一些。</p>'; }
      else{ j.slots.forEach(function(s){ buildCard(s,o); }); }
      renderPager();
      updateBatchUI();
    });
  }
  function refreshViews(){
    var o=readOpts();
    if(state.urls.length>0)renderSheet(o);
    loadList(o);
  }
  function generate(){
    var n=getCount();
    var btn=document.getElementById('genBtn');
    btn.disabled=true; btn.textContent='正在生成 '+n+' 个…';
    fetch(base+'/qr/slots',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({count:n})})
      .then(function(r){return r.json();})
      .then(function(j){
        if(!j.ok){ alert('生成失败：'+(j.error||'未知错误')); return; }
        state.urls=j.slots.map(function(x){return x.slotUrl;});
        document.getElementById('redoBtn').disabled=false;
        globalPage=1;
        refreshViews();
        alert('已生成 '+j.slots.length+' 个二维码并合成大图');
      })
      .catch(function(e){ alert('生成出错：'+e); })
      .then(function(){ btn.disabled=false; btn.textContent='＋ 批量生成并合成一张大图'; });
  }
  ['c1','c2','light','gdir','labelOn'].forEach(function(id){
    document.getElementById(id).addEventListener('change',function(){
      if(state.urls.length>0)refreshViews();
    });
  });
  document.getElementById('genBtn').addEventListener('click',generate);
  document.getElementById('redoBtn').addEventListener('click',function(){ if(state.urls.length>0)refreshViews(); });
  document.getElementById('dlSheetBtn').addEventListener('click',function(){
    var cv=document.getElementById('sheet');
    if(cv.width>0)downloadPng(cv,'qrcodes-sheet.png');
  });
  document.getElementById('selAll').addEventListener('change',function(){
    var on=this.checked, i, ck, cards=listEl.querySelectorAll('.card');
    for(i=0;i<cards.length;i++){ ck=cards[i].querySelector('.sel'); if(ck){ ck.checked=on; cards[i].classList.toggle('selc',on); } }
    for(i=0;i<listIds.length;i++){ if(on){ selected[listIds[i]]=1; } else { delete selected[listIds[i]]; } }
    updateBatchUI();
  });
  document.getElementById('delSel').addEventListener('click',batchDelete);
  loadList(readOpts());
<script>(function(){var K='tsy-theme';function apply(t){document.documentElement.setAttribute('data-theme',t);try{localStorage.setItem(K,t);}catch(e){}var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].textContent=(t==='light'?'🌙':'☀');bs[i].setAttribute('title',t==='light'?'\u5207\u6362\u6697\u8272':'\u5207\u6362\u4eae\u8272');}}window.__tsyThemeToggle=function(){apply(document.documentElement.getAttribute('data-theme')==='light'?'dark':'light');};function init(){var s='dark';try{s=localStorage.getItem(K)||'dark';}catch(e){}apply(s==='light'?'light':'dark');var bs=document.querySelectorAll('.theme-toggle');for(var i=0;i<bs.length;i++){bs[i].addEventListener('click',window.__tsyThemeToggle);}}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',init);}else{init();}})();</script>
</body>
</html>`;
  return new Response(page, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...HTML_SECURITY_HEADERS } });
}
