// ============================================================
// google-drive.js  —  PKCE OAuth2 + Google Sheets storage
// No backend needed. Works on iPad Safari, desktop, Android.
// ============================================================
//
// HOW PKCE WORKS (no client_secret needed)
// -----------------------------------------
// 1. App generates a random "code_verifier" string, hashes it → "code_challenge"
// 2. App redirects to Google with the code_challenge
// 3. Google authenticates the user, redirects back with an auth "code"
// 4. App exchanges the code + the original code_verifier for tokens
//    → Google verifies the hash matches; no secret ever leaves the browser
//
// SETUP CHECKLIST (one-time, in Google Cloud Console)
// ----------------------------------------------------
//   1. console.cloud.google.com → New project
//   2. APIs & Services → Library → enable:
//        • Google Sheets API
//        • Google Drive API  (needed to create/find the sheet)
//   3. APIs & Services → OAuth consent screen
//        • User type: External
//        • App name, support email (anything)
//        • Scopes → Add:
//            https://www.googleapis.com/auth/spreadsheets
//            https://www.googleapis.com/auth/drive.file
//        • Test users → add your Google account(s)
//          (stays in "testing" mode until you publish — fine for personal use)
//   4. APIs & Services → Credentials → Create OAuth 2.0 Client ID
//        • Application type: Web application
//        • Authorised JavaScript origins:
//            https://yourdomain.com
//            http://localhost:8080          ← for local testing
//        • Authorised redirect URIs:
//            https://yourdomain.com/        ← must match EXACTLY, trailing slash matters
//            http://localhost:8080/
//   5. Paste your Client ID below (NOT the client secret — we don't need it)
//   6. Host over HTTPS in production (localhost is exempt for testing)
//
// USAGE IN YOUR APP
// -----------------
//   pkceConnect()          → starts sign-in flow (call from a button click)
//   pkceHandleRedirect()   → call once on page load — completes the auth if returning from Google
//   pkceSignOut()          → revokes token, clears state
//   pkceIsConnected()      → true if we have a live token
//   sheetsSave(data)       → saves your full data object to the sheet
//   sheetsLoad()           → returns the data object (or null if sheet is empty)
// ============================================================

const PKCE_CLIENT_ID    = 'YOUR_CLIENT_ID.apps.googleusercontent.com'; // ← replace
const PKCE_REDIRECT_URI = window.location.origin + window.location.pathname; // auto-detects
const PKCE_SCOPES       = [
  'https://www.googleapis.com/auth/spreadsheets',
  'https://www.googleapis.com/auth/drive.file',
].join(' ');

const PKCE_SHEET_NAME   = 'PlannerData'; // tab name inside the spreadsheet
const LS_TOKEN_KEY      = 'pkce_access_token';
const LS_EXPIRY_KEY     = 'pkce_token_expiry';
const LS_SHEET_ID_KEY   = 'pkce_sheet_id';
const LS_VERIFIER_KEY   = 'pkce_code_verifier';

// ── PUBLIC API ───────────────────────────────────────────────────────────────

/**
 * Start the PKCE sign-in flow.
 * Redirects the browser to Google — the page will reload on return.
 * Call this from a button's click handler.
 */
async function pkceConnect() {
  const verifier  = _randomString(64);
  const challenge = await _sha256base64url(verifier);
  localStorage.setItem(LS_VERIFIER_KEY, verifier);

  const params = new URLSearchParams({
    client_id:             PKCE_CLIENT_ID,
    redirect_uri:          PKCE_REDIRECT_URI,
    response_type:         'code',
    scope:                 PKCE_SCOPES,
    code_challenge:        challenge,
    code_challenge_method: 'S256',
    access_type:           'offline',  // gets a refresh_token on first auth
    prompt:                'consent',  // always show consent (ensures refresh_token)
  });
  window.location.href = 'https://accounts.google.com/o/oauth2/v2/auth?' + params;
}

/**
 * Call once at page load (before render()).
 * If the URL contains ?code=..., completes the PKCE exchange silently,
 * then removes the code from the URL so the user doesn't see it.
 * Returns true if a new token was obtained, false otherwise.
 */
async function pkceHandleRedirect() {
  const params   = new URLSearchParams(window.location.search);
  const code     = params.get('code');
  const verifier = localStorage.getItem(LS_VERIFIER_KEY);

  if (!code || !verifier) return false;

  // Clean the URL immediately
  const cleanUrl = window.location.pathname;
  window.history.replaceState({}, document.title, cleanUrl);
  localStorage.removeItem(LS_VERIFIER_KEY);

  try {
    const body = new URLSearchParams({
      client_id:     PKCE_CLIENT_ID,
      redirect_uri:  PKCE_REDIRECT_URI,
      grant_type:    'authorization_code',
      code,
      code_verifier: verifier,
    });
    const resp = await fetch('https://oauth2.googleapis.com/token', {
      method:  'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    });
    if (!resp.ok) throw new Error('Token exchange failed: ' + await resp.text());
    const json = await resp.json();
    _storeToken(json);
    // Store refresh token if provided
    if (json.refresh_token) {
      localStorage.setItem('pkce_refresh_token', json.refresh_token);
    }
    return true;
  } catch (err) {
    console.error('[PKCE] Token exchange error:', err);
    return false;
  }
}

/**
 * Silently refresh the access token using the stored refresh token.
 * Called automatically when the token is about to expire.
 */
async function pkceRefreshToken() {
  const refreshToken = localStorage.getItem('pkce_refresh_token');
  if (!refreshToken) throw new Error('No refresh token stored — user must sign in again');

  const body = new URLSearchParams({
    client_id:     PKCE_CLIENT_ID,
    grant_type:    'refresh_token',
    refresh_token: refreshToken,
  });
  const resp = await fetch('https://oauth2.googleapis.com/token', {
    method:  'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  if (!resp.ok) throw new Error('Refresh failed: ' + await resp.text());
  const json = await resp.json();
  _storeToken(json);
}

/** Revoke token and clear all stored auth state. */
function pkceSignOut() {
  const token = localStorage.getItem(LS_TOKEN_KEY);
  if (token) {
    fetch(`https://oauth2.googleapis.com/revoke?token=${token}`, { method: 'POST' })
      .catch(() => {});
  }
  localStorage.removeItem(LS_TOKEN_KEY);
  localStorage.removeItem(LS_EXPIRY_KEY);
  localStorage.removeItem(LS_SHEET_ID_KEY);
  localStorage.removeItem(LS_VERIFIER_KEY);
  localStorage.removeItem('pkce_refresh_token');
}

/** Returns true if a live access token is available. */
function pkceIsConnected() {
  const token  = localStorage.getItem(LS_TOKEN_KEY);
  const expiry = parseInt(localStorage.getItem(LS_EXPIRY_KEY) || '0', 10);
  return !!token && Date.now() < expiry;
}

// ── SHEETS API ───────────────────────────────────────────────────────────────

/**
 * Save the full planner data object to Google Sheets.
 * Creates the spreadsheet on first call; updates it on subsequent calls.
 * The entire JSON is stored as a single cell (A1) in the PlannerData tab.
 */
async function sheetsSave(plannerData, sheetTitle) {
  await _ensureToken();
  const token = localStorage.getItem(LS_TOKEN_KEY);
  let   spreadsheetId = localStorage.getItem(LS_SHEET_ID_KEY);

  if (!spreadsheetId) {
    spreadsheetId = await _findOrCreateSheet(token, sheetTitle || 'Teacher Planner');
    localStorage.setItem(LS_SHEET_ID_KEY, spreadsheetId);
  }

  const value = JSON.stringify(plannerData);
  // Write timestamp in B1 so you can see when it was last saved
  const now = new Date().toISOString();
  const resp = await fetch(
    `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}` +
    `/values/${encodeURIComponent(PKCE_SHEET_NAME + '!A1:B1')}?valueInputOption=RAW`,
    {
      method:  'PUT',
      headers: {
        Authorization:  'Bearer ' + token,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ values: [[value, now]] }),
    }
  );
  if (!resp.ok) {
    const err = await resp.text();
    throw new Error('sheetsSave failed: ' + err);
  }
  return spreadsheetId;
}

/**
 * Load planner data from the Google Sheet.
 * Returns parsed object, or null if the sheet is empty / not yet created.
 */
async function sheetsLoad(sheetTitle) {
  await _ensureToken();
  const token = localStorage.getItem(LS_TOKEN_KEY);
  let   spreadsheetId = localStorage.getItem(LS_SHEET_ID_KEY);

  if (!spreadsheetId) {
    spreadsheetId = await _findOrCreateSheet(token, sheetTitle || 'Teacher Planner');
    localStorage.setItem(LS_SHEET_ID_KEY, spreadsheetId);
  }

  const resp = await fetch(
    `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}` +
    `/values/${encodeURIComponent(PKCE_SHEET_NAME + '!A1')}`,
    { headers: { Authorization: 'Bearer ' + token } }
  );
  if (!resp.ok) return null;
  const json = await resp.json();
  const cell = json.values?.[0]?.[0];
  if (!cell) return null;
  try { return JSON.parse(cell); } catch { return null; }
}

/**
 * Returns the last-saved timestamp (ISO string) from B1, or null.
 * Useful for showing "Last synced: …" in the UI.
 */
async function sheetsLastSaved() {
  await _ensureToken();
  const token         = localStorage.getItem(LS_TOKEN_KEY);
  const spreadsheetId = localStorage.getItem(LS_SHEET_ID_KEY);
  if (!spreadsheetId) return null;
  const resp = await fetch(
    `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}` +
    `/values/${encodeURIComponent(PKCE_SHEET_NAME + '!B1')}`,
    { headers: { Authorization: 'Bearer ' + token } }
  );
  if (!resp.ok) return null;
  const json = await resp.json();
  return json.values?.[0]?.[0] || null;
}

// ── PRIVATE HELPERS ──────────────────────────────────────────────────────────

function _storeToken(tokenResponse) {
  localStorage.setItem(LS_TOKEN_KEY,  tokenResponse.access_token);
  const expiry = Date.now() + (tokenResponse.expires_in - 60) * 1000;
  localStorage.setItem(LS_EXPIRY_KEY, String(expiry));
}

async function _ensureToken() {
  const expiry = parseInt(localStorage.getItem(LS_EXPIRY_KEY) || '0', 10);
  if (localStorage.getItem(LS_TOKEN_KEY) && Date.now() < expiry) return; // still valid
  // Try silent refresh
  await pkceRefreshToken();
}

async function _findOrCreateSheet(token, title) {
  // Search Drive for an existing sheet with this name
  const q = encodeURIComponent(
    `name='${title}' and mimeType='application/vnd.google-apps.spreadsheet' and trashed=false`
  );
  const search = await fetch(
    `https://www.googleapis.com/drive/v3/files?q=${q}&fields=files(id,name)`,
    { headers: { Authorization: 'Bearer ' + token } }
  );
  const result = await search.json();
  if (result.files && result.files.length > 0) {
    // Make sure our data tab exists
    await _ensureTab(token, result.files[0].id);
    return result.files[0].id;
  }

  // Create a new spreadsheet
  const create = await fetch('https://sheets.googleapis.com/v4/spreadsheets', {
    method:  'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      properties: { title },
      sheets: [{ properties: { title: PKCE_SHEET_NAME } }],
    }),
  });
  if (!create.ok) throw new Error('Could not create spreadsheet: ' + await create.text());
  const sheet = await create.json();
  return sheet.spreadsheetId;
}

async function _ensureTab(token, spreadsheetId) {
  // Check if PlannerData tab exists; add it if not
  const meta = await fetch(
    `https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}?fields=sheets.properties.title`,
    { headers: { Authorization: 'Bearer ' + token } }
  );
  const json = await meta.json();
  const exists = json.sheets?.some(s => s.properties.title === PKCE_SHEET_NAME);
  if (exists) return;
  await fetch(`https://sheets.googleapis.com/v4/spreadsheets/${spreadsheetId}:batchUpdate`, {
    method:  'POST',
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      requests: [{ addSheet: { properties: { title: PKCE_SHEET_NAME } } }],
    }),
  });
}

// Crypto helpers for PKCE
function _randomString(length) {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
  const arr   = new Uint8Array(length);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => chars[b % chars.length]).join('');
}

async function _sha256base64url(plain) {
  const encoder = new TextEncoder();
  const data    = encoder.encode(plain);
  const hash    = await crypto.subtle.digest('SHA-256', data);
  // Base64url encode
  return btoa(String.fromCharCode(...new Uint8Array(hash)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
