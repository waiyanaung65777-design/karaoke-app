// song-url: returns a short-lived presigned GET URL for an allowlisted
// karaoke MP4 in the private B2 bucket. B2 credentials live only in
// Edge Function secrets (B2_KEY_ID / B2_APP_KEY) — never in the client.
const BUCKET = 'karaoke-test-waiyan';
const ENDPOINT = 's3.us-east-005.backblazeb2.com';
const REGION = 'us-east-005';
// Allowlist = the published catalog, so adding a song only needs a
// songs.json update. Cached for 5 minutes per isolate.
let allowedCache: Set<string> | null = null;
let allowedAt = 0;
async function allowedFiles(): Promise<Set<string>> {
  if (allowedCache && Date.now() - allowedAt < 300000) return allowedCache;
  const res = await fetch('https://karaoke-waiyan.vercel.app/songs.json');
  const songs = await res.json();
  allowedCache = new Set(songs.map((s: { file: string }) => s.file));
  allowedAt = Date.now();
  return allowedCache;
}
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
};

async function hmac(key: ArrayBuffer | Uint8Array, msg: string): Promise<ArrayBuffer> {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg));
}
async function sha256Hex(msg: string): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(msg));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
// RFC3986 encoding for S3 canonical URI (encode each path segment)
function encSeg(s: string): string {
  return encodeURIComponent(s).replace(/[!*'()]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}

async function presign(file: string): Promise<string> {
  const keyId = Deno.env.get('B2_KEY_ID')!;
  const appKey = Deno.env.get('B2_APP_KEY')!;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const scope = `${dateStamp}/${REGION}/s3/aws4_request`;
  const canonicalUri = '/' + BUCKET + '/' + file.split('/').map(encSeg).join('/');
  const params = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${keyId}/${scope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': '3600',
    'X-Amz-SignedHeaders': 'host',
  });
  const canonicalQuery = [...params.entries()]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([k, v]) => `${encSeg(k)}=${encSeg(v)}`)
    .join('&');
  const canonicalRequest = ['GET', canonicalUri, canonicalQuery, `host:${ENDPOINT}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256Hex(canonicalRequest)].join('\n');
  let k: ArrayBuffer | Uint8Array = new TextEncoder().encode('AWS4' + appKey);
  k = await hmac(k, dateStamp);
  k = await hmac(k, REGION);
  k = await hmac(k, 's3');
  k = await hmac(k, 'aws4_request');
  const signature = hex(await hmac(k, stringToSign));
  return `https://${ENDPOINT}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: CORS });
  try {
    const { file } = await req.json();
    if (!(await allowedFiles()).has(file)) {
      return new Response(JSON.stringify({ error: 'song not allowed' }), {
        status: 403, headers: { ...CORS, 'Content-Type': 'application/json' },
      });
    }
    const url = await presign(file);
    return new Response(JSON.stringify({ url }), {
      headers: { ...CORS, 'Content-Type': 'application/json' },
    });
  } catch (e) {
    return new Response(JSON.stringify({ error: String(e?.message || e) }), {
      status: 500, headers: { ...CORS, 'Content-Type': 'application/json' },
    });
  }
});
