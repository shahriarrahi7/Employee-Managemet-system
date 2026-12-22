// Vercel Serverless Proxy -> Supabase PostgreSQL Edge Function (ems-api)
// Routes all /api/* requests through same-origin Vercel endpoints to persistent Supabase Postgres.
const SUPABASE_EMS_URL =
    process.env.SUPABASE_EMS_URL ||
    'https://hpftefslvpzebawfvlow.supabase.co/functions/v1/ems-api';

module.exports = async (req, res) => {
    if (req.method === 'OPTIONS') {
        const origin = req.headers.origin;
        if (origin) {
            res.setHeader('Access-Control-Allow-Origin', origin);
            res.setHeader('Access-Control-Allow-Credentials', 'true');
            res.setHeader('Vary', 'Origin');
        } else {
            res.setHeader('Access-Control-Allow-Origin', '*');
        }
        res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
        return res.status(200).end();
    }

    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const targetUrl = new URL(SUPABASE_EMS_URL);
    targetUrl.search = reqUrl.search;

    const fwdHeaders = {};
    for (const key of ['authorization', 'content-type', 'cookie', 'user-agent', 'origin', 'accept']) {
        if (req.headers[key]) fwdHeaders[key] = req.headers[key];
    }
    const clientIp = req.headers['x-forwarded-for'] || req.socket?.remoteAddress;
    if (clientIp) fwdHeaders['x-forwarded-for'] = String(clientIp);

    let bodyToSend;
    if (req.method !== 'GET' && req.method !== 'HEAD') {
        if (req.body !== undefined && req.body !== null) {
            bodyToSend = typeof req.body === 'string' || Buffer.isBuffer(req.body)
                ? req.body
                : JSON.stringify(req.body);
        } else {
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            if (chunks.length > 0) {
                bodyToSend = Buffer.concat(chunks);
            } else if ((fwdHeaders['content-type'] || '').includes('application/json')) {
                bodyToSend = '{}';
            }
        }
    }

    try {
        const upstream = await fetch(targetUrl.toString(), {
            method: req.method,
            headers: fwdHeaders,
            body: bodyToSend
        });

        res.status(upstream.status);

        const skipHeaders = new Set(['transfer-encoding', 'connection', 'keep-alive', 'content-encoding', 'content-length']);
        upstream.headers.forEach((val, key) => {
            if (!skipHeaders.has(key.toLowerCase())) {
                res.setHeader(key, val);
            }
        });

        const buf = Buffer.from(await upstream.arrayBuffer());
        return res.send(buf);
    } catch (err) {
        return res.status(502).json({
            message: 'Unable to reach Supabase backend.',
            detail: err instanceof Error ? err.message : String(err)
        });
    }
};
