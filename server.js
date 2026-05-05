import http from "node:http";
import { verifyBuild, verifySignedRequest } from "./verifier.js";

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      raw += chunk;
    });
    req.on("end", () => resolve(raw));
    req.on("error", reject);
  });
}

function writeJson(res, statusCode, body) {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

export function createServer({ secret = process.env.URBE_INTERNAL_HMAC_SECRET } = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      writeJson(res, 200, { ok: true, service: "urbe-build-verifier" });
      return;
    }

    if (req.method !== "POST" || req.url !== "/verify") {
      writeJson(res, 404, { ok: false, error: "not_found" });
      return;
    }

    try {
      const rawBody = await readRawBody(req);
      const auth = verifySignedRequest({ rawBody, headers: req.headers, secret });
      if (!auth.ok) {
        writeJson(res, auth.statusCode, { ok: false, error: auth.error });
        return;
      }

      const body = rawBody ? JSON.parse(rawBody) : {};
      const result = await verifyBuild(body);
      writeJson(res, 200, result);
    } catch (error) {
      writeJson(res, 500, {
        ok: false,
        error: "build_verifier_internal_error",
        message: error?.message || String(error),
      });
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8080);
  const server = createServer();
  server.listen(port, () => {
    console.log(`URBE build verifier listening on ${port}`);
  });
}
