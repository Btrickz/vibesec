// Original Apache-2.0 fixture; engine validation pending.
const https = require("https");
const crypto = require("crypto");
const child_process = require("child_process");
function example(req, res, db, element) {
  // ruleid: vibesec-tls-agent-disabled
  new https.Agent({ rejectUnauthorized: false });
  // ok: vibesec-tls-agent-disabled
  new https.Agent({rejectUnauthorized: true});
}
