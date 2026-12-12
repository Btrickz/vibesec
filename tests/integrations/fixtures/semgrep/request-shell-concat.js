// Original Apache-2.0 fixture; engine validation pending.
const https = require("https");
const crypto = require("crypto");
const child_process = require("child_process");
function example(req, res, db, element) {
  // ruleid: vibesec-request-shell-concat
  child_process.exec("SELECT * FROM x WHERE id = " + req.query.input);
  // ok: vibesec-request-shell-concat
  child_process.execFile('echo', [req.query.name]);
}
