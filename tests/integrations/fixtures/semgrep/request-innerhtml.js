// Original Apache-2.0 fixture; engine validation pending.
const https = require("https");
const crypto = require("crypto");
const child_process = require("child_process");
function example(req, res, db, element) {
  // ruleid: vibesec-request-innerhtml
  element.innerHTML = req.query.input;
  // ok: vibesec-request-innerhtml
  element.textContent = req.query.name;
}
